"""Turn a validated ``SystemReport`` into dependency-graph rows.

    services      the nodes   (one per host + port, or host + name when it has no port)
    dependencies  the edges   (source service -> target service, or -> an unresolved host:port)
    evidence      the proof   (one row per observation, tied to the scan that produced it)
    host_addresses            (every IP a host owns, so an observed IP maps back to a host)

The collector only reports what it saw. Deciding what is a node and what is an edge happens
here. Everything runs on the caller's connection, so it commits or rolls back with the report.
Rows are dict-like (``row["service_id"]``), as with the rest of the backend.
"""

import ipaddress
import json
import logging
from dataclasses import dataclass, field
from typing import Any

from src.models.models import SystemReport

log = logging.getLogger(__name__)

# A better-known kind of service replaces a worse-known one that holds the same host + port:
# a listener seen in `ss` replaces an "unknown" stub, a systemd unit replaces a listener.
RANK = {"unknown": 0, "config": 1, "listener": 1, "systemd": 2}

# For evidence that names a protocol but no port (e.g. ``redis://cache``).
PROTOCOL_PORTS = {
    "postgres": 5432, "postgresql": 5432, "mysql": 3306, "mariadb": 3306, "mongodb": 27017,
    "redis": 6379, "rediss": 6379, "mssql": 1433, "oracle": 1521, "cassandra": 9042,
    "memcached": 11211, "couchdb": 5984, "http": 80, "https": 443, "ssh": 22, "sftp": 22,
    "ftp": 21, "smtp": 25, "ldap": 389, "ldaps": 636, "amqp": 5672, "amqps": 5671,
    "kafka": 9092, "elasticsearch": 9200, "nfs": 2049, "rsync": 873,
}
DB_PROTOCOLS = {"postgres", "postgresql", "mysql", "mariadb", "mongodb", "redis", "rediss",
                "mssql", "oracle", "cassandra", "memcached", "couchdb", "sqlite"}


def unit_name(unit: str) -> str:
    """'webapp.service' -> 'webapp', so a unit and the process it runs line up by name."""
    return unit[:-len(".service")] if unit.endswith(".service") else unit


def normalize_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value.strip().strip("[]")))
    except ValueError:
        return None


def kind_of(protocol: str | None) -> str:
    return "database" if protocol in DB_PROTOCOLS else "network"


@dataclass
class Candidate:
    """One piece of evidence that ``source_id`` depends on ``target_host:port``."""
    source_id: int
    target_host: str
    port: int
    kind: str
    protocol: str | None
    observed: bool
    configured: bool
    source_type: str
    source_path: str | None
    source_line: int | None
    raw: dict[str, Any]
    count: int = 1


@dataclass
class Stats:
    services: int = 0
    edges: int = 0
    evidence: int = 0
    skipped: int = 0
    notes: list[str] = field(default_factory=list)


class Ingest:
    def __init__(self, connection, host_id: int, scan_id: int, report: SystemReport):
        self.c = connection
        self.host_id = host_id
        self.scan_id = scan_id
        self.report = report
        self.stats = Stats()
        self._evidence_seen: set = set()
        # names this host resolves through its own /etc/hosts, when the collector sent it
        self.names: dict[str, str] = {}
        for entry in report.host.hosts_file:
            for name in entry.names:
                self.names.setdefault(name.lower(), entry.ip)

    # ---- hosts -----------------------------------------------------------------------------

    def record_addresses(self) -> None:
        ips = []
        for a in self.report.host.ip_addresses:
            ip = normalize_ip(a.ip)
            if ip is None:
                continue
            ips.append(ip)
            self.c.execute(
                """
                INSERT INTO host_addresses (host_id, ip, interface, prefix, is_virtual, last_seen_at)
                VALUES (%s, %s, %s, %s, %s, now())
                ON CONFLICT (host_id, ip) DO UPDATE
                SET interface = EXCLUDED.interface, prefix = EXCLUDED.prefix,
                    is_virtual = EXCLUDED.is_virtual, last_seen_at = now()
                """,
                (self.host_id, ip, a.interface, a.prefix, a.virtual),
            )
        if ips:   # an empty list means the collector couldn't read them, not that they are gone
            self.c.execute(
                "DELETE FROM host_addresses WHERE host_id = %s AND NOT (ip = ANY(%s))",
                (self.host_id, ips),
            )

    def resolve_host(self, value: str, create: bool = True) -> int | None:
        """The host a name or IP refers to. With ``create``, an unknown IP becomes a
        ``discovered`` stub host so the edge has somewhere to point."""
        v = value.strip().strip("[]")
        if v.lower() == "localhost":
            return self.host_id
        ip = normalize_ip(v)
        if ip is None:
            ip = normalize_ip(self.names.get(v.lower(), ""))
        if ip is None:                                   # a hostname: match an enrolled host's name
            rows = self.c.execute(
                """
                SELECT host_id FROM hosts
                WHERE NOT discovered AND host_name IS NOT NULL AND (
                      lower(host_name) = lower(%(v)s)
                   OR (position('.' in host_name) = 0 AND lower(host_name) = lower(split_part(%(v)s, '.', 1)))
                   OR (position('.' in %(v)s) = 0 AND lower(split_part(host_name, '.', 1)) = lower(%(v)s)))
                LIMIT 2
                """,
                {"v": v},
            ).fetchall()
            return rows[0]["host_id"] if len(rows) == 1 else None
        if ipaddress.ip_address(ip).is_loopback:
            return self.host_id
        row = self.c.execute("SELECT host_id FROM hosts WHERE host_ip = %s", (ip,)).fetchone()
        if row:
            return row["host_id"]
        rows = self.c.execute(
            "SELECT DISTINCT host_id FROM host_addresses WHERE ip = %s AND NOT is_virtual LIMIT 2",
            (ip,),
        ).fetchall()
        if len(rows) == 1:
            return rows[0]["host_id"]
        if not create:
            return None
        row = self.c.execute(
            """
            INSERT INTO hosts (host_ip, discovered, is_active) VALUES (%s, TRUE, FALSE)
            ON CONFLICT (host_ip) DO NOTHING RETURNING host_id
            """,
            (ip,),
        ).fetchone()
        return row["host_id"] if row else self.c.execute(
            "SELECT host_id FROM hosts WHERE host_ip = %s", (ip,)
        ).fetchone()["host_id"]

    # ---- services (nodes) ---------------------------------------------------------------------

    def upsert_service(self, name: str, stype: str, port: int | None = None, *,
                       host_id: int | None = None, config_path: str | None = None,
                       process: str | None = None, bind: str | None = None,
                       description: str | None = None) -> int:
        host_id = host_id or self.host_id
        find = ("SELECT service_id, service_type FROM services WHERE host_id = %s AND service_port = %s",
                (host_id, port)) if port is not None else (
               "SELECT service_id, service_type FROM services "
               "WHERE host_id = %s AND service_port IS NULL AND service_name = %s", (host_id, name))
        row = self.c.execute(*find).fetchone()
        if row is None:
            row = self.c.execute(
                """
                INSERT INTO services (service_name, service_type, config_path, service_port, host_id,
                                      process_name, bind_address, description, last_scan_id)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT DO NOTHING RETURNING service_id
                """,
                (name, stype, config_path, port, host_id, process, bind, description, self.scan_id),
            ).fetchone()
            if row:
                self.stats.services += 1
                return row["service_id"]
            row = self.c.execute(*find).fetchone()        # lost a race to another report
        better = RANK.get(stype, 0) >= RANK.get(row["service_type"], 0)
        self.c.execute(
            """
            UPDATE services SET
                service_name = CASE WHEN %(better)s THEN %(name)s ELSE service_name END,
                service_type = CASE WHEN %(better)s THEN %(stype)s ELSE service_type END,
                config_path  = CASE WHEN %(better)s THEN COALESCE(%(config_path)s, config_path)
                                    ELSE COALESCE(config_path, %(config_path)s) END,
                process_name = CASE WHEN %(better)s THEN COALESCE(%(process)s, process_name)
                                    ELSE COALESCE(process_name, %(process)s) END,
                bind_address = CASE WHEN %(better)s THEN COALESCE(%(bind)s, bind_address)
                                    ELSE COALESCE(bind_address, %(bind)s) END,
                description  = COALESCE(description, %(description)s),
                last_seen_at = now(), last_scan_id = %(scan)s
            WHERE service_id = %(id)s
            """,
            {"better": better, "name": name, "stype": stype, "config_path": config_path,
             "process": process, "bind": bind, "description": description,
             "scan": self.scan_id, "id": row["service_id"]},
        )
        return row["service_id"]

    def find_or_create_service(self, name: str, stype: str, config_path: str | None = None) -> int:
        """A service this host runs, found by name (any port), or created without a port."""
        row = self.c.execute(
            "SELECT service_id FROM services WHERE host_id = %s AND service_name = %s "
            "ORDER BY (service_port IS NULL), service_id LIMIT 1",
            (self.host_id, name),
        ).fetchone()
        if row:
            self.c.execute("UPDATE services SET last_seen_at = now(), last_scan_id = %s "
                           "WHERE service_id = %s", (self.scan_id, row["service_id"]))
            return row["service_id"]
        return self.upsert_service(name, stype, None, config_path=config_path)

    def ensure_target_service(self, host_id: int, port: int, hint: str | None) -> int:
        """The service listening on host_id:port, or an 'unknown' stub until that host reports."""
        row = self.c.execute(
            "SELECT service_id FROM services WHERE host_id = %s AND service_port = %s",
            (host_id, port),
        ).fetchone()
        if row:
            return row["service_id"]
        return self.upsert_service(hint or f"port-{port}", "unknown", port, host_id=host_id)

    def record_services(self) -> dict[str, int]:
        """Nodes this host reported about itself. Units first: they are the best names."""
        units: dict[str, int] = {}
        for svc in self.report.custom_services:
            bind = next((b for b in svc.binds if b.port), None)
            units[unit_name(svc.name)] = self.upsert_service(
                unit_name(svc.name), "systemd", bind.port if bind else None,
                config_path=svc.path, bind=bind.address if bind else None,
                description=svc.description)
        for sock in self.report.listening:
            if sock.port is not None:
                self.upsert_service(sock.process or f"port-{sock.port}", "listener", sock.port,
                                    process=sock.process, bind=sock.address)
        return units

    # ---- dependencies (edges) and evidence ----------------------------------------------------

    def candidates(self, units: dict[str, int]) -> list[Candidate]:
        out: list[Candidate] = []
        for svc in self.report.custom_services:
            source = units[unit_name(svc.name)]
            for ev in svc.endpoint_evidence:
                if ev.kind == "code" or not ev.host:
                    continue                                  # a library import, or a file path
                port = ev.port or PROTOCOL_PORTS.get(ev.protocol or "")
                if port is None:
                    self.stats.skipped += 1                   # a host with no port to attach to
                    continue
                proto = ev.protocol or ev.service_hint
                out.append(Candidate(source, ev.host, port, kind_of(proto), proto, False, True,
                                     ev.kind, ev.source, ev.line, ev.model_dump(exclude_none=True)))
        for cfg in self.report.configs:
            if not cfg.targets:
                continue
            source = self.find_or_create_service(cfg.service, "config", cfg.path)
            for t in cfg.targets:
                proto = None if t.directive == "upstream" else t.directive
                out.append(Candidate(source, t.host, t.port,
                                     "upstream" if t.directive == "upstream" else kind_of(proto),
                                     proto, False, True, "config", cfg.path, t.line,
                                     t.model_dump(exclude_none=True)))
        for conn in self.report.service_connections:
            if conn.direction != "out" or conn.remote_port is None:
                self.stats.skipped += 1       # inbound: the caller's own report holds that edge
                continue
            source = self.find_or_create_service(unit_name(conn.unit), "systemd")
            out.append(Candidate(source, conn.remote_ip, conn.remote_port,
                                 kind_of(conn.service_hint), conn.service_hint, True, False,
                                 "socket", "ss", None, conn.model_dump(exclude_none=True),
                                 conn.count))
        # configured first: a live socket can then claim a hostname edge written as a name
        return sorted(out, key=lambda c: c.observed)

    def record_dependency(self, cand: Candidate) -> int | None:
        target_host_id = self.resolve_host(cand.target_host)
        if target_host_id is None:                  # a hostname nobody can resolve yet
            return self._upsert_edge(cand, None)
        target_id = self.ensure_target_service(target_host_id, cand.port, cand.protocol)
        if target_id == cand.source_id:
            return None                              # a service talking to itself is not an edge
        dep_id = self._upsert_edge(cand, target_id)
        if cand.observed:
            self.adopt_unresolved(dep_id, cand.source_id, cand.port)
        return dep_id

    def _upsert_edge(self, cand: Candidate, target_id: int | None) -> int:
        conflict = ("(source_service_id, target_service_id) WHERE target_service_id IS NOT NULL"
                    if target_id is not None else
                    "(source_service_id, target_host, target_port) WHERE target_service_id IS NULL")
        row = self.c.execute(
            f"""
            INSERT INTO dependencies (source_service_id, target_service_id, target_host, target_port,
                                      kind, protocol, observed, configured, last_scan_id)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT {conflict} DO UPDATE SET
                observed   = dependencies.observed   OR EXCLUDED.observed,
                configured = dependencies.configured OR EXCLUDED.configured,
                kind       = COALESCE(dependencies.kind, EXCLUDED.kind),
                protocol   = COALESCE(dependencies.protocol, EXCLUDED.protocol),
                last_seen_at = now(), last_scan_id = EXCLUDED.last_scan_id
            RETURNING dependency_id, (xmax = 0) AS inserted
            """,
            (cand.source_id, target_id, cand.target_host, cand.port, cand.kind, cand.protocol,
             cand.observed, cand.configured, self.scan_id),
        ).fetchone()
        if row["inserted"]:
            self.stats.edges += 1
        return row["dependency_id"]

    def adopt_unresolved(self, dep_id: int, source_id: int, port: int) -> None:
        """A config named a host we can't resolve, and a live connection to that port exists:
        if exactly one such edge is waiting, they are the same dependency."""
        rows = self.c.execute(
            "SELECT dependency_id FROM dependencies WHERE source_service_id = %s "
            "AND target_service_id IS NULL AND target_port = %s LIMIT 2",
            (source_id, port),
        ).fetchall()
        if len(rows) == 1:
            self.merge_into(rows[0]["dependency_id"], dep_id)

    def merge_into(self, old_id: int, new_id: int) -> None:
        self.c.execute("UPDATE evidence SET dependency_id = %s WHERE dependency_id = %s",
                       (new_id, old_id))
        self.c.execute(
            """
            UPDATE dependencies d SET observed = d.observed OR o.observed,
                   configured = d.configured OR o.configured,
                   first_seen_at = LEAST(d.first_seen_at, o.first_seen_at),
                   kind = COALESCE(d.kind, o.kind), protocol = COALESCE(d.protocol, o.protocol)
            FROM dependencies o WHERE d.dependency_id = %s AND o.dependency_id = %s
            """,
            (new_id, old_id),
        )
        self.c.execute("DELETE FROM dependencies WHERE dependency_id = %s", (old_id,))

    def add_evidence(self, dep_id: int, cand: Candidate) -> None:
        raw = json.dumps(cand.raw, sort_keys=True)
        key = (dep_id, cand.source_type, cand.source_path, cand.source_line, raw)
        if key in self._evidence_seen:
            return
        self._evidence_seen.add(key)
        self.c.execute(
            """
            INSERT INTO evidence (dependency_id, scan_id, source_type, source_path, source_line,
                                  observation_count, raw_data)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (dep_id, self.scan_id, cand.source_type, cand.source_path, cand.source_line,
             cand.count, raw),
        )
        self.stats.evidence += 1

    def resolve_pending(self) -> None:
        """Link edges that were waiting on a name, now that this report may have taught us it."""
        waiting = self.c.execute(
            "SELECT dependency_id, source_service_id, target_host, target_port, protocol "
            "FROM dependencies WHERE target_service_id IS NULL"
        ).fetchall()
        for w in waiting:
            host_id = self.resolve_host(w["target_host"], create=False)
            if host_id is None:
                continue
            target_id = self.ensure_target_service(host_id, w["target_port"], w["protocol"])
            if target_id == w["source_service_id"]:
                self.c.execute("DELETE FROM dependencies WHERE dependency_id = %s",
                               (w["dependency_id"],))
                continue
            twin = self.c.execute(
                "SELECT dependency_id FROM dependencies WHERE source_service_id = %s "
                "AND target_service_id = %s", (w["source_service_id"], target_id),
            ).fetchone()
            if twin:
                self.merge_into(w["dependency_id"], twin["dependency_id"])
            else:
                self.c.execute("UPDATE dependencies SET target_service_id = %s WHERE dependency_id = %s",
                               (target_id, w["dependency_id"]))

    # ---- entry point -----------------------------------------------------------------------------

    def run(self) -> Stats:
        self.record_addresses()
        units = self.record_services()
        for cand in self.candidates(units):
            dep_id = self.record_dependency(cand)
            if dep_id is not None:
                self.add_evidence(dep_id, cand)
        self.resolve_pending()
        return self.stats


def ingest_report(connection, host_id: int, scan_id: int, report: SystemReport) -> Stats:
    """Record this report's services, dependencies and evidence. Returns what was added."""
    stats = Ingest(connection, host_id, scan_id, report).run()
    log.info("scan %s host %s: %d new services, %d new dependencies, %d evidence rows, %d skipped",
             scan_id, host_id, stats.services, stats.edges, stats.evidence, stats.skipped)
    return stats
