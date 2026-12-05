#!/usr/bin/env python3
"""RootMap host collector. Read-only, standard library only (Python 3.6+).

    python3 collector.py            # print the JSON report
    python3 collector.py out.json   # write it to a file (the only write it ever does)
"""
import glob
import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time

from pathlib import Path

SCRIPT_VERSION = "1"
HOST_ID_PATH = "/etc/rootmap/host_id"      # written by the installer at enrollment
MAX_FILE_BYTES = 1000000

LOCAL = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "*"}
NOISE_SUFFIXES = ("w3.org", "apache.org", "jcp.org", "sun.com", "example.com")
VIRTUAL_IFACES = ("docker", "br-", "veth", "virbr", "cni", "flannel", "cali", "lxc")
DEFAULT_PORTS = {"http": 80, "https": 443, "postgres": 5432, "postgresql": 5432,
                 "mysql": 3306, "redis": 6379, "mongodb": 27017, "amqp": 5672,
                 "ldap": 389, "ldaps": 636, "rsync": 873, "ssh": 22, "sftp": 22,
                 "ftp": 21, "nfs": 2049}

IGNORED_PROCESSES = {"systemd"}

VERSION_RE = re.compile(r"\d+(?:\.\d+)+")
# Commands whose output has another version number first. The pattern's group 1 is the version.
VERSION_PATTERNS = {"flask": re.compile(r"Flask\s+(\d+(?:\.\d+)+)")}   # `flask --version` prints Python first
PROC_RE = re.compile(r'\("([^"]*)",pid=(\d+)')
URL_RE = re.compile(r"(?P<scheme>[a-z][a-z0-9+.-]*)://(?:[^/@\s]*@)?"
                    r"(?P<host>[\w.-]+|\[[0-9a-fA-F:]+\])(?::(?P<port>\d{1,5}))?", re.I)
SERVER_RE = re.compile(r"^\s*server\s+(?P<host>[\w.-]+):(?P<port>\d{1,5})\b")   # nginx upstream
AUTOFS_RE = re.compile(r"(?:^|[\s=])(?P<host>[A-Za-z0-9][\w.-]*):/(?!/)")
ENV_RE = re.compile(r"^[A-Za-z_]\w*\s*=")
REDACT_URL_RE = re.compile(r"(://)[^/@\s]*@")
REDACT_KV_RE = re.compile(r"(?i)\b(pass(?:word|wd)?|secret|token|api[_-]?key|private[_-]?key)(\s*[=:]\s*)\S+")
REMOTE_RES = [
    re.compile(r"\b(?:rsync|scp)\b[^|;&]*?\s(?:[\w.-]+@)?(?P<host>[A-Za-z0-9][\w.-]*):(?!//)"),
    re.compile(r"\bssh\b[^|;&]*?\s[\w.-]+@(?P<host>[A-Za-z0-9][\w.-]*)"),
    re.compile(r"\b(?:mysql|mysqldump|psql|pg_dump)\b[^|;&]*?(?:\s-h\s*|\s--host[=\s])(?P<host>[A-Za-z0-9][\w.-]*)"),
]

# Dependency-bearing config files only. Add a service by adding a line (NFR-1).
CONFIG_GLOBS = {
    "nginx": ["/etc/nginx/nginx.conf", "/etc/nginx/conf.d/*.conf", "/etc/nginx/sites-enabled/*"],
    "apache2": ["/etc/apache2/apache2.conf", "/etc/apache2/sites-enabled/*.conf",
                "/etc/apache2/conf-enabled/*.conf", "/etc/httpd/conf/httpd.conf",
                "/etc/httpd/conf.d/*.conf"],
    "flask": ["/etc/flask/*.conf", "/etc/flask/conf.d/*.conf"],
#    "haproxy": ["/etc/haproxy/haproxy.cfg"],
    "postgresql": ["/etc/postgresql/*/main/postgresql.conf", "/var/lib/pgsql/data/postgresql.conf"],
    "mysql": ["/etc/mysql/my.cnf", "/etc/mysql/conf.d/*.cnf", "/etc/mysql/mysql.conf.d/*.cnf",
              "/etc/mysql/mariadb.conf.d/*.cnf", "/etc/my.cnf", "/etc/my.cnf.d/*.cnf"],
#    "mongodb": ["/etc/mongod.conf"],
    "docker": ["/etc/docker/daemon.json"],
#    "php-fpm": ["/etc/php/*/fpm/pool.d/*.conf"],
#    "tomcat": ["/etc/tomcat*/server.xml", "/etc/tomcat*/context.xml"],
    "uwsgi": ["/etc/uwsgi/apps-enabled/*"],
#    "autofs": ["/etc/auto.master", "/etc/auto.master.d/*", "/etc/auto.*"],
#    "dnsmasq": ["/etc/dnsmasq.conf", "/etc/dnsmasq.d/*"],
#    "bind9": ["/etc/bind/named.conf*", "/etc/named.conf"],
#    "sssd": ["/etc/sssd/sssd.conf", "/etc/sssd/conf.d/*.conf"],
#    "rsyslog": ["/etc/rsyslog.conf", "/etc/rsyslog.d/*.conf"],
#    "ganesha": ["/etc/ganesha/ganesha.conf"],
#    "ansible": ["/etc/ansible/hosts"],
}

# Server binaries, not clients. Verify each on a real host. "installed": false means not on PATH.
VERSION_COMMANDS = {
    "nginx": ["nginx", "-v"], 
    "apache2": ["apache2", "-v"], 
    "flask": ["flask", "--version"],
#    "httpd": ["httpd", "-v"],
#    "haproxy": ["haproxy", "-v"], 
    "postgresql": ["psql", "--version"],
    "mysql": ["mysqld", "--version"], 
#    "mariadb": ["mariadbd", "--version"],
#    "mongodb": ["mongod", "--version"], 
    "docker": ["docker", "--version"],
    "openssh": ["ssh", "-V"], 
#    "dnsmasq": ["dnsmasq", "--version"], 
#    "bind9": ["named", "-v"],
#    "php": ["php", "-v"], 
#    "autofs": ["automount", "--version"],
}


# ---------- helpers ----------

def read_text(path, ctx, record=True):
    """Read a file (binary mode, never write). Returns text or None; records hash and status."""
    entry = {"path": path, "status": "ok"}
    text = None
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            entry["status"] = "too_large"
        else:
            with open(path, "rb") as f:
                raw = f.read()
            entry["sha256"] = hashlib.sha256(raw).hexdigest()
            text = raw.decode("utf-8", "replace")
    except FileNotFoundError:
        entry["status"] = "missing"
    except PermissionError:
        entry["status"] = "permission_denied"
    except OSError as e:
        entry["status"] = "error"
        ctx["errors"].append("%s: %s" % (path, e))
    if entry["status"] != "missing":
        if record:
            ctx["artifacts"].append(entry)
        if entry["status"] in ("too_large", "permission_denied"):
            ctx["errors"].append("%s: %s" % (path, entry["status"]))
    return text


def run(args, ctx, timeout=5):
    """Run a command with no shell. Returns stdout, or None (and records why)."""
    if not shutil.which(args[0]):
        ctx["errors"].append("%s not found" % args[0])
        return None
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           universal_newlines=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        ctx["errors"].append("%s failed: %s" % (args[0], e))
        return None
    return p.stdout


def redact(line):
    line = REDACT_URL_RE.sub(r"\1***@", line)
    return REDACT_KV_RE.sub(r"\1\2***", line)


def is_noise(host):
    return host in LOCAL or host.endswith(NOISE_SUFFIXES)

'''
def is_loopback(ip):
    return ip.startswith("127.") or ip == "::1"
'''

# ---------- host identity ----------

def get_hostname(ctx):
    try:
        name = socket.gethostname()
        if name:
            return name
    except OSError:
        pass
    return (read_text("/etc/hostname", ctx, record=False) or "").strip() or None


def get_os_info(ctx):
    info = {"os": None, "os_version": None, "os_pretty": None}
    for line in (read_text("/etc/os-release", ctx, record=False) or "").splitlines():
        key, _, value = line.partition("=")
        value = value.strip().strip('"')
        if key == "NAME":
            info["os"] = value
        elif key == "VERSION_ID":
            info["os_version"] = value
        elif key == "PRETTY_NAME":
            info["os_pretty"] = value
    return info


def get_addresses(ctx):
    """Every IPv4 address on every non-loopback interface, with its prefix."""
    out = run(["ip", "-o", "-4", "addr", "show"], ctx)
    addrs = []
    for line in (out or "").splitlines():
        m = re.match(r"\d+:\s+(\S+)\s+inet\s+([\d.]+)/(\d+)", line)
        if m and m.group(1) != "lo":
            iface = m.group(1).split("@")[0]
            addrs.append({"interface": iface, "ip": m.group(2), "prefix": int(m.group(3)),
                          "virtual": iface.startswith(VIRTUAL_IFACES)})
    return addrs

'''
def get_hosts_file(ctx):
    entries = []
    for line in (read_text("/etc/hosts", ctx, record=False) or "").splitlines():
        parts = line.split("#", 1)[0].split()
        if len(parts) >= 2:
            entries.append({"ip": parts[0], "names": parts[1:]})
    return entries
'''
'''
def get_fqdn(hostname, hosts_file, ctx):
    name = (read_text("/etc/hostname", ctx, record=False) or "").strip()
    if "." in name:
        return name
    for e in hosts_file:
        for n in e["names"]:
            if hostname and n.startswith(hostname + "."):
                return n
    return None
'''

def collect_identity(ctx):
    hostname = get_hostname(ctx)
    addrs = get_addresses(ctx)
    # hosts_file = get_hosts_file(ctx)
    host_id = (read_text(HOST_ID_PATH, ctx, record=False) or "").strip() or hostname
    info = {
        "host_id": host_id,
        "hostname": hostname,
        # "fqdn": get_fqdn(hostname, hosts_file, ctx),
        "ip_addresses": addrs,
        "ips": [a["ip"] for a in addrs if not a["virtual"]],   # flat list the mapper indexes
        # "hosts_file": hosts_file,
        # "kernel": platform.release(),
        "python_version": platform.python_version(),
        "script_version": SCRIPT_VERSION,
        "collected_at": int(time.time()),
    }
    info.update(get_os_info(ctx))
    return info


# ---------- sockets ----------

def split_addr(s):
    host, _, port = s.rpartition(":")
    host = host.strip("[]").split("%")[0]
    if host.startswith("::ffff:"):
        host = host[7:]
    if host == "*":
        host = "0.0.0.0"
    return host, int(port) if port.isdigit() else None


def parse_ss_listening(out):
    rows = []
    for line in out.splitlines():
        f = line.split(None, 6)
        if len(f) < 5 or f[0] == "Netid":
            continue
        addr, port = split_addr(f[4])
        if ":" in addr:                       # IPv6 listener (IPv4-mapped ::ffff: is already unwrapped)
            continue
        m = PROC_RE.search(f[6]) if len(f) > 6 else None
        process = m.group(1) if m else None
        if process and any(p in process for p in IGNORED_PROCESSES):
            continue
        rows.append({"proto": f[0], "state": f[1], "address": addr, "port": port,
                    #  "loopback_only": is_loopback(addr),
                     "process": process,
                    #  "pid": int(m.group(2)) if m else None
                    })
    return rows

'''
def parse_ss_established(out):
    seen = {}
    for line in out.splitlines():
        f = line.split(None, 4)
        if len(f) < 4 or f[0] == "Recv-Q":
            continue
        lip, lport = split_addr(f[2])
        rip, rport = split_addr(f[3])
        if rport is None or is_loopback(rip):
            continue
        m = PROC_RE.search(f[4]) if len(f) > 4 else None
        key = (m.group(1) if m else None, rip, rport)
        if key in seen:
            seen[key]["count"] += 1
        else:
            seen[key] = {"local_ip": lip, "local_port": lport, "remote_ip": rip,
                         "remote_port": rport, "process": key[0],
                         "pid": int(m.group(2)) if m else None, "count": 1}
    return list(seen.values())
'''

def collect_sockets(ctx):
    # Only LISTENING for now
    out = run(["ss", "-tulpn"], ctx)
    listening = parse_ss_listening(out) if out else []
#    out = run(["ss", "-tnp", "state", "established"], ctx)
#    connections = parse_ss_established(out) if out else []
    listen_ports = {r["port"] for r in listening}
    connections = []   # outbound only
    if listening and hasattr(os, "geteuid") and os.geteuid() != 0:
        ctx["errors"].append("not running as root: process names may be missing")
    return listening, connections


# ---------- NFS ----------
'''
def parse_fstab(text):
    rows = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        f = line.split()
        if len(f) >= 3 and f[2] in ("nfs", "nfs4") and ":" in f[0]:
            server, remote = f[0].split(":", 1)
            options = f[3] if len(f) > 3 else ""
            rows.append({"server": server, "remote_path": remote, "mount_point": f[1],
                         "options": options,
                         "on_demand": "noauto" in options or "x-systemd.automount" in options,
                         "line": n, "text": redact(line)})
    return rows
'''
'''
def parse_proc_mounts(text):
    rows = []
    for line in text.splitlines():
        f = line.split()
        if len(f) >= 3 and f[2] in ("nfs", "nfs4") and ":" in f[0]:
            server, remote = f[0].split(":", 1)
            rows.append({"server": server, "remote_path": remote, "mount_point": f[1]})
    return rows
'''
r'''
def parse_exports(text):
    rows = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        clients = [re.sub(r"\(.*\)$", "", c) or "*" for c in parts[1:]] or ["*"]
        rows.append({"path": parts[0], "clients": clients, "line": n, "text": line})
    return rows
'''
'''
def collect_nfs(ctx):
    fstab = parse_fstab(read_text("/etc/fstab", ctx) or "")
    active = parse_proc_mounts(read_text("/proc/mounts", ctx, record=False) or "")
    exports = []
    for path in ["/etc/exports"] + sorted(glob.glob("/etc/exports.d/*.exports")):
        exports += parse_exports(read_text(path, ctx) or "")
    return fstab, active, exports
'''

# ---------- cron ----------
'''
def extract_remote_hosts(command):
    hosts = []
    for rx in REMOTE_RES:
        for m in rx.finditer(command):
            h = m.group("host")
            if not is_noise(h) and h not in hosts:
                hosts.append(h)
    for t in targets_in_line(command):
        if t["host"] not in hosts:
            hosts.append(t["host"])
    return hosts
'''
'''
def make_job(path, n, schedule, user, command):
    hosts = extract_remote_hosts(command)
    if not hosts:                      # only jobs that reach another host matter for mapping
        return None
    return {"path": path, "line": n, "schedule": schedule, "user": user,
            "command": redact(command)[:300], "remote_hosts": hosts}
'''
'''
def parse_cron_file(text, path, system_format):
    jobs = []
    for n, raw in enumerate((text or "").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or ENV_RE.match(line):
            continue
        if line.startswith("@"):
            schedule, _, rest = line.partition(" ")
        else:
            parts = line.split(None, 5)
            if len(parts) < 6:
                continue
            schedule, rest = " ".join(parts[:5]), parts[5]
        user = None
        if system_format:              # /etc/crontab and /etc/cron.d have a user column
            user, _, rest = rest.strip().partition(" ")
        job = make_job(path, n, schedule, user, rest.strip())
        if job:
            jobs.append(job)
    return jobs
'''
'''
def parse_script_lines(text, path, schedule):
    jobs = []
    for n, raw in enumerate((text or "").splitlines(), 1):
        line = raw.strip()
        if line and not line.startswith("#"):
            job = make_job(path, n, schedule, None, line)
            if job:
                jobs.append(job)
    return jobs
'''
'''
def collect_cron(ctx):
    jobs = []
    for path in ["/etc/crontab"] + sorted(glob.glob("/etc/cron.d/*")):
        jobs += parse_cron_file(read_text(path, ctx), path, True)
    for pattern in ("/var/spool/cron/crontabs/*", "/var/spool/cron/*"):
        for path in sorted(glob.glob(pattern)):
            if os.path.isfile(path):
                jobs += parse_cron_file(read_text(path, ctx), path, False)
    for period in ("hourly", "daily", "weekly", "monthly"):
        for path in sorted(glob.glob("/etc/cron.%s/*" % period)):
            if os.path.isfile(path):
                jobs += parse_script_lines(read_text(path, ctx), path, "@" + period)
    return jobs
'''

# ---------- custom services (systemd) ----------
#
# Evidence only. Nothing here decides what is a node or an edge; that is the head node's job.
#   static   custom_services[].endpoint_evidence : other hosts/ports named in a unit file, its
#            environment, credentials, env files and config files in its WorkingDirectory
#   runtime  service_connections                 : established TCP connections, owned by a service

SYSTEMD_DIR = "/etc/systemd/system"
EXEC_PREFIX = "@-:+!"
MAX_EXPLORED_FILES = 25

ENGINE_PORTS = {"postgres": 5432, "postgresql": 5432, "mysql": 3306, "mariadb": 3306,
                "mongodb": 27017, "redis": 6379, "rediss": 6379, "mssql": 1433,
                "oracle": 1521, "cassandra": 9042, "memcached": 11211, "couchdb": 5984}
DB_ENGINES = set(ENGINE_PORTS) | {"sqlite"}
# A hint about what usually listens on a port. Never proof; the head node decides.
PORT_HINTS = {22: "ssh", 25: "smtp", 53: "dns", 80: "http", 389: "ldap", 443: "https",
              587: "smtp", 636: "ldaps", 873: "rsync", 1433: "mssql", 1521: "oracle",
              2049: "nfs", 3306: "mysql", 5432: "postgresql", 5672: "amqp", 5984: "couchdb",
              6379: "redis", 9042: "cassandra", 9092: "kafka", 9200: "elasticsearch",
              11211: "memcached", 27017: "mongodb"}
WILDCARD_HOSTS = ("0.0.0.0", "*", "::", "[::]")

SECRET_KEY_RE = re.compile(r"(?i)pass(?:word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential")
CMD_SECRET_RE = re.compile(r"(?i)(--?(?:pass(?:word|wd)?|secret|token|api-?key)[=\s]+)\S+")
BIND_RE = re.compile(r"(?:--bind|-b)(?:=|\s+)(\S+)")
URL_USER_RE = re.compile(r"://(?P<user>[^:/@\s]+)(?::[^@/\s]*)?@")
SQLITE_RE = re.compile(r"sqlite(?:\+\w+)?:///+(?P<path>[^\s\"'?]+)")
HOSTNAME_RE = re.compile(r"^(?:[A-Za-z0-9][\w.-]*|\[?[0-9A-Fa-f:]+\]?)$")
HOST_KEY_RE = re.compile(r"^(?P<prefix>.*?)[_-]?(?:host|hostname|server|address|addr)$")
DB_HINT_RE = re.compile(r"(?i)db|database|sql|postgres|mongo|redis|maria|cache|broker|queue")
# Libraries that show how a program talks to other systems (code files only; names, not code).
CLIENT_LIB_RE = re.compile(
    r"^\s*(?:import|from)\s+(psycopg2|psycopg|asyncpg|pymysql|MySQLdb|mysql\.connector|sqlite3|"
    r"pymongo|redis|sqlalchemy|pyodbc|cx_Oracle|peewee|django\.db|requests|httpx|urllib3|aiohttp|"
    r"pika|kafka|confluent_kafka|boto3|paramiko|smtplib|ldap3|grpc|elasticsearch|celery)\b", re.M)

PORT_KEYS = ("port",)
DB_NAME_KEYS = ("database", "dbname", "db_name", "db", "schema")
USER_KEYS = ("user", "username", "db_user", "dbuser")
ENGINE_KEYS = ("engine", "driver", "dialect", "backend")
# Looked for, top level only, in a service's WorkingDirectory.
CONFIG_NAMES = (".env", "*.env", "config*", "settings*", "*.ini", "*.cfg", "*.toml",
                "*.yaml", "*.yml", "*.conf", "*.py")


def parse_systemd_unit(text):
    """{section: {key: [values...]}}. Handles comments, '\\' continuations and repeated keys;
    an empty assignment (Key=) resets that key, as systemd does."""
    sections, section, pending = {}, None, ""
    for raw in text.splitlines():
        line = raw.strip()
        if pending:
            line = (pending + " " + line).strip()
            pending = ""
        elif not line or line[0] in "#;":
            continue
        if line.endswith("\\"):
            pending = line[:-1].rstrip()
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            sections.setdefault(section, {})
            continue
        key, sep, value = line.partition("=")
        if not sep or section is None:
            continue
        values = sections[section].setdefault(key.strip(), [])
        if value.strip():
            values.append(value.strip())
        else:
            del values[:]
    return sections


def endpoint_hits_in_text(s):
    """Every scheme://host[:port] in a string. Never captures a password. A user name is kept
    only for database URLs; for anything else it may be a token, so it is dropped."""
    hits = []
    for m in URL_RE.finditer(s):
        base = m.group("scheme").lower().split("+")[0]
        host = m.group("host").strip("[]")
        if base == "file" or host.endswith(NOISE_SUFFIXES):
            continue
        is_db = base in DB_ENGINES
        port = int(m.group("port")) if m.group("port") else (
            DEFAULT_PORTS.get(base) or ENGINE_PORTS.get(base))
        tail = re.match(r"/([\w.-]+)", s[m.end():]) if is_db else None
        user = URL_USER_RE.search(s[m.start():m.end()]) if is_db else None
        hits.append({"protocol": base, "host": host, "port": port,
                     "database": tail.group(1) if tail else None,
                     "user": user.group("user") if user else None})
    for m in SQLITE_RE.finditer(s):
        hits.append({"protocol": "sqlite", "host": None, "port": None,
                     "database": m.group("path"), "user": None})
    return hits


def endpoints_from_mapping(d, where):
    """Endpoints described as key/value settings: a host-like key plus a port, or a host-like
    key in a database-looking context. Handles prefixed pairs (redis_host + redis_port)."""
    low = {str(k).lower(): v for k, v in d.items()
           if isinstance(v, (str, int)) and not isinstance(v, bool)}

    def pick(keys):
        for k in keys:
            if low.get(k) not in (None, ""):
                return low[k]
        return None

    hits = []
    for key, value in low.items():
        m = HOST_KEY_RE.match(key)
        if not m or not isinstance(value, str) or value in WILDCARD_HOSTS \
                or not HOSTNAME_RE.match(value.split(":")[0] if value.count(":") == 1 else value):
            continue
        prefix = m.group("prefix")
        host, port = value, None
        if value.count(":") == 1 and value.rsplit(":", 1)[1].isdigit():   # "host:port" in one value
            host, port = value.rsplit(":", 1)[0], int(value.rsplit(":", 1)[1])
        if port is None:
            for pk in ((prefix + "_port", prefix + "-port", prefix + "port") if prefix else PORT_KEYS):
                try:
                    port = int(low[pk]) if low.get(pk) not in (None, "") else None
                except (TypeError, ValueError):
                    port = None
                if port is not None:
                    break
        database = pick(DB_NAME_KEYS)
        db_context = bool(database or pick(ENGINE_KEYS) or DB_HINT_RE.search(prefix + " " + where))
        if port is None and not db_context and not prefix:   # a bare "host" alone is too weak
            continue
        protocol = prefix.lower() if prefix.lower() in DB_ENGINES else None
        protocol = protocol or (str(pick(ENGINE_KEYS)).lower() if pick(ENGINE_KEYS) else None) \
            or PORT_HINTS.get(port)
        dbname = database or (pick(("name",)) if db_context else None)
        user = pick(USER_KEYS) if db_context else None
        hits.append({"protocol": protocol, "host": host, "port": port,
                     "database": str(dbname) if dbname else None,
                     "user": str(user) if user else None})
    return hits


def walk_for_endpoints(obj, where, out):
    if isinstance(obj, dict):
        for hit in endpoints_from_mapping(obj, where):
            hit["key"] = where or "(root)"
            out.append(hit)
        for k, v in obj.items():
            walk_for_endpoints(v, where + "." + str(k) if where else str(k), out)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            walk_for_endpoints(v, "%s[%d]" % (where, i), out)
    elif isinstance(obj, str):
        for hit in endpoint_hits_in_text(obj):
            hit["key"] = where
            out.append(hit)


def mk_evidence(kind, source, hit, line=None):
    e = {"kind": kind, "source": source, "line": line}
    e.update(hit)
    host = e.get("host")
    e["local"] = bool(host) and (host in LOCAL or host.startswith("127."))
    e["service_hint"] = PORT_HINTS.get(e.get("port")) or (
        e.get("protocol") if e.get("protocol") in DB_ENGINES else None)
    return e


def explore_config(path, ctx):
    """Read one config/code file (hash recorded as an artifact) and return endpoint evidence."""
    text = read_text(path, ctx)
    if text is None:
        return []
    evidence = []
    if text.lstrip()[:1] in ("{", "["):
        try:
            found = []
            walk_for_endpoints(json.loads(text), "", found)
            return [mk_evidence("config", path, h) for h in found]
        except ValueError:
            pass                                    # not really JSON; fall through
    if path.endswith(".py"):
        libs = sorted(set(m.group(1) for m in CLIENT_LIB_RE.finditer(text)))
        evidence += [{"kind": "code", "source": path, "client_library": lib} for lib in libs]
        for n, line in enumerate(text.splitlines(), 1):
            if not line.lstrip().startswith("#"):
                evidence += [mk_evidence("config", path, h, n) for h in endpoint_hits_in_text(line)]
        return evidence
    flat = {}
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        evidence += [mk_evidence("config", path, h, n) for h in endpoint_hits_in_text(line)]
        m = re.match(r"^([\w.-]+)\s*[=:]\s*(.*)$", line)
        if m:
            flat[m.group(1)] = m.group(2).strip().strip("'\"")
    evidence += [mk_evidence("config", path, h) for h in endpoints_from_mapping(flat, "")]
    return evidence


def parse_environment(values):
    env = {}
    for v in values:
        try:
            tokens = shlex.split(v)
        except ValueError:
            tokens = v.split()
        for t in tokens:
            k, sep, val = t.partition("=")
            if sep:
                env[k] = val
    return env


def redact_command(cmd):
    return CMD_SECRET_RE.sub(r"\1***", redact(cmd))[:300]


def workdir_candidates(workdir):
    found = []
    if workdir and os.path.isdir(workdir):
        for pattern in CONFIG_NAMES:
            for p in sorted(glob.glob(os.path.join(glob.escape(workdir), pattern))):
                if os.path.isfile(p) and p not in found:
                    found.append(p)
    return found


def analyze_unit(path, ctx):
    text = read_text(path, ctx)
    if text is None:
        return None
    units = parse_systemd_unit(text)
    unit, svc = units.get("Unit", {}), units.get("Service", {})

    def last(key, section=svc):
        return (section.get(key) or [None])[-1]

    start = [v.lstrip(EXEC_PREFIX) for v in svc.get("ExecStart", [])]
    pre = [v.lstrip(EXEC_PREFIX) for v in svc.get("ExecStartPre", [])]
    env = parse_environment(svc.get("Environment", []))
    envfiles = [v.lstrip("-") for v in svc.get("EnvironmentFile", [])]
    creds = []
    for v in svc.get("LoadCredential", []):
        cid, _, cpath = v.partition(":")
        creds.append({"id": cid, "path": cpath or None})
    workdir = (last("WorkingDirectory") or "").lstrip("-") or None

    evidence = []
    for cmd in start + pre:
        evidence += [mk_evidence("exec", path, h) for h in endpoint_hits_in_text(cmd)]
        for rx in REMOTE_RES:                            # ssh/rsync/scp/mysql/psql style targets
            for m in rx.finditer(cmd):
                if not m.group("host").endswith(NOISE_SUFFIXES):
                    evidence.append(mk_evidence("exec", path, {
                        "protocol": None, "host": m.group("host"), "port": None,
                        "database": None, "user": None}))
    for k, v in env.items():
        evidence += [mk_evidence("environment", path, dict(h, key=k)) for h in endpoint_hits_in_text(v)]
    evidence += [mk_evidence("environment", path, h) for h in endpoints_from_mapping(env, "environment")]

    candidates = []
    for p in envfiles + [c["path"] for c in creds if c["path"]] + workdir_candidates(workdir):
        if p.startswith("/") and p not in candidates:
            candidates.append(p)
    explored = candidates[:MAX_EXPLORED_FILES]
    if len(candidates) > MAX_EXPLORED_FILES:
        ctx["errors"].append("%s: only first %d files explored" % (path, MAX_EXPLORED_FILES))
    for p in explored:
        evidence += explore_config(p, ctx)

    binds = []
    for cmd in start:
        for m in BIND_RE.finditer(cmd):
            addr, port = split_addr(m.group(1))
            binds.append({"address": addr, "port": port})

    return {
        "name": os.path.basename(path),
        "path": path,
        "description": last("Description", unit),
        "user": last("User"),
        "dynamic_user": (last("DynamicUser") or "").lower() in ("yes", "true", "1", "on"),
        "working_directory": workdir,
        "exec_start_pre": [redact_command(c) for c in pre],
        "exec_start": [redact_command(c) for c in start],
        "environment": {k: ("***" if SECRET_KEY_RE.search(k) else redact(v)[:200])
                        for k, v in env.items()},
        "environment_files": envfiles,
        "credentials": creds,
        "binds": binds,
        "files_explored": explored,
        "endpoint_evidence": evidence,
    }


def unit_for_pid(pid):
    """The systemd service a process belongs to, from its cgroup (root needed for other users)."""
    try:
        with open("/proc/%d/cgroup" % pid) as f:
            data = f.read()
    except OSError:
        return None
    units = [p for p in data.replace("\n", "/").split("/") if p.endswith(".service")]
    return units[-1] if units else None


def listening_ports(ctx):
    out = run(["ss", "-tln"], ctx)
    ports = set()
    for line in (out or "").splitlines():
        f = line.split()
        if len(f) >= 4 and f[0] == "LISTEN":
            ports.add(split_addr(f[3])[1])
    return ports


def collect_service_connections(ctx):
    """Established TCP connections owned by a systemd service, aggregated per service/peer.
    direction "in": a peer connected to a port this host listens on (remote_port is ephemeral and
    omitted). direction "out": the service connected to remote_ip:remote_port. Loopback is kept."""
    listen = listening_ports(ctx)
    out = run(["ss", "-tnp", "state", "established"], ctx)
    seen, unattributed = {}, 0
    for line in (out or "").splitlines():
        f = line.split(None, 4)
        if len(f) < 4 or f[0] == "Recv-Q":
            continue
        lip, lport = split_addr(f[2])
        rip, rport = split_addr(f[3])
        if lport is None or rport is None:
            continue
        m = PROC_RE.search(f[4]) if len(f) > 4 else None
        unit = unit_for_pid(int(m.group(2))) if m else None
        if not unit:
            unattributed += 1
            continue
        inbound = lport in listen
        key = (unit, m.group(1), inbound, lip, lport if inbound else None,
               rip, None if inbound else rport)
        if key in seen:
            seen[key]["count"] += 1
        else:
            port = lport if inbound else rport
            seen[key] = {"unit": unit, "process": m.group(1),
                         "direction": "in" if inbound else "out",
                         "local_ip": lip, "local_port": lport if inbound else None,
                         "remote_ip": rip, "remote_port": None if inbound else rport,
                         "remote_is_loopback": rip.startswith("127.") or rip == "::1",
                         "service_hint": PORT_HINTS.get(port), "count": 1}
    if unattributed:
        ctx["errors"].append("%d established connection(s) not owned by a visible service "
                             "(needs root, or not a service process)" % unattributed)
    return sorted(seen.values(), key=lambda r: (r["unit"], r["direction"], str(r["remote_ip"]),
                                                r["remote_port"] or 0, r["local_port"] or 0))


def find_custom_service_files():
    try:
        items = sorted(Path(SYSTEMD_DIR).iterdir())
    except OSError:                                   # no systemd dir (container, non-systemd host)
        return []
    # not is_symlink(): enabled units and distro units are symlinks into /usr/lib
    return [str(i) for i in items
            if i.suffix == ".service" and i.is_file() and not i.is_symlink()]


def collect_custom_services(ctx):
    services = []
    for path in find_custom_service_files():
        svc = analyze_unit(path, ctx)
        if svc:
            services.append(svc)
    return services


# ---------- service configs ----------

def targets_in_line(line):
    out = []
    for m in URL_RE.finditer(line):
        host = m.group("host").strip("[]")
        scheme = m.group("scheme").lower()
        port = int(m.group("port")) if m.group("port") else DEFAULT_PORTS.get(scheme)
        if port and not is_noise(host):
            out.append({"host": host, "port": port, "directive": scheme})
    m = SERVER_RE.match(line)
    if m and not is_noise(m.group("host")):
        out.append({"host": m.group("host"), "port": int(m.group("port")), "directive": "upstream"})
    return out


def extract_targets(text, autofs=False):
    found = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        hits = targets_in_line(line)
        if autofs:
            for m in AUTOFS_RE.finditer(line):
                if not is_noise(m.group("host")):
                    hits.append({"host": m.group("host"), "port": 2049, "directive": "autofs"})
        for h in hits:
            h["line"] = n
            h["text"] = redact(line)[:200]
            found.append(h)
    return found


def collect_configs(ctx):
    seen, configs = set(), []
    for service, patterns in CONFIG_GLOBS.items():
        for pattern in patterns:
            for path in sorted(glob.glob(pattern)):
                if path in seen or not os.path.isfile(path):
                    continue
                seen.add(path)
                text = read_text(path, ctx)
                if text is not None:
                    configs.append({"path": path, "service": service,
                                    "targets": extract_targets(text, service == "autofs")})
    return configs

# ---------- versions ----------

def get_version(cmd, ctx, pattern=VERSION_RE):
    if not shutil.which(cmd[0]):
        return {"installed": False}
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           universal_newlines=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired) as e:
        ctx["errors"].append("%s failed: %s" % (cmd[0], e))
        return {"installed": True, "version": None}
    m = pattern.search(p.stdout)
    return {"installed": True, "version": (m.group(1) if pattern.groups else m.group()) if m else None}


def collect_versions(ctx):
    return {name: get_version(cmd, ctx, VERSION_PATTERNS.get(name, VERSION_RE))
            for name, cmd in VERSION_COMMANDS.items()}


# ---------- report ----------

def collect():
    ctx = {"errors": [], "artifacts": []}
    host = collect_identity(ctx)
    # Only LISTENING for now
    listening, connections = collect_sockets(ctx)
    #fstab, active, exports = collect_nfs(ctx)
    report = {
        "host": host,
        "listening": listening,
        #"connections": connections,
        #"fstab_nfs": fstab,
        #"active_nfs": active,
        #"exports": exports,
        #"cron": collect_cron(ctx),
        "configs": collect_configs(ctx),
        "versions": collect_versions(ctx),
        "custom_services": collect_custom_services(ctx),
        "service_connections": collect_service_connections(ctx),
    }
    report["artifacts"] = ctx["artifacts"]               # path, sha256, status per file read
    report["errors"] = sorted(set(ctx["errors"]))
    return report


def main():
    data = json.dumps(collect(), indent=2, sort_keys=True)
    if len(sys.argv) > 1:
        with open(sys.argv[1], "w") as f:
            f.write(data)
    else:
        print(data)


if __name__ == "__main__":
    main()