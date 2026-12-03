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
import shutil
import socket
import subprocess
import sys
import time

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

VERSION_RE = re.compile(r"\d+(?:\.\d+)+")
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
    "haproxy": ["/etc/haproxy/haproxy.cfg"],
    "postgresql": ["/etc/postgresql/*/main/postgresql.conf", "/var/lib/pgsql/data/postgresql.conf"],
    "mysql": ["/etc/mysql/my.cnf", "/etc/mysql/conf.d/*.cnf", "/etc/mysql/mysql.conf.d/*.cnf",
              "/etc/mysql/mariadb.conf.d/*.cnf", "/etc/my.cnf", "/etc/my.cnf.d/*.cnf"],
    "mongodb": ["/etc/mongod.conf"],
    "docker": ["/etc/docker/daemon.json"],
    "php-fpm": ["/etc/php/*/fpm/pool.d/*.conf"],
    "tomcat": ["/etc/tomcat*/server.xml", "/etc/tomcat*/context.xml"],
    "uwsgi": ["/etc/uwsgi/apps-enabled/*"],
    "autofs": ["/etc/auto.master", "/etc/auto.master.d/*", "/etc/auto.*"],
    "dnsmasq": ["/etc/dnsmasq.conf", "/etc/dnsmasq.d/*"],
    "bind9": ["/etc/bind/named.conf*", "/etc/named.conf"],
    "sssd": ["/etc/sssd/sssd.conf", "/etc/sssd/conf.d/*.conf"],
    "rsyslog": ["/etc/rsyslog.conf", "/etc/rsyslog.d/*.conf"],
    "ganesha": ["/etc/ganesha/ganesha.conf"],
    "ansible": ["/etc/ansible/hosts"],
}

# Server binaries, not clients. Verify each on a real host. "installed": false means not on PATH.
VERSION_COMMANDS = {
    "nginx": ["nginx", "-v"], "apache2": ["apache2", "-v"], "httpd": ["httpd", "-v"],
    "haproxy": ["haproxy", "-v"], "postgresql": ["postgres", "--version"],
    "mysql": ["mysqld", "--version"], "mariadb": ["mariadbd", "--version"],
    "mongodb": ["mongod", "--version"], "docker": ["docker", "--version"],
    "openssh": ["ssh", "-V"], "dnsmasq": ["dnsmasq", "--version"], "bind9": ["named", "-v"],
    "php": ["php", "-v"], "autofs": ["automount", "--version"],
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


def is_loopback(ip):
    return ip.startswith("127.") or ip == "::1"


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


def get_hosts_file(ctx):
    entries = []
    for line in (read_text("/etc/hosts", ctx, record=False) or "").splitlines():
        parts = line.split("#", 1)[0].split()
        if len(parts) >= 2:
            entries.append({"ip": parts[0], "names": parts[1:]})
    return entries


def get_fqdn(hostname, hosts_file, ctx):
    name = (read_text("/etc/hostname", ctx, record=False) or "").strip()
    if "." in name:
        return name
    for e in hosts_file:
        for n in e["names"]:
            if hostname and n.startswith(hostname + "."):
                return n
    return None


def collect_identity(ctx):
    hostname = get_hostname(ctx)
    addrs = get_addresses(ctx)
    hosts_file = get_hosts_file(ctx)
    host_id = (read_text(HOST_ID_PATH, ctx, record=False) or "").strip() or hostname
    info = {
        "host_id": host_id,
        "hostname": hostname,
        "fqdn": get_fqdn(hostname, hosts_file, ctx),
        "ip_addresses": addrs,
        "ips": [a["ip"] for a in addrs if not a["virtual"]],   # flat list the mapper indexes
        "hosts_file": hosts_file,
        "kernel": platform.release(),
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
        m = PROC_RE.search(f[6]) if len(f) > 6 else None
        rows.append({"proto": f[0], "state": f[1], "address": addr, "port": port,
                     "loopback_only": is_loopback(addr),
                     "process": m.group(1) if m else None,
                     "pid": int(m.group(2)) if m else None})
    return rows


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


def collect_sockets(ctx):
    out = run(["ss", "-tulpn"], ctx)
    listening = parse_ss_listening(out) if out else []
    out = run(["ss", "-tnp", "state", "established"], ctx)
    connections = parse_ss_established(out) if out else []
    listen_ports = {r["port"] for r in listening}
    connections = [c for c in connections if c["local_port"] not in listen_ports]   # outbound only
    if listening and hasattr(os, "geteuid") and os.geteuid() != 0:
        ctx["errors"].append("not running as root: process names may be missing")
    return listening, connections


# ---------- NFS ----------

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


def parse_proc_mounts(text):
    rows = []
    for line in text.splitlines():
        f = line.split()
        if len(f) >= 3 and f[2] in ("nfs", "nfs4") and ":" in f[0]:
            server, remote = f[0].split(":", 1)
            rows.append({"server": server, "remote_path": remote, "mount_point": f[1]})
    return rows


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


def collect_nfs(ctx):
    fstab = parse_fstab(read_text("/etc/fstab", ctx) or "")
    active = parse_proc_mounts(read_text("/proc/mounts", ctx, record=False) or "")
    exports = []
    for path in ["/etc/exports"] + sorted(glob.glob("/etc/exports.d/*.exports")):
        exports += parse_exports(read_text(path, ctx) or "")
    return fstab, active, exports


# ---------- cron ----------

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


def make_job(path, n, schedule, user, command):
    hosts = extract_remote_hosts(command)
    if not hosts:                      # only jobs that reach another host matter for mapping
        return None
    return {"path": path, "line": n, "schedule": schedule, "user": user,
            "command": redact(command)[:300], "remote_hosts": hosts}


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


def parse_script_lines(text, path, schedule):
    jobs = []
    for n, raw in enumerate((text or "").splitlines(), 1):
        line = raw.strip()
        if line and not line.startswith("#"):
            job = make_job(path, n, schedule, None, line)
            if job:
                jobs.append(job)
    return jobs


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

def get_version(cmd, ctx):
    if not shutil.which(cmd[0]):
        return {"installed": False}
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           universal_newlines=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired) as e:
        ctx["errors"].append("%s failed: %s" % (cmd[0], e))
        return {"installed": True, "version": None}
    m = VERSION_RE.search(p.stdout)
    return {"installed": True, "version": m.group() if m else None}


def collect_versions(ctx):
    return {name: get_version(cmd, ctx) for name, cmd in VERSION_COMMANDS.items()}


# ---------- report ----------

def collect():
    ctx = {"errors": [], "artifacts": []}
    host = collect_identity(ctx)
    listening, connections = collect_sockets(ctx)
    fstab, active, exports = collect_nfs(ctx)
    report = {
        "host": host,
        "listening": listening,
        "connections": connections,
        "fstab_nfs": fstab,
        "active_nfs": active,
        "exports": exports,
        "cron": collect_cron(ctx),
        "configs": collect_configs(ctx),
        "versions": collect_versions(ctx),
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
        return data


if __name__ == "__main__":
    main()