"""Pydantic request/response contracts for the RootMap backend.

The report model covers the parts of the client's ``collector.py`` output that the
backend uses.
"""
import ipaddress
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, computed_field, field_validator

Str255 = Annotated[str, StringConstraints(max_length=255)]   # matches VARCHAR(255) columns

import hashlib
from typing import Annotated, Literal
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    computed_field,
)

CidrPrefix = Annotated[int, Field(ge=0, le=32)]

# Reports
class IpAddress(BaseModel):
    model_config = ConfigDict(extra="ignore")
    interface: str
    ip: str
    prefix: CidrPrefix
    virtual: bool = False

    @field_validator("ip")
    @classmethod
    def _valid_ip(cls, value: str) -> str:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            raise ValueError("not a valid IP address") from None


class HostsFileEntry(BaseModel):
    model_config = ConfigDict(extra="ignore")
    ip: str
    names: list[str] = []


class HostInfo(BaseModel):
    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)
    host_id: str | None = None
    hostname: Annotated[str, StringConstraints(min_length=1, max_length=253)]
    fqdn: str | None = None
    os: str | None = None
    os_version: str | None = None
    os_pretty: str | None = None
    kernel: str | None = None
    python_version: str | None = None
    script_version: str | None = None
    collected_at: int | None = None
    ip_addresses: list[IpAddress] = []
    ips: list[str] = []
    hosts_file: list[HostsFileEntry] = []

    def prefix_for(self, ip: str) -> int | None:
        """CIDR prefix of this host's address `ip`, or None if it isn't one of them."""
        try:
            wanted = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for address in self.ip_addresses:
            if ipaddress.ip_address(address.ip) == wanted:
                return address.prefix
        return None

class ListeningSocket(BaseModel):
    model_config = ConfigDict(extra="ignore")
    proto: str
    state: str
    address: str
    port: int | None = None
    loopback_only: bool = False
    process: str | None = None
    pid: int | None = None


class OutboundConnection(BaseModel):
    model_config = ConfigDict(extra="ignore")
    local_ip: str
    local_port: int | None = None
    remote_ip: str
    remote_port: int
    process: str | None = None
    pid: int | None = None
    count: int = 1


class FstabNfs(BaseModel):
    model_config = ConfigDict(extra="ignore")
    server: str
    remote_path: str
    mount_point: str
    options: str = ""
    on_demand: bool = False
    line: int
    text: str


class ActiveNfs(BaseModel):
    model_config = ConfigDict(extra="ignore")
    server: str
    remote_path: str
    mount_point: str


class NfsExport(BaseModel):
    model_config = ConfigDict(extra="ignore")
    path: str
    clients: list[str] = []
    line: int
    text: str


class CronJob(BaseModel):
    model_config = ConfigDict(extra="ignore")
    path: str
    line: int
    schedule: str
    user: str | None = None
    command: str
    remote_hosts: list[str] = []


class ConfigTarget(BaseModel):
    model_config = ConfigDict(extra="ignore")
    host: str
    port: int
    directive: str
    line: int
    text: str


class ConfigFile(BaseModel):
    model_config = ConfigDict(extra="ignore")
    path: str
    service: str
    targets: list[ConfigTarget] = []


class VersionInfo(BaseModel):
    model_config = ConfigDict(extra="ignore")
    installed: bool
    version: str | None = None


class Artifact(BaseModel):
    model_config = ConfigDict(extra="ignore")
    path: str
    status: str
    sha256: str | None = None


class Credential(BaseModel):
    """A systemd ``LoadCredential=ID:PATH`` entry. The file's contents are never sent."""
    model_config = ConfigDict(extra="ignore")
    id: str
    path: str | None = None


class Bind(BaseModel):
    """An address a service was told to listen on (parsed from ``--bind``)."""
    model_config = ConfigDict(extra="ignore")
    address: str
    port: int | None = None


class EndpointEvidence(BaseModel):
    """One piece of evidence that a service refers to another endpoint.

    ``kind`` says where it was found: ``config``, ``exec``, ``environment``, or ``code``.
    A ``code`` row carries only ``client_library`` (an import such as ``psycopg2``) and no
    endpoint. ``service_hint`` is a guess from the port number, not proof. Passwords are
    never present; ``user`` is only set for database URLs.
    """
    model_config = ConfigDict(extra="ignore")
    kind: str
    source: str
    line: int | None = None
    key: str | None = None
    protocol: str | None = None
    host: str | None = None
    port: int | None = None
    database: str | None = None
    user: str | None = None
    local: bool = False
    service_hint: str | None = None
    client_library: str | None = None


class CustomService(BaseModel):
    """A hand-written systemd unit from /etc/systemd/system, parsed by the collector."""
    model_config = ConfigDict(extra="ignore")
    name: str
    path: str
    description: str | None = None
    user: str | None = None
    dynamic_user: bool = False
    working_directory: str | None = None
    exec_start_pre: list[str] = []
    exec_start: list[str] = []
    environment: dict[str, str] = {}
    environment_files: list[str] = []
    credentials: list[Credential] = []
    binds: list[Bind] = []
    files_explored: list[str] = []
    endpoint_evidence: list[EndpointEvidence] = []


class ServiceConnection(BaseModel):
    """Established TCP connections owned by a systemd service, aggregated by peer.

    ``out``: the service connected to ``remote_ip:remote_port``.
    ``in``: a peer connected to ``local_port`` on this host; ``remote_port`` is ephemeral and
    omitted. Unlike ``OutboundConnection`` this can be inbound, so ``remote_port`` is optional.
    """
    model_config = ConfigDict(extra="ignore")
    unit: str
    process: str | None = None
    direction: Literal["in", "out"]
    local_ip: str
    local_port: int | None = None
    remote_ip: str
    remote_port: int | None = None
    remote_is_loopback: bool = False
    service_hint: str | None = None
    count: int = 1


class SystemReport(BaseModel):
    """Body of ``POST /reports``: the JSON produced by ``collector.collect()``.

    Unknown keys are still ignored, so adding collector fields won't cause 422s.
    """
    model_config = ConfigDict(extra="ignore")
    host: HostInfo
    listening: list[ListeningSocket] = []
    connections: list[OutboundConnection] = []
    fstab_nfs: list[FstabNfs] = []
    active_nfs: list[ActiveNfs] = []
    exports: list[NfsExport] = []
    cron: list[CronJob] = []
    configs: list[ConfigFile] = []
    custom_services: list[CustomService] = []
    service_connections: list[ServiceConnection] = []
    versions: dict[str, VersionInfo] = {}
    artifacts: list[Artifact] = []
    errors: list[str] = []


class ReportCreated(BaseModel):
    """Response of ``POST /reports`` (``201``). The report is recorded as a scan row."""
    scan_id: int

# Scripts
class ScriptResponse(BaseModel):
    """Response of ``GET /scripts/{script_id}``.

    ``sha256`` is derived from ``content`` so the two can never disagree; the
    client loader recomputes it over the received bytes before executing.
    """
    script_id: str
    content: str

    @computed_field
    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.content.encode("utf-8")).hexdigest()

# Auth
class ClientIdentity(BaseModel):
    """An authenticated client and what it is permitted to do (never holds the token)."""
    model_config = ConfigDict(frozen=True)
    client_id: str
    host_id: int
    allowed_scripts: frozenset[str] = frozenset()
    can_read_reports: bool = False

# Health check
class HealthResponse(BaseModel):
    """Response of unauthenticated ``GET /health``."""
    status: str
    database: bool

# Response error
class ErrorResponse(BaseModel):
    """Shape of FastAPI ``HTTPException`` bodies, for OpenAPI ``responses=``."""
    detail: str