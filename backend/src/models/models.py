"""Pydantic request/response contracts for the RootMap backend.

The report model mirrors the JSON written by ``host_scripts/system_collector.py``
so the collector can stay unchanged; aliases map its display-style keys to
snake_case Python attributes.
"""

import hashlib
from typing import Annotated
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