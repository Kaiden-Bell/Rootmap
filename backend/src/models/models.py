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


class HostInfo(BaseModel):
    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)
    host_id: str | None = None
    hostname: Annotated[str, StringConstraints(min_length=1, max_length=253)]
    os: str | None = None
    os_version: str | None = None
    ip_addresses: list[IpAddress] = []


class SystemReport(BaseModel):
    """Body of ``POST /reports``: the JSON produced by ``collector.collect()``.

    Only the fields the backend uses are declared. Everything else the collector
    sends (sockets, NFS, cron, configs, versions, artifacts, errors) is ignored
    for now, so adding collector fields won't cause 422s.
    """
    model_config = ConfigDict(extra="ignore")
    host: HostInfo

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
