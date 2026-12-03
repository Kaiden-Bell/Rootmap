"""Pydantic request/response contracts for the RootMap backend.

The report model covers the parts of the client's ``collector.py`` output that the
backend uses.
"""

import hashlib
from ipaddress import IPv4Address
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
class ReportAddress(BaseModel):
    """One IPv4 address on a host's network interface."""
    ip: IPv4Address
    prefix: CidrPrefix

class ReportHost(BaseModel):
    """The collector's ``host`` section. The OS fields are None if it couldn't read them."""
    hostname: str | None = None
    os: Annotated[str, StringConstraints(max_length=255)] | None = None
    os_version: Annotated[str, StringConstraints(max_length=255)] | None = None
    ip_addresses: list[ReportAddress] = []

    def prefix_for(self, ip: str) -> int | None:
        """The CIDR prefix of the interface that has this IP, or None."""
        return next((a.prefix for a in self.ip_addresses if str(a.ip) == ip), None)

class SystemReport(BaseModel):
    """Body of ``POST /reports``: the JSON from the client's ``collector.py``.

    Only ``host`` is used so far. The other sections (sockets, NFS, cron, configs,
    versions) are accepted but not stored yet.
    """
    host: ReportHost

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
