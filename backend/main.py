import asyncio
import hashlib
import hmac
import logging
import secrets
import paramiko
from contextlib import asynccontextmanager
from typing import Annotated, Any
import psycopg
from psycopg.types.json import Jsonb
from fastapi import Depends, FastAPI, Header, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from src.auth import get_current_client, revoke_host_tokens, ssh_keys
from src.auth.provision import (
    ProvisionError, collect_host, host_key_status, provision_or_rotate, trust_host_key,
)
from src.db import get_connection
from src.db.init_db import init_db
from src.ingest import ingest_report
from src.models.models import ClientIdentity, ReportCreated, SystemReport

log = logging.getLogger(__name__)

# Set the number of password hashes
PASSWORD_HASH_ROUNDS = 100_000
CONNECTIVITY_CONCURRENCY = 64

# Hash password
def hash_password(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt), PASSWORD_HASH_ROUNDS
    )
    return f"{salt}${digest.hex()}"

# Check password against hashed password
def password_matches(password: str, stored_hash: str) -> bool:
    salt, expected_digest = stored_hash.split("$", maxsplit=1)
    actual_hash = hash_password(password, salt).split("$", maxsplit=1)[1]
    return hmac.compare_digest(actual_hash, expected_digest)

# Connect to PostgreSQL
def connect_to_database() -> psycopg.Connection:
    return get_connection()

# Create tables with initial admin account if missing
def initialize_database() -> None:
    init_db()

    with connect_to_database() as connection:
        connection.execute(
            "ALTER TABLE hosts ALTER COLUMN collection_interval SET DEFAULT 300"
        )
        has_os_column = connection.execute(
            """
            SELECT EXISTS (
                SELECT 1 FROM information_schema.columns
                WHERE table_schema = current_schema()
                  AND table_name = 'hosts'
                  AND column_name = 'os'
            ) AS has_os_column
            """
        ).fetchone()["has_os_column"]
        if has_os_column:
            connection.execute(
                "UPDATE hosts SET operating_system = os WHERE operating_system IS NULL"
            )
        connection.execute(
            """
            INSERT INTO roles (role_name, permissions)
            VALUES ('admin', '*')
            ON CONFLICT (role_name) DO NOTHING
            """
        )
        connection.execute("LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE")
        connection.execute(
            """
            INSERT INTO users (username, password_hash, role_name, must_change_pw)
            SELECT %s, %s, 'admin', TRUE
            WHERE NOT EXISTS (SELECT 1 FROM users WHERE role_name = 'admin')
            ON CONFLICT (username) DO NOTHING
            """,
            ("Admin", hash_password("Password")),
        )

# Set up the database when API starts up
@asynccontextmanager
async def lifespan(_: FastAPI):
    initialize_database()
    app.state.connectivity_semaphore = asyncio.Semaphore(CONNECTIVITY_CONCURRENCY)
    yield

# Create the API app
app = FastAPI(title="RootMap Dashboard API", lifespan=lifespan)

# Host columns returned by the API (SQL column AS API field)
HOST_COLUMNS = (
    "host_id AS id, host_name AS hostname, host_ip AS ip, "
    "operating_system, os_release, subnet_mask, "
    "collection_interval, is_active, ssh_username, ssh_port, "
    "EXISTS (SELECT 1 FROM host_tokens t WHERE t.host_id = hosts.host_id "
    "AND NOT t.is_revoked AND (t.expires_at IS NULL OR t.expires_at > now())) AS has_token"
)

# Define the login request fields
class LoginRequest(BaseModel):
    username: Annotated[str, Field(min_length=1)]
    password: Annotated[str, Field(min_length=1)]

class UserCreateRequest(BaseModel):
    username: Annotated[str, Field(min_length=1, max_length=64)]

    @field_validator("username")
    @classmethod
    def username_must_not_be_blank(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Username cannot be blank.")
        return value


# Define the password-change request fields
class PasswordChangeRequest(BaseModel):
    username: Annotated[str, Field(min_length=1)]
    current_password: Annotated[str, Field(min_length=1)]
    new_password: Annotated[str, Field(min_length=8)]

# Define the host fields
# Mirrors the system_collector.py JSON; the aliases accept its keys as-is.
class HostInput(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    ssh_username: Annotated[str, Field(min_length=1, alias="SSH User")]
    ip: Annotated[str, Field(min_length=1, alias="IP Address")]
    # Reject fields containing only spaces.
    @field_validator("ssh_username", "ip")
    @classmethod
    def values_must_not_be_only_whitespace(cls, value: str) -> str:
        value = value.strip()

        if not value:
            raise ValueError("This field cannot be blank.")
        return value


class HostStatusInput(BaseModel):
    is_active: bool


# async def ssh_port_status(host_ip: str, ssh_port: int) -> str:
#     try:
#         _, writer = await asyncio.wait_for(
#             asyncio.open_connection(host_ip, ssh_port), timeout=1
#         )
#         writer.close()
#         await writer.wait_closed()
#         return "online"
#     except (OSError, TimeoutError):
#         return "offline"

def _connect_sync(host_ip: str, ssh_port: int, ssh_username: str) -> str:
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        path = str(ssh_keys.server_key_path())
        client.connect(
            hostname=host_ip,
            port=ssh_port,
            username=ssh_username,
            key_filename=path,
            look_for_keys=False,
            allow_agent=False,
            timeout=5,
            banner_timeout=5,
            auth_timeout=5,
        )
        return "online"
    except Exception:
        return "offline"
    finally:
        client.close()


async def ssh_connection_status(host_ip: str, ssh_port: int, ssh_username: str) -> str:
    return await asyncio.to_thread(_connect_sync, host_ip, ssh_port, ssh_username)


async def hosts_with_connectivity(
    hosts: list[dict[str, int | str | bool | None]],
) -> list[dict[str, int | str | bool | None]]:
    async def check_host(
        host: dict[str, int | str | bool | None],
    ) -> dict[str, int | str | bool | None]:
        async with app.state.connectivity_semaphore:
            connection_status = await ssh_connection_status(
                str(host["ip"]),
                int(host["ssh_port"]),
                str(host["ssh_username"]),  # Changed from int() to str()
            )
        return {**host, "connection_status": connection_status}

    return list(await asyncio.gather(*(check_host(host) for host in hosts)))

# Check if API is running
@app.get("/")
async def read_root() -> dict[str, str]:
    return {"message": "RootMap Dashboard API"}

# Check if password needs to be changed
@app.post("/api/login")
async def login(request: LoginRequest) -> dict[str, str | bool]:

    with connect_to_database() as connection:
        user = connection.execute(
            "SELECT password_hash, must_change_pw AS must_change_password "
            "FROM users WHERE username = %s",
            (request.username,),
        ).fetchone()

    if user is None or not password_matches(request.password, user["password_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Username or password is incorrect.",
        )
    access_token = secrets.token_urlsafe(32)
    with connect_to_database() as connection:
        connection.execute("DELETE FROM user_sessions WHERE expires_at <= now()")
        connection.execute(
            """
            INSERT INTO user_sessions (user_id, token_hash, expires_at)
            SELECT user_id, %s, now() + interval '8 hours'
            FROM users WHERE username = %s
            """,
            (hashlib.sha256(access_token.encode("utf-8")).hexdigest(), request.username),
        )

    return {
        "username": request.username,
        "must_change_password": bool(user["must_change_password"]),
        "access_token": access_token,
    }

def require_admin(
    authorization: Annotated[str | None, Header()] = None,
) -> int:
    scheme, separator, token = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not separator or not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sign in to manage users.",
        )

    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with connect_to_database() as connection:
        user = connection.execute(
            """
            SELECT u.user_id, u.must_change_pw
            FROM user_sessions AS s
            JOIN users AS u ON u.user_id = s.user_id
            WHERE s.token_hash = %s
              AND s.expires_at > now()
              AND u.role_name = 'admin'
            """,
            (token_hash,),
        ).fetchone()

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Your session is invalid or expired. Sign in again.",
        )
    if user["must_change_pw"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Change your password before managing users.",
        )
    return user["user_id"]


@app.post("/api/logout")
async def logout(
    authorization: Annotated[str, Header()],
    _: Annotated[int, Depends(require_admin)],
) -> dict[str, str]:
    token = authorization.partition(" ")[2]
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with connect_to_database() as connection:
        connection.execute(
            "DELETE FROM user_sessions WHERE token_hash = %s", (token_hash,)
        )
    return {"message": "Signed out."}


@app.get("/api/users")
async def list_users(
    _: Annotated[int, Depends(require_admin)],
) -> list[dict[str, int | str]]:
    with connect_to_database() as connection:
        rows = connection.execute(
            "SELECT user_id AS id, username FROM users ORDER BY username"
        ).fetchall()
    return [dict(row) for row in rows]


@app.post("/api/users", status_code=status.HTTP_201_CREATED)
async def create_user(
    request: UserCreateRequest,
    _: Annotated[int, Depends(require_admin)],
) -> dict[str, int | str]:
    try:
        with connect_to_database() as connection:
            row = connection.execute(
                """
                INSERT INTO users (username, password_hash, role_name, must_change_pw)
                VALUES (%s, %s, 'admin', TRUE)
                RETURNING user_id AS id, username
                """,
                (request.username, hash_password("Password")),
            ).fetchone()
    except psycopg.errors.UniqueViolation as error:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with this username already exists.",
        ) from error
    return dict(row)


@app.patch("/api/users/me")
async def update_own_username(
    request: UserCreateRequest,
    admin_user_id: Annotated[int, Depends(require_admin)],
) -> dict[str, int | str]:
    try:
        with connect_to_database() as connection:
            row = connection.execute(
                """
                UPDATE users
                SET username = %s
                WHERE user_id = %s
                RETURNING user_id AS id, username
                """,
                (request.username, admin_user_id),
            ).fetchone()
    except psycopg.errors.UniqueViolation as error:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with this username already exists.",
        ) from error

    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found.",
        )
    return dict(row)


@app.delete("/api/users/{user_id}")
async def delete_user(
    user_id: int,
    admin_user_id: Annotated[int, Depends(require_admin)],
) -> dict[str, str]:
    if user_id == admin_user_id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="You cannot remove your own account.",
        )

    with connect_to_database() as connection:
        connection.execute("LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE")
        user = connection.execute(
            "SELECT user_id FROM users WHERE user_id = %s",
            (user_id,),
        ).fetchone()
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="User not found.",
            )

        admin_count = connection.execute(
            "SELECT count(*) AS total FROM users WHERE role_name = 'admin'"
        ).fetchone()["total"]
        if admin_count <= 1:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="The last administrator account cannot be removed.",
            )
        connection.execute("DELETE FROM users WHERE user_id = %s", (user_id,))

    return {"message": "User removed."}


# Change account password
@app.post("/api/change-password")
async def change_password(request: PasswordChangeRequest) -> dict[str, str]:

    with connect_to_database() as connection:
        user = connection.execute(
            "SELECT password_hash FROM users WHERE username = %s",
            (request.username,),
        ).fetchone()

        if user is None or not password_matches(
            request.current_password, user["password_hash"]
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Current password is incorrect.",
            )

        connection.execute(
            """
            UPDATE users
            SET password_hash = %s, must_change_pw = FALSE
            WHERE username = %s
            """,
            (hash_password(request.new_password), request.username),
        )
    return {"message": "Password changed."}

# Return saved hosts
@app.get("/api/hosts")
async def list_hosts() -> list[dict[str, int | str | bool | None]]:
    with connect_to_database() as connection:
        rows = connection.execute(
            f"SELECT {HOST_COLUMNS} FROM hosts WHERE NOT discovered ORDER BY host_id DESC"
        ).fetchall()
    return await hosts_with_connectivity([dict(row) for row in rows])

# Every service on an installed host, each with what it depends on (targets may be on other hosts).
@app.get("/api/services")
def list_services(_: Annotated[int, Depends(require_admin)]) -> list[dict[str, Any]]:
    with connect_to_database() as connection:
        services = connection.execute(
            """
            SELECT s.service_id, s.service_name, s.service_type, s.service_port,
                   s.bind_address, s.process_name, s.host_id,
                   COALESCE(h.host_name, h.host_ip) AS host, s.last_seen_at
            FROM services AS s
            JOIN hosts AS h ON h.host_id = s.host_id
            WHERE NOT h.discovered
            ORDER BY host, s.service_name, s.service_id
            """
        ).fetchall()
        dependencies = connection.execute(
            """
            SELECT dependency_id, source_service_id, target_service_id, target_service,
                   target_host_id, target_host, COALESCE(target_is_discovered, FALSE)
                   AS target_is_discovered, target_as_written, target_port, kind, protocol,
                   observed, configured, last_seen_at
            FROM dependency_graph
            ORDER BY target_host, target_service, target_as_written, target_port
            """
        ).fetchall()

    by_source: dict[int, list[dict[str, Any]]] = {}
    for dependency in dependencies:
        row = dict(dependency)
        by_source.setdefault(row.pop("source_service_id"), []).append(row)
    return [
        {**service, "dependencies": by_source.get(service["service_id"], [])}
        for service in services
    ]

# Receive a collector report from an authenticated host.
# The host is taken from the token only, so a report can't name another host.
@app.post("/reports", status_code=status.HTTP_201_CREATED, response_model=ReportCreated)
def create_report(report: SystemReport, client: ClientIdentity = Depends(get_current_client),
) -> ReportCreated:
    # print("\n================ RECEIVED POST DATA ================")
    # print(report.model_dump_json(indent=2))
    # print("====================================================\n")
    host = report.host
    physical = [a for a in host.ip_addresses if not a.virtual]
    prefix = physical[0].prefix if physical else None

    with connect_to_database() as connection:
        # COALESCE: a value the collector couldn't read doesn't erase the saved one.
        connection.execute(
            """
            UPDATE hosts
            SET host_name = COALESCE(%s, host_name),
                operating_system = COALESCE(%s, operating_system),
                os_release = COALESCE(%s, os_release),
                subnet_mask = COALESCE(%s, subnet_mask),
                last_seen_at = now()
            WHERE host_id = %s
            """,
            (host.hostname, host.os, host.os_version, prefix, client.host_id),
        )
        scan_id = connection.execute(
            """
            INSERT INTO scans (status, host_id, script_version, collected_at, errors)
            VALUES ('processing', %s, %s, to_timestamp(%s), %s) RETURNING scan_id
            """,
            (client.host_id, host.script_version, host.collected_at, Jsonb(report.errors)),
        ).fetchone()["scan_id"]

        # Services, dependencies and evidence. A savepoint keeps a bug in here from losing the
        # host update and the scan row above: the scan is marked, and the client still gets 201.
        try:
            with connection.transaction():
                ingest_report(connection, client.host_id, scan_id, report)
            scan_status = "completed"
        except Exception:
            log.exception("could not ingest report for scan %s", scan_id)
            scan_status = "ingest_failed"
        connection.execute(
            "UPDATE scans SET status = %s WHERE scan_id = %s", (scan_status, scan_id)
        )
    return ReportCreated(scan_id=scan_id)

# Save host and return host
@app.post("/api/hosts", status_code=status.HTTP_201_CREATED)
async def create_host(host: HostInput) -> dict[str, int | str | bool | None]:
    try:
        with connect_to_database() as connection:
            row = connection.execute(
                f"""
                INSERT INTO hosts
                    (ssh_username, host_ip)
                VALUES (%s, %s)
                ON CONFLICT (host_ip) DO UPDATE
                SET ssh_username = EXCLUDED.ssh_username, discovered = FALSE, is_active = TRUE
                WHERE hosts.discovered
                RETURNING {HOST_COLUMNS}
                """,
                (
                    host.ssh_username,
                    host.ip,
                ),
            ).fetchone()
    except psycopg.errors.UniqueViolation as error:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=_host_conflict_message(error),
        ) from error

    if row is None:          # the IP belongs to a host that is already enrolled
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A host with this IP address is already registered.",
        )
    return (await hosts_with_connectivity([dict(row)]))[0]


# Edit a host. A changed IP revokes the token; the new address must be granted again.
@app.put("/api/hosts/{host_id}")
async def update_host(
    host_id: int, host: HostInput
) -> dict[str, int | str | bool | None]:
    try:
        with connect_to_database() as connection:
            current = connection.execute(
                "SELECT host_ip FROM hosts WHERE host_id = %s FOR UPDATE",
                (host_id,),
            ).fetchone()
            if current is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Host not found.",
                )

            row = connection.execute(
                f"""
                UPDATE hosts
                SET ssh_username = %s,
                    host_ip = %s
                WHERE host_id = %s
                RETURNING {HOST_COLUMNS}
                """,
                (
                    host.ssh_username,
                    host.ip,
                    host_id,
                ),
            ).fetchone()

            if current["host_ip"] != host.ip:
                revoke_host_tokens(connection, host_id)
                row = connection.execute(
                    f"SELECT {HOST_COLUMNS} FROM hosts WHERE host_id = %s", (host_id,)
                ).fetchone()

    except psycopg.errors.UniqueViolation as error:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=_host_conflict_message(error),
        ) from error

    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Host not found.",
        )

    return (await hosts_with_connectivity([dict(row)]))[0]


@app.delete("/api/hosts/{host_id}")
async def delete_host(
    host_id: int,
    _: Annotated[int, Depends(require_admin)],
) -> dict[str, str]:
    with connect_to_database() as connection:
        row = connection.execute(
            "DELETE FROM hosts WHERE host_id = %s RETURNING host_id",
            (host_id,),
        ).fetchone()

    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Host not found.",
        )

    return {"message": "Host removed."}


# Activate or deactivate a host. Deactivating revokes its tokens, so turning it
# back on doesn't revive the old token; click "Rotate token" to issue a new one.
@app.patch("/api/hosts/{host_id}/status")
async def update_host_status(host_id: int, host_status: HostStatusInput) -> dict[str, int | str | bool | None]:
    with connect_to_database() as connection:
        row = connection.execute(
            f"""
            UPDATE hosts
            SET is_active = %s
            WHERE host_id = %s
            RETURNING {HOST_COLUMNS}
            """,
            (host_status.is_active, host_id),
        ).fetchone()

        if row is not None and not host_status.is_active:
            revoke_host_tokens(connection, host_id)
            row = connection.execute(
                f"SELECT {HOST_COLUMNS} FROM hosts WHERE host_id = %s", (host_id,)
            ).fetchone()

    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Host not found.",
        )

    return (await hosts_with_connectivity([dict(row)]))[0]


# The server's SSH public key, for the admin to install on each host by hand.
@app.get("/api/ssh-key")
def get_ssh_key() -> dict[str, str]:
    try:
        key = ssh_keys.load_server_key()
    except ssh_keys.ServerKeyError as error:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(error)
        ) from error
    return {
        "public_key": ssh_keys.public_key_line(key),
        "fingerprint": ssh_keys.fingerprint(key),
        "path": str(ssh_keys.server_key_path()),
    }


# Install a token on the host over SSH (grant the first time, rotate after).
# Plain `def` so the blocking SSH work runs in the threadpool.
@app.post("/api/hosts/{host_id}/token")
def provision_host_token(host_id: int) -> dict[str, int | str | bool | None]:
    with connect_to_database() as connection:
        try:
            provision_or_rotate(connection, host_id)
        except ProvisionError as error:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)
            ) from error
        row = connection.execute(
            f"SELECT {HOST_COLUMNS} FROM hosts WHERE host_id = %s", (host_id,)
        ).fetchone()
    return dict(row)


# Run the collector on the host over SSH; it reports back with its own token.
@app.post("/api/hosts/{host_id}/collect")
def collect_host_now(host_id: int) -> dict[str, int | str | None]:
    with connect_to_database() as connection:
        try:
            return collect_host(connection, host_id)
        except ProvisionError as error:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)
            ) from error

def _host_conflict_message(error: psycopg.errors.UniqueViolation) -> str:
    constraint = error.diag.constraint_name or ""
    if "host_name" in constraint: return "A host with this hostname is already registered."
    if "host_ip" in constraint: return "A host with this IP address is already registered."

    return "A host with this hostname or IP address is already registered."

class HostKeyTrustInput(BaseModel):
    fingerprint: Annotated[str, Field(min_length=1)]


def _host_ssh_address(connection, host_id: int) -> tuple[str, int]:
    row = connection.execute(
        "SELECT host_ip, ssh_port FROM hosts WHERE host_id = %s", (host_id,)
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Host not found.")
    return row["host_ip"], row["ssh_port"]


# The key the host offers, and whether RootMap already trusts it. Plain `def` (blocking network I/O).
@app.get("/api/hosts/{host_id}/host-key")
def get_host_key(host_id: int) -> dict[str, str]:
    with connect_to_database() as connection:
        address, port = _host_ssh_address(connection, host_id)
    try:
        return host_key_status(address, port)
    except ProvisionError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error


# Trust the key the admin was shown. Admin only: this decides who RootMap will log in to.
@app.post("/api/hosts/{host_id}/host-key")
def trust_host(
    host_id: int,
    body: HostKeyTrustInput,
    _: Annotated[int, Depends(require_admin)],
) -> dict[str, str]:
    with connect_to_database() as connection:
        address, port = _host_ssh_address(connection, host_id)
    try:
        return trust_host_key(address, port, body.fingerprint)
    except ProvisionError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from error