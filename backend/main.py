import hashlib
import hmac
import secrets
from contextlib import asynccontextmanager
from typing import Annotated
import psycopg
from fastapi import Depends, FastAPI, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from src.auth import get_current_client, revoke_host_tokens, ssh_keys
from src.auth.provision import ProvisionError, collect_host, provision_or_rotate
from src.db import get_connection
from src.db.init_db import init_db
from src.models.models import ClientIdentity, ReportCreated, SystemReport

# Set the number of password hashes
PASSWORD_HASH_ROUNDS = 100_000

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
        connection.execute(
            """
            INSERT INTO users (username, password_hash, role_name, must_change_pw)
            VALUES (%s, %s, 'admin', TRUE)
            ON CONFLICT (username) DO NOTHING
            """,
            ("Admin", hash_password("Password")),
        )

# Set up the database when API starts up
@asynccontextmanager
async def lifespan(_: FastAPI):
    initialize_database()
    yield

# Create the API app
app = FastAPI(title="RootMap Dashboard API", lifespan=lifespan)

# Host columns returned by the API (SQL column AS API field)
HOST_COLUMNS = (
    "host_id AS id, host_name AS hostname, host_ip AS ip, "
    "operating_system, os_release, subnet_mask, "
    "collection_interval, is_active, ssh_username, ssh_port"
)

# Define the login request fields
class LoginRequest(BaseModel):
    username: Annotated[str, Field(min_length=1)]
    password: Annotated[str, Field(min_length=1)]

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
    return {
        "username": request.username,
        "must_change_password": bool(user["must_change_password"]),
    }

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
            f"SELECT {HOST_COLUMNS} FROM hosts ORDER BY host_id DESC"
        ).fetchall()
    return [dict(row) for row in rows]


@app.get("/init-request/")
async def read_request(timer_status: int, token_value: str):
    return {"timer_status": timer_status, "token_value": token_value}

@app.post("/client-report")
async def receive_report(payload: dict):
    # 1. VIEW DATA ON SERVER SIDE: This prints the incoming JSON to your console
    print("\n================ RECEIVED POST DATA ================")
    print(payload)
    print("====================================================\n")
    
    # 2. UPDATE HOST DATA
    with connect_to_database() as connection:
        connection.execute(
            """
            UPDATE hosts SET 
            host_name = %s,
            operating_system = %s,
            os_release = %s,
            subnet_mask = %s,
            is_active = TRUE
            WHERE host_name = %s
            """,
            (
                payload["host"]["hostname"],
                payload["host"]["os"],
                payload["host"]["os_version"],
                payload["host"]["ip_addresses"][0]["prefix"],
                payload["host"]["hostname"],
            ),
        )

# Receive a collector report from an authenticated host.
# The host is taken from the token only, so a report can't name another host.
@app.post("/reports", status_code=status.HTTP_201_CREATED, response_model=ReportCreated)
def create_report(report: SystemReport, client: ClientIdentity = Depends(get_current_client),
) -> ReportCreated:
    print("\n================ RECEIVED POST DATA ================")
    print(report)
    print("====================================================\n")
    host = report.host
    physical = [a for a in host.ip_addresses if not a.virtual]
    prefix = physical[0].prefix if physical else None

    with connect_to_database() as connection:
        connection.execute(
            """
            UPDATE hosts
            SET host_name = %s, operating_system = %s, os_release = %s, subnet_mask = %s
            WHERE host_id = %s
            """,
            (host.hostname, host.os, host.os_version, prefix, client.host_id),
        )
        row = connection.execute(
            "INSERT INTO scans (status, host_id) VALUES ('completed', %s) RETURNING scan_id",
            (client.host_id,),
        ).fetchone()
    return ReportCreated(scan_id=row["scan_id"])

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

    return dict(row)


# Edit a host. A changed IP means the token and SSH user belong to the old
# machine, so both are dropped and the new address must be granted again.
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
                connection.execute(
                    "UPDATE hosts SET ssh_username = NULL WHERE host_id = %s",
                    (host_id,),
                )
    except psycopg.errors.UniqueViolation as error:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=_host_conflict_message(error),
        ) from error

    return dict(row)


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

    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Host not found.",
        )

    return dict(row)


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
