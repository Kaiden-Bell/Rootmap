-- RootMap database schema (PostgreSQL)
--
-- Apply with:  uv run python -m src.db.init_db
-- Safe to re-run: every statement is idempotent (IF NOT EXISTS / DROP IF EXISTS / OR REPLACE).
-- Mirror of ERD diagram.
--
-- Dependency graph, in one paragraph:
--   NODES    services      one per host + port (or host + name when it has no port)
--   EDGES    dependencies  source service -> target service, or -> an unresolved host:port
--   PROOF    evidence      one row per observation, tied to the scan that produced it
--   LOOKUP   host_addresses  every IP a host owns, so an observed IP maps back to a host
-- A host we only ever saw as a target (a database nobody enrolled) is a hosts row with
-- discovered = TRUE. It is not shown as a managed host and is never collected from. Enrolling
-- it later (POST /api/hosts with the same IP) promotes that same row, so its edges stay.

-- Core tables

CREATE TABLE IF NOT EXISTS hosts (
    host_id             INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    host_ip             VARCHAR(45)  NOT NULL UNIQUE,       -- IPv4 or IPv6
    host_name           VARCHAR(253),        -- e.g. 'myserver'
    operating_system    VARCHAR(255),        -- e.g. 'Ubuntu'
    os_release          VARCHAR(255),        -- e.g. '22.04.3 LTS (Jammy Jellyfish)'
    subnet_mask         INTEGER CHECK (subnet_mask BETWEEN 0 AND 128), -- CIDR prefix length, e.g. 24 (NOT dotted-decimal)
    collection_interval INTEGER      NOT NULL DEFAULT 300, -- Time (s) between collections
    is_active           BOOLEAN      NOT NULL DEFAULT TRUE,
    ssh_username        VARCHAR(255) NOT NULL DEFAULT 'root',
    ssh_port            INTEGER      NOT NULL DEFAULT 22,
    discovered          BOOLEAN      NOT NULL DEFAULT FALSE, -- TRUE: only ever seen as a dependency target
    last_seen_at        TIMESTAMPTZ                          -- last report received from this host
);

-- Bring older databases up to date (no-ops on a fresh one)
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS operating_system VARCHAR(255);
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS os_release VARCHAR(255);
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS subnet_mask INTEGER CHECK (subnet_mask BETWEEN 0 AND 128);
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS ssh_username VARCHAR(32);
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS discovered BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ;

-- Every address a host owns, refreshed from each report. Lets an IP seen in a connection or a
-- config (which may be a second NIC, not hosts.host_ip) resolve to the right host.
CREATE TABLE IF NOT EXISTS host_addresses (
    address_id   INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    host_id      INTEGER      NOT NULL REFERENCES hosts (host_id) ON DELETE CASCADE,
    ip           VARCHAR(45)  NOT NULL,
    interface    VARCHAR(64),
    prefix       INTEGER CHECK (prefix BETWEEN 0 AND 128),
    is_virtual   BOOLEAN      NOT NULL DEFAULT FALSE,  -- docker/bridge/etc: not unique across hosts, never used to resolve
    last_seen_at TIMESTAMPTZ  NOT NULL DEFAULT now(),
    UNIQUE (host_id, ip)
);

CREATE TABLE IF NOT EXISTS scripts (
    script_id      INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    script_name    VARCHAR(255) NOT NULL,
    script_path    TEXT         NOT NULL,
    script_version VARCHAR(64)  NOT NULL,
    script_type    VARCHAR(64)  NOT NULL,
    created_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),
    is_active      BOOLEAN      NOT NULL DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS scans (
    scan_id        INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    timestamp      TIMESTAMPTZ NOT NULL DEFAULT now(),
    status         VARCHAR(32) NOT NULL,   -- processing | completed | ingest_failed
    host_id        INTEGER     NOT NULL REFERENCES hosts (host_id) ON DELETE CASCADE,
    script_version VARCHAR(64),            -- collector version that produced the report
    collected_at   TIMESTAMPTZ,            -- the host's own clock when it collected
    errors         JSONB                   -- the collector's non-fatal errors, as a JSON array
);

ALTER TABLE scans ADD COLUMN IF NOT EXISTS script_version VARCHAR(64);
ALTER TABLE scans ADD COLUMN IF NOT EXISTS collected_at TIMESTAMPTZ;
ALTER TABLE scans ADD COLUMN IF NOT EXISTS errors JSONB;

-- NODES. service_type: 'systemd' (a unit file), 'listener' (a socket seen in `ss`),
-- 'config' (named by a service config such as nginx), 'unknown' (a target port nobody has
-- reported on yet; replaced in place once that host's own report arrives).
CREATE TABLE IF NOT EXISTS services (
    service_id    INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    service_name  VARCHAR(255) NOT NULL,
    service_type  VARCHAR(64)  NOT NULL,
    config_path   TEXT,                    -- the unit file or config file it came from
    service_port  INTEGER,                 -- primary port; NULL for a client-only service
    host_id       INTEGER      NOT NULL REFERENCES hosts (host_id) ON DELETE CASCADE,
    process_name  VARCHAR(255),            -- as shown by ss, e.g. gunicorn
    bind_address  VARCHAR(45),             -- address it listens on, e.g. 0.0.0.0 or 127.0.0.1
    description   TEXT,
    first_seen_at TIMESTAMPTZ  NOT NULL DEFAULT now(),
    last_seen_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    last_scan_id  INTEGER REFERENCES scans (scan_id) ON DELETE SET NULL
);

ALTER TABLE services ADD COLUMN IF NOT EXISTS process_name VARCHAR(255);
ALTER TABLE services ADD COLUMN IF NOT EXISTS bind_address VARCHAR(45);
ALTER TABLE services ADD COLUMN IF NOT EXISTS description TEXT;
ALTER TABLE services ADD COLUMN IF NOT EXISTS first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now();
ALTER TABLE services ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now();
ALTER TABLE services ADD COLUMN IF NOT EXISTS last_scan_id INTEGER REFERENCES scans (scan_id) ON DELETE SET NULL;

-- EDGES. A dependency is "source needs target". The target is normally a service
-- (target_service_id). When the collector only had a hostname we cannot resolve yet, the edge is
-- kept with target_service_id NULL and the name as written in target_host + target_port; it is
-- linked up automatically once the name resolves.
--   configured = a file, unit or env var says so       observed = a live connection was seen
CREATE TABLE IF NOT EXISTS dependencies (
    dependency_id     INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source_service_id INTEGER NOT NULL REFERENCES services (service_id) ON DELETE CASCADE,
    target_service_id INTEGER REFERENCES services (service_id) ON DELETE CASCADE,
    target_host       VARCHAR(255),        -- target as first written: hostname or IP
    target_port       INTEGER,
    kind              VARCHAR(32),         -- database | upstream | network | ...
    protocol          VARCHAR(32),         -- postgresql, redis, https, ... (a hint, not proof)
    observed          BOOLEAN     NOT NULL DEFAULT FALSE,
    configured        BOOLEAN     NOT NULL DEFAULT FALSE,
    first_seen_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_scan_id      INTEGER REFERENCES scans (scan_id) ON DELETE SET NULL,
    CONSTRAINT dependencies_target_present
        CHECK (target_service_id IS NOT NULL OR (target_host IS NOT NULL AND target_port IS NOT NULL)),
    CONSTRAINT dependencies_no_self_loop
        CHECK (source_service_id <> target_service_id)
);

ALTER TABLE dependencies ALTER COLUMN target_service_id DROP NOT NULL;
ALTER TABLE dependencies ADD COLUMN IF NOT EXISTS target_host VARCHAR(255);
ALTER TABLE dependencies ADD COLUMN IF NOT EXISTS target_port INTEGER;
ALTER TABLE dependencies ADD COLUMN IF NOT EXISTS kind VARCHAR(32);
ALTER TABLE dependencies ADD COLUMN IF NOT EXISTS protocol VARCHAR(32);
ALTER TABLE dependencies ADD COLUMN IF NOT EXISTS observed BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE dependencies ADD COLUMN IF NOT EXISTS configured BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE dependencies ADD COLUMN IF NOT EXISTS first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now();
ALTER TABLE dependencies ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now();
ALTER TABLE dependencies ADD COLUMN IF NOT EXISTS last_scan_id INTEGER REFERENCES scans (scan_id) ON DELETE SET NULL;
ALTER TABLE dependencies DROP CONSTRAINT IF EXISTS dependencies_target_present;
ALTER TABLE dependencies ADD CONSTRAINT dependencies_target_present
    CHECK (target_service_id IS NOT NULL OR (target_host IS NOT NULL AND target_port IS NOT NULL));
ALTER TABLE dependencies DROP CONSTRAINT IF EXISTS dependencies_no_self_loop;
ALTER TABLE dependencies ADD CONSTRAINT dependencies_no_self_loop
    CHECK (source_service_id <> target_service_id);

-- PROOF. One row per observation: a line in a config, an environment variable, an
-- ExecStart argument, or a live socket. raw_data is the collector's own (already redacted)
-- evidence row as JSON text, so the original can always be read back.
--   source_type: config | exec | environment | socket
CREATE TABLE IF NOT EXISTS evidence (
    evidence_id       INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    dependency_id     INTEGER     NOT NULL REFERENCES dependencies (dependency_id) ON DELETE CASCADE,
    scan_id           INTEGER     NOT NULL REFERENCES scans (scan_id) ON DELETE CASCADE,
    source_type       VARCHAR(64) NOT NULL,
    source_path       TEXT,                -- file path, or 'ss' for a socket
    source_line       INTEGER,
    observation_count INTEGER     NOT NULL DEFAULT 1,  -- sockets: connections seen at that moment
    raw_data          TEXT,
    collected_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE evidence ADD COLUMN IF NOT EXISTS source_line INTEGER;
ALTER TABLE evidence ADD COLUMN IF NOT EXISTS observation_count INTEGER NOT NULL DEFAULT 1;

-- Junction tables

CREATE TABLE IF NOT EXISTS scan_scripts (
    scan_script_id   INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    scan_id          INTEGER     NOT NULL REFERENCES scans (scan_id) ON DELETE CASCADE,
    script_id        INTEGER     NOT NULL REFERENCES scripts (script_id),
    execution_status VARCHAR(32) NOT NULL,
    started_at       TIMESTAMPTZ,
    completed_at     TIMESTAMPTZ,
    exit_code        INTEGER
);

-- Token management

CREATE TABLE IF NOT EXISTS host_tokens (
    token_id   INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    host_id    INTEGER     NOT NULL REFERENCES hosts (host_id) ON DELETE CASCADE,
    token_hash TEXT        NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ,
    is_revoked BOOLEAN     NOT NULL DEFAULT FALSE
);

-- User management tables

CREATE TABLE IF NOT EXISTS roles (
    role_name   VARCHAR(64) PRIMARY KEY,
    permissions TEXT        NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    user_id        INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username       VARCHAR(64) NOT NULL UNIQUE,
    password_hash  TEXT        NOT NULL,
    role_name      VARCHAR(64) NOT NULL REFERENCES roles (role_name),
    must_change_pw BOOLEAN     NOT NULL DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS user_sessions (
    session_id  INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id     INTEGER     NOT NULL REFERENCES users (user_id) ON DELETE CASCADE,
    token_hash  TEXT        NOT NULL UNIQUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL
);

-- Important indexes on FKs.

CREATE INDEX IF NOT EXISTS idx_scans_host_id             ON scans (host_id);
CREATE INDEX IF NOT EXISTS idx_services_host_id          ON services (host_id);
CREATE INDEX IF NOT EXISTS idx_dependencies_source       ON dependencies (source_service_id);
CREATE INDEX IF NOT EXISTS idx_dependencies_target       ON dependencies (target_service_id);
CREATE INDEX IF NOT EXISTS idx_evidence_dependency_id    ON evidence (dependency_id);
CREATE INDEX IF NOT EXISTS idx_evidence_scan_id          ON evidence (scan_id);
CREATE INDEX IF NOT EXISTS idx_scan_scripts_scan_id      ON scan_scripts (scan_id);
CREATE INDEX IF NOT EXISTS idx_scan_scripts_script_id    ON scan_scripts (script_id);
CREATE INDEX IF NOT EXISTS idx_host_tokens_host_id       ON host_tokens (host_id);
CREATE INDEX IF NOT EXISTS idx_users_role_name           ON users (role_name);
CREATE INDEX IF NOT EXISTS idx_user_sessions_user_id     ON user_sessions (user_id);

-- Graph indexes. These double as the upsert keys the report ingest relies on.

-- One service per host + port (TCP and UDP on the same port count as one), and one per
-- host + name among services without a port.
CREATE UNIQUE INDEX IF NOT EXISTS uq_services_host_port
    ON services (host_id, service_port) WHERE service_port IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_services_host_name_noport
    ON services (host_id, service_name) WHERE service_port IS NULL;
CREATE INDEX IF NOT EXISTS idx_services_host_name        ON services (host_id, service_name);

-- One edge per source -> target service, or per source -> unresolved host:port.
CREATE UNIQUE INDEX IF NOT EXISTS uq_dependencies_resolved
    ON dependencies (source_service_id, target_service_id) WHERE target_service_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_dependencies_unresolved
    ON dependencies (source_service_id, target_host, target_port) WHERE target_service_id IS NULL;

CREATE INDEX IF NOT EXISTS idx_host_addresses_ip         ON host_addresses (ip);
CREATE INDEX IF NOT EXISTS idx_hosts_discovered          ON hosts (discovered);

-- The graph, ready to read: one row per edge with both ends named. An edge whose target could
-- not be resolved shows target_service_id NULL and the name as written in target_as_written.
CREATE OR REPLACE VIEW dependency_graph AS
SELECT d.dependency_id,
       d.source_service_id,
       ss.service_name                       AS source_service,
       ss.host_id                            AS source_host_id,
       COALESCE(sh.host_name, sh.host_ip)    AS source_host,
       d.target_service_id,
       ts.service_name                       AS target_service,
       ts.host_id                            AS target_host_id,
       COALESCE(th.host_name, th.host_ip)    AS target_host,
       th.discovered                         AS target_is_discovered,
       d.target_host                         AS target_as_written,
       d.target_port,
       d.kind,
       d.protocol,
       d.observed,
       d.configured,
       d.first_seen_at,
       d.last_seen_at
FROM dependencies d
JOIN services ss        ON ss.service_id = d.source_service_id
JOIN hosts sh           ON sh.host_id = ss.host_id
LEFT JOIN services ts   ON ts.service_id = d.target_service_id
LEFT JOIN hosts th      ON th.host_id = ts.host_id;
