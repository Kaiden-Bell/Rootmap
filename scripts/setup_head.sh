#!/usr/bin/env bash
# Set up a RootMap head node on a fresh Ubuntu/Debian machine: PostgreSQL and
# the API (via backend/install_backend.sh), optionally the dashboard, the
# server's SSH key, and trust for one client's SSH host key.
#
# It stops before provisioning. Adding the host on the dashboard and running
# `cli grant` stay manual; the script prints the exact commands at the end.
#
# Run as root, either from a Rootmap checkout (scripts/setup_head.sh) or on its
# own, in which case it clones the repo into $HOME/Rootmap first.
set -euo pipefail

REPO_URL="https://github.com/Kaiden-Bell/Rootmap.git"
API_PORT=2005
FRONTEND_PORT=5173

BRANCH="main"
WITH_FRONTEND=0
CLIENT_IP=""
CLIENT_USER="root"
CLIENT_PORT=22
ASSUME_YES=0

usage() {
    cat <<'EOF'
Usage: setup_head.sh [options]

  --branch NAME        branch to clone if the repo isn't present (default: main)
  --with-frontend      also install and start the dashboard (frontend/install_frontend.sh)
  --client-ip IP       client to prepare SSH for (skip to set up the head node only)
  --client-user USER   account on the client that grant will use (default: root)
  --client-port PORT   client's SSH port (default: 22)
  --yes                trust the client's SSH host key without asking
  -h, --help           show this help
EOF
}

step() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
ok()   { printf '\033[32m  ✓ %s\033[0m\n' "$*"; }
warn() { printf '\033[33m  ! %s\033[0m\n' "$*"; }
die()  { printf '\033[31m  ✗ %s\033[0m\n' "$*" >&2; exit 1; }

confirm() {  # read from the terminal, so this also works when piped
    [[ $ASSUME_YES -eq 1 ]] && return 0
    local answer
    read -r -p "  $1 [y/N] " answer </dev/tty
    [[ $answer =~ ^[Yy]$ ]]
}

while [[ $# -gt 0 ]]; do
    case $1 in
        --branch)        BRANCH=${2:?}; shift 2 ;;
        --with-frontend) WITH_FRONTEND=1; shift ;;
        --client-ip)     CLIENT_IP=${2:?}; shift 2 ;;
        --client-user)   CLIENT_USER=${2:?}; shift 2 ;;
        --client-port)   CLIENT_PORT=${2:?}; shift 2 ;;
        --yes)           ASSUME_YES=1; shift ;;
        -h|--help)       usage; exit 0 ;;
        *)               usage >&2; die "Unknown option: $1" ;;
    esac
done

[[ $EUID -eq 0 ]] || die "Run this as root (the backend service and its SSH key belong to root)."

# 1. Basic tools ---------------------------------------------------------------
step "Installing basic tools"
apt-get update -qq
apt-get install -y -qq git curl openssh-client python3 >/dev/null
ok "git, curl, ssh, python3"

# 2. Repository ----------------------------------------------------------------
step "Locating the Rootmap repository"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd || true)"
if [[ -n $SCRIPT_DIR && -f $SCRIPT_DIR/../backend/main.py ]]; then
    REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
elif [[ -d $HOME/Rootmap/.git ]]; then
    REPO_DIR="$HOME/Rootmap"
else
    git clone -b "$BRANCH" "$REPO_URL" "$HOME/Rootmap"
    REPO_DIR="$HOME/Rootmap"
fi
ok "$REPO_DIR (branch: $(git -C "$REPO_DIR" rev-parse --abbrev-ref HEAD))"

# 3. Backend + PostgreSQL ------------------------------------------------------
step "Backend and PostgreSQL"
export PATH="$HOME/.local/bin:$PATH"
if systemctl is-active --quiet rootmap_backend; then
    # Restart so the service runs the code that's checked out now. uvicorn does
    # not reload by itself, and a stale process returns 404 for new routes.
    systemctl restart rootmap_backend
    ok "rootmap_backend was already installed; restarted it on the current code"
else
    (cd "$REPO_DIR/backend" && bash ./install_backend.sh)
fi

for _ in $(seq 1 30); do
    curl -fsS --max-time 2 "http://127.0.0.1:$API_PORT/" >/dev/null 2>&1 && break
    sleep 1
done
curl -fsS --max-time 2 "http://127.0.0.1:$API_PORT/" >/dev/null 2>&1 \
    || die "API is not answering on port $API_PORT. Check: journalctl -u rootmap_backend -n 50"
ok "API answering on port $API_PORT"

pg_isready -q || die "PostgreSQL is not accepting connections. Check: systemctl status postgresql"
ok "PostgreSQL accepting connections"

if curl -fsS "http://127.0.0.1:$API_PORT/openapi.json" | grep -q '/api/hosts/{host_id}/status'; then
    ok "Host management routes present"
else
    warn "The API has no /api/hosts/{host_id}/status route. Is this branch older than the dashboard update?"
fi

# 4. Dashboard (optional) ------------------------------------------------------
if [[ $WITH_FRONTEND -eq 1 ]]; then
    step "Dashboard"
    bash "$REPO_DIR/frontend/install_frontend.sh"
    ok "Dashboard on port $FRONTEND_PORT (it proxies /api to 127.0.0.1:$API_PORT on this machine)"
fi

# 5. Server SSH key ------------------------------------------------------------
# One key for all clients. grant installs its public half on each client, and
# rotate logs in with it afterwards. Created on first use, never overwritten.
step "RootMap login key (the head's own key, installed on each client)"
KEY_INFO="$(cd "$REPO_DIR/backend" && uv run --quiet python -c '
from src.auth import ssh_keys
key = ssh_keys.load_or_create_server_key()
print(ssh_keys.server_key_path())
print(ssh_keys.fingerprint(key))
print(ssh_keys.public_key_line(key))
')"
SERVER_KEY="$(sed -n 1p <<<"$KEY_INFO")"
SERVER_KEY_FP="$(sed -n 2p <<<"$KEY_INFO")"
SERVER_PUBKEY="$(sed -n 3p <<<"$KEY_INFO")"
ok "$SERVER_KEY ($SERVER_KEY_FP)"
echo "  setup_client.sh --head-pubkey prints this same fingerprint after installing the key."

HEAD_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}')"
HEAD_IP="${HEAD_IP:-$(hostname -I | awk '{print $1}')}"

# 6. Client SSH (optional) -----------------------------------------------------
GRANT_KEY_ARG=""
if [[ -n $CLIENT_IP ]]; then
    step "SSH to client $CLIENT_USER@$CLIENT_IP:$CLIENT_PORT"

    # grant checks host keys against ~/.ssh/known_hosts and refuses unknown ones.
    if [[ $CLIENT_PORT == 22 ]]; then KNOWN_AS="$CLIENT_IP"; else KNOWN_AS="[$CLIENT_IP]:$CLIENT_PORT"; fi
    install -d -m 700 "$HOME/.ssh"
    touch "$HOME/.ssh/known_hosts"
    if ssh-keygen -F "$KNOWN_AS" >/dev/null; then
        ok "Client host key already trusted:"
        ssh-keygen -lF "$KNOWN_AS" | grep -v '^#' | sed 's/^/    /'
    else
        SCAN="$(ssh-keyscan -p "$CLIENT_PORT" -T 5 "$CLIENT_IP" 2>/dev/null || true)"
        [[ -n $SCAN ]] || die "No SSH answer from $CLIENT_IP:$CLIENT_PORT. Is the client up and running sshd?"
        echo "  The client presented these host keys (they identify the client machine):"
        ssh-keygen -lf <(echo "$SCAN") | sed 's/^/    /'
        echo "  They must match the host key fingerprints setup_client.sh printed on the client."
        confirm "Trust these keys?" || die "Host key not trusted; nothing was added."
        echo "$SCAN" >>"$HOME/.ssh/known_hosts"
        ok "Added to $HOME/.ssh/known_hosts"
    fi

    if ssh -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=5 \
           -p "$CLIENT_PORT" -i "$SERVER_KEY" "$CLIENT_USER@$CLIENT_IP" true 2>/dev/null; then
        ok "Key login works; grant will use --key"
        GRANT_KEY_ARG=" --key $SERVER_KEY"
    elif [[ $CLIENT_USER == root ]]; then
        # Debian/Ubuntu default to PermitRootLogin prohibit-password, so root
        # needs the key in place before grant.
        GRANT_KEY_ARG=" --key $SERVER_KEY"
        warn "Key login as root doesn't work yet. On the client, run:"
        echo
        echo "    ./scripts/setup_client.sh --ssh-user root --head-pubkey '$SERVER_PUBKEY'"
        echo
        warn "then rerun this script with the same options to check it."
    else
        ok "Key login not set up; grant will log in once with $CLIENT_USER's password instead"
    fi
fi

# 7. Next steps ----------------------------------------------------------------
if [[ -n $CLIENT_IP ]]; then
    ADD_HOST_IP="IP $CLIENT_IP"
else
    ADD_HOST_IP="the client's own IP"
fi

step "Head node ready. Next, by hand:"
cat <<EOF

  1. Add the client on the dashboard with its hostname and $ADD_HOST_IP,
     and note its host ID.

  2. Grant it a token (on this machine, as root):
       cd $REPO_DIR/backend
       uv run python -m src.auth.cli grant --host-id <host_id> --ssh-user ${CLIENT_USER}${GRANT_KEY_ARG}

  3. Run the collector on the client:
       ROOTMAP_HEAD_URL=http://$HEAD_IP:$API_PORT ROOTMAP_ALLOW_INSECURE=1 uv run rootmap-client

  Server public key (for setup_client.sh --head-pubkey):
    $SERVER_PUBKEY
EOF
