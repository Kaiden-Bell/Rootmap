#!/usr/bin/env bash
# Set up a RootMap client on a fresh Ubuntu/Debian machine: the SSH server, the
# collector (via client/install_client.sh), and the account the head node's
# `cli grant` will log in as.
#
# Account choice:
#   root      Debian/Ubuntu block root password logins by default
#             (PermitRootLogin prohibit-password), so grant must use a key.
#             Pass the head's key with --head-pubkey.
#   non-root  Created if missing and added to the sudo group. grant can then log
#             in once with its password; no key needed beforehand.
#
# Run as root, either from a Rootmap checkout (scripts/setup_client.sh) or on
# its own, in which case it clones the repo into $HOME/Rootmap first.
set -euo pipefail

REPO_URL="https://github.com/Kaiden-Bell/Rootmap.git"
API_PORT=2005

BRANCH="main"
SSH_USER="root"
HEAD_PUBKEY=""
HEAD_IP=""

usage() {
    cat <<'EOF'
Usage: setup_client.sh [options]

  --branch NAME         branch to clone if the repo isn't present (default: main)
  --ssh-user USER       account grant will log in as (default: root)
  --head-pubkey "LINE"  head's public key line, printed at the end of setup_head.sh
                        (required for root; optional for other accounts)
  --head-ip IP          head node address, used in the final run command
  -h, --help            show this help
EOF
}

step() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
ok()   { printf '\033[32m  ✓ %s\033[0m\n' "$*"; }
warn() { printf '\033[33m  ! %s\033[0m\n' "$*"; }
die()  { printf '\033[31m  ✗ %s\033[0m\n' "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
    case $1 in
        --branch)      BRANCH=${2:?}; shift 2 ;;
        --ssh-user)    SSH_USER=${2:?}; shift 2 ;;
        --head-pubkey) HEAD_PUBKEY=${2:?}; shift 2 ;;
        --head-ip)     HEAD_IP=${2:?}; shift 2 ;;
        -h|--help)     usage; exit 0 ;;
        *)             usage >&2; die "Unknown option: $1" ;;
    esac
done

[[ $EUID -eq 0 ]] || die "Run this as root."
if [[ -n $HEAD_PUBKEY ]] && ! [[ $HEAD_PUBKEY =~ ^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521))\ [A-Za-z0-9+/=]+(\ [^[:cntrl:]]*)?$ ]]; then
    die "--head-pubkey doesn't look like a public key line (expected 'ssh-ed25519 AAAA... rootmap-head')."
fi

# 1. Basic tools and SSH server ------------------------------------------------
step "Installing basic tools and the SSH server"
apt-get update -qq
apt-get install -y -qq git curl openssh-server sudo >/dev/null
systemctl enable --now ssh >/dev/null 2>&1
SSH_PORT="$(sshd -T | awk '$1 == "port" {print $2; exit}')"
ss -lnt | grep -q ":$SSH_PORT " || die "sshd is not listening on port $SSH_PORT. Check: systemctl status ssh"
ok "sshd listening on port $SSH_PORT"

# 2. Repository ----------------------------------------------------------------
step "Locating the Rootmap repository"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd || true)"
if [[ -n $SCRIPT_DIR && -f $SCRIPT_DIR/../client/install_client.sh ]]; then
    REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
elif [[ -d $HOME/Rootmap/.git ]]; then
    REPO_DIR="$HOME/Rootmap"
else
    git clone -b "$BRANCH" "$REPO_URL" "$HOME/Rootmap"
    REPO_DIR="$HOME/Rootmap"
fi
ok "$REPO_DIR (branch: $(git -C "$REPO_DIR" rev-parse --abbrev-ref HEAD))"

# 3. Collector -----------------------------------------------------------------
step "Installing the collector"
(cd "$REPO_DIR/client" && bash ./install_client.sh)

# 4. Account for grant ---------------------------------------------------------
step "Preparing SSH account '$SSH_USER'"
sshd_setting() { sshd -T | awk -v k="$1" '$1 == k {print $2; exit}'; }

if [[ $SSH_USER == root ]]; then
    case "$(sshd_setting permitrootlogin)" in
        yes)
            ok "Root may log in with a password or a key" ;;
        prohibit-password|without-password)
            ok "Root may log in with a key only (the default); grant will use --key"
            [[ -n $HEAD_PUBKEY ]] || warn "No --head-pubkey given. grant will fail until the head's key is installed." ;;
        *)
            die "sshd does not allow root logins here. Use a non-root account: --ssh-user <name>" ;;
    esac
else
    if id "$SSH_USER" >/dev/null 2>&1; then
        ok "Account exists"
    else
        echo "  Creating $SSH_USER. Choose a password: grant asks for it once (it's never stored)."
        adduser --gecos "" "$SSH_USER" </dev/tty
    fi
    usermod -aG sudo "$SSH_USER"
    ok "$SSH_USER is in the sudo group"
    if [[ $(sshd_setting passwordauthentication) != yes && -z $HEAD_PUBKEY ]]; then
        warn "Password SSH is off and no --head-pubkey was given. grant will need a key that $SSH_USER accepts."
    fi
fi

# 5. Head node key (optional) --------------------------------------------------
if [[ -n $HEAD_PUBKEY ]]; then
    step "Installing the head node's public key for $SSH_USER"
    USER_HOME="$(getent passwd "$SSH_USER" | cut -d: -f6)"
    USER_GROUP="$(id -gn "$SSH_USER")"
    AUTH_KEYS="$USER_HOME/.ssh/authorized_keys"
    install -d -m 700 -o "$SSH_USER" -g "$USER_GROUP" "$USER_HOME/.ssh"
    install -m 600 -o "$SSH_USER" -g "$USER_GROUP" /dev/null "$AUTH_KEYS.new"
    [[ -f $AUTH_KEYS ]] && cat "$AUTH_KEYS" >"$AUTH_KEYS.new"
    if grep -qxF -- "$HEAD_PUBKEY" "$AUTH_KEYS.new"; then
        ok "Already in $AUTH_KEYS"
    else
        printf '%s\n' "$HEAD_PUBKEY" >>"$AUTH_KEYS.new"
        ok "Added to $AUTH_KEYS"
    fi
    mv "$AUTH_KEYS.new" "$AUTH_KEYS"
    echo "  Head login key fingerprint (must match the one setup_head.sh printed):"
    printf '    %s\n' "$(ssh-keygen -lf <(printf '%s\n' "$HEAD_PUBKEY"))"
fi

# 6. Next steps ----------------------------------------------------------------
CLIENT_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}')"
CLIENT_IP="${CLIENT_IP:-$(hostname -I | awk '{print $1}')}"
PORT_ARG=""
[[ $SSH_PORT == 22 ]] || PORT_ARG=" --client-port $SSH_PORT"

step "Client ready. Next:"
cat <<EOF

  This client: $(hostname)  $CLIENT_IP  (SSH port $SSH_PORT, account $SSH_USER)

  This client's SSH host keys (they identify this machine). setup_head.sh --client-ip
  shows these same fingerprints and asks you to confirm before trusting them:
EOF
for pub in /etc/ssh/ssh_host_*_key.pub; do
    printf '    %s\n' "$(ssh-keygen -lf "$pub")"
done
cat <<EOF

  1. On the head node:
       ./scripts/setup_head.sh --client-ip $CLIENT_IP --client-user $SSH_USER$PORT_ARG
     then add this host on the dashboard and run the grant command it prints.

  2. After grant, collect from this machine:
       cd $REPO_DIR/client
       ROOTMAP_HEAD_URL=http://${HEAD_IP:-<head_ip>}:$API_PORT ROOTMAP_ALLOW_INSECURE=1 uv run rootmap-client
EOF
