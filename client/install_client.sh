#!/bin/bash
# Assumes a fresh ubuntu install, and that you are running this script as root.
# Execute this script from the Rootmap/client/ directory.

# Install dependencies
apt update && apt upgrade -y
apt install curl openssh-server -y
curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin UV_NO_MODIFY_PATH=1 sh
uv sync --locked

# A fixed command the head node runs over SSH when you click "Collect now".
# It runs the collector from this directory; the head passes ROOTMAP_HEAD_URL.
CLIENT_DIR=$(pwd)
cat > /usr/local/bin/rootmap-collect <<EOF
#!/bin/sh
cd "$CLIENT_DIR" && exec /usr/local/bin/uv run --frozen --quiet rootmap-client "\$@"
EOF
chmod 755 /usr/local/bin/rootmap-collect

mkdir -p /etc/rootmap

# The collector reads its settings from environment variables:
#   ROOTMAP_HEAD_URL        base URL of the head node API (port 2005)
#   ROOTMAP_TOKEN_FILE      token installed by "Provision token" (default /etc/rootmap/token)
#   ROOTMAP_ALLOW_INSECURE  set to 1 to allow plain http to a non-localhost head node
cat <<'EOF'

Client installed. Next:
  1. Add the head node's SSH key to root's ~/.ssh/authorized_keys here
     (install_backend.sh printed the key and the exact commands).
  2. On the dashboard: add this host, click "Provision token", then "Collect now".

To collect by hand instead (after provisioning):
  ROOTMAP_HEAD_URL=http://<head_ip>:2005 ROOTMAP_ALLOW_INSECURE=1 rootmap-collect
EOF
