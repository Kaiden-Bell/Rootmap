#!/bin/bash
# Assumes a fresh ubuntu install, and that you are running this script as root.
# Execute this script from the Rootmap/client/ directory.

# Install dependencies
apt update && apt upgrade -y
apt install curl -y
curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin UV_NO_MODIFY_PATH=1 sh
uv sync --locked

# How to run the client after install.
#
# `rootmap-client` is the entry point declared in pyproject.toml
# ([project.scripts] -> rootmap_client:main). `uv sync` above installs it into
# this project's .venv, and `uv run` executes it from there, so it works from
# this directory without activating the venv.
#
# The client used to take --head-ip/--head-port flags and POST to the
# unauthenticated /client-report route. With token auth it reads its settings
# from environment variables and sends the report to /reports:
#   ROOTMAP_HEAD_URL        base URL of the head node API
#                           (default http://127.0.0.1:8000; install_backend.sh
#                           serves the API on port 2005)
#   ROOTMAP_TOKEN_FILE      token installed by `cli grant` on the head node
#                           (default /etc/rootmap/token). Run the client as the
#                           --ssh-user you granted, since only that user can read it.
#   ROOTMAP_ALLOW_INSECURE  set to 1 to allow plain http to a non-localhost
#                           head node. Without it, only https is accepted.
#
# A host must be added and granted on the head node before its reports are accepted:
#   uv run python -m src.auth.cli grant --host-id <id> --ssh-user <user>
echo "Send system information to the head node:"
echo "  ROOTMAP_HEAD_URL=http://<head_ip>:2005 ROOTMAP_ALLOW_INSECURE=1 uv run rootmap-client"