#!/bin/bash
# Assumes install_backend.sh has been run, and that you are running this script as root.
# Keep this script in the frontend/ directory. It can be run from anywhere.

# Use the directory this script is in, not the directory it was called from
APP_DIR="$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")"
cd "$APP_DIR" || exit 1
if [ ! -f package.json ]; then
    echo "ERROR: package.json not found in $APP_DIR" >&2
    exit 1
fi

# Install dependencies
echo "Installing frontend dependencies..."
apt update && apt upgrade -y

# Install Node.js 24 (includes npm) from NodeSource
apt install -y ca-certificates curl
apt remove -y npm libnode-dev   # Ubuntu's packages can conflict with NodeSource's
curl -fsSL https://deb.nodesource.com/setup_24.x | bash -
apt install -y nodejs

# Stop here if the correct versions were not installed
if ! node -e 'process.exit(process.versions.node.split(".")[0] === "24" ? 0 : 1)' || ! npm --version > /dev/null; then
    echo "ERROR: Node.js 24 and npm were not installed correctly." >&2
    exit 1
fi
echo "Using Node.js $(node --version), npm $(npm --version)"

echo "Running npm install in $APP_DIR..."
if ! npm install; then
    echo "ERROR: npm install failed." >&2
    exit 1
fi

# Configuration
SERVICE_NAME="rootmap_frontend"
HOST="0.0.0.0"
PORT="5173"
APP_USER="root"

# Create systemd service file
echo "Writing systemd service file..."
SERVICE_FILE_CONTENT="[Unit]
Description=Rootmap Frontend Service
After=network.target

[Service]
Type=simple
User=$APP_USER
WorkingDirectory=$APP_DIR
ExecStart=/usr/bin/npm run dev -- --host $HOST --port $PORT
Restart=on-failure

[Install]
WantedBy=multi-user.target"

echo "$SERVICE_FILE_CONTENT" | sudo tee /etc/systemd/system/$SERVICE_NAME.service > /dev/null

# Reload systemd and start the service
echo "Reloading systemd daemon..."
sudo systemctl daemon-reload

echo "Enabling and starting $SERVICE_NAME.service..."
sudo systemctl enable $SERVICE_NAME.service
sudo systemctl restart $SERVICE_NAME.service

# Check status
echo "Checking service status..."
sudo systemctl status $SERVICE_NAME.service --no-pager