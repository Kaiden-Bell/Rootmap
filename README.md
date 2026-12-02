# RootMap - Cross-host Dependency Mapper

RootMap is a Linux-based system designed to discover, collect, and visualize service dependencies across multiple hosts within a network.

The system uses a centralized head node to manage connected Linux hosts, coordinate data collection, process reports, and display discovered relationships through a web-based dashboard.

## Project Goals

- Dependency Mapping: Identify and visualize relationships between services running across Linux hosts.
- Automated Collection: Collect system and service information through scheduled collection scripts.
- Centralized Management: Manage connected hosts, collection schedules, and reports from a single dashboard.
- Script Synchronization: Maintain consistent collection script versions across connected hosts.
- Security: Authenticate clients and protect communication between hosts and the head node.

## Repo Structure

```text
rootmap/
├── backend/
├── client/
├── frontend/
├── scripts/
├── deploy/
├── docs/
└── .github/
```

## Environment Setup
### Installation (Proxmox LXC - Ubuntu 26.04 LTS)
**1. Install Git**  
```bash
sudo apt install git
```
  
**2. Clone the repository**  
```bash
git clone -b dev-branch https://github.com/Kaiden-Bell/Rootmap.git
```

**Quick setup:** `scripts/setup_head.sh` and `scripts/setup_client.sh` (run as root) do steps 4–5 for each role, including SSH, and print the remaining commands. Run with `--help` for options. Otherwise, continue below.

**3. Configure ports and credentials in installation scripts if desired**
   
**4. Install Rootmap components**  
Backend (API and Database): `cd Rootmap/backend && ./install_backend.sh`  
Frontend (Dashboard): `cd Rootmap/frontend && ./install_frontend.sh`  
Client (Agent): `cd Rootmap/client && ./install_client.sh`  

**5. Register the client host (on the head node)**  
Add the host from the dashboard and note its host ID, then trust its SSH key and grant it a token. The grant asks once for the password of an existing sudo account on the host. The password is never stored.
```bash
ssh-keyscan -p 22 <client_ip> >> ~/.ssh/known_hosts   # then check the fingerprint
cd Rootmap/backend && uv run python -m src.auth.cli grant --host-id <host_id> --ssh-user <sudo_user>
```
Use `rotate` to replace a host's token and `revoke` to cut it off (`uv run python -m src.auth.cli --help`).

**6. Run client collection script (on the client host, as `<sudo_user>`)**  
```bash
cd Rootmap/client && ROOTMAP_HEAD_URL=http://<head_ip>:<head_backend_port> ROOTMAP_ALLOW_INSECURE=1 uv run rootmap-client
```
`ROOTMAP_ALLOW_INSECURE=1` is required for plain http to a remote head node; drop it if the head node serves https. The token is read from `/etc/rootmap/token` by default (override with `ROOTMAP_TOKEN_FILE`).

