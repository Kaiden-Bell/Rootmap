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

**3. Configure ports and credentials in installation scripts if desired**
   
**4. Install Rootmap components**  
Backend (API and Database): `cd Rootmap/backend && ./install_backend.sh`  
Frontend (Dashboard): `cd Rootmap/frontend && ./install_frontend.sh`  
Client (Agent): `cd Rootmap/client && ./install_client.sh`  

`install_backend.sh` creates the head node's SSH key at `/root/.config/rootmap/id_ed25519` and prints its public key with directions at the end.

**5. Install the head node's SSH key on the client (by hand)**  
On the client, as root, add the public key printed by `install_backend.sh`:
```bash
mkdir -p ~/.ssh && chmod 700 ~/.ssh
echo '<public key from install_backend.sh>' >> ~/.ssh/authorized_keys
chmod 600 ~/.ssh/authorized_keys
```
Then on the head node, as root, trust the client and test the key (answer "yes" to the fingerprint prompt):
```bash
ssh -i /root/.config/rootmap/id_ed25519 root@<client_ip> true
```

**6. Register, provision and collect (on the dashboard)**  
On the **Hosts** page: **Add host**, then **Provision token** (installs the client's token over SSH), then **Collect now** (runs the collector on the client, which reports back with its token). Use **Rotate token** to replace a token; deactivating a host revokes it.

The token commands are also available from the CLI on the head node (`cd Rootmap/backend && uv run python -m src.auth.cli --help`). See [docs/host-provisioning.md](docs/host-provisioning.md).

To collect by hand on a provisioned client instead:
```bash
ROOTMAP_HEAD_URL=http://<head_ip>:2005 ROOTMAP_ALLOW_INSECURE=1 rootmap-collect
```
`ROOTMAP_ALLOW_INSECURE=1` is required for plain http to a remote head node; drop it if the head node serves https. The token is read from `/etc/rootmap/token` by default (override with `ROOTMAP_TOKEN_FILE`).
