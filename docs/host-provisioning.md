# Host provisioning (MVP)

How a host gets its token, and how the server reaches it afterwards.

## How it works

1. `install_backend.sh` creates the server's SSH key at
   `/root/.config/rootmap/id_ed25519` (one key for all hosts) and prints its
   public half.
2. The admin installs that public key **by hand** in root's
   `~/.ssh/authorized_keys` on the host, then trusts the host from the server:
   ```sh
   ssh -i /root/.config/rootmap/id_ed25519 root@<host_ip> true   # answer "yes"
   ```
   This adds the host to `/root/.ssh/known_hosts` and proves the key works.
   The server refuses unknown or changed host keys, so this step is required.
3. On the dashboard, **Provision token** logs in as root with the server key, then:
   - creates `/etc/rootmap`,
   - writes the bearer token to `/etc/rootmap/token` (mode 600) and checks its hash,
   - stores `root` in `hosts.ssh_username`.
   On a host that already has a token, the same button reads **Rotate token**:
   it installs a new token and revokes the old one once the new one is confirmed.
4. **Collect now** logs in the same way and runs `rootmap-collect` (installed by
   `client/install_client.sh`). The collector sends its report to the API with
   the host's own token, exactly like a run started on the host.

The bearer token is how the host authenticates to the API. SSH is only how the
server reaches the host. No password is ever asked for or stored.

The host reports to `http://<server address on the SSH connection>:2005`. Set
`ROOTMAP_PUBLIC_URL` (e.g. `https://rootmap.lab`) or `ROOTMAP_API_PORT` in the
backend's environment to change it.

## CLI alternative

The same token operations are available on the server, from `backend/`. SSH
access must already work, exactly as for the dashboard. Unlike the dashboard,
`grant` can log in as a non-root account, if it has passwordless sudo and the
RootMap key is in its `~/.ssh/authorized_keys`:

```sh
cd backend
uv run python -m src.auth.cli grant  --host-id 1                   # as root
uv run python -m src.auth.cli grant  --host-id 1 --ssh-user admin  # needs passwordless sudo
uv run python -m src.auth.cli rotate --host-id 1
uv run python -m src.auth.cli revoke --host-id 1
```

- The server key lives at `ROOTMAP_SSH_KEY` (default `~/.config/rootmap/id_ed25519`).
  `install_backend.sh` creates it; provisioning never generates one. Don't commit it.
- **Collect now** only works for hosts provisioned as root, because the
  collector runs from root's install.

## Dashboard changes that revoke tokens

- **Deactivating** a host revokes all its tokens. Reactivating does not bring
  them back: click **Rotate token** to issue a new one.
- **Changing a host's IP** revokes its tokens and clears its SSH user, since
  both belonged to the old machine. Repeat the `ssh ... true` step for the new
  address, then click **Provision token**. Editing only the hostname or OS
  fields keeps the token.

## Host requirements

- SSH reachable on `hosts.ssh_port`, with the server's public key in root's
  `~/.ssh/authorized_keys`. Root key logins are allowed by default on
  Ubuntu/Debian (`PermitRootLogin prohibit-password`).
- `client/install_client.sh` has been run (it installs `rootmap-collect`).

## Known MVP shortcuts

- The server key gets **full root rights** on each host. That's fine for lab VMs.
  The hardened version on branch `feat/ssh-hardening` uses a dedicated `rootmap`
  account whose key can only run `install-token` / `collect`, and pins host keys
  in the DB.
- The dashboard API has no session auth yet, so anyone who can reach it can
  provision tokens and start collections.

## Errors

| Message | Meaning |
| --- | --- |
| `SSH connection ... failed: Server ... not found in known_hosts` | Run `ssh -i /root/.config/rootmap/id_ed25519 root@<host_ip> true` on the server first. |
| `SSH login as root@X was rejected. Add the RootMap public key ...` | The server's public key isn't in that user's `~/.ssh/authorized_keys` on the host. |
| `No RootMap SSH key at ... Run backend/install_backend.sh` | The server has no key yet. Run `install_backend.sh`, then install the printed key on the host. |
| `rootmap-collect was not found on X` | Run `client/install_client.sh` on the host. |
| `Host N has no token yet. Provision a token first.` | **Collect now** on a host that was never provisioned. |
| `Remote command failed (exit 1): error: ...` | The collector ran but failed; the text after `error:` is its own message. |
| `admin on X needs passwordless sudo to create /etc/rootmap` (CLI) | A non-root `--ssh-user` without NOPASSWD sudo. Use root, or allow it in sudoers. Nothing was installed. |
| `has not been set up yet. Run grant first.` (CLI) | `rotate` on a host that was never granted. |
| `already has an active token. Use rotate instead.` (CLI) | The host is already set up. |
