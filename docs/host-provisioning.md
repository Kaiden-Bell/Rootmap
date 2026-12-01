# Host provisioning (MVP)

How a host gets its token, and how the server reaches it afterwards. Run on the
**server**, from `backend/`.

## How it works

1. An admin registers the host with an **existing sudo account on that host**
   (the host's own login, not a RootMap login).
2. `grant` prompts for that account's password and uses it for **one** SSH
   session. In that session it:
   - creates `/etc/rootmap` (via sudo) owned by that account,
   - adds the RootMap server's public SSH key to the account's `authorized_keys`,
   - writes the bearer token to `/etc/rootmap/token` (mode 600) and checks its hash.
3. It logs in again with the server key to prove the key works, then stores the
   username in `hosts.ssh_username`. **The password is never stored.**
4. From then on (`rotate`, later manual collection) the server logs in as that
   user with its own key. No password needed.

The bearer token is still how the host authenticates to the API. SSH is only
how the server reaches the host.

## Commands

```sh
cd backend
ssh-keyscan -p 22 10.0.0.22 >> ~/.ssh/known_hosts                 # once per host; check the fingerprint
uv run python -m src.auth.cli grant  --host-id 1 --ssh-user admin  # prompts for the password
uv run python -m src.auth.cli rotate --host-id 1                   # no password
uv run python -m src.auth.cli revoke --host-id 1
```

- Password SSH turned off on the host? Use `grant --key ~/.ssh/your_key`. The prompt
  is then only for the sudo password (leave it empty for NOPASSWD sudo).
- The server key lives at `ROOTMAP_SSH_KEY` (default `~/.config/rootmap/id_ed25519`).
  It's generated on the first `grant`, and one key serves all hosts. Don't commit it.
- The client must run as the same account (or root) to read `/etc/rootmap/token`.

## Dashboard changes that revoke tokens

- **Deactivating** a host revokes all its tokens. Reactivating does not bring
  them back: run `rotate` to issue a new one (no password needed).
- **Changing a host's IP** revokes its tokens and clears its SSH user, since
  both belonged to the old machine. Run `ssh-keyscan` and `grant` for the new
  address. Editing only the hostname or OS fields keeps the token.

## Host requirements

- SSH reachable on `hosts.ssh_port`, with password login enabled for registration.
- The account has `sudo` rights (only needed once, to create `/etc/rootmap`).

## Known MVP shortcuts

- The server key gets the **full rights of that account**. That's fine for lab VMs.
  The hardened version on branch `feat/ssh-hardening` uses a dedicated `rootmap`
  account whose key can only run `install-token` / `collect`, and pins host keys
  in the DB.
- Host keys come from the server's `~/.ssh/known_hosts`, so add each host first.

## Errors

| Message | Meaning |
| --- | --- |
| `SSH connection ... failed: Server ... not found in known_hosts` | Run `ssh-keyscan` for the host first. |
| `SSH login as admin@X was rejected` | Wrong password, or password SSH disabled (use `--key`). |
| `SSH login as root@X was rejected ... PermitRootLogin` | The host blocks root password logins (the Ubuntu/Debian default). Use a non-root sudo account, or `--key` with a key root accepts. |
| `sudo failed for admin` | Wrong password, or the account isn't in sudoers. Nothing was installed. |
| `has not been set up yet. Run grant first.` | `rotate` on a host that was never granted. |
| `already has an active token. Use rotate instead.` | The host is already set up. |
