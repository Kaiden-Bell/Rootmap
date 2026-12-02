"""Admin CLI for host tokens. Run on the server, from backend/.

Commands:
    grant   first-time setup for a host. Asks for the password of an existing
            sudo account on the host (used once, never stored), adds the
            server's SSH key to that account and installs a token. Fails if
            the host already has an active token.
    rotate  replaces the host's token, logging in with the server's SSH key (no
            password). The old token keeps working until the new one is
            installed and verified, then it's revoked.
    revoke  revokes every token for the host. Nothing is installed on the host,
            so the host's copy stops working once revoked.

Options:
    --host-id      the hosts.host_id row to act on (required, all commands)
    --ssh-user     grant: existing sudo account on the host (required)
    --key          grant: log in with this private key instead of the password
                   (the prompt is then only for sudo; leave empty for NOPASSWD)
    --token-path   grant/rotate: where the token is written on the host
                   (default /etc/rootmap/token)

Environment:
    ROOTMAP_SSH_KEY   the server's private key (default ~/.config/rootmap/id_ed25519),
                      generated on first grant.

The host's SSH key must already be in the server's known_hosts, e.g.
    ssh-keyscan -p 22 10.0.0.22 >> ~/.ssh/known_hosts   (then check the fingerprint)

Examples (run from backend/):
    uv run python -m src.auth.cli grant  --host-id 1 --ssh-user admin
    uv run python -m src.auth.cli rotate --host-id 1
    uv run python -m src.auth.cli revoke --host-id 1

"""

import argparse
import getpass
import sys
from src.auth.auth import revoke_host_tokens
from src.auth.provision import (
    DEFAULT_TOKEN_PATH,
    InstallSpec,
    ProvisionError,
    provision_host,
    rotate_host_token,
)
from src.db.connection import get_connection

def build_parser() -> argparse.ArgumentParser:
    """Define the grant, rotate and revoke subcommands and their options."""
    parser = argparse.ArgumentParser(
        prog="python -m src.auth.cli",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    for name in ("grant", "rotate", "revoke"):
        p = sub.add_parser(name)
        p.add_argument("--host-id", type=int, required=True)
        if name == "revoke":
            continue
        p.add_argument("--token-path", default=DEFAULT_TOKEN_PATH, help="where the token lands on the host")
        if name == "grant":
            p.add_argument("--ssh-user", required=True, help="existing sudo account on the host")
            p.add_argument("--key", dest="key_filename", help="log in with this key instead of the password")
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run one admin command and return the process exit code (0 success, 1 error)."""
    args = build_parser().parse_args(argv)

    try:
        with get_connection() as connection:
            if args.command == "revoke":
                revoke_host_tokens(connection, args.host_id)
                connection.commit()
                print(f"Removed all tokens for host {args.host_id}.")
                return 0

            spec = InstallSpec(token_path=args.token_path)
            if args.command == "rotate":
                rotate_host_token(connection, args.host_id, spec=spec)
            else:
                if args.key_filename and args.ssh_user == "root":
                    password = ""
                else:
                    prompt = (
                        f"sudo password for {args.ssh_user} (empty if NOPASSWD): "
                        if args.key_filename
                        else f"Password for {args.ssh_user} (used once, not stored): "
                    )
                    password = getpass.getpass(prompt)
                provision_host(
                    connection,
                    args.host_id,
                    ssh_user=args.ssh_user,
                    password=password,
                    key_filename=args.key_filename,
                    spec=spec,
                )
    except ProvisionError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\naborted; nothing was changed.", file=sys.stderr)
        return 1

    print(f"{args.command}: token installed on host {args.host_id} at {args.token_path}.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
