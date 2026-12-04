# Head node address: ROOTMAP_HEAD_URL, otherwise --head-ip/--head-port.
# Plain http:// sends the token unencrypted, so it is refused unless
# ROOTMAP_ALLOW_INSECURE=1. An https:// URL is always allowed.

import argparse
import http.client
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

import rootmap_client.scripts.collector as collector

argument_parser = argparse.ArgumentParser(description="Rootmap Client")
argument_parser.add_argument("--head-ip", type=str, default="127.0.0.1", help="IP address of the Rootmap head node (ignored if ROOTMAP_HEAD_URL is set)")
argument_parser.add_argument("--head-port", type=int, default=2005, help="Port of the Rootmap head node (ignored if ROOTMAP_HEAD_URL is set)")

TOKEN_FILE = os.environ.get("ROOTMAP_TOKEN_FILE", "/etc/rootmap/token")
TIMEOUT_SECONDS = 10

class ClientError(Exception):
    """A failure with a message safe to show the user. Never contains the token."""

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

_opener = urllib.request.build_opener(_NoRedirect)

def resolve_head_url(args: argparse.Namespace) -> str:
    """The API base URL to report to.

    ROOTMAP_HEAD_URL wins; otherwise it is built from --head-ip and --head-port.
    Plain http:// needs ROOTMAP_ALLOW_INSECURE=1, since the token is sent unencrypted.
    """
    url = os.environ.get("ROOTMAP_HEAD_URL") or f"http://{args.head_ip}:{args.head_port}"
    url = url.strip().rstrip("/")

    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ClientError(f"Invalid head URL {url!r}. Expected http(s)://host:port.")

    if parts.scheme == "http" and os.environ.get("ROOTMAP_ALLOW_INSECURE") != "1":
        raise ClientError(
            "Refusing to send the token over plain HTTP. Set ROOTMAP_ALLOW_INSECURE=1 "
            "to allow it, or use an https:// head URL."
        )

    return url

def load_token(path: str) -> str:
    try:
        st = os.stat(path)
    except FileNotFoundError:
        raise ClientError(f"Token file not found: {path}. Ask an admin to provision this host.")
    except OSError as exc:
        raise ClientError(f"Cannot access token file {path}: {exc.strerror}")

    if st.st_mode & 0o077:
        print(f"warning: {path} is readable by other users; it should be mode 600.", file=sys.stderr)

    try:
        with open(path) as f:
            token = f.read().strip()
    except OSError as exc:
        raise ClientError(f"Cannot read token file {path}: {exc.strerror}")

    if not token: raise ClientError(f"Token file {path} is empty.")

    return token

def generate_report() -> dict:
    return collector.collect()

def save_report_locally(report: dict) -> None:
    """Save the report to a local file for debugging."""
    try:
        with open("rootmap_report.json", "w") as f:
            json.dump(report, f, indent=2)
    except OSError as exc:
        print(f"warning: could not save report locally: {exc}", file=sys.stderr)

def send_report(base_url: str, token: str, system_info: dict) -> int:
    """POST the report and return the scan id the server assigned."""
    try:
        payload = json.dumps(system_info).encode()
    except (TypeError, ValueError) as exc:
        raise ClientError(f"Could not serialize report to JSON: {exc}")
    request = urllib.request.Request(
        f"{base_url}/reports",
        data=payload,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
        method="POST",
    )

    try:
        with _opener.open(request, timeout=TIMEOUT_SECONDS) as response:
            status, body = response.status, response.read()
    except urllib.error.HTTPError as exc:  # non-2xx: urllib raises instead of returning
        status, body = exc.code, exc.read()
    except (OSError, http.client.HTTPException) as exc:  # URLError, timeouts, resets
        raise ClientError(f"Could not reach {base_url}: {type(exc).__name__}.")

    if status == 201:
        try:
            return json.loads(body)["scan_id"]
        except (ValueError, KeyError, TypeError):
            raise ClientError("Server accepted the report but returned an unexpected response.")
    if status == 401:
        raise ClientError(
            "Server rejected the token (401). It may be revoked or expired; "
            "ask an admin to rotate it."
        )
    if status == 403:
        raise ClientError("Token is valid but not permitted to send reports (403).")
    if status == 422:
        raise ClientError(
            f"Server rejected the report (422): {body.decode(errors='replace')[:500]}"
        )
    raise ClientError(f"Unexpected response from server: {status}.")

def main() -> int:
    args = argument_parser.parse_args()
    try:
        head_url = resolve_head_url(args)
        token = load_token(TOKEN_FILE)
        report = generate_report()
        save_report_locally(report)
        scan_id = send_report(head_url, token, report)
    except ClientError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(f"Report accepted (scan {scan_id}).")
    return 0

if __name__ == "__main__":
    sys.exit(main())