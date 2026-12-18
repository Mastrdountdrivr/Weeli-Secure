"""Start the full application and a temporary, private Tailscale HTTPS proxy.

No administrator rights, router changes, Funnel, or public hosting required.
The Tailscale account and client must be installed and connected first.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import threading
from http.server import ThreadingHTTPServer
from server import Handler

DEFAULT_HTTPS_PORT = 8443

def find_tailscale():
    path = shutil.which("tailscale") or shutil.which("tailscale.exe")
    if path:
        return path
    for variable in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"):
        directory = os.environ.get(variable)
        if directory:
            candidate = Path(directory) / "Tailscale" / "tailscale.exe"
            if candidate.is_file():
                return str(candidate)
    raise ValueError("Install Tailscale on this PC, log in and reopen the launcher.")

def read_json(command):
    try:
        result = subprocess.run(command, capture_output=True, text=True,
                                encoding="utf-8", errors="replace", timeout=15)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError("Could not contact Tailscale. Open its Windows app and connect first.") from exc
    if result.returncode:
        raise ValueError("Tailscale command failed. Confirm that the app is installed and connected.")
    try:
        return json.loads(result.stdout)
    except ValueError:
        if not result.stdout.strip() or result.stdout.strip().lower() == "no serve config":
            return None
        raise ValueError("Unexpected Tailscale status response. Install/update the official client.")

def owner_and_host(status, https_port):
    if not isinstance(status, dict) or status.get("BackendState") != "Running":
        raise ValueError("Tailscale is not connected. Open it and log in.")
    self_info = status.get("Self") or {}
    dns = str(self_info.get("DNSName", "")).rstrip(".").lower()
    if not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+ts\.net", dns):
        raise ValueError("No valid Tailscale HTTPS hostname. Enable MagicDNS in the Tailscale DNS settings.")
    users = status.get("User") or {}
    profile = users.get(str(self_info.get("UserID"))) or {}
    login = profile.get("LoginName")
    if not isinstance(login, str) or not login or not login.isascii() or any(ord(c)<33 or ord(c)>126 for c in login):
        raise ValueError("Could not identify the signed-in individual user. Use the same personal Tailscale account on both devices.")
    return dns if https_port == 443 else f"{dns}:{https_port}", login

def port_in_use(value, port):
    """Reject an existing Serve/Funnel configuration on our intended HTTPS port."""
    if isinstance(value, dict):
        for key, child in value.items():
            if str(key) == str(port) or str(key).endswith(f":{port}"):
                return True
            if port_in_use(child, port):
                return True
    elif isinstance(value, list):
        return any(port_in_use(child, port) for child in value)
    return False

def create_remote_server(port, host, login):
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.remote_host = host
    server.remote_login = login
    return server

def main():
    parser = argparse.ArgumentParser(description="Private remote demo for Weeli-Secure")
    parser.add_argument("--port", type=int, default=8000, help="Local PC port")
    parser.add_argument("--https-port", type=int, default=DEFAULT_HTTPS_PORT, help="Private Tailscale HTTPS port")
    args = parser.parse_args()
    if not (1 <= args.port <= 65535 and 1 <= args.https_port <= 65535):
        parser.error("Ports must be between 1 and 65535.")
    try:
        binary = find_tailscale()
        host, login = owner_and_host(read_json([binary, "status", "--json"]), args.https_port)
        current = read_json([binary, "serve", "status", "--json"])
        if current is not None and not isinstance(current, dict):
            raise ValueError("Could not verify existing Serve configuration; refusing to replace it.")
        if port_in_use(current, args.https_port):
            raise ValueError(f"Port {args.https_port} already has a Serve configuration. Stop that service or use --https-port 9443.")
        server = create_remote_server(args.port, host, login)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Cannot start remote mode: {exc}\n")
    with server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        print("\nWeeli-Secure Remote Access Edition", flush=True)
        print(f"PC: http://127.0.0.1:{args.port}", flush=True)
        print(f"iPhone: https://{host}", flush=True)
        print("Sign into the SAME Tailscale account on both devices. Access is private.", flush=True)
        print("Wait until Tailscale confirms the HTTPS service is available.", flush=True)
        print("If prompted to enable HTTPS certificates, open the displayed official Tailscale URL and approve, then retry if needed.", flush=True)
        print("Keep this window open and the PC awake. Ctrl+C stops the demo.", flush=True)
        try:
            # Foreground, private Serve only. No --bg, no Funnel, no permanent proxy.
            result = subprocess.run([binary, "serve", f"--https={args.https_port}",
                                     f"http://127.0.0.1:{args.port}"])
            if result.returncode:
                print(f"Serve exited with code {result.returncode}. Check Tailscale settings and restart.")
                return result.returncode
        except KeyboardInterrupt:
            print("\nStopping remote demo.")
        except OSError as exc:
            print(f"Unable to launch Serve: {exc}")
            return 1
        finally:
            server.shutdown()
            worker.join()
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
