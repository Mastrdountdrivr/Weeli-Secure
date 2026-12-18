"""Local web server with trusted LAN and authenticated Tailscale Serve modes. No dependencies outside Python's standard library."""
import json
import ipaddress
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import BoundedSemaphore
from scanner import scan
from reputation import investigate

ROOT = Path(__file__).resolve().parent / "static"
SLOTS = BoundedSemaphore(2)

class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)
    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self' https://cloudflare-dns.com https://security.cloudflare-dns.com; frame-ancestors 'none'; base-uri 'none'")
        super().end_headers()
    def request_origin(self):
        """Return the sole acceptable browser origin for this request, or None."""
        bound = self.server.server_address[0]
        host = self.headers.get("Host", "")
        local_hosts = {f"{bound}:{self.server.server_port}"}
        if bound == "127.0.0.1":
            local_hosts.add(f"localhost:{self.server.server_port}")
        remote_host = getattr(self.server, "remote_host", None)
        remote_login = getattr(self.server, "remote_login", None)
        # Trust proxy metadata only for the explicitly configured loopback server.
        forwarded = self.headers.get("X-Forwarded-Host")
        proto = self.headers.get("X-Forwarded-Proto")
        login = self.headers.get("Tailscale-User-Login")
        if self.headers.get("Tailscale-Funnel-Request") is not None:
            return None
        if forwarded is not None or proto is not None or login is not None or (remote_host and host == remote_host):
            if (bound == "127.0.0.1" and self.client_address[0] == "127.0.0.1"
                    and remote_host and remote_login
                    and forwarded == remote_host and proto == "https"
                    and host in local_hosts | {remote_host}
                    and login and login == remote_login):
                return f"https://{remote_host}"
            return None
        if host in local_hosts:
            return f"http://{host}"
        return None

    def valid_host(self):
        return self.request_origin() is not None
    def do_GET(self):
        if not self.valid_host():
            self.send_error(403)
        elif self.path in ("/", "/index.html", "/style.css", "/app.js", "/logic.js"):
            super().do_GET()
        else:
            self.send_error(404)
    def do_HEAD(self):
        self.send_error(405)
    def reply(self, status, obj):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def do_POST(self):
        if self.path not in ("/api/scan","/api/investigate"):
            return self.reply(404, {"error":"Not found."})
        expected_origin = self.request_origin()
        if not expected_origin or self.headers.get("Origin") != expected_origin:
            return self.reply(403, {"error":"Only the dashboard can request scans."})
        if self.headers.get_content_type() != "application/json":
            return self.reply(415, {"error":"JSON required."})
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 1 <= size <= 8192:
                raise ValueError("Invalid request length.")
            self.connection.settimeout(5)
            data = json.loads(self.rfile.read(size))
            if not isinstance(data, dict):
                raise ValueError("Invalid request.")
        except (ValueError, OSError, UnicodeError):
            return self.reply(400, {"error":"Invalid request."})
        if not SLOTS.acquire(blocking=False):
            return self.reply(429, {"error":"Scanner busy. Try again shortly."})
        try:
            try:
                result = investigate(data.get("host"),data.get("url") if data.get("fullLookup") is True else None) if self.path=="/api/investigate" else scan(data.get("url"))
            except ValueError as exc:
                return self.reply(400, {"error":str(exc)})
            return self.reply(200, result)
        finally:
            SLOTS.release()
    def log_message(self, format, *args):
        pass

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Run Weeli-Secure on your computer.")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--lan", metavar="PRIVATE_IP", help="Optional trusted Wi-Fi IPv4 address (RFC1918)")
    parser.add_argument("--lan-prompt", action="store_true", help="Prompt for trusted Wi-Fi IPv4 address")
    args = parser.parse_args()
    if args.lan_prompt:
        args.lan = input("Enter your PC IPv4 address: ").strip()
        if not args.lan:
            parser.error("An IPv4 address is required in LAN mode.")
    bind = "127.0.0.1"
    if args.lan:
        try:
            address = ipaddress.IPv4Address(args.lan)
        except ipaddress.AddressValueError:
            parser.error("Enter a valid private IPv4 address.")
        ranges = [ipaddress.IPv4Network(x) for x in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")]
        if not any(address in network for network in ranges):
            parser.error("Only a private LAN address is allowed; public and wildcard bindings are blocked.")
        bind = str(address)
        print("Wi-Fi demo mode: use only on a trusted private network with samples. Never forward this port.", flush=True)
    try:
        server = ThreadingHTTPServer((bind, args.port), Handler)
    except OSError as error:
        parser.error(f"Unable to start server: {error}. Check that this is your PC's current IPv4 address and the port is free.")
    with server:
        print(f"Weeli-Secure running: http://{bind}:{server.server_port} (Ctrl+C to stop)", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nStopped.")
