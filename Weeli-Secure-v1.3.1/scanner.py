"""Passive, public-site security posture checks; no exploit or port scanning."""
import http.client
import ipaddress
import socket
import ssl
from urllib.parse import urlsplit, quote
import re

TIMEOUT = 5
MAX_URL = 2048

def parse_target(value):
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_URL:
        raise ValueError("Enter a URL between 1 and 2048 characters.")
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("URL must not contain control characters.")
    value = value.strip()
    if any(ord(c) < 33 or ord(c) == 127 for c in value) or "\\" in value:
        raise ValueError("URL must not contain spaces, controls or backslashes.")
    if "://" not in value:
        value = "https://" + value
    try:
        url = urlsplit(value)
        if url.scheme not in ("http", "https") or not url.hostname:
            raise ValueError("Only HTTP and HTTPS URLs are supported.")
        if url.username is not None or url.password is not None:
            raise ValueError("URLs containing credentials are not supported.")
        port = url.port if url.port is not None else (443 if url.scheme == "https" else 80)
        if port != (443 if url.scheme == "https" else 80):
            raise ValueError("Only standard HTTP/HTTPS ports are supported.")
        host = url.hostname.encode("idna").decode("ascii").lower().rstrip(".")
        if not host or len(host) > 253:
            raise ValueError("Invalid hostname.")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if not re.fullmatch(r"[a-z0-9.-]+", host) or any(not x or len(x)>63 or x.startswith("-") or x.endswith("-") for x in host.split(".")):
                raise ValueError("Invalid hostname.")
        # Query strings and fragments are deliberately not transmitted.
        path = quote(url.path or "/", safe="/%:@!$&'()*+,;=-._~")
        return url.scheme, host, port, path
    except (UnicodeError, ValueError) as exc:
        raise ValueError(str(exc)) from exc

def resolve_public(host, port):
    if "." not in host and ":" not in host:
        raise ValueError("Use a public internet hostname.")
    try:
        records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError("DNS lookup failed.") from exc
    addresses = list(dict.fromkeys(record[4][0] for record in records))
    if not addresses:
        raise ValueError("No DNS addresses found.")
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if not ip.is_global or ip.is_multicast or ip.is_reserved or getattr(ip, "ipv4_mapped", None):
            raise ValueError("Private, local and special-purpose addresses are blocked.")
    return addresses

def request_headers(scheme, host, port, path, address):
    """Connect to the validated IP, retaining hostname for TLS and Host."""
    sock = socket.create_connection((address, port), timeout=TIMEOUT)
    tls = None
    try:
        if scheme == "https":
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
            cert = sock.getpeercert()
            tls = {"version": sock.version(), "expires": cert.get("notAfter", "Unknown")}
        authority = "[" + host + "]" if ":" in host else host
        message = f"GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: Weeli-Secure/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        sock.sendall(message.encode("ascii"))
        response = http.client.HTTPResponse(sock)
        try:
            response.begin()
            return response.status, response.getheaders(), tls
        finally:
            response.close()
    finally:
        sock.close()

def assess(scheme, status, headers, tls):
    normalized = {}
    for name, value in headers:
        normalized.setdefault(name.lower(), []).append(value)
    findings = []
    def add(name, state, detail):
        findings.append({"name":name,"state":state,"detail":detail})
    add("Encrypted transport", "pass" if tls else "review",
        f"Certificate verified; {tls['version']}; expires {tls['expires']}." if tls else "HTTP is not encrypted. Prefer HTTPS.")
    checks = [
        ("Strict-Transport-Security", "HSTS", "Consider HTTPS-only transport enforcement."),
        ("Content-Security-Policy", "Content security policy", "Consider an appropriate policy to restrict script and content sources."),
        ("X-Content-Type-Options", "MIME sniffing protection", "Consider X-Content-Type-Options: nosniff."),
        ("Referrer-Policy", "Referrer policy", "Consider limiting referrer information."),
        ("Permissions-Policy", "Browser permissions", "Consider restricting unused browser features."),
    ]
    for header, label, advice in checks:
        values = normalized.get(header.lower(), [])
        if header == "X-Content-Type-Options":
            present = any(v.strip().lower()=="nosniff" for v in values)
        elif header == "Strict-Transport-Security":
            present = bool(tls and any(re.search(r"(?:^|;)\s*max-age\s*=\s*[1-9][0-9]*", v, re.I) for v in values))
        else:
            present = any(v.strip() for v in values)
        add(label, "pass" if present else "review", "Expected header observed; policy effectiveness is not established." if present else advice)
    frame = any(re.search(r"(?:^|;)\s*frame-ancestors\s+\S", v, re.I) for v in normalized.get("content-security-policy", [])) or any(v.strip().lower() in ("deny","sameorigin") for v in normalized.get("x-frame-options", []))
    add("Framing controls", "pass" if frame else "review", "Framing directive observed." if frame else "Consider frame-ancestors or X-Frame-Options to mitigate clickjacking.")
    cookies = normalized.get("set-cookie", [])
    if cookies:
        flagged = 0
        for cookie in cookies:
            attrs = {part.strip().split("=")[0].lower() for part in cookie.split(";")[1:]}
            if not {"secure","httponly","samesite"}.issubset(attrs):
                flagged += 1
        add("Cookie attributes", "review" if flagged else "pass", f"{flagged} of {len(cookies)} observed cookies lack one or more Secure, HttpOnly or SameSite attributes. Applicability depends on purpose." if flagged else f"All {len(cookies)} observed cookies include the three attributes.")
    else:
        add("Cookie attributes", "info", "No Set-Cookie headers observed; cookie security was not assessed.")
    add("HTTP response", "info", f"Status {status}. Redirects are not followed; only this response was inspected.")
    rated = [f for f in findings if f["state"] != "info"]
    score = round(100 * sum(f["state"] == "pass" for f in rated) / len(rated))
    return {"status": status, "score":score, "findings": findings, "tls":tls}

def scan(value, resolver=resolve_public, requester=request_headers):
    scheme, host, port, path = parse_target(value)
    addresses = resolver(host, port)
    last = None
    for address in addresses[:3]:
        try:
            status, headers, tls = requester(scheme, host, port, path, address)
            return {"target": f"{scheme}://{host}", **assess(scheme, status, headers, tls)}
        except (OSError, http.client.HTTPException) as exc:
            last = exc
    if isinstance(last, ssl.SSLCertVerificationError):
        raise ValueError("TLS certificate verification failed. No security grade was generated.")
    raise ValueError("Could not retrieve a response (connection, TLS or timeout error). No grade was generated.")
