# Weeli-Secure — Security Toolkit

Weeli-Secure is an original, local cybersecurity awareness dashboard built with Python, JavaScript, HTML, and CSS. It has three tools in a single interface and requires no API keys or third-party Python packages.

## Quick start (Windows)

1. Install Python 3.10 or newer if you do not already have it. Enable the option to add Python to PATH during installation.
2. Extract the ZIP. Open the extracted `Weeli-Secure` folder.
3. Double-click `start.bat`, or open PowerShell in the folder and run:

   ```powershell
   py -3 server.py
   ```

4. Open **http://127.0.0.1:8000** in Edge, Chrome or Firefox. Keep the terminal open while using the app.
5. Press Ctrl+C in the terminal to stop the server.

On macOS/Linux, use `python3 server.py`. If port 8000 is occupied, use `python server.py --port 8080` and open http://127.0.0.1:8080 instead.

## What it does

| Tool | Function | Example |
|---|---|---|
| Password audit | Instant length, character-class, common-pattern and repetition checks; secure 24-character generator | Try `password123`, then generate a password |
| URL investigation | Local URL parsing and weighted heuristic phishing indicators | Use the two built-in samples |
| Website scanner | Actual passive HTTP response verification, HTTPS certificate validation, header and cookie attribute checks, JSON report export | Enter a public website that you own or have permission to assess |

The password and URL investigation inputs stay in your browser. The scanner sends the selected URL to the local Python backend, which requests the public destination directly (the query string and fragment are omitted).

## Architecture

```
Browser dashboard   (HTML/CSS/JS)
 ├── Password analysis  → local JS logic
 ├── URL investigation  → local JS logic
 └── Website scanner    → POST /api/scan
                            Python server
                            DNS validation → pinned public IP
                            HTTP / verified TLS → header assessment
                            JSON findings → dashboard / export
```

- `server.py` — localhost server, static assets and JSON API with request validation and origin checking.
- `scanner.py` — URL parsing, public-only DNS checks, single-response HTTP/TLS retrieval and control assessment.
- `static/` — interactive dashboard and client-side logic.
- `tests/` — unit and integration tests.
- `start.bat` — Windows launcher.

## Run tests

From the extracted project directory:

```powershell
py -3 -m unittest discover -s tests -v
node tests/test_logic.js
```

The Python tests use the standard library; the optional real TLS fixture test requires OpenSSL and skips if unavailable. The JavaScript tests require Node.js (only for testing, not for running the app).

## Scope and limitations

- These scores are heuristic and educational, not probability estimates, penetration-test results or guarantees.
- Password checks cannot determine whether a secret was leaked or reliably measure its entropy. Use unique passwords from a trusted password manager and MFA; test with sample values.
- URL investigation does not visit a site, query a threat-intelligence feed or use AI. It cannot determine whether a site is genuinely malicious.
- The website scanner checks a single response, not pages across a site, body content, client-side cookies, vulnerable software versions, or application-level vulnerabilities. It does not follow redirects. HTTP and HTTPS are restricted to their standard ports; public addresses only. Results can differ by network and time, and missing headers do not always indicate vulnerabilities.
- Website scans require working internet, DNS and system certificate authorities. Connection or validation failures produce an error, not fabricated scores.
- Use on authorized targets only. The server binds to loopback by default; optional trusted LAN mode is for demonstrations. Do not expose it to the public internet.

## Portfolio talking points

Weeli-Secure demonstrates defensive security fundamentals, secure URL handling, privacy-aware client-side analysis, HTTP/TLS inspection, basic SSRF mitigations, JSON API design, reporting, and automated testing. Explain the tradeoffs and limitations in interviews.

This is an independent implementation inspired by the feature categories of the publicly listed Weeli Secure Toolkit, not a copy of its code, branding or design.

## iPhone demo on the same home Wi-Fi (optional)

This package adds a trusted-LAN mode while retaining normal localhost operation.

1. Connect your iPhone and Windows PC to the same trusted private network.
2. On the PC, extract the package and double-click `start-iphone.bat`.
3. In its IP configuration output, find the IPv4 address of the active Wi-Fi or Ethernet adapter (typically 192.168.x.x or 10.x.x.x). Enter that address when prompted.
4. If Windows Firewall asks, allow access on private networks only. Do not disable the firewall or allow public-network access.
5. Safari on the iPhone: enter the exact HTTP address printed by Weeli-Secure, for example `http://192.168.1.25:8000` (replace the example IP with your own PC's).
6. To launch the interface from the Home Screen, use Safari's Share menu and choose Add to Home Screen.
7. Keep the PC awake and Python running while demonstrating. Ctrl+C stops the server.

Troubleshooting: confirm both devices are on the same network (not a guest network that isolates devices), use the actual printed IP, and ensure trusted private-network access to TCP 8000 is allowed. Do not configure router port forwarding or expose this server to the internet.

The Wi-Fi version uses plain local HTTP. Never paste a real credential into a security demo, and use only trusted networks. All three original features are available; use the Windows localhost version for private testing if preferred. If the IP changes, start the launcher again.

The independent coursework/portfolio implementation uses the requested display name, Weeli-Secure. It is inspired by the publicly listed [Mastrdountdrivr/Weeli-Secure](https://github.com/Mastrdountdrivr/Weeli-Secure) repository, and is not affiliated with or a copy of that repository.

## Remote Access Edition — full app from your iPhone across networks

For setup, see **START_HERE.txt**. The same remote mode works when the phone and PC are on the same Wi-Fi, different Wi-Fi, or the iPhone uses cellular data.

Install the current official Tailscale clients for [Windows](https://tailscale.com/docs/install/windows) and [iOS](https://tailscale.com/docs/install/ios), sign in to the same personal Tailscale account, and connect both devices. Enable [MagicDNS and HTTPS](https://tailscale.com/docs/how-to/set-up-https-certificates) if requested. The account holder must complete these steps on the actual devices.

Double-click `start-remote.bat`, or run:

```powershell
py -3 remote_access.py
```

The launcher detects the installed Tailscale client and verifies its connected status and signed-in owner. It starts Python on loopback and uses [Tailscale Serve](https://tailscale.com/docs/reference/tailscale-cli/serve) in the foreground on private HTTPS port 8443. It checks for an existing Serve mapping on that port before starting. It does **not** enable Funnel, forward router ports, install services, change firewall rules, or publish the backend to the internet. Stop with Ctrl+C. This temporary mode must be restarted after a PC reboot.

Access the PC locally at `http://127.0.0.1:8000` and use the private HTTPS URL printed on the PC for Safari. Keep Python and Tailscale running and the PC awake. If HTTPS port 8443 is already configured, choose a different port using `py -3 remote_access.py --https-port 9443`. Use the displayed URL rather than guessing your PC's address.

Remote access requires the matching Tailscale user identity, the exact expected HTTPS host and scheme, and the correct browser origin for the scanner API. The backend trusts the proxy identity metadata only on a loopback-bound, explicitly configured instance. Funnel requests, absent/incorrect identities, incorrect hosts and cross-origin API requests are rejected. The normal local and trusted-LAN modes still work without Tailscale. Use one launcher at a time.

```
iPhone (Safari) ─── private Tailscale HTTPS ─── Tailscale Serve on PC
                                                        │
Windows browser ─────── localhost HTTP ─────── Python backend
                                                        │
                                          authorized public website
```

This setup is designed for your own devices, not an unrestricted public production app. Private HTTPS certificates may publish the device's certificate hostname in public certificate transparency logs. The private service itself is still access-controlled. Never use sample-testing tools on real credentials or scan sites without permission. The previous public web demo is unchanged and retains its demonstration-target limits.

Automated tests cover the proxy protocol assumptions using local HTTP requests with representative Tailscale headers, local access, scanner retrieval fixtures, and rejection of unsafe requests. Actual Tailscale service provisioning and an iPhone on a separate network require your connected devices; they have not been exercised in the development environment.
