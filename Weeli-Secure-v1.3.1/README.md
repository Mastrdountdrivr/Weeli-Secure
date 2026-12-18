# Weeli-Secure | Cybersecurity Toolkit

A defensive security portfolio project with password auditing, phishing-URL investigation and passive website security checks. The project combines a responsive browser dashboard with a Python backend and private mobile access through Tailscale.

**[Try the live public demo](https://weeli-secure.dynamicbear513.chatgpt.site)** · **[Read the setup guide](docs/SETUP.md)** · **[View test evidence](#testing-and-evidence)**

![Real screenshot of the published Weeli-Secure dashboard](screenshots/dashboard.jpg)

*The image above is a genuine capture of the earlier hosted dashboard (v1.0; the v1.1 interface simplifies password auditing and scanner findings). The public demo is limited to three reserved example domains; the local/private remote edition accepts authorized public targets.*

## Version 1.3.1

- A browser DNS-over-HTTPS fallback is available if the backend resolver is unavailable. It queries the same Cloudflare endpoints.

## Version 1.3

- URL Investigation checks public DNS existence and Cloudflare's malware/phishing DNS filter. A documented block signal raises the risk score; HTTP and HTTPS get the same phishing score.
- Optional Google Web Risk full-URL reputation lookup checks both schemes and requires a private API key. No known threat match is not proof of safety.
- The link is never visited. Only the hostname is sent for DNS checks; optional full URL lookup requires explicit consent and omits user credentials and fragments.
- See [reputation setup and limitations](docs/REPUTATION.md).

## Version 1.2

- HTTP, HTTPS and prefix-free web links are accepted by URL Investigation.
- Phishing indicator scoring is independent of the protocol; encryption status is displayed separately.
- Supports longer URLs, ports, IP addresses and internationalized hostnames. A score of zero means no configured structural warning signs, not verified safety or reputation.

## Version 1.1

- Password audit accepts any sample password without a requirement checklist; strength is still evaluated and suggestions are optional.
- Website scan findings have plain-English descriptions, a results summary, and expandable technical details. JSON export retains original findings and includes the new explanations.
- The original scanning engine, security scores, local and Tailscale access remain unchanged.

## What it does

| Capability | Implementation |
| --- | --- |
| Password audit | Browser-local length, character class and common-pattern checks; secure random password generator |
| URL investigation | Browser-local URL parsing, live DNS threat reputation and optional full-link reputation; no visit to the destination |
| Website scanner | Passive HTTP response, HTTPS certificate, security header and cookie attribute inspection; exportable JSON report |
| Access modes | PC localhost, trusted LAN, and private Tailscale HTTPS access to the PC from an iPhone |

## Architecture

```mermaid
flowchart LR
    A[Windows browser] -->|localhost| C[Python server]
    B[iPhone Safari] -->|Private HTTPS| D[Tailscale Serve]
    D -->|Loopback proxy| C
    C --> E[Public-only DNS validation]
    E --> F[Authorized public website]
    F -->|HTTP and TLS findings| C
```

Password and URL structure analysis are performed in the browser. Domain reputation and the website scanner use the Python server. Remote access checks the Tailscale identity and expected host, protocol and browser origin.

## Quick start

1. Install Python 3.10+ and extract or clone the project.
2. Open the project folder.
3. Double-click `start.bat`, then visit `http://127.0.0.1:8000`.

| Launcher | Access |
| --- | --- |
| `start.bat` | Windows PC |
| `start-iphone.bat` | iPhone on the same trusted Wi-Fi |
| `start-remote.bat` | iPhone on another network or cellular via Tailscale |

The remote launcher requires Tailscale installed, connected and authenticated on both devices. Keep the PC awake and running. See [START_HERE.txt](START_HERE.txt) and [the full setup guide](docs/SETUP.md). No API keys are required. The remote version is private and does not use public Funnel or router forwarding.

## Testing and evidence

Run the tests from the project directory:

```powershell
py -3 -m unittest discover -s tests -v
node tests/test_logic.js
```

- [42 Python tests passed](docs/python-test-results.txt), including real HTTP/TLS fixtures, API validation, and simulated private proxy headers.
- [161 JavaScript assertions passed](docs/javascript-test-results.txt).
- [Live hosted scan JSON](docs/live-demo-scan.json): successful HTTP 200 from example.com, with actual response-control findings.
- [Sample analysis JSON](docs/sample-analysis.json): real results produced by the project’s JavaScript logic.

The automated tests are development-environment results, not an independent production security audit. The Windows/iPhone setup and actual cross-network Tailscale connection still require verification on the owner's devices.

## Technical and security decisions

- The Python scanner validates public destination addresses and pins DNS resolution before connecting; private and special addresses are rejected.
- HTTP(S), standard ports, single-response assessment, and no redirect following reduce scanning scope.
- Password analysis stays in the browser. No credentials need to be transmitted.
- Remote Python backend stays bound to loopback; private HTTPS terminates at Tailscale Serve.
- Findings are heuristic and limited to selected controls. A low phishing score never verifies a site's legitimacy. Use sample passwords and authorized targets only.

## Project layout

```text
server.py              Local web server and JSON API
scanner.py             Public-site HTTP/TLS checks
remote_access.py       Private Tailscale launcher
static/                HTML, CSS and JavaScript
tests/                 Automated tests
screenshots/           Verified dashboard capture
docs/                  Setup, test results and demo evidence
START_HERE.txt         PC/iPhone quick-start instructions
```

## Project reference

The feature categories are inspired by [Mastrdountdrivr/Weeli-Secure](https://github.com/Mastrdountdrivr/Weeli-Secure). This is a separate educational implementation, not an official product or fork of that repository. The test results describe the development environment; individual contributions and additional testing should be represented accurately.
