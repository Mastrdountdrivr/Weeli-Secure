# URL Investigation v1.3

URL Investigation now combines structural indicators with passive DNS and domain threat reputation. It never opens the entered destination.

The hostname alone is sent to Cloudflare's public resolver and malware/phishing-filtered resolver, using DNS over HTTPS (A and AAAA queries). A filtered 0.0.0.0 answer is a documented threat block signal, not definitive proof of fraud. A normal DNS answer means a public address was found, not that the page exists or is legitimate. Missing DNS raises caution; outages or unsupported private addresses are shown as unknown. Domain reputation cannot detect every malicious page on a reputable host.

The score is an educational heuristic, not a percentage probability. A domain threat block raises it to at least 90; a full URL threat-list match raises it to at least 95; an absent public DNS name raises it to at least 60. Otherwise existing structural indicators are used. The protocol warning is separate from the phishing score.

## Optional exact URL lookup

For stronger path-level coverage, enable Google Cloud Web Risk in a project you control. Check current pricing, quotas and billing before activating it. Restrict the API key to Web Risk, set a conservative quota, and never publish it. No key is required for the default domain checks, and no paid service is provisioned by this project.

On Windows PowerShell before launching the app:

    $env:WEELI_WEB_RISK_KEY = "YOUR_PRIVATE_KEY"
    py -3 server.py

For Tailscale mode launch the original remote launcher from that same PowerShell session; environment variables are inherited. Hosted deployments must set a server-side secret named WEELI_WEB_RISK_KEY, not a frontend variable.

In URL Investigation, only select the optional full URL lookup for non-confidential sample URLs. It submits both HTTP and HTTPS versions to Google Web Risk, without URL credentials or fragments. Path and query information are transmitted, so never use private access links or reset tokens. If the API is disabled, unavailable, or the option is unchecked, the interface states that full URL reputation was not verified. No-match results are not proof of safety. IP and internal destinations receive structure-only evaluation.

Official provider references:
- https://developers.cloudflare.com/1.1.1.1/setup/
- https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/dns-json/
- https://docs.cloud.google.com/web-risk/docs/lookup-api
- https://cloud.google.com/web-risk/pricing

If the backend DNS requests fail, the browser retries the same fixed Cloudflare endpoints. If both routes fail, the result remains unknown.
