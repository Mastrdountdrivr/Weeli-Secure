"""Passive threat intelligence: fixed provider endpoints only, never the target."""
import ipaddress
import json
import os
import re
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlencode, urlsplit, urlunsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler

DNS = "https://cloudflare-dns.com/dns-query"
SECURITY = "https://security.cloudflare-dns.com/dns-query"
WEB_RISK = "https://webrisk.googleapis.com/v1/uris:search"
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def read_json(endpoint, params, accept="application/json", key=None):
    headers={"Accept":accept}
    if key: headers["X-Goog-Api-Key"]=key
    request=Request(endpoint+"?"+urlencode(params),headers=headers)
    with build_opener(NoRedirect()).open(request,timeout=5) as response:
        data=response.read(131073)
        if len(data)>131072: raise ValueError("Oversize provider response")
        result=json.loads(data)
        if not isinstance(result,dict): raise ValueError("Invalid response")
        return result

def valid_domain(host):
    return (isinstance(host,str) and len(host)<=253 and "." in host
            and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",p) for p in host.split("."))
            and not host.endswith((".local",".internal",".localhost",".home.arpa",".test",".onion"))
            and not all(c.isdigit() or c=="." for c in host))

def dns_result(endpoint, host, kind, reader):
    try:
        data=reader(endpoint,{"name":host,"type":kind},"application/dns-json")
        if data.get("Status") not in (0,3) or data.get("TC"): return ("error",[])
        answers=[]
        for record in data.get("Answer",[]):
            if record.get("type") in (1,28):
                try: answers.append(ipaddress.ip_address(record["data"]))
                except (KeyError,ValueError): pass
        if data["Status"]==3: return ("missing",[])
        return ("ok",answers)
    except Exception: return ("error",[])

def lookup_url_pair(host, raw, reader, key):
    if not key: return "not_configured"
    if not isinstance(raw,str) or len(raw)>4096: return "unavailable"
    try:
        u=urlsplit(raw)
        if u.scheme not in ("http","https") or u.hostname!=host or u.username is not None or u.password is not None or u.fragment:
            return "unavailable"
        # Compare both schemes: a known unsafe match to either matters.
        variants=[urlunsplit((scheme,u.netloc,u.path or "/",u.query,"")) for scheme in ("http","https")]
        def lookup(uri):
            try:
                params=[("threatTypes",x) for x in ("SOCIAL_ENGINEERING","MALWARE","UNWANTED_SOFTWARE")]+[("uri",uri)]
                data=reader(WEB_RISK,params,key=key)
                if data.get("threat",{}).get("threatTypes"): return "flagged"
                return "clear" if not data else "unavailable"
            except Exception: return "unavailable"
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(lookup,variants))
        return "flagged" if "flagged" in results else "clear" if all(x=="clear" for x in results) else "unavailable"
    except ValueError: return "unavailable"

def investigate(host, raw=None, reader=read_json, key=None):
    if not valid_domain(host): return {"dns":"not_applicable","reputation":"not_applicable","urlReputation":"not_applicable"}
    # Reserved .invalid targets are documented as nonexistent without a network query.
    if host.endswith(".invalid"): return {"dns":"not_found","reputation":"not_applicable","urlReputation":"not_applicable"}
    with ThreadPoolExecutor(max_workers=4) as pool:
        tasks=[pool.submit(dns_result,endpoint,host,kind,reader) for endpoint in (DNS,SECURITY) for kind in ("A","AAAA")]
        normal_a,normal_aaaa,secure_a,secure_aaaa=[f.result() for f in tasks]
    normal=[normal_a,normal_aaaa]; secure=[secure_a,secure_aaaa]
    # Filtered A record of 0.0.0.0 is Cloudflare's documented malware signal.
    blocked=any(ip.version==4 and int(ip)==0 for _,ips in secure for ip in ips)
    def public(result): return any(ip.is_global and not ip.is_multicast and not ip.is_reserved for _,ips in result for ip in ips)
    normal_public=public(normal)
    dns="resolved" if normal_public else "not_found" if all(s=="missing" for s,_ in normal) else "no_public_address" if all(s!="error" for s,_ in normal) else "unavailable"
    rep="flagged" if blocked else "clear" if normal_public and public(secure) and all(s!="error" for s,_ in secure) else "unavailable"
    url_rep="not_requested" if raw is None else lookup_url_pair(host,raw,reader,key if key is not None else os.environ.get("WEELI_WEB_RISK_KEY"))
    return {"dns":dns,"reputation":rep,"urlReputation":url_rep}
