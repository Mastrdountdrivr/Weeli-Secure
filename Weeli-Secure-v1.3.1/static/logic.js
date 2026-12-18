/* Local-only heuristic analysis. No password or phishing URL leaves the browser. */
(function(root){
  const common = new Set(["password","password1","password123","123456","12345678","123456789","qwerty","qwerty123","admin","letmein","welcome","iloveyou","abc123","111111","000000","monkey","dragon"]);
  function password(value) {
    const length = Array.from(value).length;
    const categories = [/[a-z]/.test(value), /[A-Z]/.test(value), /[0-9]/.test(value), /[^a-zA-Z0-9\s]/.test(value)];
    const weak = common.has(value.toLowerCase()) || /^(password|qwerty|admin|welcome)[0-9!@#$]*$/i.test(value);
    const repeated = length >= 4 && /^(.)\1+$/su.test(value);
    const sequence = /123456|abcdef|qwerty|654321/i.test(value);
    let score = Math.min(70, length*4) + categories.filter(Boolean).length*7.5;
    if (length < 8) score = Math.min(score, 30);
    else if (length < 12) score = Math.min(score, 55);
    if (sequence) score = Math.min(score, 45);
    if (weak || repeated) score = Math.min(score, 15);
    score = length ? Math.round(Math.min(100, score)) : 0;
    const suggestions = [];
    if(!length) suggestions.push("Enter any sample password to see its strength and suggestions.");
    else if(length < 16) suggestions.push("A longer password or a unique phrase can make it harder to guess.");
    if(weak || repeated || sequence) suggestions.push("Avoid common passwords, repeated characters and predictable sequences.");
    if(length && categories.filter(Boolean).length < 2) suggestions.push("Consider a more varied randomly generated password or passphrase.");
    if(length) suggestions.push("Use a unique password for every account and enable MFA.");
    return {score,length,categories,suggestions,label:!length?"Not entered":score<35?"Weak":score<65?"Fair":score<85?"Good":"Strong"};
  }
  function phishing(raw) {
    raw = raw.trim();
    if(!raw || /[\s\\\u0000-\u001f\u007f]/u.test(raw)) throw Error("Enter a valid website address without spaces, control characters or backslashes.");
    // Parse the prefix only; embedded URLs in paths and queries are not the outer scheme.
    const explicit = /^https?:\/\//i.test(raw);
    const relative = raw.startsWith("//");
    const hostPort = /^[^/?#:@]+:\d+(?:[/?#]|$)/.test(raw);
    if(!explicit && !relative && (/^(?:http|https|javascript|data|file|ftp|mailto|tel|blob|about|ws|wss):/i.test(raw) || (!hostPort && /^[a-z][a-z0-9+.-]*:/i.test(raw))))
      throw Error("Enter a web address using HTTP, HTTPS, or no prefix.");
    const candidate = explicit ? raw : relative ? "https:"+raw : "https://"+raw;
    if(!/^https?:\/\/[^/?#]/i.test(candidate)) throw Error("Enter a valid website hostname.");
    let url;
    try { url=new URL(candidate); } catch { throw Error("Enter a valid HTTP or HTTPS website address."); }
    if(!["http:","https:"].includes(url.protocol) || !url.hostname) throw Error("Enter a valid HTTP or HTTPS website address.");
    const host = url.hostname.toLowerCase();
    const protocol = explicit ? (url.protocol==="http:"?"HTTP":"HTTPS") : "Not specified";
    const protocolNote = explicit
      ? (protocol==="HTTP"?"HTTP requests are not encrypted. Avoid entering sensitive information. This does not change the phishing-risk score.":"HTTPS describes how the link requests a connection; it does not prove the website is trustworthy.")
      : "No protocol was supplied. The address was parsed without opening it. Encryption cannot be determined from this link alone.";
    const findings=[];
    const add=(name,weight,detail)=>findings.push({name,weight,detail});
    if(url.username || url.password) add("Embedded credentials",35,"Text before @ can disguise the actual destination.");
    if(/^\d+\.\d+\.\d+\.\d+$/.test(host)||host.startsWith("[")) add("IP address destination",25,"Direct IP URLs are unusual for ordinary sign-in pages.");
    if(!host.includes(".") && !host.startsWith("[")) add("Single-name destination",10,"This may be an intranet or local address. Verify the intended destination before continuing.");
    if(host.includes("xn--")) add("Internationalized domain",15,"Punycode can represent legitimate names or visually deceptive lookalikes.");
    if(/\.(zip|mov|top|xyz|click|work|tk|gq|cf)$/.test(host)) add("Unusual domain ending",10,"Some inexpensive or newer domain endings warrant additional verification; this is not proof.");
    if(host.split(".").length>4) add("Many subdomains",12,"Long hostnames may obscure the actual registrable domain.");
    if(host.length>50) add("Long hostname",10,"An unusually long hostname can make it harder to identify the destination.");
    if(raw.replace(/^https?:\/\/|^\/\//i,"").length>150) add("Long URL",8,"Extra-long paths may conceal the relevant destination.");
    if(/(?:login|verify|secure|account|update|wallet|reset|signin)/i.test(host+" "+url.pathname)) add("Account-related wording",12,"Verify identity through a known official website before entering credentials.");
    if(/%[0-9a-f]{2}/i.test(raw)) add("Encoded characters",8,"Encoding can hide the meaning of portions of a URL.");
    // A port written in the authority is assessed equally under either scheme.
    const authority=raw.replace(/^https?:\/\/|^\/\//i,"").split(/[/?#]/,1)[0].split("@").pop();
    const portMatch=authority.match(/:(\d+)$/);
    if(portMatch && ![80,443].includes(Number(portMatch[1]))) add("Nonstandard port",12,"A nonstandard port is worth verifying.");
    const score=Math.min(100,findings.reduce((total,f)=>total+f.weight,0));
    const lookupUrl=new URL(url.href);lookupUrl.username="";lookupUrl.password="";lookupUrl.hash="";
    return {host,lookupUrl:lookupUrl.href,protocol,protocolNote,score,findings,label:score>=65?"High concern":score>=30?"Elevated concern":score?"Some indicators":"No URL warning signs found"};
  }
  // Interpret observed controls without changing the scanner's underlying evidence or score.
  const controlCopy = {
    "Encrypted transport": ["Encrypted connection", "The connection used HTTPS, which helps prevent others from reading data sent between you and the website. The scanner verified its certificate.", "The connection used HTTP without encryption. Information sent to this website may be exposed."],
    "HTTPS transport": ["Encrypted connection", "The website responded using HTTPS, which helps prevent others from reading information sent between you and the site. Certificate details are not available in this demo.", "An encrypted connection was not confirmed."],
    "HSTS": ["Always use HTTPS", "The site sent a rule that tells supported browsers to use an encrypted connection on future visits.", "No active HTTPS-only rule was observed. A browser may try an unencrypted connection in some situations."],
    "Content security policy": ["Protection against unwanted scripts", "The site sent rules intended to limit which scripts and other content the browser can load. How effective those rules are was not tested.", "No content security policy was found in this response. Unwanted scripts may be harder to contain."],
    "MIME sniffing protection": ["Protection against misread files", "The site tells browsers not to guess a file's type, helping prevent certain files from being treated as executable code.", "The expected file-type protection was not observed. Some browsers may guess how to handle files."],
    "Referrer policy": ["Privacy when following links", "The site sent a rule that controls how much page information is shared when you follow a link. The exact privacy level was not tested.", "No explicit referrer rule was observed. Browsers may rely on their default privacy settings."],
    "Browser permissions": ["Browser feature restrictions", "The site sent a rule for managing features such as the camera, microphone and location. The exact restrictions were not tested.", "No browser feature rule was observed. The site may rely on browser defaults and user permission prompts."],
    "Framing controls": ["Protection against deceptive overlays", "A rule related to embedding this page was observed. Such rules can help prevent hidden or misleading click targets; its effectiveness was not tested.", "No page-embedding protection was observed. Other sites may be able to display this page inside a frame."],
    "Cookie attributes": ["Cookie protection", "The observed cookies include three common security settings that help protect them in the browser.", "Some observed cookies are missing one or more common protection settings. Whether a setting is needed depends on what each cookie does.", "No cookies were available to inspect in this response, so cookie security could not be assessed."],
    "HTTP response": ["Website response", "The website returned a response.", "The website returned a response.", "The website returned a response. Only this response was checked; redirects were not followed."]
  };
  function explainControl(f) {
    const copy=controlCopy[f.name];
    const badge=f.state==="pass"?"Observed":f.state==="review"?"Needs review":"Information";
    const detail=copy ? (f.state==="pass"?copy[1]:f.state==="review"?copy[2]:(copy[3]||f.detail)) : f.detail;
    return {name:copy?copy[0]:f.name,state:f.state,badge,detail,technical:f.name+": "+f.detail};
  }
  function summarizeControls(findings) {
    const count={pass:0,review:0,info:0};
    for(const f of findings) if(Object.hasOwn(count,f.state)) count[f.state]++;
    return count.pass+" observed · "+count.review+" need review · "+count.info+" informational";
  }
  function combineInvestigation(local,live) {
    const findings=[...local.findings];
    const add=(name,detail,weight=0,state="info")=>findings.push({name,detail,weight,state});
    let score=local.score;
    if(live.dns==="resolved") add("Domain exists in public DNS","The hostname resolves to a public IP address. This does not confirm who owns the website or whether the page is safe.",0,"pass");
    else if(live.dns==="not_found"){score=Math.max(score,60);add("Domain not found","Public DNS does not recognize this hostname. It may be mistyped, expired or fabricated.",0,"review");}
    else if(live.dns==="no_public_address"){score=Math.max(score,40);add("No public address found","The hostname did not return a public web address. This does not prove fraud.",0,"review");}
    else add("Domain existence unknown","Public DNS verification was unavailable or not applicable to this address.");
    if(live.reputation==="flagged"){score=Math.max(score,90);add("Threat-reputation warning","Cloudflare's malware/phishing DNS filter returned a block signal. Avoid opening this link until independently verified.",0,"review");}
    else if(live.reputation==="clear") add("No domain threat block observed","Cloudflare did not block this domain during the check. New scams and malicious pages on otherwise legitimate domains can be missed.",0,"pass");
    else add("Domain reputation unknown","No reliable threat-filter result was obtained. Do not assume the site is safe.");
    if(live.urlReputation==="flagged"){score=Math.max(score,95);add("Reported unsafe URL","Google Web Risk returned a threat match for the HTTP or HTTPS form of this link.",0,"review");}
    else if(live.urlReputation==="clear") add("No known URL threat match","Google Web Risk found no match for either scheme at lookup time. This is not a safety guarantee.",0,"pass");
    else add("Full URL reputation not verified",live.urlReputation==="not_configured"?"The optional Google Web Risk service is not configured.":"Full URL reputation was not checked or unavailable. Local path analysis and domain checks do not verify the specific page.");
    const label=score>=85?"High risk — verify first":score>=60?"Elevated risk — verify first":score>=30?"Caution — risk indicators":live.dns==="resolved"&&live.reputation==="clear"?"No known domain warning — page unverified":"Inconclusive — verify independently";
    return {...local,score,label,findings};
  }
  // Fallback only contacts the same fixed DNS providers, never the inspected destination.
  async function domainFallback(host,requester=fetch){
    if(typeof host!=="string"||host.length>253||!host.includes(".")||!host.split(".").every(p=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(p))||/\.(local|internal|localhost|home\.arpa|test|onion|invalid)$/.test(host)||/^\d+(?:\.\d+)+$/.test(host))return {};
    const endpoints=["https://cloudflare-dns.com/dns-query","https://security.cloudflare-dns.com/dns-query"];
    async function query(endpoint,type){
      try{const u=new URL(endpoint);u.searchParams.set("name",host);u.searchParams.set("type",type);const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),5000);
        try{const r=await requester(u.href,{headers:{Accept:"application/dns-json"},credentials:"omit",redirect:"error",referrerPolicy:"no-referrer",signal:controller.signal});if(!r.ok)return {status:"error",ips:[]};const d=await r.json();if(![0,3].includes(d.Status)||d.TC)return {status:"error",ips:[]};return {status:d.Status===3?"missing":"ok",ips:d.Status===3?[]:(Array.isArray(d.Answer)?d.Answer:[]).filter(x=>[1,28].includes(x.type)&&typeof x.data==="string").map(x=>x.data)};}finally{clearTimeout(timer);}
      }catch{return {status:"error",ips:[]};}
    }
    function publicIp(ip){
      if(ip.includes(":"))return /^[23][0-9a-f]{3}:/i.test(ip)&&!/^(?:2001:db8|2002|2001:0|3fff):/i.test(ip);
      const p=ip.split(".").map(Number);if(p.length!==4||p.some(n=>!Number.isInteger(n)||n<0||n>255))return false;
      const [a,b,c]=p;return !(a===0||a===10||a===127||a>=224||a===169&&b===254||a===172&&b>=16&&b<=31||a===192&&(b===168||b===0)||a===100&&b>=64&&b<=127||a===198&&(b===18||b===19)||a===198&&b===51&&c===100||a===203&&b===0&&c===113);
    }
    const data=await Promise.all(endpoints.flatMap(e=>["A","AAAA"].map(t=>query(e,t))));const normal=data.slice(0,2),secure=data.slice(2),pub=x=>x.some(r=>r.ips.some(publicIp));
    return {dns:pub(normal)?"resolved":normal.every(r=>r.status==="missing")?"not_found":normal.every(r=>r.status!=="error")?"no_public_address":"unavailable",reputation:secure.some(r=>r.ips.includes("0.0.0.0"))?"flagged":pub(normal)&&pub(secure)&&secure.every(r=>r.status!=="error")?"clear":"unavailable"};
  }
  const logic={password,phishing,explainControl,summarizeControls,combineInvestigation,domainFallback};
  if(typeof module!=="undefined") module.exports=logic;
  else root.SecurityLogic=logic;
})(typeof window!=="undefined"?window:globalThis);
