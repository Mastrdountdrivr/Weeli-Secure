const assert=require("node:assert/strict");
const {password,phishing,explainControl,summarizeControls}=require("../static/logic.js");
assert.equal(password("").score,0);
assert.ok(password("password123").score<=15);
assert.ok(password("aaaaaaaaaaaaaaaaaaaaaaaa").score<=15);
assert.ok(password("1234567890").score<=45);
assert.ok(password("Bx7#cLp!P2xQm@r79Kz$0d").score>=85);
assert.equal(phishing("https://example.com").score,0);
assert.ok(phishing("http://user@example.invalid/verify/account").score>=45);
assert.ok(phishing("http://127.0.0.1").score>=25);
assert.throws(()=>phishing("javascript:alert(1)"));
assert.throws(()=>phishing("https://exa mple.com"));
// No length or character requirements prevent analysis.
for(const input of ["a","123","hello world","😊","symbols!","          "]) {
  const result=password(input);
  assert.equal(result.length,Array.from(input).length);
  assert.ok(Number.isFinite(result.score));
  assert.notEqual(result.label,"Not entered");
}
const findings=[{name:"Encrypted transport",state:"pass",detail:"Certificate verified; TLSv1.3; expires Jan 1 2030."},{name:"HSTS",state:"review",detail:"Consider HTTPS-only transport enforcement."},{name:"Cookie attributes",state:"info",detail:"No Set-Cookie headers observed."}];
assert.equal(explainControl(findings[0]).badge,"Observed");
assert.match(explainControl(findings[0]).technical,/TLSv1.3/);
assert.match(explainControl(findings[1]).detail,/HTTPS-only rule/);
assert.equal(explainControl(findings[1]).badge,"Needs review");
assert.match(explainControl(findings[2]).detail,/could not be assessed/);
assert.equal(summarizeControls(findings),"1 observed · 1 need review · 1 informational");
assert.match(explainControl({name:"HTTPS transport",state:"pass",detail:"HTTPS response received."}).detail,/Certificate details are not available/);
assert.equal(explainControl({name:"New control",state:"info",detail:"Original evidence."}).detail,"Original evidence.");
// Identical link structure has identical phishing score, independent of scheme.
for (const address of ["facebook.com","www.facebook.com","example.com/login/verify","user@example.invalid/verify/account","127.0.0.1","[::1]:8080","example.com:80","example.com:443","example.com:8443","example.com/?next=https://example.org","example.com/"+"x".repeat(150),"例え.テスト","localhost"]) {
  const http=phishing("http://"+address), https=phishing("https://"+address);
  assert.equal(http.score,https.score,address);
  assert.deepEqual(http.findings,https.findings,address);
  assert.equal(http.protocol,"HTTP");
  assert.equal(https.protocol,"HTTPS");
  assert.match(http.protocolNote,/not encrypted/);
  assert.match(https.protocolNote,/does not prove/);
}
for (const address of ["facebook.com","www.facebook.com","example.com:8443","//example.com","example.com/?next=https://example.org","example.com/"+"x".repeat(4000),"[::1]:8080"]) {
  const r=phishing(address);
  assert.equal(r.protocol,"Not specified");
  assert.ok(Number.isFinite(r.score));
  assert.match(r.protocolNote,/Encryption cannot be determined/);
}
for (const invalid of ["ftp://example.com","javascript:123","file:///etc/passwd","https://","/example.com","http:example.com","https://exa mple.com","https://example.com:99999"]) assert.throws(()=>phishing(invalid));
assert.equal(phishing("HTTPS://facebook.com").protocol,"HTTPS");
assert.equal(phishing("https://facebook.com").score,0);
assert.equal(phishing("http://facebook.com").score,0);
assert.ok(phishing("https://user@example.invalid/verify/account").score>0);
console.log("147 JavaScript assertions passed.");
const {combineInvestigation}=require("../static/logic.js");
for(const scheme of ["http","https"]) {
 const local=phishing(scheme+"://example.com/login");
 const normal={dns:"resolved",reputation:"clear",urlReputation:"not_requested"};
 assert.equal(combineInvestigation(local,normal).score,local.score);
 assert.ok(combineInvestigation(local,{...normal,reputation:"flagged"}).score>=90);
 assert.ok(combineInvestigation(local,{...normal,urlReputation:"flagged"}).score>=95);
 assert.ok(combineInvestigation(local,{...normal,dns:"not_found"}).score>=60);
 assert.match(combineInvestigation(local,{dns:"unavailable",reputation:"unavailable",urlReputation:"unavailable"}).label,/Inconclusive/);
 assert.ok(combineInvestigation(local,normal).findings.some(f=>f.name==="Full URL reputation not verified"));
}
console.log("12 new reputation scoring assertions passed (159 total).");
(async()=>{
 const {domainFallback}=require("../static/logic.js");
 const d=await domainFallback("example.com",async u=>({ok:true,json:async()=>({Status:0,Answer:new URL(u).searchParams.get("type")==="AAAA"?[]:[{type:1,data:u.includes("security.")?"0.0.0.0":"8.8.8.8"}]})}));
 assert.equal(d.dns,"resolved");assert.equal(d.reputation,"flagged");
 console.log("2 resolver fallback assertions passed (161 total).");
})().catch(e=>{console.error(e);process.exitCode=1;});
