"use strict";
const $=id=>document.getElementById(id);
const clear=el=>el.replaceChildren();
const text=(tag,value,cls)=>{const el=document.createElement(tag);el.textContent=value;if(cls)el.className=cls;return el;};
document.querySelectorAll(".tab").forEach(tab=>tab.addEventListener("click",()=>{
  document.querySelectorAll(".tab").forEach(t=>{const active=t===tab;t.classList.toggle("active",active);t.setAttribute("aria-pressed",String(active));$(t.dataset.panel).hidden=!active;});
}));
function meter(prefix,score,label,risk=false){
  $(prefix+"-score").textContent=score;
  const status=$(prefix+"-label");status.textContent=label;
  const level=risk?(score>=65?"danger":score>=30?"warning":""):(score<35?"danger":score<65?"warning":"");
  status.className="status"+(level?" "+level+"-text":"");
  const progress=$(prefix+"-meter");progress.value=score;progress.className=level;
}
function passwordUpdate(){
  const value=$("pw").value, result=SecurityLogic.password(value);
  meter("pw",result.score,result.label);
  if(!value) $("pw-label").className="status";
  $("pw-length").textContent=result.length+" characters";
  clear($("pw-suggestions"));result.suggestions.forEach(s=>$("pw-suggestions").append(text("li",s)));
}
$("pw").addEventListener("input",()=>{$("pw-message").textContent="";passwordUpdate();});
$("toggle").addEventListener("click",()=>{const show=$("pw").type==="password";$("pw").type=show?"text":"password";$("toggle").textContent=show?"Hide":"Show";});
$("generate").addEventListener("click",()=>{
  const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*_-+=";
  let generated="";
  try {
    while(generated.length<24){const bytes=crypto.getRandomValues(new Uint8Array(32));for(const n of bytes){if(n<Math.floor(256/alphabet.length)*alphabet.length&&generated.length<24)generated+=alphabet[n%alphabet.length];}}
    $("pw").value=generated;$("pw-message").textContent="Generated locally. Select and copy the password if you want to use it.";passwordUpdate();
  } catch { $("pw-message").textContent="Secure random generation is unavailable in this browser."; }
});
function finding(container,name,state,detail,badge=state,technical=null){
  const row=text("div","","finding"),title=text("div","","finding-title");
  title.append(text("span",name),text("span",badge,"pill "+state));
  row.append(title,text("p",detail));
  if(technical){const info=document.createElement("details");info.className="technical";info.append(text("summary","Technical details"),text("p",technical));row.append(info);}
  container.append(row);
}
function reset(prefix,label,message){
  $(prefix+"-score").textContent="—";$(prefix+"-label").textContent=label;$(prefix+"-label").className="status";$(prefix+"-meter").value=0;$(prefix+"-meter").className="";clear($(prefix+"-findings"));$(prefix+"-findings").append(text("p",message,"muted"));
}
let phishRun=0;
$("phish-form").addEventListener("submit",async event=>{
  event.preventDefault();const run=++phishRun;const button=$("phish-button");
  $("phish-error").textContent="";button.disabled=true;button.textContent="Checking reputation…";
  try{
    const local=SecurityLogic.phishing($("phish-url").value);
    reset("phish","Checking","Inspecting URL indicators and consulting domain reputation…");
    $("phish-host").textContent="Destination: "+local.host;
    const protocol=$("phish-protocol");protocol.textContent="Protocol: "+local.protocol+". "+local.protocolNote;protocol.classList.toggle("warning-text",local.protocol==="HTTP");protocol.hidden=false;
    let live={dns:"unavailable",reputation:"unavailable",urlReputation:"unavailable"};
    const full=$("phish-full").checked;
    try {
      const response=await fetch("/api/investigate",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({host:local.host,fullLookup:full,...(full?{url:local.lookupUrl}:{})}),signal:typeof AbortSignal.timeout==="function"?AbortSignal.timeout(20000):undefined});
      if(response.ok)live=await response.json();
    }catch{}
    if(live.dns==="unavailable"||live.reputation==="unavailable"){
      const fallback=await SecurityLogic.domainFallback(local.host);
      if(live.dns==="unavailable"&&fallback.dns)live.dns=fallback.dns;
      if(live.reputation==="unavailable"&&fallback.reputation)live.reputation=fallback.reputation;
    }
    if(run!==phishRun)return;
    const r=SecurityLogic.combineInvestigation(local,live);meter("phish",r.score,r.label,true);
    const box=$("phish-findings");clear(box);
    r.findings.forEach(f=>finding(box,f.name,f.state||"review",f.detail+(f.weight?" (+"+f.weight+" indicator points)":""),f.state==="pass"?"Observed":f.state==="info"?"Unverified":undefined));
  }catch(error){if(run!==phishRun)return;$("phish-protocol").hidden=true;reset("phish","Invalid URL","Enter a valid URL to continue.");$("phish-host").textContent="Destination not analyzed";$("phish-error").textContent=error.message;}
  finally{if(run===phishRun){button.disabled=false;button.textContent="Analyze URL";}}
});
document.querySelectorAll(".example").forEach(b=>b.addEventListener("click",()=>{$("phish-url").value=b.dataset.example;$("phish-form").requestSubmit();}));
let lastReport=null;
$("scan-form").addEventListener("submit",async event=>{
  event.preventDefault();const button=$("scan-button");button.disabled=true;button.textContent="Scanning…";$("scan-error").textContent="";$("download").hidden=true;lastReport=null;
  $("scan-summary").hidden=true;$("scan-summary").textContent="";
  reset("scan","Scanning","Retrieving the actual server response…");$("scan-target").textContent="Waiting for network response";
  try{
    const response=await fetch("/api/scan",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({url:$("scan-url").value}),signal:typeof AbortSignal.timeout==="function"?AbortSignal.timeout(60000):undefined});
    const r=await response.json();if(!response.ok)throw Error(r.error||"Scan failed.");
    const explained=r.findings.map(SecurityLogic.explainControl);
    lastReport={...r,plainEnglishFindings:explained,scannedAt:new Date().toISOString()};meter("scan",r.score,r.score>=80?"Many controls observed":r.score>=50?"Some controls missing":"Controls need review");
    $("scan-target").textContent=r.target+" · HTTP "+r.status;const box=$("scan-findings");clear(box);const summary=$("scan-summary");summary.textContent=SecurityLogic.summarizeControls(r.findings);summary.hidden=false;
    explained.forEach(f=>finding(box,f.name,f.state,f.detail,f.badge,f.technical));$("download").hidden=false;
  }catch(error){$("scan-summary").hidden=true;reset("scan","Scan unavailable","No score was generated.");$("scan-target").textContent="No response inspected";$("scan-error").textContent=error.message;}
  finally{button.disabled=false;button.textContent="Run security scan";}
});
$("download").addEventListener("click",()=>{
  if(!lastReport)return;const url=URL.createObjectURL(new Blob([JSON.stringify(lastReport,null,2)],{type:"application/json"}));
  const a=document.createElement("a");a.href=url;a.download="weeli-secure-report.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
});
passwordUpdate();
