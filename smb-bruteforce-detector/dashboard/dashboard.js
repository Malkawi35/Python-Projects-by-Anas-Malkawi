"use strict";
const $ = id => document.getElementById(id);
const token = document.querySelector('meta[name="scan-token"]').content;
let mode = "sample", report = null, busy = false, liveAvailable = null, page = 0;
const pageSize = 8;
const fmt = new Intl.NumberFormat();
const make = (tag, cls, text) => {
  const el = document.createElement(tag);
  if (cls) el.className = cls;
  if (text !== undefined) el.textContent = text;
  return el;
};
function message(text, error = false) {
  $("scan-message").textContent = text;
  $("scan-message").classList.toggle("error", error);
}
function modeDescription() {
  return {
    sample: "Bundled synthetic data · safe for demonstration.",
    csv: "Analyze a UTF-8 CSV export without uploading to the internet.",
    live: liveAvailable === true ? "Administrator access available. Reads the local Windows Security log." :
      "Requires Windows and an elevated PowerShell session."
  }[mode];
}
function setMode(next) {
  mode = next;
  document.querySelectorAll(".mode").forEach(b => {
    b.classList.toggle("active", b.dataset.mode === mode);
    b.setAttribute("aria-pressed", b.dataset.mode === mode);
  });
  $("file-wrap").hidden = mode !== "csv";
  $("max-wrap").hidden = mode !== "live";
  $("mode-detail").textContent = modeDescription();
  message("Uses the original Python correlation engine.");
}
function status(state, title, detail, code) {
  const labels = {idle:"READY",loading:"SCANNING",alert:"ALERT",clear:"CLEAR",error:"COLLECTION ERROR"};
  $("status-panel").dataset.status = state;
  $("status-title").textContent = title;
  $("status-detail").textContent = detail;
  $("status-pill").textContent = labels[state];
  $("status-icon").textContent = state === "clear" ? "✓" : state === "error" ? "!" : state === "loading" ? "◎" : "◈";
  $("exit-label").textContent = code === undefined ? "No result yet" : "EXIT CODE " + code;
}
function clearReport() {
  report = null; page = 0;
  for (const id of ["metric-events","metric-findings","metric-ips","metric-accounts","nav-count","findings-count"]) $(id).textContent = "—";
  $("metric-collected").textContent = "Events analyzed";
  $("metric-threshold").textContent = "Distinct counterpart threshold";
  $("scan-time").textContent = "No current result";
  $("source-label").textContent = "No successful scan";
  $("export").disabled = true;
  $("ip-chart").replaceChildren(make("p","empty","No scan data available."));
  $("findings-list").replaceChildren(make("p","empty","No scan result available."));
  renderEvents();
}
function renderReport(data) {
  report = data; page = 0;
  $("event-search").value = "";
  $("event-filter").value = "all";
  $("scan-time").textContent = new Date(data.scanned_at).toLocaleString([], {month:"short",day:"numeric",hour:"2-digit",minute:"2-digit"});
  $("source-label").textContent = data.source;
  $("metric-events").textContent = fmt.format(data.analyzed);
  $("metric-collected").textContent = fmt.format(data.collected) + " valid records collected";
  $("metric-findings").textContent = fmt.format(data.findings.length);
  $("metric-threshold").textContent = "Threshold: " + data.threshold + " distinct";
  $("metric-ips").textContent = fmt.format(data.unique_ips);
  $("metric-accounts").textContent = fmt.format(data.unique_accounts);
  $("nav-count").textContent = data.findings.length;
  $("findings-count").textContent = data.findings.length + " " + (data.findings.length === 1 ? "PATTERN" : "PATTERNS");
  if (data.status === "alert") status("alert", data.findings.length + " suspicious " + (data.findings.length === 1 ? "pattern" : "patterns") + " detected", "Review indicators below. These are correlation findings, not proof of compromise.", 2);
  else status("clear", data.analyzed ? "No patterns met the threshold" : "No matching network logons", "Collection succeeded. A clear scan is not a guarantee that the system is secure.", 0);
  $("export").disabled = false;
  const bars = $("ip-chart"); bars.replaceChildren();
  if (!data.top_ips.length) bars.append(make("p","empty","No source IPs in analyzed events."));
  const max = data.top_ips[0]?.count || 1;
  data.top_ips.forEach(ip => {
    const row = make("div","bar-item");
    const progress = make("progress"); progress.max = max; progress.value = ip.count;
    progress.setAttribute("aria-label", ip.ip + ": " + ip.count + " failed network logons");
    row.append(make("span","bar-ip",ip.ip),progress,make("strong","",fmt.format(ip.count))); bars.append(row);
  });
  const findings = $("findings-list"); findings.replaceChildren();
  if (!data.findings.length) findings.append(make("p","empty","No suspicious patterns met this scan's threshold."));
  data.findings.forEach(f => {
    const card = make("article","finding");
    const copy = make("div","finding-content");
    const isIp = f.type === "IP_ATTACK";
    copy.append(make("div","finding-type",isIp ? "IP SPRAY" : "ACCOUNT TARGETING"),make("h3","",f.indicator),make("p","", f.count + (isIp ? " distinct accounts targeted" : " distinct source IPs observed")));
    const details = make("details");
    details.append(make("summary","","View " + (isIp ? "accounts" : "source IPs")), make("p","",f.details));
    copy.append(details);
    card.append(make("div","finding-icon","◇"),copy,make("span","finding-count",f.count));
    findings.append(card);
  });
  renderEvents();
}
function matchEvent(event) {
  return report.findings.some(f => f.type === "IP_ATTACK" ? f.indicator === event.source_ip : f.indicator === event.account);
}
function renderEvents() {
  const rows = $("event-rows");
  const search = $("event-search").value.trim().toLowerCase();
  const matchedOnly = $("event-filter").value === "matched";
  const filtered = report ? report.events.filter(e => (!matchedOnly || matchEvent(e)) &&
    [e.time,e.account,e.source_ip,e.logon_type].join(" ").toLowerCase().includes(search)) : [];
  page = Math.max(0, Math.min(page, Math.ceil(filtered.length / pageSize) - 1));
  rows.replaceChildren();
  if (!filtered.length) {
    const tr = make("tr"), td = make("td","",report ? "No matching events." : "Run a scan to view events.");
    td.colSpan = 5; tr.append(td); rows.append(tr);
  }
  filtered.slice(page * pageSize,(page + 1) * pageSize).forEach(e => {
    const tr = make("tr");
    [e.time||"Unknown",e.account,e.source_ip,e.logon_type].forEach(v => tr.append(make("td","",v)));
    const td = make("td"); const match = matchEvent(e);
    td.append(make("span",match ? "match-pill" : "match-pill none",match ? "Related" : "—")); tr.append(td); rows.append(tr);
  });
  $("table-info").textContent = filtered.length ? "Showing " + (page * pageSize + 1) + "–" + Math.min((page+1)*pageSize,filtered.length) + " of " + fmt.format(filtered.length) + " events" : "0 events";
  $("prev").disabled = page === 0;
  $("next").disabled = (page+1)*pageSize >= filtered.length;
}
function numberField(id,optional=false) {
  const input = $(id);
  if (optional && !input.value) return null;
  if (!input.value || !input.checkValidity()) throw new Error("Check the " + input.previousElementSibling.textContent.toLowerCase() + " field.");
  return input.valueAsNumber;
}
function setBusy(value) {
  busy = value;
  document.querySelectorAll(".mode, #scan-button, #threshold, #window, #max-events, #csv-file").forEach(e => {e.disabled=value;});
  $("scan-button").textContent = value ? "Analyzing…" : "▷ Run detection";
}
async function scan() {
  if (busy) return;
  const selected = mode;
  let body;
  try {
    body = {mode:selected,threshold:numberField("threshold"),window:numberField("window",true),max_events:selected==="live"?numberField("max-events"):200};
    if (selected === "csv") {
      const file = $("csv-file").files[0];
      if (!file) throw new Error("Choose a CSV file before scanning.");
      if (file.size > 5*1024*1024) throw new Error("CSV files must be at most 5 MiB.");
      setBusy(true);
      try {body.csv = new TextDecoder("utf-8",{fatal:true}).decode(await file.arrayBuffer());}
      catch {throw new Error("The CSV file could not be read as UTF-8.");}
    }
  } catch(err) {
    clearReport(); status("error","Scan input failed",err.message,1); message(err.message,true); setBusy(false); return;
  }
  setBusy(true); clearReport(); status("loading","Analyzing security events","Collecting and correlating failed network logons…"); message("Scan in progress.");
  try {
    const response = await fetch("/api/scan",{method:"POST",headers:{"Content-Type":"application/json","X-Scan-Token":token},body:JSON.stringify(body)});
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "The scan failed.");
    renderReport(data);
    message("Scan completed. Results shown above and in the event explorer.");
  } catch(err) {
    clearReport(); status("error","Log collection failed",err.message,1); message("No results reported. "+err.message,true);
  } finally {setBusy(false);}
}
document.querySelectorAll(".mode").forEach(b => b.addEventListener("click",()=>setMode(b.dataset.mode)));
document.querySelectorAll(".nav-link").forEach(a => a.addEventListener("click",()=>{document.querySelectorAll(".nav-link").forEach(n=>n.classList.toggle("active",n===a));}));
$("scan-button").addEventListener("click",scan);
$("event-search").addEventListener("input",()=>{page=0;renderEvents();});
$("event-filter").addEventListener("change",()=>{page=0;renderEvents();});
$("prev").addEventListener("click",()=>{page--;renderEvents();});
$("next").addEventListener("click",()=>{page++;renderEvents();});
$("export").addEventListener("click",()=>{
  if (!report) return;
  const url=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:"application/json"}));
  const link=make("a");link.href=url;link.download="smb-scan-"+new Date().toISOString().replace(/[:.]/g,"-")+".json";
  document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),5000);
});
fetch("/api/info").then(r=>r.json()).then(data=>{liveAvailable=data.live_available;$("mode-detail").textContent=modeDescription();}).catch(()=>{});
scan();
