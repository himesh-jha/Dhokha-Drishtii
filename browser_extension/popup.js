const $ = id => document.getElementById(id);
let tabUrl = "";
chrome.tabs.query({ active: true, currentWindow: true }).then(([t]) => { tabUrl = (t && t.url) || ""; $("url").textContent = tabUrl || "No page"; if (!/^https?:/i.test(tabUrl)) { $("scan").disabled = true; $("url").textContent = "This page type cannot be scanned."; } });
chrome.storage.local.get("guard").then(s => { $("guard").checked = !!s.guard; });
$("guard").onchange = e => chrome.storage.local.set({ guard: e.target.checked });
$("opts").onclick = e => { e.preventDefault(); chrome.runtime.openOptionsPage(); };
$("scan").onclick = () => {
  $("scan").disabled = true; $("scan").textContent = "Scanning…"; $("out").textContent = "";
  chrome.runtime.sendMessage({ type: "scan", url: tabUrl }, resp => {
    $("scan").disabled = false; $("scan").textContent = "Scan this page";
    if (!resp || !resp.ok) { const p = document.createElement("p"); p.className = "err"; p.textContent = (resp && resp.error) || "No response from the extension."; $("out").replaceChildren(p); return; }
    const r = resp.result, d = document.createElement("div"); d.className = "res " + r.level;
    const h = document.createElement("h3"); h.textContent = r.alert.title.en + "  " + r.score + "/100";
    const p1 = document.createElement("p"); p1.textContent = r.alert.message.en;
    const p2 = document.createElement("p"); p2.className = "muted"; p2.textContent = r.findings.filter(f => f.points > 0).slice(0, 3).map(f => "• " + f.title.en).join("\n");
    p2.style.whiteSpace = "pre-wrap";
    const a = document.createElement("a"); a.textContent = "View full report"; a.onclick = () => chrome.runtime.sendMessage({ type: "open", url: r.report_url });
    d.append(h, p1, p2, a); $("out").replaceChildren(d);
  });
};
