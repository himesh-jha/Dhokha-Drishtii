// Optional "guard mode": OFF by default. When ON, a click on a link that leaves the current site is paused,
// that one link is scanned, and you choose Continue or Cancel. Nothing else on the page is read or sent.
(() => {
  let guard = false;
  const allowed = new Set();
  chrome.storage.local.get("guard").then(s => { guard = !!s.guard; });
  chrome.storage.onChanged.addListener(c => { if (c.guard) guard = !!c.guard.newValue; });

  function overlay(level, title, text, domain, onContinue, onCancel, reportUrl) {
    const host = document.createElement("div");
    host.style.cssText = "all:initial;position:fixed;inset:0;z-index:2147483647";
    const root = host.attachShadow({ mode: "closed" });
    const colors = { high: "#ff2e4d", suspicious: "#ffc23d", low: "#2dff8f", info: "#22e6ff" };
    const c = colors[level] || colors.info;
    root.innerHTML = `<style>
      .bg{position:fixed;inset:0;background:rgba(2,4,9,.78);display:grid;place-items:center;font-family:system-ui,Segoe UI,sans-serif}
      .box{width:min(440px,92vw);background:#070c18;color:#e8eefc;border:2px solid ${c};border-radius:16px;padding:20px 22px;box-shadow:0 0 40px ${c}66;animation:in .4s cubic-bezier(.2,1,.3,1)}
      @keyframes in{from{transform:scale(.92) translateY(14px);opacity:0}}
      h2{margin:0 0 6px;font-size:20px;color:${c};letter-spacing:.05em} p{margin:6px 0;color:#c5d0ea;line-height:1.45;font-size:14px;word-break:break-word}
      .d{font-family:monospace;color:#8fa0c4;font-size:12px}
      .row{display:flex;gap:10px;margin-top:16px;flex-wrap:wrap} button{cursor:pointer;border-radius:10px;padding:10px 16px;font-size:14px;border:1px solid #2a3a60;background:#0f1a33;color:#e8eefc}
      .go{background:${c};color:#04060c;border-color:${c};font-weight:700} a{color:#22e6ff;font-size:13px;align-self:center;cursor:pointer}
      @media (prefers-reduced-motion:reduce){.box{animation:none}}</style>
      <div class="bg"><div class="box" role="alertdialog" aria-modal="true"><h2></h2><p class="t"></p><p class="d"></p><div class="row"></div></div></div>`;
    root.querySelector("h2").textContent = title;
    root.querySelector(".t").textContent = text;
    root.querySelector(".d").textContent = domain;
    const row = root.querySelector(".row");
    const add = (label, cls, fn) => { const b = document.createElement("button"); b.textContent = label; if (cls) b.className = cls; b.onclick = () => { host.remove(); fn && fn(); }; row.appendChild(b); return b; };
    if (onCancel) { const cancel = add("Cancel", "go", onCancel); setTimeout(() => cancel.focus(), 50); }
    if (onContinue) add(level === "low" ? "Continue" : "Continue anyway", "", onContinue);
    if (reportUrl) { const a = document.createElement("a"); a.textContent = "View report"; a.onclick = () => chrome.runtime.sendMessage({ type: "open", url: reportUrl }); row.appendChild(a); }
    document.documentElement.appendChild(host);
    return host;
  }

  function go(a, url) {
    allowed.add(url);
    if (a.target === "_blank") window.open(url, "_blank", "noopener"); else location.href = url;
  }

  document.addEventListener("click", ev => {
    if (!guard || ev.defaultPrevented || ev.button !== 0) return;
    const a = ev.target.closest && ev.target.closest("a[href]");
    if (!a) return;
    let u; try { u = new URL(a.href, location.href); } catch { return; }
    if (!/^https?:$/.test(u.protocol) || u.hostname === location.hostname || allowed.has(u.href)) return;
    ev.preventDefault(); ev.stopPropagation();
    const wait = overlay("info", "Checking this link…", "Dhokha Drishti is scanning the link you clicked. It has not been opened.", u.hostname, null, () => {}, null);
    chrome.runtime.sendMessage({ type: "scan", url: u.href }, resp => {
      wait.remove();
      if (chrome.runtime.lastError || !resp || !resp.ok) {
        overlay("suspicious", "Could not check this link", (resp && resp.error) || "The Dhokha Drishti server did not answer.", u.hostname, () => go(a, u.href), () => {}, null);
        return;
      }
      const r = resp.result;
      if (r.level === "low") { go(a, u.href); return; } // low risk: continue automatically
      overlay(r.level, r.alert.title.en + " (" + r.score + "/100)", r.alert.message.en, r.domain, () => go(a, u.href), () => {}, resp.result.report_url);
    });
  }, true);
})();
