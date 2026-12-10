/* Router, global actions, scan flow, alerts, chat dock. */
(function () {
  const $ = (s, r) => (r || document).querySelector(s), E = DD.esc, tt = DD.t;
  const app = $("#app"), toasts = $("#toasts");
  const NAV = [["scan", "nav_scan"], ["dashboard", "nav_dash"], ["history", "nav_hist"], ["assistant", "nav_ai"], ["qr", "nav_qr"], ["learn", "nav_learn"], ["about", "nav_about"]];
  const PAGES = { "": "home", scan: "scan", results: "results", dashboard: "dashboard", history: "history", assistant: "assistant", qr: "qr", learn: "learn", about: "about", contact: "contact", settings: "settings", privacy: "privacy" };

  /* ---- chrome ---------------------------------------------------------- */
  function chrome() {
    $("#brand").innerHTML = DD.logo(38) + `<span>DHOKHA DRISHTI<small>Click Se Pehle, Sach Ko Pehchaano.</small></span>`;
    $("#fbrand").innerHTML = DD.logo(34) + `<span>DHOKHA DRISHTI</span>`;
    $("#fab").innerHTML = DD.logo(40);
    $("#links").innerHTML = NAV.map(n => `<a href="#/${n[0]}" data-r="${n[0]}">${E(tt(n[1]))}</a>`).join("") + `<a href="#/settings" data-r="settings">⚙</a>`;
    $("#langbtn").textContent = DD.lang === "en" ? "हिं" : "EN";
    document.documentElement.lang = DD.lang;
  }
  function markNav(r) { document.querySelectorAll("#links a").forEach(a => a.classList.toggle("on", a.dataset.r === r)); $("#links").classList.remove("open"); }

  /* ---- router ----------------------------------------------------------- */
  async function route() {
    const h = location.hash || "#/";
    if (!h.startsWith("#/")) { // in-page anchor like #features
      if (!$("#app .hero")) { await show("", []); }
      const t = document.getElementById(h.slice(1)); if (t) t.scrollIntoView({ behavior: DD.reduced() ? "auto" : "smooth" }); return;
    }
    const [r, ...p] = h.slice(2).split("/");
    await show(r, p);
  }
  async function show(r, p) {
    const key = PAGES[r] || "home", page = DD.pages[key]; markNav(r);
    app.innerHTML = `<div class="page wrap muted">…</div>`;
    try {
      app.innerHTML = await page.render(p);
      scrollTo(0, 0); DD.fx.reveal(app);
      if (page.after) await page.after(app);
      if (key === "results" && DD.pendingAlert) { showAlert(page.r); DD.pendingAlert = false; }
    } catch (e) { app.innerHTML = `<div class="page wrap"><div class="glass pad"><h3>Something went wrong</h3><p class="err">${E(e.message)}</p><a class="btn ghost sm" href="#/scan" style="margin-top:12px">Back to scanner</a></div></div>`; }
  }
  addEventListener("hashchange", route);

  /* ---- alerts ----------------------------------------------------------- */
  function showAlert(r) {
    const d = document.createElement("div"); d.innerHTML = DD.alertHTML(r.level, r); const a = d.firstChild; toasts.prepend(a);
    if (r.level === "low") setTimeout(() => dismiss(a), 14000);
  }
  function dismiss(a) { if (!a || !a.isConnected) return; a.classList.add("out"); setTimeout(() => a.remove(), 300); }
  function errorToast(msg) {
    const d = document.createElement("div"); d.innerHTML = `<div class="alert suspicious" role="alert"><div class="ai">!</div><h4>Could not scan</h4><p>${E(msg)}</p><button class="btn sm ghost" data-act="dismiss">${E(tt("dismiss"))}</button><div class="scanbar"></div></div>`;
    const a = d.firstChild; toasts.prepend(a); setTimeout(() => dismiss(a), 9000);
  }

  /* ---- scan flow ---------------------------------------------------------- */
  const STEPS = ["Validating the link", "Blocking private / local addresses", "Analysing URL structure", "Checking brand look-alikes", "Looking up DNS & domain age", "Verifying HTTPS certificate", "Asking threat-intelligence services", "Calculating risk score"];
  let scanning = false;
  DD.scan = async function (raw) {
    raw = (raw || "").trim(); if (!raw || scanning) return; scanning = true;
    const ov = document.createElement("div"); ov.className = "scanning";
    ov.innerHTML = `<div class="panel glass pad"><div class="radar"><i></i></div><h3>${E(tt("scanning"))}</h3><p class="muted small" style="word-break:break-all">${E(raw.slice(0, 120))}</p><ul class="chk">${STEPS.map(s => `<li><b></b>${E(s)}</li>`).join("")}</ul><div class="bar"><i></i></div></div>`;
    document.body.appendChild(ov);
    const lis = [...ov.querySelectorAll("li")], bar = $(".bar i", ov); let i = 0, stop = false;
    const paint = () => { lis.forEach((li, k) => { li.className = k < i ? "done" : k === i ? "run" : ""; li.firstChild.textContent = k < i ? "✔" : ""; }); bar.style.width = Math.min(95, i / lis.length * 100) + "%"; };
    paint();
    const timer = setInterval(() => { if (i < lis.length - 1) { i++; paint(); } }, DD.reduced() ? 300 : 700);
    try {
      const r = await DD.api("/scan", { method: "POST", body: { url: raw, lang: DD.lang } });
      clearInterval(timer); i = lis.length; paint(); bar.style.width = "100%";
      await new Promise(res => setTimeout(res, DD.reduced() ? 50 : 450));
      ov.remove(); DD.pendingAlert = true;
      if (location.hash === "#/results/" + r.id) route(); else location.hash = "#/results/" + r.id;
    } catch (e) { clearInterval(timer); ov.remove(); errorToast(e.message); }
    finally { scanning = false; }
  };

  /* ---- modal ----------------------------------------------------------------- */
  function modal(html) { const m = $("#modal-root"); m.innerHTML = `<div class="modal" data-act="modal-bg"><div class="glass pad">${html}</div></div>`; return m; }
  function closeModal() { $("#modal-root").innerHTML = ""; }

  /* ---- actions ----------------------------------------------------------------- */
  const A = {
    dismiss: el => dismiss(el.closest(".alert")),
    "modal-bg": (el, e) => { if (e.target === el) closeModal(); },
    "open-report": el => { dismiss(el.closest(".alert")); location.hash = "#/results/" + el.dataset.id; },
    fill: (el, e) => { e.preventDefault(); $("#scan-in").value = el.dataset.v; $("#scan-in").focus(); },
    "scan-text": el => DD.scan(el.dataset.v),
    "ask-scan": () => { openDock(true); },
    "report-link": el => { const m = modal(`<h3>${E(tt("report_link"))}</h3><p class="muted small" style="margin:8px 0 14px;word-break:break-all">${E(el.dataset.url)}</p><select class="field" id="rcat">${["job", "shopping", "payment", "login", "identity", "investment", "support", "malware", "other"].map(c => `<option>${c}</option>`).join("")}</select><textarea class="field" id="rnote" maxlength="500" placeholder="What made it suspicious? (optional)" style="margin-top:10px;min-height:80px"></textarea><p class="muted small" style="margin-top:8px">Reports are reviewed by a moderator before they affect any scan.</p><div class="row" style="margin-top:14px"><button class="btn primary sm" data-act="send-report" data-url="${E(el.dataset.url)}">Send report</button><button class="btn ghost sm" data-act="close-modal">Cancel</button></div><p class="err" id="rerr"></p>`); },
    "send-report": async el => { try { const r = await DD.api("/community-report", { method: "POST", body: { url: el.dataset.url, category: $("#rcat").value, note: $("#rnote").value } }); $("#modal-root .glass").innerHTML = `<h3>Thank you</h3><p class="muted" style="margin:10px 0 14px">${E(r.message)}</p><button class="btn ghost sm" data-act="close-modal">Close</button>`; } catch (e) { $("#rerr").textContent = e.message; } },
    "close-modal": closeModal,
    "del-one": async el => { await DD.api("/scans/" + el.dataset.id, { method: "DELETE" }); location.hash = "#/history"; },
    "del-row": async el => { await DD.api("/scans/" + el.dataset.id, { method: "DELETE" }); route(); },
    "clear-all": async () => { if (confirm(tt("clear_q"))) { await DD.api("/scans", { method: "DELETE" }); route(); } },
    "dash-days": el => { DD.pages.dashboard.days = el.dataset.v; route(); },
    "dash-risk": el => { DD.pages.dashboard.risk = el.dataset.v; route(); },
    "hist-risk": el => { DD.pages.history.risk = el.dataset.v; route(); },
    lang: el => setLang(el.dataset.v),
    reduce: () => { const on = !document.documentElement.classList.contains("reduce"); document.documentElement.classList.toggle("reduce", on); localStorage.setItem("dd_reduce", on ? "1" : "0"); route(); },
    export: async () => { const l = await DD.api("/scans"); const full = await Promise.all(l.scans.map(s => DD.api("/scans/" + s.id))); const b = new Blob([JSON.stringify(full, null, 2)], { type: "application/json" }); const a = document.createElement("a"); a.href = URL.createObjectURL(b); a.download = "dhokha-drishti-history.json"; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000); },
    "clear-chat": () => { localStorage.removeItem(DD.chat.key); alert("Chat history cleared."); },
    quiz: el => { const L = DD.LESSONS[+el.dataset.l], ok = +el.dataset.k === L.q[2]; const q = el.closest(".q"); q.querySelectorAll("button").forEach((b, k) => { b.classList.toggle("ok", k === L.q[2]); b.classList.toggle("no", k === +el.dataset.k && !ok); }); $("#qa-" + el.dataset.l).textContent = (ok ? "Correct! " : "Not quite. ") + L.q[3]; },
  };
  document.addEventListener("click", e => { const el = e.target.closest("[data-act]"); if (!el) return; const f = A[el.dataset.act]; if (f) f(el, e); });
  document.addEventListener("submit", async e => {
    const f = e.target.closest("form[data-form]"); if (!f) return; e.preventDefault();
    if (f.dataset.form === "scan") DD.scan(f.url.value);
    if (f.dataset.form === "contact") {
      try { await DD.api("/contact", { method: "POST", body: { name: f.name.value, email: f.email.value, message: f.message.value } }); f.innerHTML = `<h3>Message sent</h3><p class="muted">Thank you, the team will get back to you.</p>`; }
      catch (err) { $("#cerr").textContent = err.message; }
    }
  });

  /* ---- chat dock ----------------------------------------------------------------- */
  const dock = $("#chatdock"); let mounted = false;
  function openDock(force) { if (!mounted) { dock.innerHTML = `<div class="row" style="justify-content:space-between;padding:0 4px 6px"><b>NIGAAH AI</b><button class="btn sm ghost" id="dockx" aria-label="Close">✕</button></div><div id="dockchat"></div>`; DD.chat.mount($("#dockchat")); $("#dockx").onclick = () => dock.classList.remove("open"); mounted = true; } dock.classList.toggle("open", force === true ? true : !dock.classList.contains("open")); }
  $("#fab").onclick = () => { if (location.hash === "#/assistant") return; openDock(); };

  /* ---- language / reduce motion -------------------------------------------------------- */
  function setLang(l) { DD.lang = l; localStorage.setItem("dd_lang", l); mounted = false; dock.classList.remove("open"); chrome(); route(); }
  $("#langbtn").onclick = () => setLang(DD.lang === "en" ? "hi" : "en");
  $("#burger").onclick = () => $("#links").classList.toggle("open");
  if (localStorage.getItem("dd_reduce") === "1") document.documentElement.classList.add("reduce");

  /* ---- share target (?url= / ?text=) ---------------------------------------------------------- */
  (function share() {
    const q = new URLSearchParams(location.search); if (![...q.keys()].length) return;
    const blob = [q.get("url"), q.get("text"), q.get("title")].filter(Boolean).join(" ");
    const m = blob.match(/https?:\/\/[^\s]+/i) || blob.match(/\b[\w-]+(\.[\w-]+)+(\/[^\s]*)?/);
    if (m) { DD.prefill = m[0]; history.replaceState(null, "", "/#/scan"); }
  })();

  /* ---- boot -------------------------------------------------------------------------------------- */
  chrome(); DD.fx.particles(); route();
  if ("serviceWorker" in navigator) navigator.serviceWorker.register("/sw.js").catch(() => {});
})();
