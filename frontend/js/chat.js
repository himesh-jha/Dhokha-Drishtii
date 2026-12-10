/* NIGAAH AI chat component. Used on the AI page and in the floating dock. History kept in localStorage (this browser only). */
DD.chat = {
  key: "dd_chat",
  load() { try { return JSON.parse(localStorage.getItem(this.key)) || []; } catch (e) { return []; } },
  save(h) { try { localStorage.setItem(this.key, JSON.stringify(h.slice(-40))); } catch (e) {} },
  scanId: null,
  SUGG: { en: ["What is phishing?", "How do I spot a fake job site?", "Why did my last scan get this score?", "I already entered my password – what now?"],
          hi: ["फ़िशिंग क्या है?", "नकली जॉब साइट कैसे पहचानें?", "मेरे आखिरी स्कैन का यह स्कोर क्यों?", "मैंने पासवर्ड डाल दिया – अब क्या करूँ?"] },
  mount(el) {
    el.innerHTML = `<div class="chat glass"><div class="msgs" id="msgs" aria-live="polite"></div>
      <div class="sugg" id="sugg"></div>
      <div class="chatin"><input id="cin" maxlength="1000" placeholder="${DD.esc(DD.t("chat_ph"))}" aria-label="Message"><button class="btn primary sm" id="csend">➤</button><button class="btn ghost sm" id="cclear" title="${DD.esc(DD.t("chat_clear"))}">🗑</button></div></div>`;
    const msgs = el.querySelector("#msgs"), input = el.querySelector("#cin"), self = this;
    let hist = this.load();
    const bubble = (role, text, meta) => {
      const d = document.createElement("div"); d.className = "b " + (role === "user" ? "u" : "a"); d.textContent = text;
      if (meta) { const s = document.createElement("small"); s.textContent = meta; d.appendChild(s); }
      msgs.appendChild(d); msgs.scrollTop = msgs.scrollHeight; return d;
    };
    const render = () => { msgs.innerHTML = ""; bubble("assistant", DD.t("chat_hello")); hist.forEach(m => bubble(m.role, m.content, m.meta)); };
    const sugg = el.querySelector("#sugg");
    sugg.innerHTML = (this.SUGG[DD.lang] || this.SUGG.en).map(s => `<button class="chip" type="button">${DD.esc(s)}</button>`).join("");
    sugg.addEventListener("click", e => { if (e.target.classList.contains("chip")) { input.value = e.target.textContent; send(); } });
    const typeOut = (node, text, meta) => new Promise(res => {
      if (DD.reduced()) { node.textContent = text; res(); return; }
      let i = 0; const step = Math.max(2, Math.ceil(text.length / 140));
      const t = setInterval(() => { i += step; node.textContent = text.slice(0, i); msgs.scrollTop = msgs.scrollHeight; if (i >= text.length) { clearInterval(t); res(); } }, 16);
    }).then(() => { if (meta) { const s = document.createElement("small"); s.textContent = meta; node.appendChild(s); } });
    async function send() {
      const text = input.value.trim(); if (!text) return; input.value = "";
      bubble("user", text);
      const wait = bubble("assistant", ""); wait.innerHTML = '<span class="typing"><i></i><i></i><i></i></span>';
      try {
        const r = await DD.api("/assistant", { method: "POST", body: { message: text, history: hist.map(({ role, content }) => ({ role, content })), scan_id: self.scanId, lang: DD.lang } });
        const meta = r.source === "ai" ? "NIGAAH AI" : "Rule-based fallback" + (r.note ? " – " + r.note : "");
        wait.textContent = ""; await typeOut(wait, r.reply, meta);
        hist.push({ role: "user", content: text }, { role: "assistant", content: r.reply, meta }); self.save(hist);
      } catch (e) { wait.textContent = "⚠ " + e.message; }
    }
    el.querySelector("#csend").onclick = send;
    input.addEventListener("keydown", e => { if (e.key === "Enter") send(); });
    el.querySelector("#cclear").onclick = () => { hist = []; this.save(hist); render(); };
    render();
  },
};
