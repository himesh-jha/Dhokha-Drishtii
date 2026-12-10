/* Thin API client. Each browser gets a random client id; history is scoped to it (no accounts needed). */
/* The browser extension opens report links as /?cid=<its id>. Adopt that id so extension scans show up here. */
(function () {
  const q = new URLSearchParams(location.search), c = q.get("cid");
  if (c && /^[A-Za-z0-9_-]{16,64}$/.test(c)) {
    const old = localStorage.getItem("dd_cid"); if (old && old !== c) localStorage.setItem("dd_cid_prev", old);
    localStorage.setItem("dd_cid", c); q.delete("cid"); const s = q.toString();
    history.replaceState(null, "", location.pathname + (s ? "?" + s : "") + location.hash);
  }
})();
DD.cid = (() => {
  let v = localStorage.getItem("dd_cid");
  if (!v) { v = (crypto.randomUUID ? crypto.randomUUID() : String(Math.random()).slice(2) + Date.now()).replace(/[^A-Za-z0-9-]/g, ""); if (v.length < 16) v = v.padEnd(16, "x"); localStorage.setItem("dd_cid", v); }
  return v;
})();
DD.api = async function (path, opts) {
  opts = opts || {};
  const r = await fetch("/api" + path, {
    method: opts.method || "GET",
    headers: { "Content-Type": "application/json", "X-Client-Id": DD.cid },
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  let data = {};
  try { data = await r.json(); } catch (e) { /* non-JSON error */ }
  if (!r.ok) { const e = new Error(data.error || "Request failed (" + r.status + ")"); e.code = data.code; e.status = r.status; throw e; }
  return data;
};
