const $ = id => document.getElementById(id);
chrome.storage.local.get(["base", "cid"]).then(s => { $("base").value = s.base || "http://127.0.0.1:5000"; $("cid").textContent = s.cid || "(created on first scan)"; });
$("save").onclick = async () => {
  const msg = $("msg"); msg.className = ""; msg.textContent = "";
  let u; try { u = new URL($("base").value.trim()); if (!/^https?:$/.test(u.protocol)) throw 0; } catch { msg.className = "err"; msg.textContent = "Enter a valid http(s) address."; return; }
  const base = u.origin;
  try { const granted = await chrome.permissions.request({ origins: [base + "/*"] }); if (!granted) { msg.className = "err"; msg.textContent = "Permission to contact that server was not granted."; return; } } catch (e) { /* already covered by host_permissions */ }
  await chrome.storage.local.set({ base });
  try { const r = await fetch(base + "/api/health"); const j = await r.json(); msg.textContent = j.status === "ok" ? "Saved. Server reachable ✔" : "Saved, but the server answered unexpectedly."; }
  catch { msg.className = "err"; msg.textContent = "Saved, but the server is not reachable right now."; }
};
