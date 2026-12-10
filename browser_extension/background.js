// Dhokha Drishti service worker (Manifest V3).
// Privacy: this worker only scans a URL when (a) you press "Scan this page" in the popup,
// (b) you right-click a link and choose "Scan link", or (c) you switched on the optional
// "Check links before I open them" mode, in which case only the link you click is sent.
const DEFAULT_BASE = "http://127.0.0.1:5000";
const notifTargets = {};

async function settings() {
  const s = await chrome.storage.local.get(["base", "cid"]);
  let cid = s.cid;
  if (!cid) { cid = (crypto.randomUUID() + "").replace(/-/g, "") ; await chrome.storage.local.set({ cid }); }
  return { base: (s.base || DEFAULT_BASE).replace(/\/+$/, ""), cid };
}

async function scan(url) {
  if (!/^https?:\/\//i.test(url)) throw new Error("Only http(s) links can be scanned.");
  const { base, cid } = await settings();
  let r;
  try {
    r = await fetch(base + "/api/scan", { method: "POST", headers: { "Content-Type": "application/json", "X-Client-Id": cid }, body: JSON.stringify({ url, lang: "en" }) });
  } catch (e) { throw new Error("Cannot reach the Dhokha Drishti server at " + base + ". Is it running? (Extension options → server address)"); }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || "Scan failed (HTTP " + r.status + ")");
  data.report_url = base + "/?cid=" + encodeURIComponent(cid) + "#/results/" + data.id;
  return data;
}

function notify(res) {
  const a = res.alert, title = a.title.en + "  " + res.domain + " (" + res.score + "/100)";
  chrome.notifications.create({ type: "basic", iconUrl: "icons/icon128.png", title, message: a.message.en, priority: res.level === "high" ? 2 : 1, requireInteraction: res.level !== "low",
    buttons: [{ title: "View report" }, { title: "Dismiss" }] }, id => { notifTargets[id] = res.report_url; });
}
function notifyError(msg) { chrome.notifications.create({ type: "basic", iconUrl: "icons/icon128.png", title: "Dhokha Drishti", message: msg }); }

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({ id: "dd-link", title: "Scan link with Dhokha Drishti", contexts: ["link"] });
  chrome.contextMenus.create({ id: "dd-page", title: "Scan this page with Dhokha Drishti", contexts: ["page"] });
});
chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  const url = info.menuItemId === "dd-link" ? info.linkUrl : (info.pageUrl || (tab && tab.url));
  try { notify(await scan(url)); } catch (e) { notifyError(e.message); }
});
chrome.notifications.onButtonClicked.addListener((id, i) => { if (i === 0 && notifTargets[id]) chrome.tabs.create({ url: notifTargets[id] }); chrome.notifications.clear(id); });
chrome.notifications.onClicked.addListener(id => { if (notifTargets[id]) chrome.tabs.create({ url: notifTargets[id] }); chrome.notifications.clear(id); });

// Messages from the popup and the content script.
chrome.runtime.onMessage.addListener((msg, _sender, send) => {
  if (msg && msg.type === "scan") { scan(msg.url).then(r => send({ ok: true, result: r }), e => send({ ok: false, error: e.message })); return true; }
  if (msg && msg.type === "open") { chrome.tabs.create({ url: msg.url }); return false; }
  return false;
});
