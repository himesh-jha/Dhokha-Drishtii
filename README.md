# DHOKHA DRISHTI (धोखा दृष्टि) – Universal Website Security & Fraud Detector
*"Click Se Pehle, Sach Ko Pehchaano."* · IDL project · Flask + vanilla JS + Chrome extension

Scan a link → get an explainable 0–100 risk score (GREEN 0–29 · YELLOW 30–69 · RED 70–100), Link DNA, brand-impersonation radar,
fraud-category detector, trust timeline, PDF report (English/Hindi), NIGAAH AI chat, dashboard + history, QR scanner, awareness lessons,
community reporting with moderation, a Manifest V3 extension and a share-to-app (PWA) flow.

> **Honesty rules built in:** unavailable checks are shown as *unavailable* (never safe); HTTPS alone never lowers risk to "safe";
> no result is ever guaranteed; nothing is faked. A website cannot watch other apps – use the extension, share, paste or QR.

---------------------------------------------------------------------
## 1. Folder map (4-member split)
| Folder | Owner | What is inside |
|---|---|---|
| `frontend/` | Member 1 | pages, logo (`js/logo.js`), animations (`js/fx.js`), scanner UI, dashboard (`js/pages.js`, `js/app.js`, `css/app.css`) |
| `backend/`, `database/` | Member 2 | Flask app + REST API (`backend/app.py`), SQLite layer (`database/db.py`, `schema.sql`) |
| `security_engine/`, `ml_model/` | Member 3 | modules A–G, SSRF guard, scoring (`engine.py` is the single entry point `scan_url()`) |
| `browser_extension/`, `tests/`, `reports/`, `README.md`, `render.yaml` | Member 4 | extension, tests, PDF, docs, deployment |
| `ai_assistant/` | Member 2/3 | NIGAAH AI (Claude API + rule-based fallback) |

**Interfaces:** frontend ⇄ backend = JSON REST (list below). backend ⇄ engine = `scan_url(url, community_lookup, network)` returns the report dict.
Every finding is `{id, module, status(pass|warn|fail|unavailable|info), points, title{en,hi}, detail{en,hi}}`.

### REST API
`POST /api/scan` · `GET /api/scans?risk=&q=` · `GET|DELETE /api/scans/<id>` · `DELETE /api/scans` · `GET /api/stats?days=` ·
`GET /api/scans/<id>/report.pdf?cid=&lang=` · `POST /api/assistant` · `POST /api/community-report` · `POST /api/contact` ·
`GET /api/config-status` · `GET /api/health` · moderator: `GET /api/admin/reports`, `POST /api/admin/reports/<id>` (header `X-Admin-Token`).
User data endpoints need header `X-Client-Id` (random id the browser creates; there are no accounts).

---------------------------------------------------------------------
## 2. Run on your computer (Windows, VS Code)
1. Install **Python 3.12** (tick *Add python.exe to PATH*), **Git**, **VS Code**. Optional: Google Chrome.
2. Unzip the project, then in VS Code: *File → Open Folder → Dhokha-Drishti*. Open a terminal (*Terminal → New Terminal*, choose **Command Prompt** or PowerShell).
3. Create a virtual environment and install packages:
```bat
python -m venv venv
venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements-dev.txt
```
   (PowerShell blocked? run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once, or use Command Prompt.)
4. Create settings: `copy .env.example .env` (keys are optional for a first run).
5. Start: `python wsgi.py` → open **http://127.0.0.1:5000**. The database file is created automatically (`database/dhokha.db`).
6. Run the tests: `python -m pytest -q` (30 offline tests).

macOS/Linux: `python3 -m venv venv && source venv/bin/activate` then the same pip/python commands.

### Offline demo mode
Set `DD_OFFLINE=1` in `.env` to skip every network check (useful with no internet). Reports then list those checks as *unavailable*.

---------------------------------------------------------------------
## 3. API keys (all optional, all server-side only)
Put them in `.env` locally, or in Render → Environment. **Never commit `.env`.**
| Variable | Where to get it | Notes |
|---|---|---|
| `GOOGLE_SAFE_BROWSING_API_KEY` | Google Cloud Console → enable *Safe Browsing API* → Credentials → API key | The v4 Lookup API is for **non-commercial** use; check Google's terms and quota. |
| `VIRUSTOTAL_API_KEY` | virustotal.com → profile → API key | Free key = ~4 requests/min, 500/day, non-commercial. We only *look up* existing records; we never auto-submit URLs. |
| `ANTHROPIC_API_KEY` | console.anthropic.com | Enables NIGAAH AI. Model in `AI_MODEL`. Without it you get the labelled rule-based fallback. |
| `ADMIN_TOKEN` | you choose a long random string | Needed for moderating community reports. |
Check **Settings → Server status** in the app to see which are active.

### Moderate community reports (PowerShell example)
```powershell
$h=@{"X-Admin-Token"="YOUR_TOKEN"}
Invoke-RestMethod http://127.0.0.1:5000/api/admin/reports -Headers $h
Invoke-RestMethod -Method Post http://127.0.0.1:5000/api/admin/reports/1 -Headers $h -ContentType "application/json" -Body '{"status":"confirmed"}'
```
Only `confirmed` reports affect scores. Pending ones never do.

---------------------------------------------------------------------
## 4. Browser extension (Chrome / Edge, Manifest V3)
1. Start the server. 2. Open `chrome://extensions` → turn on **Developer mode** → **Load unpacked** → pick the `browser_extension` folder.
3. Click the extension → **Scan this page**, or right-click any link → **Scan link with Dhokha Drishti** (shows an animated browser notification with *View report*).
4. Deployed on Render? Extension → **Server settings** → enter your `https://….onrender.com` address → *Save & test* (Chrome asks for permission).
5. Optional **“Check links before I open them”** (off by default): clicking a link that leaves the current site is paused, that one link is scanned,
   and you choose *Continue* or *Cancel* (low-risk links continue automatically). Nothing else is read or sent.
Extension scans appear in your web history because report links carry the extension's id (`?cid=`) which the site adopts.

## 5. Share to Dhokha Drishti (Android Chrome)
Open the deployed **https** site → menu → *Install app / Add to Home screen*. Then in WhatsApp/SMS/Instagram: *Share → Dhokha Drishti*.
The link appears in the scanner box (you press Scan). Needs HTTPS, so it works on Render, not on plain `http://` LAN addresses.

## 6. Hindi PDF
The Hindi UI and Hindi report text work everywhere. For Hindi **PDFs** download *Noto Sans Devanagari* (free, SIL OFL) and save the regular
weight as `assets/fonts/NotoSansDevanagari-Regular.ttf`. Without it the PDF is produced in English and says so.

---------------------------------------------------------------------
## 7. GitHub
```bat
git init
git add .
git commit -m "Dhokha Drishti first version"
git branch -M main
git remote add origin https://github.com/YOUR-USER/Dhokha-Drishti.git
git push -u origin main
```
Create the empty repo on github.com first. Check `git status` shows no `.env` before pushing. Team workflow: one branch per member (`git checkout -b frontend-work`), open pull requests.

## 8. Deploy on Render
1. render.com → **New + → Blueprint** (uses `render.yaml`) → connect the GitHub repo → *Apply*. (Or *Web Service* manually: build `pip install -r requirements.txt`, start `gunicorn wsgi:app --workers 2 --threads 4 --timeout 60`.)
2. In the service → **Environment**, add your API keys (they are `sync: false`, so Render asks).
3. Wait for the build, open the `.onrender.com` URL. Health check: `/api/health`.
4. **Free plan notes:** the service sleeps after inactivity (first request takes ~30–60 s – open it before your demo), and the **disk is ephemeral**, so SQLite history resets on each deploy/restart.
   For persistent data attach a Render disk and set `DATABASE_PATH=/var/data/dhokha.db`, or move to Render PostgreSQL (the schema is portable; swap `database/db.py` to psycopg2/SQLAlchemy).

---------------------------------------------------------------------
## 9. How scoring works
Score = sum of points from real findings, capped at 100. Examples: IP host +35, brand impersonation +25/+40, domain < 30 days old +30,
invalid certificate +30, Google Safe Browsing hit +80, VirusTotal ≥3 malicious +70, confirmed community report +60, risky keywords +5–15, etc.
Unavailable checks add **0** and are listed + mentioned in the summary. The weights live in the modules (`security_engine/*.py`) – tune them with your test data.

## 10. Security design
SSRF: only http/https, ports 80/443 for fetching, every IP the name resolves to must be public (no loopback/private/link-local/reserved/multicast, numeric-IP tricks rejected),
each redirect hop re-validated (max 4), HEAD/headers only, 3–4 s timeouts, **no page body is ever downloaded or executed**, TLS handshake only.
Also: per-IP rate limits, 64 KB request cap, parameterised SQL, escaped HTML output, strict CSP, API keys only in env vars.
Known gap: DNS-rebinding between our check and the `requests` connection is narrowed, not eliminated – for a production deployment run the scanner in an egress-restricted network.

## 11. Testing
`python -m pytest -q` – URL validation, SSRF, safe/synthetic-phishing patterns, scoring bands, WHOIS/API failures, DB failure, history/search/delete/isolation, PDF, assistant fallback, moderation, rate limit, extension manifest/contract.
No real malicious sites are visited: phishing cases are made-up strings analysed offline.
**Not covered by automated tests (do by hand before the demo):** live Google/VirusTotal/Claude calls with your keys, real WHOIS/TLS lookups, loading the extension in Chrome, Android share target, Render deployment.

## 12. Limitations & false positives
- Keyword/impersonation rules can flag genuine sites (e.g. a legitimate young domain, a shop named like a brand, `.xyz` startups). Read the reasons.
- Brand list is limited (see `security_engine/impersonation.py`) – extend it.
- Only the address text is analysed for fraud categories, not page content.
- WHOIS is unreliable for some TLDs/rate limits → shown as unavailable.
- New scam sites may not be in any database yet. "Low risk" ≠ "safe".
- Free Render plan: sleeps & loses data on restart (see §8).
- Framer Motion is not used: the front end is plain HTML/CSS/JS (GSAP for the intro/counters, Chart.js for charts) so there is no build step; CDN scripts load from cdnjs (no SRI hashes added – add them for production).

## 13. Troubleshooting
| Problem | Fix |
|---|---|
| `python` not recognised | Re-install Python with *Add to PATH*, reopen terminal. Try `py -3.12`. |
| `venv\Scripts\activate` blocked in PowerShell | Use Command Prompt, or `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`. |
| `pip install` fails on a package | `python -m pip install --upgrade pip`, then retry. |
| Port 5000 busy | set `PORT=5001` in `.env`, and update the extension's server address. |
| Page has no fonts/charts/QR | CDN blocked/offline. Reconnect; charts, GSAP and QR need internet. |
| Every scan shows many "unavailable" | `DD_OFFLINE=1` is set, no internet, or keys missing. See Settings → Server status. |
| Extension says "Cannot reach server" | Start `python wsgi.py`; check Server settings address; reload the extension. |
| Render build fails | Check Python version (`PYTHON_VERSION`) and the build log; `requirements.txt` must be at repo root. |
| Render first load very slow | Free instance waking up. |
| History vanished on Render | Ephemeral disk (see §8). |
| 429 Too many scans | Rate limit: wait, or raise `SCAN_RATE_LIMIT`. |

## 14. Suggested demo flow (5 min)
Landing → paste a safe site (`example.com`) → paste a made-up look-alike (`http://paypa1-secure-login.xyz/verify`) → show popup, score reasons, Link DNA, PDF →
ask NIGAAH "why is this suspicious?" → QR upload → dashboard filters → extension right-click scan → Hindi toggle → limitations slide (honesty is a strength).
