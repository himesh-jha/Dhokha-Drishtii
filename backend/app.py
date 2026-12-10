"""Dhokha Drishti - Flask application (REST API + static frontend)."""
import collections
import hmac
import io
import os
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dotenv import load_dotenv  # noqa: E402

load_dotenv(ROOT / ".env")

from flask import Flask, abort, jsonify, request, send_file, send_from_directory  # noqa: E402
from werkzeug.exceptions import HTTPException  # noqa: E402
from werkzeug.middleware.proxy_fix import ProxyFix  # noqa: E402

from ai_assistant.assistant import answer  # noqa: E402
from database import db  # noqa: E402
from reports.pdf_report import build_pdf, hindi_available  # noqa: E402
from security_engine.engine import config_status, scan_url  # noqa: E402
from security_engine.ssrf import UnsafeURL, normalize_url  # noqa: E402

CID_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
CATEGORIES = {"job", "shopping", "payment", "login", "identity", "investment", "support", "malware", "other"}
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$")


def create_app(test_config=None):
    app = Flask(__name__, static_folder=None)
    app.config.update(
        MAX_CONTENT_LENGTH=64 * 1024,
        SCAN_LIMIT=int(os.getenv("SCAN_RATE_LIMIT", "20")),      # scans per window per IP
        SCAN_WINDOW=int(os.getenv("SCAN_RATE_WINDOW", "300")),   # seconds
        ADMIN_TOKEN=os.getenv("ADMIN_TOKEN", ""),
    )
    if test_config:
        app.config.update(test_config)
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)  # Render sits behind a proxy
    try:
        from flask_cors import CORS
        origins = [o.strip() for o in os.getenv("CORS_ORIGINS", "").split(",") if o.strip()]
        CORS(app, resources={r"/api/*": {"origins": origins or []}}, allow_headers=["Content-Type", "X-Client-Id", "X-Admin-Token"])
    except ImportError:  # CORS is only needed if the frontend is hosted on another origin
        pass
    db.init_db()
    hits = collections.defaultdict(collections.deque)

    def limited(key, limit, window):
        now, q = time.time(), hits[key]
        while q and q[0] < now - window:
            q.popleft()
        if len(q) >= limit:
            return True
        q.append(now)
        return False

    def cid():
        v = request.headers.get("X-Client-Id") or request.args.get("cid", "")
        if not CID_RE.match(v):
            abort(400, "Missing or invalid client id.")
        return v

    @app.after_request
    def headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if not request.path.startswith("/api/"):
            resp.headers["Content-Security-Policy"] = (
                "default-src 'self'; script-src 'self' https://cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
                "font-src https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
        if request.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.errorhandler(HTTPException)
    def http_err(e):
        if request.path.startswith("/api/"):
            return jsonify(error=e.description or e.name), e.code
        return e

    @app.errorhandler(Exception)
    def any_err(e):
        app.logger.exception("Unhandled error")
        return jsonify(error="Something went wrong on the server. Please try again."), 500

    # ---------------------------------------------------------------- API
    @app.get("/api/health")
    def health():
        return jsonify(status="ok", service="dhokha-drishti")

    @app.get("/api/config-status")
    def cfg():
        s = config_status()
        s["hindi_pdf"] = hindi_available()
        s["ml_model"] = (ROOT / "ml_model" / "model.joblib").exists()
        return jsonify(s)

    @app.post("/api/scan")
    def api_scan():
        client = cid()
        ip = request.remote_addr or "?"
        if limited(("scan", ip), app.config["SCAN_LIMIT"], app.config["SCAN_WINDOW"]):
            return jsonify(error="Too many scans. Please wait a few minutes and try again.", code="rate_limited"), 429
        data = request.get_json(silent=True) or {}
        try:
            result = scan_url(data.get("url"), community_lookup=db.is_confirmed_threat, network=app.config.get("NETWORK"))
        except UnsafeURL as e:
            return jsonify(error=str(e), code="unsafe_url"), 400
        except ValueError as e:
            return jsonify(error=str(e), code="invalid_url"), 400
        result["id"] = db.save_scan(client, result)
        return jsonify(result)

    @app.get("/api/scans")
    def api_list():
        return jsonify(scans=db.list_scans(cid(), request.args.get("risk"), (request.args.get("q") or "")[:100]))

    @app.get("/api/scans/<int:sid>")
    def api_get(sid):
        r = db.get_scan(cid(), sid)
        return jsonify(r) if r else (jsonify(error="Report not found."), 404)

    @app.delete("/api/scans/<int:sid>")
    def api_del(sid):
        return jsonify(deleted=db.delete_scan(cid(), sid))

    @app.delete("/api/scans")
    def api_clear():
        return jsonify(deleted=db.clear_scans(cid()))

    @app.get("/api/stats")
    def api_stats():
        days = request.args.get("days", type=int)
        return jsonify(db.stats(cid(), days if days in (7, 30, 90) else None))

    @app.get("/api/scans/<int:sid>/report.pdf")
    def api_pdf(sid):
        r = db.get_scan(cid(), sid)
        if not r:
            abort(404, "Report not found.")
        lang = "hi" if request.args.get("lang") == "hi" else "en"
        return send_file(io.BytesIO(build_pdf(r, lang)), mimetype="application/pdf", as_attachment=True, download_name=f"dhokha-drishti-report-{sid}.pdf")

    @app.post("/api/assistant")
    def api_assistant():
        client = cid()
        if limited(("chat", request.remote_addr or "?"), 40, 300):
            return jsonify(error="Too many messages. Please slow down."), 429
        d = request.get_json(silent=True) or {}
        msg = (d.get("message") or "").strip()
        if not msg:
            abort(400, "Message is empty.")
        scan = db.get_scan(client, int(d["scan_id"])) if str(d.get("scan_id", "")).isdigit() else None
        return jsonify(answer(msg, d.get("history"), scan, d.get("lang", "en")))

    @app.post("/api/community-report")
    def api_report():
        cid()
        if limited(("report", request.remote_addr or "?"), 10, 3600):
            return jsonify(error="Report limit reached. Try again later."), 429
        d = request.get_json(silent=True) or {}
        try:
            p = normalize_url(d.get("url"))
        except ValueError as e:
            return jsonify(error=str(e)), 400
        cat = d.get("category") if d.get("category") in CATEGORIES else "other"
        from security_engine.url_intel import split_host
        rid = db.add_report(p["url"], split_host(p["host_ascii"])["registered"], cat, (d.get("note") or "")[:500])
        return jsonify(id=rid, status="pending", message="Thanks! Reports are reviewed by a moderator before they affect any scan.")

    @app.post("/api/contact")
    def api_contact():
        if limited(("contact", request.remote_addr or "?"), 5, 3600):
            return jsonify(error="Too many messages. Try later."), 429
        d = request.get_json(silent=True) or {}
        name, email, msg = (d.get("name") or "").strip()[:100], (d.get("email") or "").strip()[:200], (d.get("message") or "").strip()[:2000]
        if not name or not msg or not EMAIL_RE.match(email):
            return jsonify(error="Please fill in your name, a valid email and a message."), 400
        db.add_contact(name, email, msg)
        return jsonify(ok=True)

    # ---- moderator endpoints (need ADMIN_TOKEN) ---------------------------
    def admin():
        tok = app.config["ADMIN_TOKEN"]
        if not tok or not hmac.compare_digest(request.headers.get("X-Admin-Token", ""), tok):
            abort(403, "Admin token required.")

    @app.get("/api/admin/reports")
    def admin_list():
        admin()
        return jsonify(reports=db.list_reports(request.args.get("status", "pending")))

    @app.post("/api/admin/reports/<int:rid>")
    def admin_set(rid):
        admin()
        status = (request.get_json(silent=True) or {}).get("status")
        if status not in ("confirmed", "rejected", "pending"):
            abort(400, "status must be confirmed, rejected or pending")
        return jsonify(updated=db.set_report_status(rid, status))

    # ---------------------------------------------------------- frontend
    FRONT = ROOT / "frontend"

    @app.get("/")
    def index():
        return send_from_directory(FRONT, "index.html")

    @app.get("/<path:p>")
    def static_files(p):
        if p.startswith("api/"):
            abort(404)
        return send_from_directory(FRONT, p)

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "5000")), debug=os.getenv("FLASK_DEBUG") == "1")
