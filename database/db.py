"""Tiny data-access layer (sqlite3). Every query is parameterised."""
import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def db_path():
    return os.getenv("DATABASE_PATH") or str(ROOT / "database" / "dhokha.db")


def conn():
    c = sqlite3.connect(db_path(), timeout=10)
    c.row_factory = sqlite3.Row
    return c


def init_db():
    Path(db_path()).parent.mkdir(parents=True, exist_ok=True)
    with conn() as c:
        c.executescript((ROOT / "database" / "schema.sql").read_text(encoding="utf-8"))


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ---- scans -----------------------------------------------------------------
def save_scan(cid, r):
    with conn() as c:
        cur = c.execute(
            "INSERT INTO scans (client_id,url,domain,score,level,result_json,created_at) VALUES (?,?,?,?,?,?,?)",
            (cid, r["url"], r["domain"], r["score"], r["level"], json.dumps(r, ensure_ascii=False), r["scanned_at"]),
        )
        return cur.lastrowid


def _row(row, full=False):
    d = {"id": row["id"], "url": row["url"], "domain": row["domain"], "score": row["score"], "level": row["level"], "scanned_at": row["created_at"]}
    if full:
        d = json.loads(row["result_json"])
        d["id"] = row["id"]
    return d


def list_scans(cid, risk=None, q=None, limit=200):
    sql, args = "SELECT * FROM scans WHERE client_id=?", [cid]
    if risk in ("low", "suspicious", "high"):
        sql += " AND level=?"
        args.append(risk)
    if q:
        sql += " AND (url LIKE ? OR domain LIKE ?)"
        args += [f"%{q}%", f"%{q}%"]
    sql += " ORDER BY id DESC LIMIT ?"
    args.append(limit)
    with conn() as c:
        return [_row(r) for r in c.execute(sql, args)]


def get_scan(cid, sid):
    with conn() as c:
        row = c.execute("SELECT * FROM scans WHERE id=? AND client_id=?", (sid, cid)).fetchone()
    return _row(row, full=True) if row else None


def delete_scan(cid, sid):
    with conn() as c:
        return c.execute("DELETE FROM scans WHERE id=? AND client_id=?", (sid, cid)).rowcount > 0


def clear_scans(cid):
    with conn() as c:
        return c.execute("DELETE FROM scans WHERE client_id=?", (cid,)).rowcount


def stats(cid, days=None):
    sql, args = "SELECT level, created_at, result_json FROM scans WHERE client_id=?", [cid]
    if days:
        sql += " AND created_at >= ?"
        args.append((datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds"))
    levels = {"low": 0, "suspicious": 0, "high": 0}
    per_day, cats = {}, {}
    with conn() as c:
        rows = c.execute(sql, args).fetchall()
        global_total = c.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
    for r in rows:
        levels[r["level"]] = levels.get(r["level"], 0) + 1
        day = r["created_at"][:10]
        per_day[day] = per_day.get(day, 0) + 1
        try:
            res = json.loads(r["result_json"])
        except ValueError:
            continue
        for cat in res.get("fraud_categories", []):
            if cat["score"] >= 40:
                cats[cat["key"]] = cats.get(cat["key"], 0) + 1
        if res.get("impersonation"):
            cats["impersonation"] = cats.get("impersonation", 0) + 1
        if any(f["id"] in ("gsb_hit", "vt_malicious", "vt_suspicious", "community_hit") for f in res.get("findings", [])):
            cats["malware_listed"] = cats.get("malware_listed", 0) + 1
    return {"total": len(rows), "levels": levels, "per_day": dict(sorted(per_day.items())), "threat_categories": cats, "global_total": global_total}


# ---- community reports -------------------------------------------------------
def add_report(url, domain, category, note):
    with conn() as c:
        return c.execute("INSERT INTO community_reports (url,domain,category,note,status,created_at) VALUES (?,?,?,?, 'pending', ?)",
                         (url, domain, category, note, _now())).lastrowid


def list_reports(status="pending"):
    with conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM community_reports WHERE status=? ORDER BY id DESC LIMIT 200", (status,))]


def set_report_status(rid, status):
    with conn() as c:
        return c.execute("UPDATE community_reports SET status=? WHERE id=?", (status, rid)).rowcount > 0


def is_confirmed_threat(domain):
    with conn() as c:
        row = c.execute("SELECT category FROM community_reports WHERE domain=? AND status='confirmed' LIMIT 1", (domain,)).fetchone()
    return row["category"] if row else None


# ---- contact -------------------------------------------------------------------
def add_contact(name, email, message):
    with conn() as c:
        c.execute("INSERT INTO contact_messages (name,email,message,created_at) VALUES (?,?,?,?)", (name, email, message, _now()))
