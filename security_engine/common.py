"""Shared helpers for all detection modules.

Every module returns a list of *findings*. A finding is a plain dict:
  id        unique string id (used for translations / tests)
  module    which detection module produced it (A..G)
  status    pass | warn | fail | unavailable | info
  points    risk points (only counted for warn/fail)
  title     {"en": ..., "hi": ...}
  detail    {"en": ..., "hi": ...}
"""
from datetime import datetime, timezone


def T(en, hi=None):
    """Bilingual text. Add more languages here later (e.g. 'mr', 'ta')."""
    return {"en": en, "hi": hi if hi else en}


def F(fid, module, status, points, title, detail=None, category=None):
    assert status in ("pass", "warn", "fail", "unavailable", "info"), status
    return {
        "id": fid,
        "module": module,
        "status": status,
        "points": int(points) if status in ("warn", "fail") else 0,
        "title": title,
        "detail": detail or T(""),
        "category": category,
    }


def utcnow():
    return datetime.now(timezone.utc)
