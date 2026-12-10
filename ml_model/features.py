"""URL -> numeric features. Pure Python, no extra dependencies."""
import math
import re
from collections import Counter
from urllib.parse import urlparse

FEATURE_NAMES = [
    "url_len", "host_len", "path_len", "query_len", "dots", "hyphens", "digits", "digit_ratio", "special_chars",
    "subdomain_count", "has_ip", "has_at", "has_port", "is_https", "entropy", "kw_count", "pct_encoded", "double_slash_path",
]
KW = ("login", "signin", "verify", "secure", "account", "update", "bank", "confirm", "wallet", "free", "bonus", "kyc", "otp")


def _entropy(s):
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())


def extract(url):
    u = urlparse(url if "://" in url else "http://" + url)
    host, path, q = (u.hostname or ""), u.path, u.query
    labels = host.split(".")
    low = url.lower()
    return [
        len(url), len(host), len(path), len(q), url.count("."), url.count("-"), sum(c.isdigit() for c in url),
        sum(c.isdigit() for c in url) / max(1, len(url)), len(re.findall(r"[^A-Za-z0-9./:\-_?=&%]", url)),
        max(0, len(labels) - 2), int(bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", host))), int("@" in url), int(u.port is not None),
        int(u.scheme == "https"), _entropy(host), sum(k in low for k in KW), url.count("%"), int("//" in path),
    ]
