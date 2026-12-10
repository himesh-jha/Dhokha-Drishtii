"""Safe redirect tracing: every hop is re-validated against the SSRF rules.
Only headers are read (HEAD, or a streamed GET that is closed immediately)."""
from urllib.parse import urljoin

import requests

from .common import F, T
from .ssrf import UnsafeURL, check_host_allowed, normalize_url
from .url_intel import SHORTENERS, split_host

UA = {"User-Agent": "DhokhaDrishti-LinkChecker/1.0 (+educational project; header-only)"}
MAX_HOPS = 4


def trace(p):
    """Return (findings, final_url_or_None, chain)."""
    M = "A"
    chain, cur = [], p["url"]
    try:
        for _ in range(MAX_HOPS + 1):
            np_ = normalize_url(cur)
            check_host_allowed(np_["host_ascii"])
            if np_["port"] not in (None, 80, 443):
                return [F("redir_na", M, "unavailable", 0, T("Redirect check skipped (non-standard port)", "रीडायरेक्ट जाँच छोड़ी गई (असामान्य पोर्ट)"))], None, chain
            r = requests.head(cur, allow_redirects=False, timeout=(3, 4), headers=UA)
            if r.status_code in (403, 405, 501):
                r.close()
                r = requests.get(cur, allow_redirects=False, timeout=(3, 4), headers=UA, stream=True)
            r.close()
            chain.append({"url": cur, "status": r.status_code})
            loc = r.headers.get("Location")
            if r.status_code in (301, 302, 303, 307, 308) and loc:
                cur = urljoin(cur, loc)
                continue
            break
        else:
            return [F("redir_many", M, "warn", 12, T(f"Redirects more than {MAX_HOPS} times", f"{MAX_HOPS} से अधिक बार रीडायरेक्ट"))], cur, chain
    except UnsafeURL:
        return [F("redir_private", M, "fail", 30, T("Redirects to a private/internal address", "निजी/आंतरिक पते पर रीडायरेक्ट"))], None, chain
    except ValueError:
        return [F("redir_bad", M, "warn", 10, T("Redirects to an invalid address", "अमान्य पते पर रीडायरेक्ट"))], None, chain
    except requests.RequestException as e:
        return [F("redir_na", M, "unavailable", 0, T("Redirect check unavailable (server did not respond)", "रीडायरेक्ट जाँच उपलब्ध नहीं (सर्वर ने उत्तर नहीं दिया)"), T(type(e).__name__))], None, chain
    if len(chain) == 1:
        return [F("redir_none", M, "pass", 0, T("No redirect detected", "कोई रीडायरेक्ट नहीं"))], None, chain
    a, b = split_host(p["host_ascii"])["registered"], split_host(normalize_url(cur)["host_ascii"])["registered"]
    final = normalize_url(cur)["url"]
    if a != b:
        short = a in SHORTENERS
        return [F("redir_cross", M, "info" if short else "warn", 0 if short else 10,
                  T(f"Redirects to a different site: {b}", f"दूसरी साइट पर रीडायरेक्ट: {b}"),
                  T("The destination was analysed as well (see 'Redirect destination' items).", "गंतव्य का भी विश्लेषण किया गया (नीचे 'रीडायरेक्ट गंतव्य' देखें)।"))], final, chain
    return [F("redir_same", M, "pass", 0, T("Redirects stay on the same site", "रीडायरेक्ट उसी साइट पर रहते हैं"))], final if final != p["url"] else None, chain
