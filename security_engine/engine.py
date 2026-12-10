"""Orchestrates all detection modules and builds the explainable report."""
import os
from concurrent.futures import ThreadPoolExecutor

from . import domain_intel, fraud, impersonation, redirects, scoring, ssl_check, threat_intel, url_intel
from .common import F, T, utcnow
from .ssrf import check_host_allowed, normalize_url

config_status = threat_intel.config_status


def _safe(fn, fid, module, label, *a, **k):
    """A crashing check becomes 'unavailable' - it is never silently treated as safe."""
    try:
        return fn(*a, **k)
    except Exception as e:  # noqa: BLE001
        return [F(fid, module, "unavailable", 0, T(f"{label} failed unexpectedly", f"{label} अप्रत्याशित रूप से विफल"), T(type(e).__name__))]


def _ml(url):
    try:
        from ml_model.predict import predict
        res = predict(url)
    except Exception:
        res = {"available": False, "reason": "ML module not installed."}
    if not res.get("available"):
        return [F("ml_na", "ML", "unavailable", 0, T("ML classifier not trained / not enabled", "ML क्लासिफ़ायर प्रशिक्षित/सक्षम नहीं"), T(res.get("reason", "")))], res
    pr = res["phishing_probability"]
    if pr >= 0.85:
        return [F("ml_high", "ML", "warn", 15, T(f"ML model rates the URL pattern as phishing-like ({pr:.0%})", f"ML मॉडल इस URL पैटर्न को फ़िशिंग जैसा मानता है ({pr:.0%})"),
                  T("A statistical estimate that can be wrong.", "यह एक अनुमान है जो गलत हो सकता है।"))], res
    return [F("ml_low", "ML", "pass", 0, T(f"ML model: URL pattern does not look like phishing ({pr:.0%} probability)", f"ML मॉडल: URL पैटर्न फ़िशिंग जैसा नहीं ({pr:.0%} संभावना)"))], res


def _static(p, prefix=""):
    """Offline checks (A, G, F) for one URL. prefix marks findings for a redirect destination."""
    out = []
    a, dna = url_intel.analyze(p)
    g, matches = impersonation.analyze(p)
    f, cats = fraud.analyze(p)
    for item in a + g + f:
        if prefix:
            item["id"] = "dest_" + item["id"]
            item["title"] = {k: ("Redirect destination: " if k == "en" else "रीडायरेक्ट गंतव्य: ") + v for k, v in item["title"].items()}
        out.append(item)
    return out, dna, matches, cats


def scan_url(raw, community_lookup=None, network=None):
    if network is None:
        network = os.getenv("DD_OFFLINE", "0") != "1"
    p = normalize_url(raw)
    ips = check_host_allowed(p["host_ascii"], resolve=network)  # raises UnsafeURL for private/local
    parts = url_intel.split_host(p["host_ascii"])
    findings, dna, matches, cats = _static(p)
    timeline = []
    redirect_chain = []
    final_url = None

    if network:
        findings += domain_intel.dns_findings(p["host_ascii"], ips, True)
        with ThreadPoolExecutor(max_workers=6) as ex:
            jobs = {
                "whois": ex.submit(_safe, domain_intel.whois_check, "whois_err", "B", "Domain age check", parts["registered"]) if parts["suffix"] else None,
                "ssl": ex.submit(_safe, ssl_check.check, "ssl_err", "C", "Certificate check", p, ips),
                "redir": ex.submit(_safe, redirects.trace, "redir_err", "A", "Redirect check", p),
                "gsb": ex.submit(_safe, threat_intel.google_safe_browsing, "gsb_err", "E", "Safe Browsing check", p["url"]),
                "vt": ex.submit(_safe, threat_intel.virustotal, "vt_err", "E", "VirusTotal check", p["url"]),
            }
            res = {k: (v.result(timeout=25) if v else None) for k, v in jobs.items()}
        for key in ("whois", "ssl"):
            r = res[key]
            if r is None:
                continue
            if isinstance(r, tuple):  # (findings, timeline)
                findings += r[0]
                timeline += r[1]
            else:
                findings += r
        findings += res["gsb"] + res["vt"]
        r = res["redir"]
        if isinstance(r, tuple):
            rf, final_url, redirect_chain = r
            findings += rf
        else:
            findings += r
        if final_url and final_url != p["url"]:
            try:
                fp = normalize_url(final_url)
                check_host_allowed(fp["host_ascii"])
                if fp["host_ascii"] != p["host_ascii"]:
                    sf, _, m2, _ = _static(fp, prefix="dest")
                    findings += [x for x in sf if x["status"] != "pass"]
                    matches += m2
                    findings += [dict(x, id="dest_" + x["id"]) for x in _safe(threat_intel.google_safe_browsing, "gsb_err", "E", "Safe Browsing check", fp["url"]) if x["status"] in ("fail",)]
            except Exception:
                pass
    else:
        off = lambda fid, mod, en, hi: F(fid, mod, "unavailable", 0, T(en, hi), T("Network checks are disabled (offline mode).", "नेटवर्क जाँच बंद हैं (ऑफ़लाइन मोड)।"))
        findings += [off("dns_off", "B", "DNS check not run", "DNS जाँच नहीं चली"), off("whois_off", "B", "Domain age check not run", "डोमेन आयु जाँच नहीं चली"),
                     off("ssl_off", "C", "Certificate check not run", "सर्टिफ़िकेट जाँच नहीं चली"), off("redir_off", "A", "Redirect check not run", "रीडायरेक्ट जाँच नहीं चली"),
                     off("ti_off", "E", "Threat-intelligence checks not run", "थ्रेट-इंटेलिजेंस जाँच नहीं चली")]
        if p["scheme"] != "https":
            findings += ssl_check.check(p, [])[0]

    findings += _safe(threat_intel.community, "community_err", "E", "Community blocklist", parts["registered"], community_lookup)
    ml_f, ml_res = _ml(p["url"])
    findings += ml_f

    # de-duplicate by id (keep the first)
    seen, uniq = set(), []
    for f in findings:
        if f["id"] not in seen:
            seen.add(f["id"])
            uniq.append(f)
    findings = uniq

    score = scoring.score_findings(findings)
    level = scoring.classify(score)
    summary, counts = scoring.summarize(findings, score, level)
    return {
        "url": p["url"],
        "final_url": final_url if final_url and final_url != p["url"] else None,
        "domain": parts["registered"],
        "host": p["host_ascii"],
        "scanned_at": utcnow().isoformat(timespec="seconds"),
        "score": score,
        "level": level,
        "label": scoring.LABELS[level],
        "alert": scoring.ALERTS[level],
        "summary": summary,
        "counts": counts,
        "findings": findings,
        "link_dna": dna,
        "impersonation": matches,
        "fraud_categories": cats,
        "trust_timeline": timeline,
        "redirect_chain": redirect_chain,
        "recommendations": scoring.recommendations(findings, level),
        "ml": ml_res,
        "disclaimer": T(
            "Automated indicators can be wrong (false positives and false negatives). Use this as guidance, not a guarantee.",
            "स्वचालित संकेत गलत हो सकते हैं (झूठे अलार्म या छूट)। इसे मार्गदर्शन मानें, गारंटी नहीं।"),
    }
