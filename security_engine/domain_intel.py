"""Module B - DNS + WHOIS."""
from datetime import datetime, timezone

from .common import F, T, utcnow
from .ssrf import is_ip


def dns_findings(host, ips, resolved_ok):
    if is_ip(host):
        return [F("dns_ip", "B", "info", 0, T("Host is an IP address (no DNS name)", "होस्ट IP पता है (DNS नाम नहीं)"))]
    if ips:
        return [F("dns_ok", "B", "pass", 0, T(f"Domain resolves to {len(ips)} public IP address(es)", f"डोमेन {len(ips)} सार्वजनिक IP पते पर जाता है"))]
    return [F("dns_fail", "B", "warn", 15, T("Domain does not resolve in DNS", "डोमेन DNS में नहीं मिल रहा"),
              T("The name may not exist, may have been taken down, or DNS was temporarily unreachable.", "नाम मौजूद न हो, हटाया गया हो या DNS अस्थायी रूप से अनुपलब्ध हो सकता है।"))]


def _first_date(v):
    if isinstance(v, list):
        v = [x for x in v if isinstance(x, datetime)]
        v = min(v) if v else None
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    return None


def whois_check(registered):
    """Return (findings, timeline_entries). Never raises."""
    M = "B"
    try:
        import whois  # python-whois
    except Exception:
        return [F("whois_na", M, "unavailable", 0, T("Domain age check unavailable (python-whois not installed)", "डोमेन आयु जाँच उपलब्ध नहीं (python-whois इंस्टॉल नहीं)"))], []
    try:
        rec = whois.whois(registered)
        created = _first_date(getattr(rec, "creation_date", None) or rec.get("creation_date"))
    except Exception as e:  # network, rate limit, unsupported TLD...
        return [F("whois_na", M, "unavailable", 0, T("Domain age check unavailable (WHOIS lookup failed)", "डोमेन आयु जाँच उपलब्ध नहीं (WHOIS असफल)"),
                  T(f"Reason: {type(e).__name__}. Missing data is not treated as safe.", "कारण: WHOIS उत्तर नहीं दे सका। डेटा न मिलना सुरक्षित नहीं माना जाता।"))], []
    if not created:
        return [F("whois_na", M, "unavailable", 0, T("Registration date not published for this domain", "इस डोमेन की पंजीकरण तिथि उपलब्ध नहीं"))], []
    age = (utcnow() - created).days
    timeline = [{"label": T("Domain registered", "डोमेन पंजीकृत"), "date": created.date().isoformat(), "detail": T(f"{age} days ago", f"{age} दिन पहले")}]
    if age < 30:
        f = F("domain_new", M, "fail", 30, T(f"Domain registered only {age} days ago", f"डोमेन केवल {age} दिन पहले पंजीकृत"), T("Most scam sites are created days or weeks before they are used.", "ज़्यादातर स्कैम साइट इस्तेमाल से कुछ दिन/हफ़्ते पहले बनती हैं।"))
    elif age < 90:
        f = F("domain_young", M, "warn", 20, T(f"Domain is young ({age} days old)", f"डोमेन नया है ({age} दिन पुराना)"))
    elif age < 365:
        f = F("domain_under_year", M, "warn", 8, T(f"Domain is less than a year old ({age} days)", f"डोमेन एक साल से कम पुराना ({age} दिन)"))
    else:
        f = F("domain_old", M, "pass", 0, T(f"Domain registered {age // 365} year(s) ago", f"डोमेन {age // 365} साल पहले पंजीकृत"),
              T("Age alone does not make a site safe, because old domains can be hijacked.", "सिर्फ़ उम्र से साइट सुरक्षित नहीं होती; पुराने डोमेन हाइजैक हो सकते हैं।"))
    return [f], timeline
