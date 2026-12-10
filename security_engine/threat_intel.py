"""Modules D/E - threat intelligence. Keys are read from the environment only."""
import base64
import os

import requests

from .common import F, T

GSB_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
VT_URL = "https://www.virustotal.com/api/v3/urls/{}"


def config_status():
    return {
        "google_safe_browsing": bool(os.getenv("GOOGLE_SAFE_BROWSING_API_KEY")),
        "virustotal": bool(os.getenv("VIRUSTOTAL_API_KEY")),
        "ai_assistant": bool(os.getenv("ANTHROPIC_API_KEY")),
    }


def google_safe_browsing(url):
    M = "E"
    key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY")
    if not key:
        return [F("gsb_na", M, "unavailable", 0, T("Google Safe Browsing not configured", "Google Safe Browsing कॉन्फ़िगर नहीं है"),
                  T("Add GOOGLE_SAFE_BROWSING_API_KEY to enable this check.", "इस जाँच के लिए GOOGLE_SAFE_BROWSING_API_KEY जोड़ें।"))]
    body = {
        "client": {"clientId": "dhokha-drishti", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"], "threatEntries": [{"url": url}],
        },
    }
    try:
        r = requests.post(GSB_URL, params={"key": key}, json=body, timeout=6)
        if r.status_code != 200:
            return [F("gsb_na", M, "unavailable", 0, T(f"Google Safe Browsing unavailable (HTTP {r.status_code})", f"Google Safe Browsing उपलब्ध नहीं (HTTP {r.status_code})"))]
        matches = r.json().get("matches", [])
    except (requests.RequestException, ValueError) as e:
        return [F("gsb_na", M, "unavailable", 0, T("Google Safe Browsing unavailable (network error)", "Google Safe Browsing उपलब्ध नहीं (नेटवर्क त्रुटि)"), T(type(e).__name__))]
    if matches:
        kinds = sorted({m.get("threatType", "UNKNOWN").replace("_", " ").title() for m in matches})
        return [F("gsb_hit", M, "fail", 80, T("Listed by Google Safe Browsing: " + ", ".join(kinds), "Google Safe Browsing में सूचीबद्ध: " + ", ".join(kinds)),
                  T("Google currently flags this URL as dangerous.", "Google इस URL को अभी खतरनाक चिह्नित करता है।"), category="malware")]
    return [F("gsb_clean", M, "pass", 0, T("Not listed by Google Safe Browsing", "Google Safe Browsing में सूचीबद्ध नहीं"),
              T("New threats may not be listed yet. This is not a guarantee.", "नए खतरे अभी सूची में न हों; यह गारंटी नहीं है।"))]


def virustotal(url):
    M = "E"
    key = os.getenv("VIRUSTOTAL_API_KEY")
    if not key:
        return [F("vt_na", M, "unavailable", 0, T("VirusTotal not configured", "VirusTotal कॉन्फ़िगर नहीं है"),
                  T("Add VIRUSTOTAL_API_KEY to enable this check.", "इस जाँच के लिए VIRUSTOTAL_API_KEY जोड़ें।"))]
    uid = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    try:
        r = requests.get(VT_URL.format(uid), headers={"x-apikey": key}, timeout=8)
        if r.status_code == 404:
            return [F("vt_unknown", M, "info", 0, T("VirusTotal has no record of this URL yet", "VirusTotal के पास इस URL का रिकॉर्ड अभी नहीं है"),
                      T("We do not submit URLs automatically, to protect your privacy. No record is not proof of safety.", "गोपनीयता के लिए हम URL अपने-आप सबमिट नहीं करते। रिकॉर्ड न होना सुरक्षा का प्रमाण नहीं।"))]
        if r.status_code == 429:
            return [F("vt_na", M, "unavailable", 0, T("VirusTotal rate limit reached", "VirusTotal की सीमा पूरी हो गई"))]
        if r.status_code != 200:
            return [F("vt_na", M, "unavailable", 0, T(f"VirusTotal unavailable (HTTP {r.status_code})", f"VirusTotal उपलब्ध नहीं (HTTP {r.status_code})"))]
        stats = r.json()["data"]["attributes"]["last_analysis_stats"]
    except (requests.RequestException, KeyError, ValueError) as e:
        return [F("vt_na", M, "unavailable", 0, T("VirusTotal unavailable (network/response error)", "VirusTotal उपलब्ध नहीं (नेटवर्क/उत्तर त्रुटि)"), T(type(e).__name__))]
    mal, sus = stats.get("malicious", 0), stats.get("suspicious", 0)
    if mal >= 3:
        return [F("vt_malicious", M, "fail", 70, T(f"{mal} VirusTotal engines flag this URL as malicious", f"{mal} VirusTotal इंजन इस URL को हानिकारक बताते हैं"), category="malware")]
    if mal + sus >= 1:
        return [F("vt_suspicious", M, "warn", 35, T(f"{mal + sus} VirusTotal engine(s) flag this URL", f"{mal + sus} VirusTotal इंजन इस URL को चिह्नित करते हैं"),
                  T("A small number of detections can be a false positive.", "कम संख्या में पहचान गलत भी हो सकती है।"), category="malware")]
    return [F("vt_clean", M, "pass", 0, T("No VirusTotal engine flags this URL", "कोई VirusTotal इंजन इस URL को चिह्नित नहीं करता"))]


def community(domain, lookup):
    """Moderator-confirmed community reports only. Pending reports never count."""
    if lookup is None:
        return []
    try:
        hit = lookup(domain)
    except Exception:
        return [F("community_na", "E", "unavailable", 0, T("Community blocklist unavailable", "कम्युनिटी ब्लॉकलिस्ट उपलब्ध नहीं"))]
    if hit:
        return [F("community_hit", "E", "fail", 60, T("Confirmed as scam by moderated community reports", "मॉडरेटेड कम्युनिटी रिपोर्ट में स्कैम के रूप में पुष्ट"), category=hit if isinstance(hit, str) else None)]
    return [F("community_clean", "E", "pass", 0, T("No confirmed community reports for this domain", "इस डोमेन की कोई पुष्ट कम्युनिटी रिपोर्ट नहीं"))]
