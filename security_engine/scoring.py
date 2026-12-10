"""Explainable risk scoring. Score = sum of points from real findings (capped at 100)."""
from .common import T

LOW_MAX, SUSPICIOUS_MAX = 29, 69

ALERTS = {
    "high": {"title": T("ALERT!", "चेतावनी!"), "message": T(
        "Potentially dangerous website detected. Avoid sharing passwords, personal information or payment details.",
        "संभावित रूप से खतरनाक वेबसाइट मिली। पासवर्ड, निजी जानकारी या भुगतान विवरण साझा न करें।")},
    "suspicious": {"title": T("CAUTION!", "सावधान!"), "message": T(
        "Suspicious indicators were detected. Verify the website before trusting it.",
        "संदिग्ध संकेत मिले हैं। भरोसा करने से पहले वेबसाइट की पुष्टि करें।")},
    "low": {"title": T("NO MAJOR THREATS DETECTED", "कोई बड़ा खतरा नहीं मिला"), "message": T(
        "Available checks did not identify major known threats. Continue browsing carefully.",
        "उपलब्ध जाँचों में कोई बड़ा ज्ञात खतरा नहीं मिला। सावधानी से ब्राउज़ करें।")},
}
LABELS = {"low": T("LOW RISK", "कम जोखिम"), "suspicious": T("SUSPICIOUS", "संदिग्ध"), "high": T("HIGH RISK", "उच्च जोखिम")}


def classify(score):
    if score <= LOW_MAX:
        return "low"
    return "suspicious" if score <= SUSPICIOUS_MAX else "high"


def score_findings(findings):
    return min(100, sum(f["points"] for f in findings))


def summarize(findings, score, level):
    counts = {k: sum(1 for f in findings if f["status"] == k) for k in ("pass", "warn", "fail", "unavailable", "info")}
    top = sorted([f for f in findings if f["points"] > 0], key=lambda f: -f["points"])[:3]
    why_en = "; ".join(f["title"]["en"] for f in top)
    why_hi = "; ".join(f["title"]["hi"] for f in top)
    en = f"Risk score {score}/100 ({LABELS[level]['en'].lower()})."
    hi = f"जोखिम स्कोर {score}/100 ({LABELS[level]['hi']})।"
    if top:
        en += f" Main reasons: {why_en}."
        hi += f" मुख्य कारण: {why_hi}।"
    else:
        en += " None of the checks that ran found a risk indicator."
        hi += " चलने वाली किसी जाँच में जोखिम का संकेत नहीं मिला।"
    if counts["unavailable"]:
        en += f" {counts['unavailable']} check(s) could not run, so this result is incomplete. Unavailable is not treated as safe."
        hi += f" {counts['unavailable']} जाँच नहीं चल सकीं, इसलिए परिणाम अधूरा है। अनुपलब्ध को सुरक्षित नहीं माना गया।"
    en += " No tool can guarantee a website is 100% safe."
    hi += " कोई भी टूल 100% सुरक्षा की गारंटी नहीं दे सकता।"
    return T(en, hi), counts


def recommendations(findings, level):
    ids = {f["id"] for f in findings if f["status"] in ("warn", "fail")}
    r = []
    if level == "high":
        r.append(T("Do not open this link or enter any information. If you already did, change the password of any account you used and contact your bank immediately if you shared payment details.",
                   "यह लिंक न खोलें और कोई जानकारी न दें। खोल चुके हैं तो इस्तेमाल किए खाते का पासवर्ड बदलें; भुगतान विवरण दिया हो तो तुरंत बैंक को बताएँ।"))
    elif level == "suspicious":
        r.append(T("Do not enter passwords, OTPs or payment details until you verify the site through its official channel.",
                   "आधिकारिक माध्यम से पुष्टि होने तक पासवर्ड, OTP या भुगतान विवरण न डालें।"))
    else:
        r.append(T("No major known threats were found, but stay alert: never share OTPs and double-check the address before logging in.",
                   "कोई बड़ा ज्ञात खतरा नहीं मिला, फिर भी सतर्क रहें: OTP किसी से साझा न करें और लॉगिन से पहले पता दोबारा देखें।"))
    if ids & {"brand_impersonation"}:
        r.append(T("Type the organisation's official address yourself or use its official app instead of this link.", "इस लिंक की जगह संस्था का आधिकारिक पता खुद टाइप करें या आधिकारिक ऐप इस्तेमाल करें।"))
    if ids & {"shortener", "redir_cross"}:
        r.append(T("Short links hide the destination. Ask the sender for the full link, or use a link-preview feature.", "छोटे लिंक गंतव्य छिपाते हैं। भेजने वाले से पूरा लिंक माँगें।"))
    if ids & {"fraud_job"}:
        r.append(T("Genuine employers never ask for a registration, training or security fee.", "असली नियोक्ता रजिस्ट्रेशन, ट्रेनिंग या सिक्योरिटी फ़ीस नहीं माँगते।"))
    if ids & {"fraud_shopping"}:
        r.append(T("Prefer cash-on-delivery or well-known marketplaces for unfamiliar shops, and search for independent reviews.", "अनजान दुकानों के लिए कैश-ऑन-डिलीवरी या जाने-माने मार्केटप्लेस चुनें और स्वतंत्र रिव्यू देखें।"))
    if ids & {"fraud_payment", "fraud_login"}:
        r.append(T("Never complete KYC, refunds or payments through a link received in a message.", "संदेश में मिले लिंक से KYC, रिफ़ंड या भुगतान पूरा न करें।"))
    if ids & {"ssl_invalid", "ssl_expired", "ssl_error", "no_https"}:
        r.append(T("Do not bypass browser certificate warnings.", "ब्राउज़र की सर्टिफ़िकेट चेतावनी को अनदेखा न करें।"))
    if ids & {"domain_new", "domain_young"}:
        r.append(T("Very new domains are a common scam sign. Wait and verify before trusting it.", "बहुत नए डोमेन स्कैम का आम संकेत हैं। भरोसे से पहले पुष्टि करें।"))
    if level != "low":
        r.append(T("Report phishing in India at cybercrime.gov.in or call 1930 if you lost money.", "भारत में फ़िशिंग की रिपोर्ट cybercrime.gov.in पर करें; पैसे गए हों तो 1930 पर कॉल करें।"))
    return r
