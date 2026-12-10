"""Module F - fraud category indicators (keyword heuristics on the address text only)."""
import re
from .common import F, T

CATS = {
    "job": ["job", "jobs", "career", "careers", "hiring", "recruit", "recruitment", "vacancy", "naukri", "wfh", "workfromhome", "offerletter", "registrationfee", "parttime", "earndaily", "dataentry", "placement"],
    "shopping": ["sale", "discount", "deal", "deals", "outlet", "clearance", "megasale", "flashsale", "lowestprice", "buynow", "offer", "offers", "cheap", "shop", "store", "90off", "70off", "freebie", "lucky"],
    "payment": ["pay", "payment", "upi", "refund", "cashback", "kyc", "wallet", "recharge", "gateway", "transaction", "checkout", "bhim", "reward", "rewards"],
    "login": ["login", "signin", "verify", "verification", "account", "password", "secure", "auth", "otp", "unlock", "suspended", "confirm", "webscr", "authenticate"],
    "identity": ["official", "govt", "gov", "subsidy", "yojana", "scheme", "aadhaar", "aadhar", "pancard", "pan", "incometax", "epfo", "uidai", "ministry", "scholarship"],
    "investment": ["invest", "investment", "crypto", "bitcoin", "trading", "forex", "profit", "returns", "doubleyour", "stocktips", "mining", "ipo", "signals", "binary"],
    "support": ["support", "helpline", "customercare", "customer-care", "care", "tollfree", "helpdesk", "complaint", "refunddesk", "service-center", "servicecenter"],
}
LABELS = {
    "job": T("Job fraud", "नौकरी धोखाधड़ी"), "shopping": T("Shopping fraud", "शॉपिंग धोखाधड़ी"), "payment": T("Payment fraud", "भुगतान धोखाधड़ी"),
    "login": T("Login phishing", "लॉगिन फ़िशिंग"), "identity": T("Identity impersonation", "पहचान की नकल"),
    "investment": T("Investment scam", "निवेश घोटाला"), "support": T("Fake customer support", "नकली कस्टमर सपोर्ट"),
}
HI_RESULT = {
    "job": "असली नियोक्ता आवेदन या ट्रेनिंग के लिए पैसे नहीं माँगते।",
    "shopping": "बहुत भारी छूट वाली अनजान दुकानों पर भुगतान से पहले जाँच करें।",
    "payment": "लिंक से भुगतान या KYC न करें; आधिकारिक ऐप इस्तेमाल करें।",
    "login": "लिंक खोलकर पासवर्ड या OTP न डालें।",
    "identity": "सरकारी/आधिकारिक दिखने वाले पतों को आधिकारिक वेबसाइट से मिलाएँ।",
    "investment": "'गारंटीड मुनाफ़ा' वाले निवेश प्रस्ताव से सावधान रहें।",
    "support": "कस्टमर केयर नंबर कंपनी की आधिकारिक साइट से ही लें।",
}
EN_RESULT = {
    "job": "Genuine employers do not charge fees for applications or training.",
    "shopping": "Check unknown shops carefully before paying, especially with extreme discounts.",
    "payment": "Do not pay or complete KYC through a link; use the official app.",
    "login": "Do not enter passwords or OTPs after opening a link.",
    "identity": "Compare official-looking addresses with the organisation's real website.",
    "investment": "Be wary of 'guaranteed profit' investment offers.",
    "support": "Take customer-care numbers only from the company's official site.",
}


def analyze(p):
    text = (p["host_ascii"] + " " + p["path"] + " " + p["query"]).lower()
    flat = re.sub(r"[^a-z0-9]", "", text)
    toks = set(re.split(r"[^a-z0-9]+", text))
    scores, hits_by = {}, {}
    for cat, words in CATS.items():
        hits = [w for w in words if w in toks or (len(w) >= 6 and w.replace("-", "") in flat)]
        hits = sorted(set(hits))
        hits_by[cat] = hits
        scores[cat] = min(100, 20 * len(hits))
    ranked = sorted(scores.items(), key=lambda kv: -kv[1])
    findings = []
    flagged = [(c, s) for c, s in ranked if s >= 40][:2]
    for c, s in flagged:
        findings.append(F(f"fraud_{c}", "F", "warn", 10 if s < 60 else 15,
                          T(f"{LABELS[c]['en']} indicators in the address", f"पते में {LABELS[c]['hi']} के संकेत"),
                          T(f"Keywords: {', '.join(hits_by[c][:5])}. {EN_RESULT[c]}", f"शब्द: {', '.join(hits_by[c][:5])}। {HI_RESULT[c]}"), category=c))
    if not flagged:
        findings.append(F("fraud_none", "F", "pass", 0, T("No fraud-category keywords in the address", "पते में धोखाधड़ी श्रेणी के शब्द नहीं मिले"),
                          T("Only the address text is checked, not the page content.", "केवल पते का टेक्स्ट जाँचा जाता है, पेज की सामग्री नहीं।")))
    cats = [{"key": c, "label": LABELS[c], "score": scores[c], "keywords": hits_by[c][:6]} for c in CATS]
    return findings, cats
