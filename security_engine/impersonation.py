"""Modules D/G - brand impersonation & look-alike domains."""
from .common import F, T
from .url_intel import split_host

# brand label -> official registered domains (extend freely)
BRANDS = {
    "google": {"google.com", "google.co.in", "goo.gl", "googleapis.com", "googleusercontent.com", "gstatic.com", "withgoogle.com", "youtube.com", "gmail.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com", "windows.net", "bing.com", "azure.com", "office365.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com", "amazon.de", "primevideo.com", "a.co", "amzn.in", "amzn.to"},
    "flipkart": {"flipkart.com", "fkrt.it"},
    "paytm": {"paytm.com", "paytmbank.com"},
    "phonepe": {"phonepe.com"},
    "razorpay": {"razorpay.com"},
    "paypal": {"paypal.com", "paypal.me"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com", "fb.me"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net", "wa.me"},
    "telegram": {"telegram.org", "t.me"},
    "linkedin": {"linkedin.com", "lnkd.in"},
    "twitter": {"twitter.com", "x.com", "t.co"},
    "github": {"github.com", "github.io", "githubusercontent.com"},
    "dropbox": {"dropbox.com"},
    "naukri": {"naukri.com"},
    "myntra": {"myntra.com"},
    "irctc": {"irctc.co.in"},
    "indiapost": {"indiapost.gov.in"},
    "hdfcbank": {"hdfcbank.com"},
    "icicibank": {"icicibank.com"},
    "axisbank": {"axisbank.com"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "onlinesbi.com", "sbicard.com"},
    "kotak": {"kotak.com"},
    "uidai": {"uidai.gov.in"},
    "incometax": {"incometax.gov.in", "incometaxindia.gov.in"},
    "digilocker": {"digilocker.gov.in"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
}
_HOMOGLYPH = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "7": "t", "@": "a", "$": "s", "!": "i"})


def _norm(label):
    s = label.lower().translate(_HOMOGLYPH).replace("rn", "m").replace("vv", "w").replace("-", "").replace("_", "")
    return s


def _lev(a, b):
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def analyze(p):
    """Return (findings, matches). matches feed the 'Brand Impersonation Radar'."""
    parts = split_host(p["host_ascii"])
    reg, label, sub = parts["registered"], parts["domain"], parts["subdomain"]
    M = "G"
    official = [b for b, doms in BRANDS.items() if reg in doms]
    if official:
        return [F("brand_official", M, "pass", 0, T(f"Matches the known official domain of {official[0].title()}", f"{official[0].title()} के ज्ञात आधिकारिक डोमेन से मेल खाता है"),
                  T("The registered domain is on our official-domain list. This is not proof that every page on it is safe.", "यह रजिस्टर्ड डोमेन हमारी आधिकारिक सूची में है; इसका मतलब हर पेज सुरक्षित होना नहीं है।"))], []
    nlabel = _norm(label)
    tokens = [t for t in label.lower().replace("_", "-").split("-") if t]
    sub_tokens = [t for s in sub.split(".") for t in s.replace("_", "-").split("-") if t]
    matches = []
    for brand in BRANDS:
        reason, kind = None, None
        if label.lower() == brand:
            reason, kind = f"Uses the name '{brand}' on a different domain ({reg})", "exact"
        elif len(brand) >= 5 and nlabel != brand and _lev(nlabel, brand) <= (1 if len(brand) < 8 else 2):
            reason, kind = f"'{label}' is a near-copy of '{brand}' (typosquatting)", "typo"
        elif len(brand) >= 4 and any(_norm(t) == brand and t != brand for t in tokens):
            reason, kind = f"'{label}' swaps look-alike characters to imitate '{brand}'", "typo"
        elif len(brand) >= 4 and (brand in [_norm(t) for t in tokens] or (len(brand) >= 5 and nlabel.startswith(brand) and nlabel != brand)):
            reason, kind = f"Domain contains the brand name '{brand}'", "contains"
        elif len(brand) >= 3 and brand in [_norm(t) for t in sub_tokens]:
            reason, kind = f"'{brand}' appears in the subdomain, but the real domain is {reg}", "subdomain"
        if reason:
            sim = round(1 - _lev(nlabel, brand) / max(len(nlabel), len(brand)), 2) if kind in ("typo", "exact", "contains") else 0.5
            matches.append({"brand": brand, "official_domains": sorted(BRANDS[brand])[:3], "kind": kind, "similarity": sim, "reason": T(reason)})
    findings = []
    if matches:
        matches.sort(key=lambda m: (m["kind"] == "contains", -m["similarity"]))
        top = matches[0]
        strong = top["kind"] in ("exact", "typo", "subdomain")
        findings.append(F("brand_impersonation", M, "fail" if strong else "warn", 40 if strong else 25,
                          T(f"Possible impersonation of {top['brand'].title()}", f"{top['brand'].title()} की नकल की संभावना"),
                          T(top["reason"]["en"] + ". Official domains: " + ", ".join(top["official_domains"]) + ".",
                            f"{top['brand'].title()} के आधिकारिक डोमेन: " + ", ".join(top["official_domains"]) + "।"),
                          category="identity"))
    else:
        findings.append(F("brand_none", M, "pass", 0, T("No similarity to the well-known brands we track", "हमारी सूची के जाने-माने ब्रांड से कोई समानता नहीं"),
                          T("Our brand list is limited, so this does not rule out impersonation of other organisations.", "हमारी ब्रांड सूची सीमित है; अन्य संस्थाओं की नकल से इंकार नहीं किया जा सकता।")))
    return findings, matches[:4]
