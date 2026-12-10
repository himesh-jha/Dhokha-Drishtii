"""Module A - URL intelligence (pure string analysis, no network)."""
import re
from urllib.parse import parse_qsl

from .common import F, T
from .ssrf import is_ip, is_numeric_host

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rb.gy",
    "shorturl.at", "tiny.cc", "rebrand.ly", "bl.ink", "s.id", "t.ly", "lnkd.in", "wa.me", "v.gd",
    "clck.ru", "shorte.st", "adf.ly", "bit.do", "mcaf.ee", "soo.gd", "qr.ae",
}
MULTI_SUFFIX = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "co.in", "org.in", "net.in", "gov.in", "nic.in", "ac.in",
    "edu.in", "res.in", "com.au", "net.au", "org.au", "com.br", "co.jp", "co.za", "com.sg", "com.pk",
    "com.bd", "com.np", "co.nz", "com.my", "com.hk", "com.cn", "com.mx", "co.id", "co.kr",
}
RISKY_TLDS = {
    "zip", "mov", "top", "xyz", "click", "work", "loan", "gq", "tk", "ml", "cf", "ga", "icu", "monster",
    "buzz", "rest", "country", "kim", "men", "party", "review", "science", "stream", "download", "racing",
    "win", "bid", "trade", "cam", "sbs", "cyou", "support", "live",
}
KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification", "update", "secure", "account", "banking",
    "confirm", "password", "wallet", "bonus", "prize", "gift", "claim", "suspend", "suspended", "unlock",
    "otp", "kyc", "billing", "invoice", "recover", "authenticate", "webscr", "validate",
]
EXECUTABLE_EXT = (".apk", ".exe", ".msi", ".scr", ".bat", ".cmd", ".jar", ".dmg", ".iso", ".vbs", ".ps1")


def split_host(host):
    host = host.lower().rstrip(".")
    if is_ip(host) or "." not in host:
        return {"subdomain": "", "domain": host, "suffix": "", "registered": host}
    labels = host.split(".")
    n = 3 if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_SUFFIX else 2
    n = min(n, len(labels))
    reg = labels[-n:]
    return {
        "subdomain": ".".join(labels[:-n]),
        "domain": reg[0],
        "suffix": ".".join(reg[1:]),
        "registered": ".".join(reg),
    }


def _words(text):
    return re.split(r"[^a-z0-9]+", text.lower())


def keyword_hits(host, path):
    text = (host + " " + path).lower()
    toks = set(_words(text))
    hits = []
    for k in KEYWORDS:
        k2 = k.replace("-", "")
        if k in toks or k2 in toks or (len(k2) >= 6 and k2 in text.replace("-", "")):
            hits.append(k)
    return sorted(set(hits))


def analyze(p):
    """Return (findings, link_dna)."""
    host = p["host_ascii"]
    parts = split_host(host)
    path, query = p["path"], p["query"]
    findings, flags = [], []
    M = "A"

    def flag(part, en, hi=None):
        flags.append({"part": part, "reason": T(en, hi)})

    bad = 0
    if is_numeric_host(host):
        bad += 1
        findings.append(F("ip_host", M, "fail", 35, T("Uses an IP address instead of a domain name", "डोमेन नाम की जगह IP पते का उपयोग"),
                          T("Genuine services almost always use a readable domain name.", "असली सेवाएँ लगभग हमेशा पढ़ने योग्य डोमेन नाम इस्तेमाल करती हैं।")))
        flag("domain", "IP address used as host", "होस्ट के रूप में IP पता")
    if p["has_userinfo"]:
        bad += 1
        findings.append(F("userinfo", M, "fail", 30, T("Contains '@' / credentials before the real host", "असली होस्ट से पहले '@' या क्रेडेंशियल मौजूद"),
                          T("Text before '@' is ignored by browsers and is used to disguise the true destination.", "'@' से पहले का टेक्स्ट ब्राउज़र अनदेखा करता है और असली गंतव्य छिपाने में काम आता है।")))
        flag("domain", "Text before '@' hides the real host", "'@' से पहले का टेक्स्ट असली होस्ट छिपाता है")
    if "xn--" in host or any(ord(c) > 127 for c in p["host"]):
        bad += 1
        findings.append(F("idn", M, "warn", 20, T("Internationalised (look-alike character) domain", "विशेष वर्णों वाला डोमेन (दिखने में मिलता-जुलता)"),
                          T("Domains with non-English characters can imitate well-known names (homograph attack).", "गैर-अंग्रेज़ी अक्षरों वाले डोमेन जाने-पहचाने नामों की नकल कर सकते हैं।")))
        flag("domain", "Contains look-alike (IDN/punycode) characters", "मिलते-जुलते (IDN/punycode) वर्ण")
    if parts["registered"] in SHORTENERS or host in SHORTENERS:
        bad += 1
        findings.append(F("shortener", M, "warn", 15, T("URL shortening service hides the final destination", "URL शॉर्टनर अंतिम गंतव्य छिपाता है"),
                          T("Short links can lead anywhere. We follow redirects safely when possible.", "छोटे लिंक कहीं भी ले जा सकते हैं। संभव होने पर हम रीडायरेक्ट सुरक्षित रूप से जाँचते हैं।")))
        flag("domain", "Link shortener", "लिंक शॉर्टनर")
    sub_count = len([s for s in parts["subdomain"].split(".") if s])
    if sub_count >= 4:
        bad += 1
        findings.append(F("many_subdomains", M, "warn", 15, T(f"Unusually many subdomains ({sub_count})", f"असामान्य रूप से अधिक सबडोमेन ({sub_count})"),
                          T("Attackers stack subdomains so a trusted name appears at the start of the address.", "हमलावर सबडोमेन जोड़कर शुरुआत में भरोसेमंद नाम दिखाते हैं।")))
        flag("subdomain", f"{sub_count} subdomain levels", f"{sub_count} सबडोमेन स्तर")
    tld = parts["suffix"].split(".")[-1] if parts["suffix"] else ""
    if tld in RISKY_TLDS:
        bad += 1
        findings.append(F("risky_tld", M, "warn", 10, T(f"Domain ending '.{tld}' is frequently abused", f"'.{tld}' डोमेन अंत का अक्सर दुरुपयोग होता है"),
                          T("Many extensions are cheap and widely used by throw-away scam sites. Many legitimate sites use them too.", "कई एक्सटेंशन सस्ते हैं और स्कैम साइट इन्हें खूब इस्तेमाल करती हैं, हालाँकि कई असली साइट भी करती हैं।")))
        flag("domain", f"Frequently abused extension .{tld}", f"अक्सर दुरुपयोग होने वाला एक्सटेंशन .{tld}")
    if parts["domain"].count("-") >= 3:
        bad += 1
        findings.append(F("hyphens", M, "warn", 10, T("Many hyphens in the domain name", "डोमेन नाम में बहुत सारे हाइफ़न"),
                          T("Long hyphenated names (e.g. secure-bank-login-verify) are typical of throw-away phishing domains.", "लंबे हाइफ़न वाले नाम फ़िशिंग डोमेन में आम हैं।")))
        flag("domain", "Many hyphens", "बहुत सारे हाइफ़न")
    if re.search(r"https?", parts["domain"] + parts["subdomain"]):
        bad += 1
        findings.append(F("https_in_host", M, "warn", 10, T("The word 'http(s)' appears inside the domain name", "डोमेन नाम में 'http(s)' शब्द मौजूद"),
                          T("This is a trick to look secure at a glance.", "यह पहली नज़र में सुरक्षित दिखने की चाल है।")))
        flag("domain", "'https' written inside the domain", "डोमेन के भीतर 'https' लिखा है")
    if p["port"] not in (None, 80, 443):
        bad += 1
        findings.append(F("odd_port", M, "warn", 10, T(f"Non-standard port :{p['port']}", f"असामान्य पोर्ट :{p['port']}"),
                          T("Normal public websites rarely need a custom port.", "सामान्य सार्वजनिक वेबसाइटों को आमतौर पर कस्टम पोर्ट नहीं चाहिए।")))
    hits = keyword_hits(host, path)
    if len(hits) >= 2:
        bad += 1
        findings.append(F("keywords", M, "warn", 15, T("Several credential/urgency words in the address: " + ", ".join(hits[:5]), "पते में कई लॉगिन/जल्दबाज़ी वाले शब्द: " + ", ".join(hits[:5])),
                          T("Words like login, verify, update and secure are common in phishing URLs, and on genuine sites too.", "login, verify, update जैसे शब्द फ़िशिंग URL में आम हैं, असली साइट पर भी होते हैं।")))
        flag("path", "Credential-style words: " + ", ".join(hits[:5]), "लॉगिन जैसे शब्द: " + ", ".join(hits[:5]))
    elif len(hits) == 1:
        bad += 1
        findings.append(F("keyword", M, "warn", 5, T(f"Credential-style word in the address: {hits[0]}", f"पते में लॉगिन जैसा शब्द: {hits[0]}"),
                          T("A single keyword is weak evidence on its own.", "अकेला एक शब्द कमज़ोर संकेत है।")))
    n = len(p["url"])
    if n > 200:
        bad += 1
        findings.append(F("very_long", M, "warn", 10, T(f"Very long URL ({n} characters)", f"बहुत लंबा URL ({n} अक्षर)"), T("Long URLs can hide the real destination or carry tracking/redirect data.", "लंबे URL असली गंतव्य छिपा सकते हैं।")))
    elif n > 100:
        bad += 1
        findings.append(F("long", M, "warn", 4, T(f"Long URL ({n} characters)", f"लंबा URL ({n} अक्षर)")))
    if len(re.findall(r"%[0-9a-fA-F]{2}", p["url"])) >= 6:
        bad += 1
        findings.append(F("encoded", M, "warn", 8, T("Heavily percent-encoded URL", "बहुत अधिक एन्कोड किया हुआ URL"), T("Encoding can be used to hide words or destinations.", "एन्कोडिंग से शब्द या गंतव्य छिपाए जा सकते हैं।")))
    digits = sum(c.isdigit() for c in parts["domain"])
    if len(parts["domain"]) >= 6 and digits / len(parts["domain"]) > 0.4 and not is_numeric_host(host):
        bad += 1
        findings.append(F("digit_heavy", M, "warn", 5, T("Domain name is mostly digits", "डोमेन नाम में ज़्यादातर अंक"), None))
    if path.lower().endswith(EXECUTABLE_EXT):
        bad += 1
        findings.append(F("download", M, "fail", 20, T("Link points directly to an installable/executable file", "लिंक सीधे इंस्टॉल होने वाली फ़ाइल की ओर जाता है"),
                          T("Do not install files from unknown links (for example .apk or .exe).", "अनजान लिंक से फ़ाइल (जैसे .apk, .exe) इंस्टॉल न करें।")))
        flag("path", "Direct download of an installable file", "इंस्टॉल योग्य फ़ाइल का सीधा डाउनलोड")
    if not bad:
        findings.append(F("url_structure_ok", M, "pass", 0, T("No suspicious URL structure found", "URL संरचना में कोई संदिग्ध बात नहीं मिली"),
                          T("This only means the address text looks ordinary. It is not proof that the site is safe.", "इसका मतलब सिर्फ़ इतना है कि पता सामान्य दिखता है; यह साइट के सुरक्षित होने का प्रमाण नहीं है।")))
    dna = {
        "scheme": p["scheme"],
        "subdomain": parts["subdomain"],
        "domain": parts["domain"],
        "suffix": parts["suffix"],
        "registered": parts["registered"],
        "port": p["port"],
        "path": path,
        "query": [{"key": k, "value": v[:80]} for k, v in parse_qsl(p["query"], keep_blank_values=True)][:12],
        "flags": flags,
    }
    return findings, dna
