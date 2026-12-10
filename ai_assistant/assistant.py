"""NIGAAH AI - security assistant.

1. If ANTHROPIC_API_KEY is set, questions go to the Claude API (key stays on the server).
2. Otherwise (or if the API fails) a clearly labelled rule-based fallback answers.
The assistant only ever quotes scan facts that are passed in from the database - it never invents scan results.
"""
import json
import os
import re

import requests

API_URL = "https://api.anthropic.com/v1/messages"

SYSTEM = """You are NIGAAH AI, the friendly cybersecurity guide inside Dhokha Drishti (a website-link scanner for ordinary people in India).
Rules:
- Explain things simply. Reply in the user's language ({lang_name}); keep answers under 170 words.
- If a SCAN_RESULT block is provided, base every statement about that link ONLY on it. Never invent scan results, scores, domain ages or certificate details.
- If no scan is provided and the user asks about a specific link, tell them to scan it first.
- Never claim any website is 100% safe. Unavailable checks are not proof of safety. HTTPS does not mean a site is genuine.
- Give practical steps (do not share OTP/passwords, use official apps, report at cybercrime.gov.in or call 1930 in India).
- Refuse to help with creating phishing, malware or scams."""

KB = [
    (("phishing", "फ़िशिंग", "फिशिंग"), "Phishing is when scammers copy a trusted site or message (bank, courier, government) to trick you into giving passwords, OTPs or payment details. Check the address, never enter credentials from a link you did not open yourself, and use the official app or a typed address.",
     "फ़िशिंग में ठग किसी भरोसेमंद साइट या संदेश (बैंक, कूरियर, सरकार) की नकल करके आपसे पासवर्ड, OTP या भुगतान विवरण निकलवाते हैं। पता जाँचें, खुद न खोले गए लिंक पर जानकारी न डालें, आधिकारिक ऐप या खुद टाइप किया पता इस्तेमाल करें।"),
    (("job", "नौकरी", "recruit", "hiring", "work from home"), "Fake job sites ask for a registration, training or 'security' fee, promise very high pay for simple work, hire without interviews, and use free email IDs or Telegram/WhatsApp only. Genuine employers do not charge candidates. Verify the company on its official website and the job on its careers page.",
     "नकली जॉब साइट रजिस्ट्रेशन, ट्रेनिंग या 'सिक्योरिटी' फ़ीस माँगती हैं, आसान काम के बदले बहुत ज़्यादा वेतन का वादा करती हैं, बिना इंटरव्यू भर्ती करती हैं। असली नियोक्ता उम्मीदवारों से पैसे नहीं लेते। कंपनी की आधिकारिक वेबसाइट पर नौकरी की पुष्टि करें।"),
    (("shopping", "shop", "store", "discount", "शॉपिंग", "दुकान"), "Fraudulent shops use huge discounts, new domains, no real contact details, copied product photos and only prepaid payment (UPI/card). Prefer cash on delivery or known marketplaces, search the shop name + 'review' or 'scam', and check how old the domain is.",
     "धोखाधड़ी वाली दुकानें भारी छूट, नए डोमेन, नकली संपर्क जानकारी और सिर्फ़ प्रीपेड भुगतान पर ज़ोर देती हैं। कैश-ऑन-डिलीवरी या जाने-माने मार्केटप्लेस चुनें और दुकान का नाम + 'review/scam' खोजें।"),
    (("password", "पासवर्ड"), "Use a long, unique password for every important account (a password manager helps), turn on two-step verification, and never share OTPs. If you typed a password on a suspicious site, change it right away and anywhere you reused it.",
     "हर ज़रूरी खाते के लिए लंबा, अलग पासवर्ड रखें (पासवर्ड मैनेजर मदद करता है), टू-स्टेप वेरिफ़िकेशन चालू करें और OTP साझा न करें। संदिग्ध साइट पर पासवर्ड डाला हो तो तुरंत बदलें।"),
    (("https", "ssl", "certificate", "padlock", "सर्टिफ़िकेट"), "HTTPS and the padlock only mean the connection is encrypted. Scammers can get certificates too, so they do not prove a site is genuine. Look at the domain name itself.",
     "HTTPS और ताले का निशान सिर्फ़ एन्क्रिप्टेड कनेक्शन बताते हैं। ठग भी सर्टिफ़िकेट ले सकते हैं, इसलिए यह असली होने का प्रमाण नहीं। डोमेन नाम देखें।"),
    (("domain age", "whois", "registered", "new domain", "डोमेन"), "Domain age comes from public WHOIS records. Scam sites are often only days or weeks old. A new domain is a warning sign, not proof; an old domain is not proof of safety either, and WHOIS data is sometimes unavailable.",
     "डोमेन की उम्र सार्वजनिक WHOIS रिकॉर्ड से आती है। स्कैम साइट अक्सर कुछ दिन/हफ़्ते पुरानी होती हैं। नया डोमेन चेतावनी है, प्रमाण नहीं; पुराना डोमेन भी सुरक्षा का प्रमाण नहीं।"),
    (("score", "risk", "जोखिम", "स्कोर"), "The score (0-100) adds points for each real warning found: 0-29 low risk, 30-69 suspicious, 70-100 high risk. Checks that could not run add no points but are listed as unavailable, because missing data is not proof of safety.",
     "स्कोर (0-100) हर वास्तविक चेतावनी के अंक जोड़ता है: 0-29 कम जोखिम, 30-69 संदिग्ध, 70-100 उच्च जोखिम। जो जाँच नहीं चल सकी वह 'अनुपलब्ध' दिखती है; डेटा न होना सुरक्षा का प्रमाण नहीं।"),
    (("qr", "क्यूआर"), "QR codes can hide a link. Scan the QR image here first: we read the address and analyse it without opening it. Be careful with QR codes stuck over other codes, or any QR that asks you to 'receive' money (UPI collect requests).",
     "QR कोड में लिंक छिपा हो सकता है। पहले यहाँ QR इमेज स्कैन करें: हम पता पढ़कर बिना खोले जाँचते हैं। दूसरे QR के ऊपर चिपके कोड और पैसे 'पाने' वाले QR (UPI collect) से सावधान रहें।"),
    (("clicked", "already", "entered", "opened", "क्लिक", "डाल दिया"), "If you already entered details: change the password now (and anywhere reused), enable two-step verification, check account activity, and call your bank immediately if you shared card/UPI details. In India report at cybercrime.gov.in or call 1930.",
     "यदि जानकारी डाल दी है: तुरंत पासवर्ड बदलें (जहाँ दोहराया हो वहाँ भी), टू-स्टेप वेरिफ़िकेशन चालू करें, खाते की गतिविधि जाँचें, कार्ड/UPI विवरण दिया हो तो तुरंत बैंक को कॉल करें। भारत में cybercrime.gov.in या 1930।"),
    (("otp", "upi", "kyc", "refund"), "No bank, UPI app or government office asks for your OTP, PIN or CVV, and KYC is never completed through a link in a message. Receiving money never needs a PIN. Use the official app or branch.",
     "कोई बैंक, UPI ऐप या सरकारी दफ़्तर आपसे OTP, PIN या CVV नहीं माँगता, और KYC संदेश के लिंक से पूरा नहीं होता। पैसे पाने के लिए PIN नहीं डालना पड़ता। आधिकारिक ऐप या शाखा इस्तेमाल करें।"),
    (("shorten", "bit.ly", "short link", "शॉर्ट"), "Shortened links hide where you will land. Ask the sender for the full link or scan the short link here: we follow its redirects safely (headers only) and analyse the destination.",
     "छोटे लिंक गंतव्य छिपाते हैं। भेजने वाले से पूरा लिंक माँगें या यहाँ स्कैन करें: हम रीडायरेक्ट सुरक्षित रूप से (सिर्फ़ हेडर) देखकर गंतव्य जाँचते हैं।"),
    (("how", "platform", "start", "use", "help", "कैसे", "मदद", "शुरू"), "Paste a link on the Scanner page and press Scan. You get a 0-100 risk score with reasons, passed/failed/unavailable checks, a Link DNA view and advice. You can also use the browser extension, share a link to this app, or upload a QR image.",
     "स्कैनर पेज पर लिंक डालें और Scan दबाएँ। आपको 0-100 जोखिम स्कोर, कारण, पास/फ़ेल/अनुपलब्ध जाँच, Link DNA और सलाह मिलती है। आप ब्राउज़र एक्सटेंशन, शेयर या QR इमेज भी इस्तेमाल कर सकते हैं।"),
]
DEFAULT_EN = "I can explain phishing, fake job and shopping sites, passwords, OTP/UPI safety, HTTPS, QR codes and your scan results. Scan a link first, then ask me why it got its score."
DEFAULT_HI = "मैं फ़िशिंग, नकली नौकरी/शॉपिंग साइट, पासवर्ड, OTP/UPI सुरक्षा, HTTPS, QR कोड और आपके स्कैन परिणाम समझा सकता हूँ। पहले लिंक स्कैन करें, फिर स्कोर का कारण पूछें।"


def _pick(d, lang):
    return d.get(lang) or d["en"]


def explain_scan(scan, lang):
    f = scan["findings"]
    bad = [x for x in f if x["points"] > 0]
    unav = [x for x in f if x["status"] == "unavailable"]
    ok = [x for x in f if x["status"] == "pass"]
    label = _pick(scan["label"], lang)
    if lang == "hi":
        out = f"{scan['domain']} का स्कोर {scan['score']}/100 है ({label})।\n"
        if bad:
            out += "कारण:\n" + "\n".join(f"• {_pick(x['title'], lang)} (+{x['points']})" for x in sorted(bad, key=lambda x: -x["points"])[:5]) + "\n"
        else:
            out += "जो जाँच चलीं उनमें जोखिम का कोई संकेत नहीं मिला।\n"
        if unav:
            out += f"{len(unav)} जाँच उपलब्ध नहीं थीं, इसलिए परिणाम अधूरा है।\n"
        out += "यह गारंटी नहीं है; संदिग्ध लगे तो पासवर्ड/OTP न डालें।"
    else:
        out = f"{scan['domain']} scored {scan['score']}/100 ({label}).\n"
        if bad:
            out += "Why:\n" + "\n".join(f"• {_pick(x['title'], lang)} (+{x['points']})" for x in sorted(bad, key=lambda x: -x["points"])[:5]) + "\n"
        else:
            out += f"None of the {len(ok)} checks that ran found a risk indicator.\n"
        if unav:
            out += f"{len(unav)} check(s) were unavailable, so the result is incomplete.\n"
        out += "This is guidance, not a guarantee. If anything feels off, don't enter passwords or OTPs."
    return out


def rule_based(message, scan, lang):
    m = message.lower()
    if scan and re.search(r"why|explain|score|result|this|link|safe|क्यों|समझा|स्कोर|परिणाम|सुरक्षित|लिंक", m):
        return explain_scan(scan, lang)
    best, best_n = None, 0
    for keys, en, hi in KB:
        n = sum(1 for k in keys if k in m)
        if n > best_n:
            best, best_n = (en, hi), n
    if best:
        return best[1] if lang == "hi" else best[0]
    if scan:
        return explain_scan(scan, lang)
    return DEFAULT_HI if lang == "hi" else DEFAULT_EN


def _scan_context(scan):
    keep = {"url": scan["url"], "domain": scan["domain"], "score": scan["score"], "level": scan["level"],
            "findings": [{"status": f["status"], "points": f["points"], "title": f["title"]["en"], "detail": f["detail"]["en"]} for f in scan["findings"]],
            "impersonation": [m["reason"]["en"] for m in scan.get("impersonation", [])], "redirect_to": scan.get("final_url")}
    return "SCAN_RESULT (trusted data from our scanner):\n" + json.dumps(keep, ensure_ascii=False)[:6000]


def answer(message, history=None, scan=None, lang="en"):
    """Return {'reply': str, 'source': 'ai'|'rule-based', 'note': optional str}."""
    message = (message or "").strip()[:1000]
    lang = "hi" if lang == "hi" else "en"
    key = os.getenv("ANTHROPIC_API_KEY")
    note = None
    if key:
        msgs = []
        for h in (history or [])[-8:]:
            if h.get("role") in ("user", "assistant") and isinstance(h.get("content"), str):
                msgs.append({"role": h["role"], "content": h["content"][:1500]})
        user = message if not scan else _scan_context(scan) + "\n\nQuestion: " + message
        msgs = [m for m in msgs if m["content"].strip()]
        while msgs and msgs[0]["role"] != "user":
            msgs.pop(0)
        if msgs and msgs[-1]["role"] == "user":
            msgs.pop()
        msgs.append({"role": "user", "content": user})
        try:
            r = requests.post(API_URL, timeout=25, headers={"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"},
                              json={"model": os.getenv("AI_MODEL", "claude-sonnet-5-5"), "max_tokens": 600,
                                    "system": SYSTEM.format(lang_name="Hindi" if lang == "hi" else "English"), "messages": msgs})
            if r.status_code == 200:
                text = "".join(b.get("text", "") for b in r.json().get("content", []) if b.get("type") == "text").strip()
                if text:
                    return {"reply": text, "source": "ai"}
            note = f"AI service returned HTTP {r.status_code}; using rule-based answers."
        except requests.RequestException:
            note = "AI service unreachable; using rule-based answers."
    else:
        note = "AI API key not configured; using rule-based answers."
    return {"reply": rule_based(message, scan, lang), "source": "rule-based", "note": note}
