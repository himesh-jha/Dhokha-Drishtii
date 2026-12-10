/* English + Hindi UI strings. To add a language: add a new object here and a button in app.js (LANGS). */
window.DD = window.DD || {};
DD.STR = {
  en: {
    nav_home:"Home", nav_scan:"Scanner", nav_dash:"Dashboard", nav_hist:"History", nav_ai:"NIGAAH AI", nav_qr:"QR scanner", nav_learn:"Learn", nav_about:"About",
    hero_h:"Every Link Has a Story. Discover the Truth Before You Click.",
    hero_p:"An intelligent cybersecurity platform that analyses suspicious links, detects potential online fraud and helps you make safer decisions before visiting unknown websites.",
    btn_scan:"SCAN A LINK", btn_explore:"EXPLORE PROTECTION", scan_ph:"Paste a link, e.g. example.com/offer",
    scanning:"Scanning…", report:"View report", dismiss:"Dismiss", pdf:"Download PDF", ask:"Ask NIGAAH about this",
    why:"Why this score", passed:"Passed checks", failed:"Failed checks", suspicious_ind:"Suspicious indicators", unavailable:"Unavailable checks",
    recs:"Recommendations", dna:"Link DNA", radar:"Brand impersonation radar", fraudcat:"Fraud category detector", timeline:"Trust timeline",
    detected:"Detected threats", report_link:"Report this link", del:"Delete", clear:"Clear history", search:"Search history…",
    all:"All", low:"Low risk", suspicious:"Suspicious", high:"High risk", total:"Total scanned", clear_q:"Delete ALL your scan history? This cannot be undone.",
    chat_ph:"Ask about phishing, a scan result…", chat_clear:"Clear chat", chat_hello:"Namaste! I'm NIGAAH AI. Scan a link, then ask me why it got its score – or ask anything about online fraud.",
    empty_hist:"No scans yet. Paste a link on the Scanner page to start.", lang_pdf_hi:"Hindi PDF needs a font file – see README.",
  },
  hi: {
    nav_home:"होम", nav_scan:"स्कैनर", nav_dash:"डैशबोर्ड", nav_hist:"इतिहास", nav_ai:"निगाह AI", nav_qr:"QR स्कैनर", nav_learn:"सीखें", nav_about:"परिचय",
    hero_h:"हर लिंक की एक कहानी होती है। क्लिक से पहले सच जानिए।",
    hero_p:"एक समझदार साइबर सुरक्षा प्लेटफ़ॉर्म जो संदिग्ध लिंक जाँचता है, ऑनलाइन धोखाधड़ी के संकेत पहचानता है और अनजान वेबसाइट खोलने से पहले आपको सुरक्षित फ़ैसला लेने में मदद करता है।",
    btn_scan:"लिंक स्कैन करें", btn_explore:"सुरक्षा देखें", scan_ph:"लिंक डालें, जैसे example.com/offer",
    scanning:"स्कैन हो रहा है…", report:"रिपोर्ट देखें", dismiss:"बंद करें", pdf:"PDF डाउनलोड", ask:"निगाह से इस बारे में पूछें",
    why:"यह स्कोर क्यों", passed:"पास हुई जाँच", failed:"विफल जाँच", suspicious_ind:"संदिग्ध संकेत", unavailable:"अनुपलब्ध जाँच",
    recs:"सुझाव", dna:"लिंक DNA", radar:"ब्रांड नकल रडार", fraudcat:"धोखाधड़ी श्रेणी पहचान", timeline:"भरोसा समयरेखा",
    detected:"पहचाने गए खतरे", report_link:"इस लिंक की रिपोर्ट करें", del:"हटाएँ", clear:"इतिहास साफ़ करें", search:"इतिहास खोजें…",
    all:"सभी", low:"कम जोखिम", suspicious:"संदिग्ध", high:"उच्च जोखिम", total:"कुल स्कैन", clear_q:"आपका पूरा स्कैन इतिहास हटा दें? यह वापस नहीं होगा।",
    chat_ph:"फ़िशिंग या स्कैन परिणाम के बारे में पूछें…", chat_clear:"चैट साफ़ करें", chat_hello:"नमस्ते! मैं निगाह AI हूँ। लिंक स्कैन करें, फिर पूछें कि उसे यह स्कोर क्यों मिला – या ऑनलाइन धोखाधड़ी पर कुछ भी पूछें।",
    empty_hist:"अभी कोई स्कैन नहीं। शुरू करने के लिए स्कैनर पेज पर लिंक डालें।", lang_pdf_hi:"हिंदी PDF के लिए फ़ॉन्ट फ़ाइल चाहिए – README देखें।",
  },
};
DD.lang = localStorage.getItem("dd_lang") || "en";
DD.t = k => (DD.STR[DD.lang] && DD.STR[DD.lang][k]) || DD.STR.en[k] || k;
DD.tx = o => (o && (o[DD.lang] || o.en)) || "";          // pick language from {en,hi} objects from the API
DD.esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
