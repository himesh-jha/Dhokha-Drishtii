"""Module C - HTTPS and TLS certificate (handshake only; no page is requested)."""
import socket
import ssl

from .common import F, T, utcnow


def check(p, ips):
    """Return (findings, timeline)."""
    M = "C"
    if p["scheme"] != "https":
        return [F("no_https", M, "warn", 15, T("Link uses plain HTTP (not encrypted)", "लिंक साधारण HTTP है (एन्क्रिप्टेड नहीं)"),
                  T("Anything typed on an HTTP page can be read by others on the network.", "HTTP पेज पर टाइप की गई जानकारी नेटवर्क पर दूसरे पढ़ सकते हैं।"))], []
    if not ips:
        return [F("ssl_na", M, "unavailable", 0, T("Certificate check unavailable (host unreachable)", "सर्टिफ़िकेट जाँच उपलब्ध नहीं (होस्ट नहीं मिला)"))], []
    host, port = p["host_ascii"], p["port"] or 443
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((ips[0], port), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                cert = s.getpeercert()
                version = s.version()
    except ssl.SSLCertVerificationError as e:
        return [F("ssl_invalid", M, "fail", 30, T("TLS certificate failed verification", "TLS सर्टिफ़िकेट सत्यापन में विफल"),
                  T(f"Browser-style verification failed: {e.verify_message}.", f"सत्यापन विफल: {e.verify_message}।"))], []
    except (ssl.SSLError, ConnectionResetError) as e:
        return [F("ssl_error", M, "warn", 15, T("Secure connection could not be established", "सुरक्षित कनेक्शन नहीं बन सका"), T(type(e).__name__))], []
    except (socket.timeout, TimeoutError, OSError) as e:
        return [F("ssl_na", M, "unavailable", 0, T("Certificate check unavailable (could not connect on HTTPS)", "सर्टिफ़िकेट जाँच उपलब्ध नहीं (HTTPS पर कनेक्ट नहीं हुआ)"), T(type(e).__name__))], []
    not_after = ssl.cert_time_to_seconds(cert["notAfter"])
    not_before = ssl.cert_time_to_seconds(cert["notBefore"])
    now = utcnow().timestamp()
    days_left = int((not_after - now) // 86400)
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    issuer_name = issuer.get("organizationName") or issuer.get("commonName") or "Unknown issuer"
    from datetime import datetime, timezone
    iso = lambda ts: datetime.fromtimestamp(ts, tz=timezone.utc).date().isoformat()
    timeline = [
        {"label": T("Certificate issued", "सर्टिफ़िकेट जारी"), "date": iso(not_before), "detail": T(issuer_name)},
        {"label": T("Certificate expires", "सर्टिफ़िकेट समाप्त"), "date": iso(not_after), "detail": T(f"{days_left} days left", f"{days_left} दिन शेष")},
    ]
    out = []
    if days_left < 0:
        out.append(F("ssl_expired", M, "fail", 30, T("Certificate has expired", "सर्टिफ़िकेट समाप्त हो चुका है")))
    elif days_left < 14:
        out.append(F("ssl_expiring", M, "warn", 8, T(f"Certificate expires soon ({days_left} days)", f"सर्टिफ़िकेट जल्द समाप्त ({days_left} दिन)")))
    else:
        out.append(F("ssl_ok", M, "pass", 0, T(f"Valid certificate for this domain ({version}, issued by {issuer_name})", f"इस डोमेन के लिए वैध सर्टिफ़िकेट ({version}, जारीकर्ता {issuer_name})"),
                     T("HTTPS only means the connection is encrypted. Scam sites can have valid certificates too.", "HTTPS का मतलब सिर्फ़ एन्क्रिप्टेड कनेक्शन है। स्कैम साइट के पास भी वैध सर्टिफ़िकेट हो सकता है।")))
    return out, timeline
