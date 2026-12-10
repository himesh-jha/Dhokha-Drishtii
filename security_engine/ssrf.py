"""URL normalisation + SSRF protection.

Nothing in this project fetches a URL before it passes through
normalize_url() and check_host_allowed().
"""
import ipaddress
import re
import socket
from urllib.parse import urlparse

MAX_URL_LEN = 2048
BLOCKED_HOSTS = {"localhost", "localhost.localdomain", "metadata.google.internal", "metadata"}
BLOCKED_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".home.arpa", ".intranet", ".corp")
BAD_SCHEMES = ("javascript:", "data:", "file:", "mailto:", "tel:", "ftp:", "vbscript:", "blob:")
NUMERIC_HOST = re.compile(r"^(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}$", re.I)


class UnsafeURL(ValueError):
    """Destination is private, local or otherwise not allowed to be contacted."""


def is_ip(host):
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def is_numeric_host(host):
    return is_ip(host) or bool(NUMERIC_HOST.match(host))


def normalize_url(raw):
    if not isinstance(raw, str):
        raise ValueError("Please enter a URL.")
    raw = raw.strip()
    if not raw:
        raise ValueError("Please enter a URL.")
    if len(raw) > MAX_URL_LEN:
        raise ValueError("URL is too long (limit 2048 characters).")
    if re.search(r"\s", raw):
        raise ValueError("URL must not contain spaces.")
    if raw.lower().startswith(BAD_SCHEMES):
        raise ValueError("Only http:// and https:// links can be scanned.")
    if "://" not in raw:
        raw = "https://" + raw
    p = urlparse(raw)
    if p.scheme not in ("http", "https"):
        raise ValueError("Only http:// and https:// links can be scanned.")
    host = p.hostname
    if not host:
        raise ValueError("This does not look like a valid web address.")
    try:
        port = p.port
    except ValueError:
        raise ValueError("The port number in this URL is invalid.")
    host = host.rstrip(".").lower()
    if not host:
        raise ValueError("This does not look like a valid web address.")
    if is_ip(host):
        host_ascii = host
    else:
        try:
            host_ascii = host.encode("idna").decode("ascii")
        except UnicodeError:
            raise ValueError("The domain name contains invalid characters.")
        if len(host_ascii) > 253 or not re.match(r"^[a-z0-9._-]+$", host_ascii):
            raise ValueError("The domain name contains invalid characters.")
        if "." not in host_ascii and not NUMERIC_HOST.match(host_ascii):
            raise ValueError("This does not look like a full web address (e.g. example.com).")
    netloc = host_ascii if not is_ip(host_ascii) or ":" not in host_ascii else f"[{host_ascii}]"
    if port:
        netloc += f":{port}"
    url = f"{p.scheme}://{netloc}{p.path or '/'}"
    if p.query:
        url += "?" + p.query
    return {
        "url": url,
        "scheme": p.scheme,
        "host": host,
        "host_ascii": host_ascii,
        "port": port,
        "path": p.path or "/",
        "query": p.query,
        "has_userinfo": bool(p.username or p.password),
    }


def _ip_ok(ip_str):
    ip = ipaddress.ip_address(ip_str.split("%")[0])
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    return ip.is_global and not ip.is_multicast


def check_host_allowed(host_ascii, resolve=True):
    """Raise UnsafeURL unless every address for the host is a public one.

    Returns the list of resolved public IPs (empty if unresolvable / resolve=False).
    """
    h = host_ascii.strip("[]").lower()
    if h in BLOCKED_HOSTS or h.endswith(BLOCKED_SUFFIXES):
        raise UnsafeURL("Local or internal addresses cannot be scanned.")
    if is_ip(h):
        if not _ip_ok(h):
            raise UnsafeURL("Private, loopback and reserved IP addresses cannot be scanned.")
        return [h]
    if not resolve:
        if NUMERIC_HOST.match(h):
            raise UnsafeURL("Numeric host forms are not accepted.")
        return []
    try:
        infos = socket.getaddrinfo(h, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError):
        if NUMERIC_HOST.match(h):
            raise UnsafeURL("Numeric host forms are not accepted.")
        return []
    ips = []
    for info in infos:
        ip = info[4][0]
        if not _ip_ok(ip):
            raise UnsafeURL("This domain points to a private or local network address, so it cannot be scanned.")
        if ip not in ips:
            ips.append(ip)
    return ips
