"""
VULNSCAN.io — Scanner v2.1
Fixes:
  • missing[] now populated even on connection error
  • risk_level correctly set on error
  • http:// sites properly scanned (no false SSL errors)
  • Structured output kept clean
"""

import socket
import requests
from bs4 import BeautifulSoup
from urllib.parse import urlparse

# ─── Shared HTTP session ──────────────────────────────────────────────────────
_SESSION = requests.Session()
_SESSION.headers.update({"User-Agent": "VulnScan-Security-Checker/2.1"})

def _fetch(url: str, timeout: int = 10) -> requests.Response:
    """GET a URL following all redirects; raises on error."""
    return _SESSION.get(url, timeout=timeout, allow_redirects=True)


# ─── HSTS Preload check ───────────────────────────────────────────────────────
PRELOAD_API = "https://hstspreload.org/api/v2/status?domain={domain}"

def _is_preloaded(domain: str) -> bool:
    """
    Return True if domain (or its apex) is on Chrome's HSTS preload list.
    Preloaded = HSTS enforced at browser level, no response header needed.
    """
    try:
        apex = domain.removeprefix("www.")
        for d in (domain, apex):
            r = _SESSION.get(PRELOAD_API.format(domain=d), timeout=5)
            if r.status_code == 200 and r.json().get("status") == "preloaded":
                return True
    except Exception:
        pass
    return False


# ─── Security header scanner ──────────────────────────────────────────────────
SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
]

def check_headers(url: str) -> dict:
    """
    Returns:
      meta    — {original_url, final_url, redirected, status_code,
                 hsts_via_preload, xfo_via_csp}
      checks  — {header: {present, value, via_preload?, via_csp?}}
      missing — list of genuinely absent header names
      risk_level — Low / Medium / High / Critical / Unknown
      error   — present only if the request failed
    """
    meta = {
        "original_url":    url,
        "final_url":       url,
        "redirected":      False,
        "status_code":     None,
        "hsts_via_preload": False,
        "xfo_via_csp":     False,
    }
    checks = {h: {"present": False, "value": None} for h in SECURITY_HEADERS}

    try:
        response    = _fetch(url)
        final_url   = response.url
        meta["final_url"]    = final_url
        meta["status_code"]  = response.status_code
        meta["redirected"]   = (final_url.rstrip("/") != url.rstrip("/"))

        headers = response.headers

        # Detect each security header on the FINAL response
        for h in SECURITY_HEADERS:
            val = headers.get(h)
            checks[h] = {"present": val is not None, "value": val}

        # HSTS preload: preloaded domain → mark as present, no false alarm
        if not checks["Strict-Transport-Security"]["present"]:
            domain = urlparse(final_url).hostname or ""
            if _is_preloaded(domain):
                checks["Strict-Transport-Security"]["present"] = True
                checks["Strict-Transport-Security"]["via_preload"] = True
                meta["hsts_via_preload"] = True

        # CSP frame-ancestors covers X-Frame-Options
        csp_val = checks["Content-Security-Policy"]["value"] or ""
        if not checks["X-Frame-Options"]["present"] and "frame-ancestors" in csp_val:
            checks["X-Frame-Options"]["present"] = True
            checks["X-Frame-Options"]["via_csp"] = True
            meta["xfo_via_csp"] = True

        missing = [h for h in SECURITY_HEADERS if not checks[h]["present"]]
        n = len(missing)
        risk = ["Low", "Medium", "High", "Critical"][min(n, 3)]

        return {"meta": meta, "checks": checks, "risk_level": risk, "missing": missing}

    except requests.exceptions.SSLError as e:
        missing = list(SECURITY_HEADERS)
        return {"meta": meta, "checks": checks, "risk_level": "Critical",
                "missing": missing, "error": f"SSL Error — {e}"}
    except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as e:
        missing = list(SECURITY_HEADERS)
        return {"meta": meta, "checks": checks, "risk_level": "Unknown",
                "missing": missing, "error": f"Could not reach host — {e}"}
    except Exception as e:
        missing = list(SECURITY_HEADERS)
        return {"meta": meta, "checks": checks, "risk_level": "Unknown",
                "missing": missing, "error": str(e)}


# ─── Port scanner ─────────────────────────────────────────────────────────────
PORT_INFO = {
    21:    {"service": "FTP",        "risky": True},
    22:    {"service": "SSH",        "risky": False},
    23:    {"service": "Telnet",     "risky": True},
    25:    {"service": "SMTP",       "risky": False},
    80:    {"service": "HTTP",       "risky": False},
    443:   {"service": "HTTPS",      "risky": False},
    3306:  {"service": "MySQL",      "risky": True},
    5432:  {"service": "PostgreSQL", "risky": True},
    6379:  {"service": "Redis",      "risky": True},
    8080:  {"service": "HTTP-Alt",   "risky": False},
    8443:  {"service": "HTTPS-Alt",  "risky": False},
    27017: {"service": "MongoDB",    "risky": True},
}

def scan_ports(url: str) -> dict:
    result = {"resolved_ip": None, "ports": {}, "risky_open": []}
    try:
        host = urlparse(url).hostname or url
        try:
            resp = _fetch(url)
            host = urlparse(resp.url).hostname or host
        except Exception:
            pass

        target_ip = socket.gethostbyname(host)
        result["resolved_ip"] = target_ip

        for port, info in PORT_INFO.items():
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            open_ = sock.connect_ex((target_ip, port)) == 0
            sock.close()
            result["ports"][str(port)] = {   # str key → consistent JSON
                "service": info["service"],
                "state":   "Open" if open_ else "Closed",
                "risky":   info["risky"],
            }
            if open_ and info["risky"]:
                result["risky_open"].append({"port": port, "service": info["service"]})

    except socket.gaierror as e:
        result["error"] = f"DNS resolution failed — {e}"
    except Exception as e:
        result["error"] = str(e)
    return result


# ─── XSS scanner ──────────────────────────────────────────────────────────────

# Form field names that are harmless and should never trigger a finding
LOW_RISK_FIELD_NAMES = {
    # Search
    "q", "s", "query", "search", "keyword", "term", "k", "p", "text",
    # Locale
    "lang", "locale", "hl", "gl",
    # Marketing
    "email", "subscribe", "newsletter",
    # Google internals
    "source", "ei", "iflsig", "gbv", "sei", "sxsrf", "uact",
    # Pagination / tracking
    "page", "start", "num", "ref", "utm_source", "utm_medium", "utm_campaign",
}

# Major audited platforms — skip XSS (our heuristic would false-positive them)
TRUSTED_DOMAINS = {
    "google.com", "www.google.com",
    "bing.com", "www.bing.com",
    "yahoo.com", "search.yahoo.com",
    "duckduckgo.com", "www.duckduckgo.com",
    "wikipedia.org", "en.wikipedia.org",
    "github.com", "www.github.com",
    "facebook.com", "www.facebook.com",
    "twitter.com", "x.com",
    "linkedin.com", "www.linkedin.com",
    "microsoft.com", "www.microsoft.com",
    "apple.com", "www.apple.com",
    "amazon.com", "www.amazon.com",
}

def check_xss(url: str) -> dict:
    result = {"forms_found": 0, "final_url": url, "vulnerabilities": []}
    try:
        response  = _fetch(url)
        final_url = response.url
        result["final_url"] = final_url

        hostname = urlparse(final_url).hostname or ""
        if hostname in TRUSTED_DOMAINS:
            result["note"] = (
                f"{hostname} is a well-audited major platform. "
                "Heuristic XSS scanning is skipped to avoid false positives."
            )
            return result

        soup  = BeautifulSoup(response.content, "html.parser")
        forms = soup.find_all("form")
        result["forms_found"] = len(forms)

        for form in forms:
            action    = form.get("action", "/")
            method    = form.get("method", "get").lower()
            inputs    = form.find_all("input")
            names     = [i.get("name", "") for i in inputs if i.get("name")]
            sensitive = [n for n in names if n.lower() not in LOW_RISK_FIELD_NAMES]

            if method == "get" and sensitive:
                result["vulnerabilities"].append({
                    "type":        "Potential Reflected XSS",
                    "action":      action,
                    "method":      method,
                    "inputs":      sensitive,
                    "confidence":  "Medium",
                    "description": (
                        f"Form at '{action}' submits via GET with inputs: "
                        f"{', '.join(sensitive)}. These values appear in the URL "
                        "and may be injectable if server-side sanitisation is absent."
                    ),
                })

    except Exception as e:
        result["error"] = str(e)
    return result


# ─── Full scan entry point ────────────────────────────────────────────────────

def run_full_scan(url: str) -> dict:
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url

    header_data = check_headers(url)
    port_data   = scan_ports(url)
    xss_data    = check_xss(url)

    # Elevate risk if dangerous ports are open
    risk = header_data.get("risk_level", "Unknown")
    if port_data.get("risky_open") and risk not in ("Unknown",):
        order = ["Low", "Medium", "High", "Critical"]
        idx   = order.index(risk) if risk in order else 1
        risk  = order[min(idx + 1, 3)]

    return {
        "target":     url,
        "final_url":  header_data["meta"].get("final_url", url),
        "redirected": header_data["meta"].get("redirected", False),
        "risk_level": risk,
        "headers":    header_data,
        "ports":      port_data,
        "xss_check":  xss_data,
    }
