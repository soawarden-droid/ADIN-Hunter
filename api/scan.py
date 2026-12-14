"""ADIN Hunter live engine (Vercel serverless).

Why this exists: adin-hunter.vercel.app was static-only, so POST /api/scan
404'd and Hunt never worked on the live link. This function is the missing
engine. Light, authorized, GET-only checks. Private/metadata hosts blocked.
No cookies/credentials accepted, no injection, no brute force.
"""
import http.client, ipaddress, json, os, re, socket, ssl, time, urllib.error, urllib.parse, urllib.request
from collections import defaultdict, deque
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler

UA = "Mozilla/5.0 (ADIN Hunter, authorized test)"
MAX_BYTES = 1_000_000
EXPOSED = ["/.git/HEAD", "/.env", "/config.json", "/backup.zip", "/.DS_Store",
           "/admin", "/swagger", "/api/docs", "/robots.txt"]
SEV = {"critical": 30, "high": 18, "medium": 10, "low": 5, "info": 2}
DOORS = {"auth": ["login", "signin", "sign-in", "register", "signup", "reset", "forgot", "otp", "verify"],
         "payment": ["checkout", "billing", "payment", "pay", "invoice", "subscribe", "wallet"],
         "admin": ["admin", "dashboard", "manage", "settings"],
         "api": ["/api/", "graphql", "swagger", "openapi"]}

def normalize_url(raw):
    raw = (raw or "").strip()
    if not raw:
        raise ValueError("Paste a target URL first.")
    if "://" not in raw:
        raw = "https://" + raw
    u = urllib.parse.urlparse(raw)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("Target must be an http(s) URL.")
    if u.username or u.password:
        raise ValueError("URL credentials are blocked.")
    try: port = u.port
    except ValueError: raise ValueError("Bad port.")
    if port and port != (443 if u.scheme == "https" else 80):
        raise ValueError("Only standard ports 80/443 are allowed on the live engine.")
    return urllib.parse.urlunparse((u.scheme, u.hostname, u.path or "/", "", u.query, ""))

def is_private_host(host):
    if not host:
        return True
    h = host.lower().rstrip(".")
    if h in ("localhost",) or h.endswith((".local", ".internal", ".lan", ".home")):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast
    except ValueError:
        pass
    try:
        for info in socket.getaddrinfo(h, None):
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                return True
    except Exception:
        return True  # fail closed: unresolvable = do not fetch
    return False

class Page(HTMLParser):
    def __init__(self):
        super().__init__(); self.title = ""; self._t = False
        self.links = []; self.scripts = []; self.forms = []; self._form = None
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "title": self._t = True
        elif tag == "a" and a.get("href"): self.links.append(a["href"])
        elif tag == "script" and a.get("src"): self.scripts.append(a["src"])
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "get").lower(), "inputs": []}
            self.forms.append(self._form)
        elif tag == "input" and self._form is not None:
            self._form["inputs"].append({"name": a.get("name", ""), "type": (a.get("type") or "text").lower()})
    def handle_endtag(self, tag):
        if tag == "title": self._t = False
        if tag == "form": self._form = None
    def handle_data(self, data):
        if self._t: self.title += data.strip()

class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    """Validate every redirect hop BEFORE following it (SSRF guard)."""
    max_redirections = 5
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        normalize_url(newurl)  # scheme/port/credentials
        host = urllib.parse.urlparse(newurl).hostname
        if is_private_host(host):
            raise ValueError("Redirect to private host blocked.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def _read_body(r):
    try:
        return r.read(MAX_BYTES).decode("utf-8", "replace")
    except http.client.IncompleteRead as e:
        return (e.partial or b"").decode("utf-8", "replace")  # partial beats crash

def fetch(url, timeout=8, _retry=True):
    normalize_url(url)
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/html,*/*"})
    opener = urllib.request.build_opener(_SafeRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, dict(r.headers), r.headers.get_all("Set-Cookie") or [], _read_body(r), r.geturl()
    except urllib.error.HTTPError as e:
        body = _read_body(e) if e.fp else ""
        return e.code, dict(e.headers or {}), (e.headers.get_all("Set-Cookie") if e.headers else []) or [], body, url
    except (TimeoutError, socket.timeout, ssl.SSLError, ConnectionError, http.client.HTTPException, urllib.error.URLError):
        if _retry:
            time.sleep(0.6)
            return fetch(url, timeout=timeout, _retry=False)
        raise

# Per-IP rate limit (in-memory; serverless instances are ephemeral, so this
# blunts abuse per warm instance — honest limit, not a global guarantee).
_HITS = defaultdict(deque)
RATE_MAX, RATE_WINDOW, BODY_CAP = 12, 600, 8192
def rate_ok(ip, now=None):
    now = now or time.time(); q = _HITS[ip]
    while q and q[0] <= now - RATE_WINDOW: q.popleft()
    if len(q) >= RATE_MAX: return False
    q.append(now); return True

def finding(sev, cat, title, why, fix, evidence=""):
    return {"severity": sev, "category": cat, "title": title, "why": why, "fix": fix, "evidence": evidence}

def check_headers(headers, scheme):
    h = {k.lower(): v for k, v in headers.items()}; out = []
    if scheme == "https" and "strict-transport-security" not in h:
        out.append(finding("medium", "headers", "Missing HSTS", "Browsers may allow downgrade to HTTP.", "Add Strict-Transport-Security."))
    if "content-security-policy" not in h:
        out.append(finding("medium", "headers", "Missing Content-Security-Policy", "XSS impact is larger without CSP.", "Add a strict CSP."))
    if "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy", ""):
        out.append(finding("low", "headers", "Clickjacking protection missing", "Page may be framed by another site.", "Add X-Frame-Options or CSP frame-ancestors."))
    if h.get("x-content-type-options", "").lower() != "nosniff":
        out.append(finding("low", "headers", "Missing X-Content-Type-Options: nosniff", "MIME sniffing risk.", "Add nosniff header."))
    if "referrer-policy" not in h:
        out.append(finding("low", "headers", "Missing Referrer-Policy", "URLs may leak to third parties.", "Add Referrer-Policy."))
    acao = h.get("access-control-allow-origin", "")
    if acao == "*" and h.get("access-control-allow-credentials", "").lower() == "true":
        out.append(finding("high", "cors", "CORS wildcard with credentials", "Any site may read authenticated responses.", "Allowlist exact origins."))
    elif acao == "*":
        out.append(finding("info", "cors", "CORS wildcard (*)", "Any site can read public responses.", "Confirm this is intended."))
    if h.get("server"):
        out.append(finding("info", "fingerprint", f"Server header: {h['server']}", "Version fingerprint helps CVE matching.", "Remove version detail.", h["server"]))
    return out

def check_cookies(cookies, scheme):
    out = []
    for c in cookies:
        name = c.split("=", 1)[0].strip(); low = c.lower()
        if "httponly" not in low:
            out.append(finding("medium", "cookies", f"Cookie {name} without HttpOnly", "JS can read it; XSS can steal it.", "Set HttpOnly.", name))
        if scheme == "https" and "secure" not in low:
            out.append(finding("medium", "cookies", f"Cookie {name} without Secure", "May travel over HTTP.", "Set Secure.", name))
        if "samesite" not in low:
            out.append(finding("low", "cookies", f"Cookie {name} without SameSite", "CSRF surface is wider.", "Set SameSite=Lax or Strict.", name))
    return out

def scan(raw_url, fetch_fn=fetch, probe=True):
    url = normalize_url(raw_url)
    host = urllib.parse.urlparse(url).hostname
    if is_private_host(host):
        raise ValueError("Private/local target blocked on live engine. Use PC engine for your own lab.")
    started = time.time()
    status, headers, cookies, body, final_url = fetch_fn(url)
    # redirect could land on a private host: re-check
    if is_private_host(urllib.parse.urlparse(final_url).hostname):
        raise ValueError("Target redirected to a private host; blocked.")
    scheme = urllib.parse.urlparse(final_url).scheme
    page = Page(); page.feed(body or "")
    abs_links = sorted({urllib.parse.urljoin(final_url, l) for l in page.links
                        if not l.startswith(("mailto:", "tel:", "javascript:", "#"))})
    same = [l for l in abs_links if urllib.parse.urlparse(l).hostname == host]
    findings = check_headers(headers, scheme) + check_cookies(cookies, scheme)
    for f in page.forms:
        names = " ".join(i["name"].lower() for i in f["inputs"])
        if f["method"] == "post" and not re.search(r"csrf|_token|authenticity", names):
            findings.append(finding("medium", "forms", "POST form without visible CSRF token",
                                    "State-changing form may be forgeable cross-site.",
                                    "Add per-session CSRF token + SameSite cookies.", f["action"] or final_url))
        if any(i["type"] == "password" for i in f["inputs"]) and scheme != "https":
            findings.append(finding("critical", "auth", "Password form over HTTP",
                                    "Credentials sent in clear text.", "Serve login only over HTTPS."))
    exposed = []
    if probe:
        base = f"{scheme}://{urllib.parse.urlparse(final_url).netloc}"
        for path in EXPOSED:
            try:
                s, _h, _c, b2, _f = fetch_fn(base + path)
            except Exception:
                continue
            if s == 200:
                exposed.append({"path": path, "status": s})
                if path == "/.git/HEAD" and "ref:" in b2:
                    findings.append(finding("critical", "exposed", ".git directory exposed", "Source/history may be downloadable.", "Block /.git at server.", base + path))
                elif path == "/.env" and re.search(r"^[A-Z_]+=", b2, re.M):
                    findings.append(finding("critical", "exposed", ".env file exposed", "Secrets may be readable.", "Remove from web root, rotate secrets.", base + path))
                elif path in ("/backup.zip", "/config.json", "/.DS_Store"):
                    findings.append(finding("high", "exposed", f"Sensitive file reachable: {path}", "May leak config/backup data.", "Remove/block the file.", base + path))
                elif path in ("/admin", "/swagger", "/api/docs"):
                    findings.append(finding("info", "surface", f"Reachable door: {path}", "Attack surface to review with authorization.", "Ensure auth + least privilege.", base + path))
    idors = [l for l in same if re.search(r"/\d{2,}(?:[/?#]|$)|/[0-9a-f]{8}-[0-9a-f-]{27,}", l, re.I)]
    if idors:
        findings.append(finding("info", "idor", f"{len(idors)} IDOR candidate URL(s) with object IDs",
                                "IDs in URLs are where broken access control hides. Test with two own accounts only.",
                                "Server must check ownership on every object.", idors[0]))
    door_map = {k: sorted({l for l in same if any(w in l.lower() for w in words)})[:30]
                for k, words in DOORS.items()}
    tech = []
    low = (body or "").lower()
    for name, sig in [("WordPress", "wp-content"), ("Next.js", "_next/static"), ("React", "react"),
                      ("Vue", "vue"), ("Angular", "ng-version"), ("Laravel", "laravel"),
                      ("Django", "csrfmiddlewaretoken"), ("jQuery", "jquery")]:
        if sig in low: tech.append(name)
    if headers.get("Server"): tech.append(headers["Server"])
    if headers.get("X-Powered-By"): tech.append(headers["X-Powered-By"])
    score = min(100, sum(SEV[f["severity"]] for f in findings))
    grade = "CRITICAL" if score >= 70 else "HIGH" if score >= 45 else "MEDIUM" if score >= 25 else "LOW" if score >= 10 else "CLEAN-ish"
    spots = ["Authenticated flows (two test accounts — IDOR/privilege)",
             "Business logic (coupons, refunds, race) — careful manual tests",
             "Login/OTP rate limiting — light check only"]
    if door_map["payment"]: spots.append("Payment callback/webhook signature trust")
    if door_map["api"]: spots.append("API object-level authorization on every endpoint")
    if page.forms: spots.append("CSRF tokens + stored-XSS rendering of every input")
    result = {"target": url, "final_url": final_url, "status": status, "title": page.title,
              "scanned_at": time.strftime("%Y-%m-%d %H:%M:%S"), "seconds": round(time.time() - started, 2),
              "tech": sorted(set(tech)),
              "map": {"pages_linked": len(same), "external_links": len(abs_links) - len(same),
                      "forms": len(page.forms), "scripts": len(page.scripts),
                      "links_sample": same[:40], "forms_detail": page.forms[:20],
                      "doors": door_map, "idor_candidates": idors[:30], "exposed_paths": exposed},
              "findings": sorted(findings, key=lambda f: -SEV[f["severity"]]),
              "risk_score": score, "grade": grade, "blind_spots": spots,
              "note": "Light authorized checks only. Findings are candidates — confirm manually before reporting."}
    lines = [f"# ADIN Hunter report — {url}", "",
             f"Title: {page.title or '(no title)'} · Status {status} · Risk {score}/100 ({grade})", "", "## Findings"]
    lines += [f"- [{f['severity'].upper()}] {f['title']} — {f['why']} Fix: {f['fix']}" +
              (f" Evidence: {f['evidence']}" if f["evidence"] else "") for f in result["findings"]]
    lines += ["", "## Blind spots to test next"] + [f"- {s}" for s in spots]
    lines += ["", "## PoC shape", "Goal / Tools / Steps / Expected vs Actual / Evidence — fill per confirmed bug."]
    result["report_draft"] = "\n".join(lines)
    return result

class handler(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        self._send(200, {"ok": True, "engine": "adin-hunter-live", "endpoint": "POST /api/scan"})
    def do_POST(self):
        try:
            token = os.environ.get("HUNTER_TOKEN", "")
            if token and self.headers.get("X-Hunter-Token", "") != token:
                return self._send(401, {"error": "Hunter token required."})
            origin = self.headers.get("Origin", "")
            if origin and urllib.parse.urlparse(origin).hostname not in ("adin-hunter.vercel.app", "localhost", "127.0.0.1"):
                return self._send(403, {"error": "Cross-site Hunt calls are blocked."})
            ip = (self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
                  or self.client_address[0])
            if not rate_ok(ip):
                return self._send(429, {"error": "Too many hunts. Wait a few minutes."})
            n = int(self.headers.get("Content-Length", 0))
            if n > BODY_CAP:
                return self._send(413, {"error": "Request too large."})
            payload = json.loads(self.rfile.read(n) or b"{}")
            if not payload.get("authorized"):
                return self._send(400, {"error": "Confirm you own / are authorized to test this target."})
            self._send(200, scan(payload.get("url", "")))
        except Exception as e:
            self._send(400, {"error": str(e)})
