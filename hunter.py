#!/usr/bin/env python3
"""ADIN Hunter Day 1 — safe, light, authorized vulnerability mapping engine.
Passive/light GET checks only. No destructive actions, no auth bypass attempts,
no payload injection. Rate-limited. For targets you own or are authorized to test.
"""
import http.client, html.parser, ipaddress, json, re, socket, ssl, time, urllib.parse, urllib.request, urllib.error
from dataclasses import dataclass, field, asdict

UA = "ADIN-Hunter/0.1 (authorized security research; light checks)"
MAX_BYTES = 1_000_000
DELAY = 0.15
EXPOSED = ["/.git/HEAD", "/.env", "/robots.txt", "/sitemap.xml",
           "/.well-known/security.txt", "/admin", "/login", "/api/docs",
           "/swagger", "/.DS_Store", "/backup.zip", "/config.json"]
SEV_POINTS = {"critical": 30, "high": 18, "medium": 9, "low": 4, "info": 1}

def normalize_url(raw):
    raw = (raw or "").strip()
    if not raw:
        raise ValueError("empty url")
    if "://" not in raw:
        raw = "https://" + raw
    p = urllib.parse.urlparse(raw)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("only http/https urls")
    return urllib.parse.urlunparse((p.scheme, p.netloc, p.path or "/", "", p.query, ""))

def is_private_host(host):
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    blocked = [ipaddress.ip_network(n) for n in
               ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
                "169.254.0.0/16", "0.0.0.0/8", "::1/128", "fe80::/10", "fc00::/7")]
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        # 198.18.0.0/15 is this VM's egress-DNS mapping for public hosts — not a LAN.
        if any(ip in net for net in blocked):
            return True
    return False

class PageParser(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = ""; self._in_title = False
        self.links = []; self.forms = []; self.scripts = []; self.metas = []
        self._form = None
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "title": self._in_title = True
        elif tag == "a" and a.get("href"): self.links.append(a["href"])
        elif tag == "script" and a.get("src"): self.scripts.append(a["src"])
        elif tag == "meta": self.metas.append(a)
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "get").lower(), "inputs": []}
            self.forms.append(self._form)
        elif tag == "input" and self._form is not None:
            self._form["inputs"].append({"name": a.get("name", ""), "type": a.get("type", "text")})
    def handle_endtag(self, tag):
        if tag == "title": self._in_title = False
        if tag == "form": self._form = None
    def handle_data(self, data):
        if self._in_title: self.title += data.strip()

def parse_page(body):
    p = PageParser()
    try: p.feed(body)
    except Exception: pass
    return p

TECH_SIGNS = [
    ("WordPress", r"wp-content|wp-includes"), ("Next.js", r"__NEXT_DATA__|/_next/"),
    ("React", r"react|__REACT"), ("Vue", r"vue(\.min)?\.js|__VUE__"),
    ("Angular", r"ng-version|angular"), ("jQuery", r"jquery"),
    ("Laravel", r"laravel|csrf-token"), ("Django", r"csrfmiddlewaretoken|django"),
    ("Shopify", r"cdn\.shopify\.com"), ("Cloudflare", r"cloudflare"),
    ("Bootstrap", r"bootstrap"), ("Tailwind", r"tailwind"),
]
def fingerprint(body, headers):
    found = [name for name, pat in TECH_SIGNS if re.search(pat, body, re.I)]
    server = headers.get("Server", "")
    if server: found.append("Server: " + server.split("/")[0][:40])
    powered = headers.get("X-Powered-By", "")
    if powered: found.append("X-Powered-By: " + powered[:40])
    return sorted(set(found))

def check_headers(headers, scheme):
    findings = []
    h = {k.lower(): v for k, v in headers.items()}
    checks = [
        ("content-security-policy", "medium", "No Content-Security-Policy", "XSS impact is higher without CSP."),
        ("x-content-type-options", "low", "No X-Content-Type-Options", "MIME sniffing not blocked."),
        ("x-frame-options", "low", "No clickjacking protection header", "No X-Frame-Options / frame-ancestors."),
        ("referrer-policy", "low", "No Referrer-Policy", "URLs may leak to third parties."),
        ("permissions-policy", "info", "No Permissions-Policy", "Browser features not restricted."),
    ]
    for key, sev, title, why in checks:
        if key == "x-frame-options" and "frame-ancestors" in h.get("content-security-policy", ""):
            continue
        if key not in h:
            findings.append(finding(sev, "headers", title, why, "Add the header with a safe value."))
    if scheme == "https" and "strict-transport-security" not in h:
        findings.append(finding("medium", "headers", "No HSTS", "Downgrade to http not blocked by browser memory.", "Add Strict-Transport-Security."))
    if scheme == "http":
        findings.append(finding("high", "transport", "Site served over plain HTTP", "Traffic can be read/changed on the network.", "Force HTTPS everywhere."))
    acao = h.get("access-control-allow-origin", "")
    acac = h.get("access-control-allow-credentials", "").lower()
    if acao == "*" and acac == "true":
        findings.append(finding("high", "cors", "CORS wildcard with credentials", "Any site may read authenticated responses.", "Reflect only trusted origins."))
    elif acao == "*":
        findings.append(finding("low", "cors", "CORS allows any origin (*)", "Public data readable cross-origin; check nothing private is exposed.", "Restrict if data is private."))
    return findings

def check_cookies(set_cookie_values, scheme):
    findings = []
    for c in set_cookie_values or []:
        name = c.split("=", 1)[0].strip()
        low = c.lower()
        missing = []
        if "httponly" not in low: missing.append("HttpOnly")
        if scheme == "https" and "secure" not in low: missing.append("Secure")
        if "samesite" not in low: missing.append("SameSite")
        if missing:
            sev = "medium" if "HttpOnly" in missing else "low"
            findings.append(finding(sev, "cookies", f"Cookie '{name}' missing {', '.join(missing)}",
                                    "Session cookies without flags are easier to steal/abuse.",
                                    "Set HttpOnly, Secure, SameSite=Lax or Strict."))
    return findings

def finding(sev, cat, title, why, fix, evidence=""):
    return {"severity": sev, "category": cat, "title": title, "why": why, "fix": fix, "evidence": evidence}

ID_RE = re.compile(r"(?:/|=)(\d{2,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:/|\?|$|&)")
def idor_candidates(urls):
    out = []
    for u in urls:
        if ID_RE.search(urllib.parse.urlparse(u).path + "?" + urllib.parse.urlparse(u).query):
            out.append(u)
    return sorted(set(out))[:50]

DOOR_WORDS = {"auth": ["login", "signin", "sign-in", "register", "signup", "password", "reset", "auth", "account"],
              "payment": ["checkout", "payment", "pay", "billing", "cart", "order", "invoice", "wallet"],
              "admin": ["admin", "dashboard", "manage", "settings"],
              "api": ["/api/", "graphql", "swagger", "openapi"]}
def doors(urls):
    found = {k: [] for k in DOOR_WORDS}
    for u in urls:
        low = u.lower()
        for kind, words in DOOR_WORDS.items():
            if any(w in low for w in words):
                found[kind].append(u)
    return {k: sorted(set(v))[:30] for k, v in found.items()}

def risk_score(findings):
    score = sum(SEV_POINTS.get(f["severity"], 0) for f in findings)
    return min(100, score)

def grade(score):
    return "CRITICAL" if score >= 70 else "HIGH" if score >= 45 else "MEDIUM" if score >= 25 else "LOW" if score >= 10 else "CLEAN-ish"

def blind_spots(door_map, forms):
    spots = ["Authenticated flows (needs two test accounts — IDOR/privilege checks)",
             "Business logic (coupons, refunds, race conditions) — manual + careful tests",
             "Rate limiting on login/OTP — light check only, never brute force"]
    if door_map.get("payment"): spots.append("Payment callback/webhook trust — verify signature checks in code/docs")
    if door_map.get("api"): spots.append("API object-level authorization on every endpoint, not only the UI")
    if forms: spots.append("Form CSRF tokens + stored-XSS rendering of every input field")
    return spots

def _read_body(r):
    try:
        return r.read(MAX_BYTES).decode("utf-8", "replace")
    except http.client.IncompleteRead as e:
        return (e.partial or b"").decode("utf-8", "replace")

def default_fetch(url, timeout=10, _retry=True):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/html,*/*"})
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.status, dict(r.headers), r.headers.get_all("Set-Cookie") or [], _read_body(r), r.geturl()
    except urllib.error.HTTPError as e:
        body = _read_body(e) if e.fp else ""
        return e.code, dict(e.headers or {}), (e.headers.get_all("Set-Cookie") if e.headers else []) or [], body, url
    except (TimeoutError, socket.timeout, ssl.SSLError, ConnectionError, http.client.HTTPException, urllib.error.URLError):
        if _retry:
            time.sleep(0.6)
            return default_fetch(url, timeout=timeout, _retry=False)
        raise

def scan(raw_url, fetch=default_fetch, allow_private=False, probe_paths=True, delay=DELAY):
    url = normalize_url(raw_url)
    host = urllib.parse.urlparse(url).hostname
    if not allow_private and is_private_host(host):
        raise ValueError("private/local target blocked — enable authorized-lab mode only for your own lab")
    started = time.time()
    try:
        status, headers, cookies, body, final_url = fetch(url)
    except Exception as e:
        return {"target": url, "final_url": url, "status": 0, "title": "",
                "scanned_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "seconds": round(time.time() - started, 2), "tech": [],
                "map": {"pages_linked": 0, "external_links": 0, "forms": 0, "scripts": 0,
                        "links_sample": [], "forms_detail": [], "doors": {},
                        "idor_candidates": [], "exposed_paths": []},
                "findings": [finding("info", "reliability", "Target fetch failed (partial result)",
                                     f"Engine could not read the target: {type(e).__name__}. Retry the hunt.",
                                     "Check target is up; hunt again.", url)],
                "risk_score": 0, "grade": "UNKNOWN", "blind_spots": blind_spots({}, []),
                "note": "Partial result: main fetch failed after retry. Not a clean verdict.",
                "report_draft": f"# ADIN Hunter report — {url}\n\nPartial: fetch failed ({type(e).__name__}). Retry."}
    scheme = urllib.parse.urlparse(final_url).scheme
    page = parse_page(body)
    abs_links = sorted({urllib.parse.urljoin(final_url, l) for l in page.links
                        if not l.startswith(("mailto:", "tel:", "javascript:", "#"))})
    same_host = [l for l in abs_links if urllib.parse.urlparse(l).hostname == host]
    findings = check_headers(headers, scheme) + check_cookies(cookies, scheme)
    # forms without csrf-looking token
    for f in page.forms:
        names = " ".join(i["name"].lower() for i in f["inputs"])
        if f["method"] == "post" and not re.search(r"csrf|_token|authenticity", names):
            findings.append(finding("medium", "forms", "POST form without visible CSRF token",
                                    "State-changing form may be forgeable cross-site.",
                                    "Add per-session CSRF token + SameSite cookies.",
                                    evidence=f["action"] or final_url))
        if any(i["type"] == "password" for i in f["inputs"]) and scheme != "https":
            findings.append(finding("critical", "auth", "Password form over HTTP", "Credentials sent in clear text.", "Serve login only over HTTPS."))
    exposed = []
    if probe_paths:
        base = f"{scheme}://{urllib.parse.urlparse(final_url).netloc}"
        for path in EXPOSED:
            if delay: time.sleep(delay)
            try:
                s, h2, _c, b2, _f = fetch(base + path)
            except Exception:
                continue
            if s == 200:
                exposed.append({"path": path, "status": s})
                if path == "/.git/HEAD" and "ref:" in b2:
                    findings.append(finding("critical", "exposed", ".git directory exposed", "Source code/history may be downloadable.", "Block /.git at server.", base + path))
                elif path == "/.env" and re.search(r"^[A-Z_]+=", b2, re.M):
                    findings.append(finding("critical", "exposed", ".env file exposed", "Secrets may be readable.", "Remove from web root, rotate secrets.", base + path))
                elif path in ("/backup.zip", "/config.json", "/.DS_Store"):
                    findings.append(finding("high", "exposed", f"Sensitive file reachable: {path}", "May leak config/backup data.", "Remove/block the file.", base + path))
                elif path in ("/admin", "/swagger", "/api/docs"):
                    findings.append(finding("info", "surface", f"Reachable door: {path}", "Attack surface to review with authorization.", "Ensure auth + least privilege.", base + path))
    idors = idor_candidates(same_host)
    if idors:
        findings.append(finding("info", "idor", f"{len(idors)} IDOR candidate URL(s) with object IDs",
                                "IDs in URLs are where broken access control hides. Test with two own accounts only.",
                                "Server must check ownership on every object.", idors[0]))
    door_map = doors(same_host + [urllib.parse.urljoin(final_url, f["action"]) for f in page.forms if f["action"]])
    score = risk_score(findings)
    result = {
        "target": url, "final_url": final_url, "status": status, "title": page.title,
        "scanned_at": time.strftime("%Y-%m-%d %H:%M:%S"), "seconds": round(time.time() - started, 2),
        "tech": fingerprint(body, headers),
        "map": {"pages_linked": len(same_host), "external_links": len(abs_links) - len(same_host),
                "forms": len(page.forms), "scripts": len(page.scripts),
                "links_sample": same_host[:40], "forms_detail": page.forms[:20],
                "doors": door_map, "idor_candidates": idors, "exposed_paths": exposed},
        "findings": sorted(findings, key=lambda f: -SEV_POINTS[f["severity"]]),
        "risk_score": score, "grade": grade(score),
        "blind_spots": blind_spots(door_map, page.forms),
        "note": "Light authorized checks only. Findings are candidates — confirm manually before reporting.",
    }
    result["report_draft"] = report_draft(result)
    return result

def report_draft(r):
    lines = [f"# ADIN Hunter report — {r['target']}", "",
             f"Title: {r['title'] or '(no title)'} · Status {r['status']} · Risk {r['risk_score']}/100 ({r['grade']})",
             f"Tech: {', '.join(r['tech']) or 'unknown'}", "", "## Findings"]
    for f in r["findings"]:
        lines.append(f"- [{f['severity'].upper()}] {f['title']} — {f['why']} Fix: {f['fix']}" + (f" Evidence: {f['evidence']}" if f["evidence"] else ""))
    lines += ["", "## Blind spots to test next"] + [f"- {s}" for s in r["blind_spots"]]
    lines += ["", "## PoC shape", "Goal / Tools / Steps / Expected vs Actual / Evidence — fill per confirmed bug."]
    return "\n".join(lines)

if __name__ == "__main__":
    import sys
    print(json.dumps(scan(sys.argv[1], allow_private="--lab" in sys.argv), indent=2))
