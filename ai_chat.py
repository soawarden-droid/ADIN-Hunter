"""Deterministic Hunter AI brain: explain hunt, next test, reproduce, context pack. No keys, no network, secrets redacted."""
import re
SEV={"critical":5,"high":4,"medium":3,"low":2,"info":1}
def redact(s):
    s=str(s or "")
    s=re.sub(r"(?i)(bearer|token|password|secret|api[_-]?key|cookie)\s*[:=]\s*\S+",r"\1=[REDACTED]",s)
    s=re.sub(r"\b[A-Za-z0-9_\-]{32,}\b","[REDACTED]",s)
    return s
def ranked(hunt): return sorted(hunt.get("findings") or [],key=lambda f:-SEV.get(f.get("severity"),0))
def answer(question,hunt=None):
    hunt=hunt or {}; q=(question or "").lower(); fs=ranked(hunt)
    target=redact(hunt.get("target") or hunt.get("final_url") or "no target yet")
    if not fs: return "No hunt data yet. Paste an authorized URL, tick authorized, press HUNT. Then ask me: explain, next test, or reproduce."
    top=fs[0]
    if any(w in q for w in ["next","test","do now","start"]):
        return f"Next test (safest first): {top.get('title')}. Why: {top.get('why','')} Steps: 1) Use only your own accounts/target. 2) Open evidence: {redact(top.get('evidence') or target)}. 3) Change one thing only (ID/role/token). 4) Screenshot expected vs actual. Stop if data is not yours."
    if any(w in q for w in ["reproduce","steps","proof","report"]):
        lines=[f"Reproduce — {top.get('title')}","1. Open "+redact(top.get('evidence') or target)+" (authorized only).","2. Capture request/response, redact secrets.","3. Repeat with second own account / logged out.","Expected: server rejects/hides. Actual: "+str(top.get('why','')),"Impact: fill only what you proved. Never claim more."]
        return "\n".join(lines)
    if any(w in q for w in ["blind","miss","hidden"]):
        bs=hunt.get("blind_spots") or ["Two-account IDOR","Reset token reuse","Payment callback trust"]
        return "Blind spots to test next:\n" + "\n".join(f"- {redact(b)}" for b in bs[:6])
    if any(w in q for w in ["risk","score","safe"]):
        return f"Risk {hunt.get('risk_score','?')}/100 ({hunt.get('grade','?')}) for {target}. {len(fs)} findings. Score is a map, not proof. Top: {top.get('severity')} — {top.get('title')}."
    # explain default
    out=[f"Hunt explained simple: {target}, risk {hunt.get('risk_score','?')} ({hunt.get('grade','?')}), {len(fs)} findings."]
    for f in fs[:6]: out.append(f"- [{f.get('severity')}] {f.get('title')}: {f.get('why','')} Fix: {f.get('fix','')}")
    out.append("Ask: next test / reproduce / blind spots / risk. Or copy Context Pack and paste to Muse for deep talk.")
    return redact("\n".join(out))
def context_pack(hunt=None,question=""):
    hunt=hunt or {}
    return redact(f"ADIN HUNTER CONTEXT PACK\nQuestion: {question}\nTarget: {hunt.get('target')}\nRisk: {hunt.get('risk_score')} {hunt.get('grade')}\nFindings:\n" + "\n".join(f"- [{f.get('severity')}] {f.get('title')} | {f.get('why','')} | evidence: {f.get('evidence','')}" for f in ranked(hunt)) + "\nBlind spots: " + "; ".join(hunt.get("blind_spots") or []) + "\nRule: authorized only, exact reproduce steps, traffic redacted, expected vs actual, impact at end.")
