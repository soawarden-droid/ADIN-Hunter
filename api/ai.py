from http.server import BaseHTTPRequestHandler
import json,sys,os
sys.path.insert(0,os.path.join(os.path.dirname(__file__),".."))
try:
 from ai_chat import answer,context_pack
except Exception:
 # self-contained fallback (repo root may not include ai_chat.py yet)
 def answer(q,h=None):
  h=h or {}; fs=h.get("findings") or []
  return ("No hunt yet. Run HUNT first." if not fs else f"Top finding: {fs[0].get('title')}. Ask next test / reproduce / blind spots in Hunter chat.")
 def context_pack(h=None,q=""): return "ADIN HUNTER CONTEXT PACK "+json.dumps(h or {})[:4000]
class handler(BaseHTTPRequestHandler):
 def _send(self,obj,code=200):
  b=json.dumps(obj).encode();self.send_response(code);self.send_header("Content-Type","application/json");self.end_headers();self.wfile.write(b)
 def do_GET(self): self._send({"ok":True,"engine":"adin-hunter-ai","hint":"POST {question,hunt}"})
 def do_POST(self):
  try:
   n=int(self.headers.get("Content-Length") or 0)
   if n>65536: return self._send({"ok":False,"error":"too large"},413)
   d=json.loads(self.rfile.read(n) or b"{}")
   self._send({"ok":True,"answer":answer(d.get("question",""),d.get("hunt") or {}),"context_pack":context_pack(d.get("hunt") or {},d.get("question",""))})
  except Exception as e: self._send({"ok":False,"error":str(e)},400)
