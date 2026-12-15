"""Deliberately vulnerable local target. Binds to 127.0.0.1 only. Built for the Evidence Bench.
MODE=vulnerable has four seeded authorization flaws; MODE=fixed has them closed."""
import json, re, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USERS = {  # token -> user
    "tok-alice": {"id": "alice", "tenant": "A", "role": "user"},
    "tok-bob": {"id": "bob", "tenant": "A", "role": "user"},
    "tok-carol": {"id": "carol", "tenant": "B", "role": "user"},
    "tok-admin": {"id": "admin", "tenant": "A", "role": "admin"},
}
def seed():
    return {
        "inv-1": {"id": "inv-1", "owner": "alice", "tenant": "A", "memo": "CANARY-ALICE-7f3a"},
        "inv-2": {"id": "inv-2", "owner": "bob", "tenant": "A", "memo": "CANARY-BOB-91c2"},
        "inv-3": {"id": "inv-3", "owner": "carol", "tenant": "B", "memo": "CANARY-CAROL-b04d"},
    }

def make_handler(mode):
    state = {"inv": seed(), "users": {k: dict(v) for k, v in USERS.items()}}
    fixed = mode == "fixed"

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def send(self, code, obj):
            b = json.dumps(obj).encode()
            self.send_response(code); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
        def user(self):
            t = self.headers.get("Authorization", "").replace("Bearer ", "")
            return state["users"].get(t)
        def body(self):
            n = int(self.headers.get("Content-Length") or 0)
            try: return json.loads(self.rfile.read(n) or b"{}")
            except Exception: return {}
        def handle_any(self, m):
            if self.path == "/reset" and m == "POST":
                state["inv"] = seed(); state["users"] = {k: dict(v) for k, v in USERS.items()}
                return self.send(200, {"ok": True})
            u = self.user()
            if not u: return self.send(401, {"error": "auth"})
            p = self.path
            r = re.fullmatch(r"/api/invoices/([\w-]+)", p)
            if r:
                inv = state["inv"].get(r.group(1))
                if not inv: return self.send(404, {"error": "not found"})
                if fixed and inv["owner"] != u["id"] and u["role"] != "admin":
                    return self.send(404, {"error": "not found"})  # no existence oracle
                if fixed and inv["tenant"] != u["tenant"]:
                    return self.send(404, {"error": "not found"})
                if m == "GET": return self.send(200, inv)
                if m == "PUT":
                    inv["memo"] = str(self.body().get("memo", inv["memo"])); return self.send(200, inv)
            r = re.fullmatch(r"/api/tenants/(\w+)/invoices", p)
            if r and m == "GET":
                if fixed and r.group(1) != u["tenant"]: return self.send(403, {"error": "forbidden"})
                return self.send(200, [i for i in state["inv"].values() if i["tenant"] == r.group(1)])
            r = re.fullmatch(r"/api/admin/users/(\w+)/role", p)
            if r and m == "POST":
                if fixed and u["role"] != "admin": return self.send(403, {"error": "forbidden"})
                tgt = next((x for x in state["users"].values() if x["id"] == r.group(1)), None)
                if not tgt: return self.send(404, {"error": "not found"})
                tgt["role"] = str(self.body().get("role", "user")); return self.send(200, tgt)
            if p == "/api/profile" and m == "GET": return self.send(200, u)
            if p == "/api/profile" and m == "PATCH":
                b = self.body()
                allowed = {"display"} if fixed else set(b)  # vulnerable: mass assignment incl. role
                for k in allowed & set(b): u[k] = b[k]
                return self.send(200, u)
            self.send(404, {"error": "not found"})
        def do_GET(self): self.handle_any("GET")
        def do_POST(self): self.handle_any("POST")
        def do_PUT(self): self.handle_any("PUT")
        def do_PATCH(self): self.handle_any("PATCH")
    return H

def serve(mode, port=0):
    s = ThreadingHTTPServer(("127.0.0.1", port), make_handler(mode)); return s

if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "vulnerable"
    s = serve(mode, int(sys.argv[2]) if len(sys.argv) > 2 else 8099)
    print(f"{mode} target on http://127.0.0.1:{s.server_address[1]}"); s.serve_forever()

