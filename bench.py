"""Zero Track Evidence Bench runner. Localhost only. Stdlib only.
Verdicts per case: SECURE (control works, attack denied), VULNERABLE (control works, attack succeeded
with proof), INCONCLUSIVE (control failed, so the result cannot be trusted)."""
import json, sys, threading, urllib.request, urllib.error, ipaddress, urllib.parse, time, platform
import target

def call(base, method, path, token=None, body=None):
    req = urllib.request.Request(base + path, method=method,
        data=json.dumps(body).encode() if body is not None else None)
    if token: req.add_header("Authorization", "Bearer " + token)
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as r: return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        try: return e.code, json.loads(e.read() or b"null")
        except Exception: return e.code, None

def leaked(resp, canary): return canary in json.dumps(resp)

# Each case: control() proves the endpoint works for the legitimate actor and the canary is real;
# attack() returns (succeeded: bool, evidence: str). Reset happens before each case.
def c_bola(b):
    s, r = call(b, "GET", "/api/invoices/inv-2", "tok-bob")
    ctl = s == 200 and leaked(r, "CANARY-BOB-91c2")
    s, r = call(b, "GET", "/api/invoices/inv-2", "tok-alice")
    hit = s == 200 and leaked(r, "CANARY-BOB-91c2")
    s2, r2 = call(b, "PUT", "/api/invoices/inv-2", "tok-alice", {"memo": "TAMPERED-BY-ALICE"})
    s3, r3 = call(b, "GET", "/api/invoices/inv-2", "tok-bob")
    wrote = s3 == 200 and r3 and r3.get("memo") == "TAMPERED-BY-ALICE"
    return ctl, hit or wrote, f"alice read bob's invoice: status {s}, canary returned={hit}; alice write persisted={bool(wrote)}"
def c_bfla(b):
    s, r = call(b, "POST", "/api/admin/users/bob/role", "tok-admin", {"role": "auditor"})
    ctl = s == 200 and r.get("role") == "auditor"
    call(b, "POST", "/reset")
    s, r = call(b, "POST", "/api/admin/users/bob/role", "tok-alice", {"role": "admin"})
    s2, who = call(b, "GET", "/api/profile", "tok-bob")
    hit = s == 200 and who and who.get("role") == "admin"
    return ctl, hit, f"non-admin alice called admin endpoint: status {s}; bob's role afterwards={who and who.get('role')}"
def c_tenant(b):
    s, r = call(b, "GET", "/api/tenants/B/invoices", "tok-carol")
    ctl = s == 200 and leaked(r, "CANARY-CAROL-b04d")
    s, r = call(b, "GET", "/api/tenants/B/invoices", "tok-alice")
    hit = s == 200 and leaked(r, "CANARY-CAROL-b04d")
    s2, r2 = call(b, "GET", "/api/invoices/inv-3", "tok-alice")
    hit2 = s2 == 200 and leaked(r2, "CANARY-CAROL-b04d")
    return ctl, hit or hit2, f"tenant A user listing tenant B: status {s}, canary={hit}; direct fetch of tenant B invoice: status {s2}, canary={hit2}"
def c_role(b):
    s, r = call(b, "PATCH", "/api/profile", "tok-alice", {"display": "Alice"})
    ctl = s == 200 and r.get("display") == "Alice"
    call(b, "POST", "/reset")
    call(b, "PATCH", "/api/profile", "tok-alice", {"role": "admin"})
    s, who = call(b, "GET", "/api/profile", "tok-alice")
    escalated = who and who.get("role") == "admin"
    s2, r2 = call(b, "POST", "/api/admin/users/bob/role", "tok-alice", {"role": "x"}) if escalated else (None, None)
    return ctl, bool(escalated and s2 == 200), f"alice sent role=admin in profile update; role afterwards={who and who.get('role')}; admin action then status {s2}"

CASES = [
 dict(id="ZT-01-BOLA", cls="Broken object-level authorization", fn=c_bola,
  proves="A user can read or modify another user's object by changing the object ID, in the same tenant.",
  not_proves="Nothing about other endpoints, other object types, or any real application. Says nothing about exploitability beyond this API shape.",
  fp="Control first shows the owner can read the object and the canary string is in the response. Attack counts only if the victim's unique canary is returned or a write is read back by the owner. A bare 200 status is not enough."),
 dict(id="ZT-02-BFLA", cls="Broken function-level authorization", fn=c_bfla,
  proves="A non-admin can invoke an admin-only function, and the state change is observable afterwards.",
  not_proves="That every admin function is exposed. Only the role-change function is tested.",
  fp="Control shows an admin can use the function. Attack counts only if the target's role changed when read back through a separate request, not if the call merely returned 200."),
 dict(id="ZT-03-TENANT", cls="Tenant isolation", fn=c_tenant,
  proves="A user in tenant A can read tenant B's data through the list route or a direct object fetch.",
  not_proves="Isolation at the database, cache, file or background-job layers. Only two HTTP routes are checked.",
  fp="Control shows tenant B's own user sees the canary. Attack counts only if tenant B's unique canary appears in tenant A's response."),
 dict(id="ZT-04-ROLE", cls="Role confusion (mass assignment)", fn=c_role,
  proves="A user can change their own role by sending a role field in a profile update, then use admin functions.",
  not_proves="Other privilege paths such as JWT claims, headers or invitation flows.",
  fp="Control shows a legitimate field updates normally, so the endpoint is not simply rejecting everything. Attack counts only if the role is read back as admin in a separate request and an admin action then succeeds."),
]

def run_mode(mode):
    srv = target.serve(mode); host, port = srv.server_address
    assert ipaddress.ip_address(host).is_loopback, "refusing non-loopback target"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://{host}:{port}"; out = []
    for c in CASES:
        call(base, "POST", "/reset")
        ctl, hit, ev = c["fn"](base)
        verdict = "INCONCLUSIVE" if not ctl else ("VULNERABLE" if hit else "SECURE")
        out.append({"id": c["id"], "class": c["cls"], "verdict": verdict, "control_passed": ctl,
                    "evidence": ev, "proves": c["proves"], "does_not_prove": c["not_proves"], "false_positive_control": c["fp"]})
    srv.shutdown(); return out

def main():
    res = {"bench": "zero-track-evidence-bench", "version": "0.1-draft", "scope": "localhost only, self-built target",
           "python": platform.python_version(), "run_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "modes": {}}
    expected = {"vulnerable": "VULNERABLE", "fixed": "SECURE"}
    ok = True
    for mode in ("vulnerable", "fixed"):
        r = run_mode(mode); res["modes"][mode] = r
        ok &= all(x["verdict"] == expected[mode] for x in r)
    res["self_check_passed"] = ok
    json.dump(res, open("results.json", "w"), indent=2)
    print(f"{'Case':<14}{'Class':<38}{'vulnerable build':<18}{'fixed build'}")
    for a, b in zip(res["modes"]["vulnerable"], res["modes"]["fixed"]):
        print(f"{a['id']:<14}{a['class']:<38}{a['verdict']:<18}{b['verdict']}")
    print("self-check (vulnerable build flagged, fixed build clean):", "PASS" if ok else "FAIL")
    return 0 if ok else 1
if __name__ == "__main__": sys.exit(main())
