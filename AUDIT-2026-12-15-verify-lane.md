# Audit: evidence-bench, 2026-12-15, verify lane

Run on Python 3.10.12, Node not involved, no network. Every command below is from
a clean clone at `3fdb7fa`.

## 1. What is this repo for, and who consumes its output

A four-case authorisation benchmark against a target the repo writes itself: one
`vulnerable` build with four seeded flaws, one `fixed` build with them closed,
each case deciding on a canary or a read-back, never on a status code.

**Consumer:** a reader of the repository deciding whether the method holds, and
CI, which runs it on every push. There is no program downstream of it.

## 2. What should it produce, and does it today

`results.json` with a verdict per case per build, each carrying `evidence`,
`proves`, `does_not_prove` and `false_positive_control`, plus a self-check that
the vulnerable build is flagged and the fixed build is clean.

It does:

```
$ python3 bench.py
Case          Class                                 vulnerable build  fixed build
EB-01-BOLA    Broken object-level authorization     VULNERABLE        SECURE
EB-02-BFLA    Broken function-level authorization   VULNERABLE        SECURE
EB-03-TENANT  Tenant isolation                      VULNERABLE        SECURE
EB-04-ROLE    Role confusion (mass assignment)      VULNERABLE        SECURE
self-check (vulnerable build flagged, fixed build clean): PASS
$ echo $?
0
```

## 3. Defects, with the command that shows each

### 3.1 One exit code for "could not measure" and "the target regressed"

`main()` returned `0 if ok else 1`, and `ok` is false both when a case is
`INCONCLUSIVE` (its control failed, so nothing was measured) and when the fixed
build came back vulnerable (something was measured, and it is wrong). A consumer
that reads only the exit code - the CI badge, which is the only automated reader
here - cannot tell a broken bench from a regression.

```
$ python3 - <<'PY'   # a target whose control fails: bob's canary removed
s = open('target.py').read().replace('"memo": "CANARY-BOB-91c2"', '"memo": "no canary here"')
open('target.py','w').write(s)
PY
$ python3 bench.py | tail -2      # before the fix
self-check (vulnerable build flagged, fixed build clean): FAIL
$ echo $?
1
```

**Fixed:** `2` means the run could not measure, `1` means the self-check failed,
`0` passed, and `results.json` now carries `could_measure` and `inconclusive`.
After:

```
$ python3 bench.py | tail -2
self-check (vulnerable build flagged, fixed build clean): FAIL
could not measure: EB-01-BOLA/vulnerable, EB-01-BOLA/fixed - a control failed, so the result is not a verdict
$ echo $?
2
```

### 3.2 The record was written and nobody read it

`results.json` is the record: per case, the evidence string, the `proves` and
`does_not_prove` limits. It is gitignored, so it lives only as a CI artifact that
expires. The table in the README is hand-copied from one run and nothing compared
it with the record.

**Fixed:** `verify_readme.py` compares the README table with `results.json` and
runs in CI after the bench. Seeded case:

```
$ sed -i 's/| EB-02-BFLA | Broken function-level authorization | VULNERABLE | SECURE |/| EB-02-BFLA | Broken function-level authorization | SECURE | SECURE |/' README.md
$ python3 verify_readme.py
DRIFT EB-02-BFLA: README says ('SECURE', 'SECURE'), this run says ('VULNERABLE', 'SECURE')
1 row(s) disagree
$ echo $?
1
```

### 3.3 EB-04's third step was not evidence

EB-04's `false_positive_control` said the attack counts only if the role is read
back as admin "and an admin action then succeeds". Once the mass assignment has
worked, the caller *is* an admin, so the admin call cannot fail: it is implied by
the step before it, not a second observation. Shown by closing the admin endpoint
to non-admins on both builds - EB-04 still reports VULNERABLE, because the
escalation already made alice an admin:

```
$ python3 - <<'PY'
s = open('target.py').read().replace(
  'if fixed and u["role"] != "admin"', 'if u["role"] != "admin"')
open('target.py','w').write(s)
PY
$ python3 bench.py | sed -n '5p'
EB-04-ROLE    Role confusion (mass assignment)      VULNERABLE        SECURE
```

**Fixed:** the read-back is the proof; the admin call is recorded as
corroboration and the `proves`/`fp` text says so.

## 4. The verdict boundary

- **Verdict:** `self_check_passed` in `results.json`, and the process exit code.
- **Record:** `results.json` - per case: verdict, `control_passed`, the evidence
  string, `proves`, `does_not_prove`, `false_positive_control`.
- **Consumer:** the CI job (exit code only, and it uploads the artifact) and a
  human reading the README table.
- **Does the consumer read the record?** No, on both counts. CI uploads
  `results.json` and never opens it; the artifact expires. The human reads a
  hand-copied table, which is a copy of the record, not the record. Both gaps are
  fixed above (exit 2, and `verify_readme.py` in CI), and the failure was silent
  in exactly the way that matters: a green badge over a bench that had not
  measured anything.

## 5. Is the handoff checked

| Handoff | Shape | Checked? |
|---|---|---|
| `bench.py` -> `target.py` | `target.serve(mode)` on 127.0.0.1, loopback asserted | yes: `assert ipaddress.ip_address(host).is_loopback` |
| `bench.py` -> `results.json` | the record the README quotes | **was unchecked**; now `verify_readme.py` in CI |
| `results.json` -> CI badge | exit code | **was one code for two meanings**; now 0/1/2 |
| `results.json` -> durable evidence | gitignored, artifact only | not checked, and by design; the README says CI uploads a fresh one. Worth knowing: 90 days after the last run there is no record of any run |

What would silently break: a case that stops discriminating (its control passes
on a target where the flaw was removed, so it reports VULNERABLE for the wrong
reason). The self-check cannot see it, because the vulnerable build is *supposed*
to be flagged. Cheapest check: a third build per case - the fixed build with only
that case's flaw re-opened - and require the case to flag it while the other three
stay clean. That is one more mode in `target.py` and one more assertion, and it
turns "four cases" into "four cases that are individually pinned to their flaw".

## 6. The one change with the largest effect on output quality

That third build. Right now each case proves the pair of builds differs; it does
not prove the case is measuring *its* flaw rather than a neighbouring one. A
per-case re-opened build is the difference between "this bench discriminates
between two builds" and "this case measures this flaw", which is the claim the
README actually makes.
