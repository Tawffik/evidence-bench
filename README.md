# Evidence Bench

[![bench](https://github.com/Tawffik/evidence-bench/actions/workflows/ci.yml/badge.svg)](https://github.com/Tawffik/evidence-bench/actions/workflows/ci.yml)


A small, runnable authorisation benchmark. It shows how I decide whether an authorization finding is real, and what each result does and does not prove.

## What it is
Four test cases (object-level, function-level, tenant isolation, role confusion) run against a deliberately vulnerable API I wrote in `target.py`. The target has a `vulnerable` build with four seeded flaws and a `fixed` build with them closed. Each case gives a deterministic verdict and writes `results.json`.

## What it is not
- Not a scanner. It only talks to `127.0.0.1` and refuses non-loopback targets.
- Not a set of findings against any real product or client. There are none.
- Not coverage of real-world authorization. Four cases on a toy API prove method, not skill at scale.

## The method
Every case has a **control**: the legitimate actor must succeed and the victim's unique canary string must be real. If the control fails, the verdict is `INCONCLUSIVE`, never a pass. An attack counts only when the canary or a read-back state change is observed, not on a bare HTTP 200. That is the false-positive rule. Each case in `results.json` states `proves`, `does_not_prove` and `false_positive_control`.

The bench checks itself: the vulnerable build must be flagged on all cases and the fixed build clean. `python3 verify_readme.py` then compares the table below with `results.json`, so the two cannot drift apart.

Exit codes: `0` self-check passed, `1` the self-check failed (the target and the bench disagree about a case), `2` the run could not measure (a control failed, so a case is `INCONCLUSIVE` and its verdict is not a verdict). A case that could not be measured and a case that failed are different facts, and the badge should not report them as one.

## Run
```
python3 bench.py     # Python 3 standard library only, no install
```
Optional: `python3 target.py vulnerable 8099` runs the target alone for manual poking.

## Result (sample run, Python 3.10.12, Dec 1 2026; CI uploads a fresh results.json on every run)
| Case | Class | Vulnerable build | Fixed build |
|---|---|---|---|
| EB-01-BOLA | Broken object-level authorization | VULNERABLE | SECURE |
| EB-02-BFLA | Broken function-level authorization | VULNERABLE | SECURE |
| EB-03-TENANT | Tenant isolation | VULNERABLE | SECURE |
| EB-04-ROLE | Role confusion (mass assignment) | VULNERABLE | SECURE |

Self-check: PASS. Full evidence per case: `results.json`.

## Limits
Single process, in-memory state, token auth only, one object type. Results on a target I wrote say my checks are discriminating, not that any real system is safe or unsafe.

