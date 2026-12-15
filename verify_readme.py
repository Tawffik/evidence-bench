"""The README table is the record a reader actually sees; results.json is the run.

Nothing read either of them against the other, so the table could drift from the
last run silently. This compares the verdicts the README claims with the verdicts
in results.json and exits non-zero on any difference.

    python3 verify_readme.py        # after python3 bench.py
"""
import json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))

def table(path):
    rows = {}
    for line in open(path, encoding="utf-8"):
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) == 4 and re.fullmatch(r"EB-\d+-[A-Z]+", cells[0]):
            rows[cells[0]] = (cells[2], cells[3])
    return rows

def main():
    results = os.path.join(HERE, "results.json")
    if not os.path.exists(results):
        print("no results.json: run python3 bench.py first")
        return 2
    run = json.load(open(results, encoding="utf-8"))
    claimed = table(os.path.join(HERE, "README.md"))
    actual = {c["id"]: (c["verdict"], f["verdict"])
              for c, f in zip(run["modes"]["vulnerable"], run["modes"]["fixed"])}
    bad = []
    for case, (vuln, fixed) in sorted(actual.items()):
        if case not in claimed:
            bad.append(f"{case}: in results.json, missing from the README table")
        elif claimed[case] != (vuln, fixed):
            bad.append(f"{case}: README says {claimed[case]}, this run says {(vuln, fixed)}")
    for case in sorted(set(claimed) - set(actual)):
        bad.append(f"{case}: in the README table, not in this run")
    for line in bad:
        print("DRIFT " + line)
    print("README table matches results.json" if not bad else f"{len(bad)} row(s) disagree")
    return 0 if not bad else 1

if __name__ == "__main__":
    sys.exit(main())
