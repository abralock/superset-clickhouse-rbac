#!/usr/bin/env python3
"""Compare DefectDojo unit-test failures of the hardened image with the upstream baseline.

Usage: compare_unittests.py BASELINE RESULT

Both files hold one failing/erroring test id per line, as written by
run_unittests.sh (blank lines are ignored). Exit 1 and list the new failures
if RESULT has ids that are not in BASELINE; ids of BASELINE that are missing
from RESULT (tests that now pass) are printed for information only.
Exit 2 on bad usage or an unreadable file. Python 3.8+, stdlib only.
"""
import sys


def read_ids(path):
    with open(path, encoding="utf-8") as fh:
        return {line.strip() for line in fh if line.strip()}


def main(argv):
    if len(argv) != 2:
        print("usage: compare_unittests.py BASELINE RESULT", file=sys.stderr)
        return 2
    try:
        baseline, result = read_ids(argv[0]), read_ids(argv[1])
    except OSError as exc:
        print("compare_unittests: {}".format(exc), file=sys.stderr)
        return 2

    new = sorted(result - baseline)
    fixed = sorted(baseline - result)
    print("baseline: {} failing, result: {} failing, {} new, {} now pass".format(
        len(baseline), len(result), len(new), len(fixed)))
    if fixed:
        print("Tests failing in the baseline that now pass (information only):")
        for test_id in fixed:
            print("  " + test_id)
    if new:
        print("NEW failures (not in the baseline):")
        for test_id in new:
            print("  " + test_id)
        return 1
    print("OK: no new failures")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
