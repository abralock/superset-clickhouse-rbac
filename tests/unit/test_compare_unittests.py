"""tests/defectdojo/compare_unittests.py: new failures vs the upstream baseline."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "defectdojo" / "compare_unittests.py"


def _run(tmp_path, baseline, result):
    base = tmp_path / "baseline.txt"
    res = tmp_path / "result.txt"
    base.write_text(baseline)
    res.write_text(result)
    proc = subprocess.run([sys.executable, str(SCRIPT), str(base), str(res)],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          universal_newlines=True)
    return proc.returncode, proc.stdout


def _lines(out):
    return [line.strip() for line in out.splitlines()]


def test_new_failure_fails(tmp_path):
    code, out = _run(tmp_path, "m.C.a\n", "m.C.a\nm.C.b\n")
    assert code == 1
    assert "m.C.b" in _lines(out)
    assert "m.C.a" not in _lines(out)


def test_same_failures_pass(tmp_path):
    code, out = _run(tmp_path, "m.C.a\nm.C.b\n", "m.C.b\nm.C.a\n")
    assert code == 0
    assert "m.C.a" not in _lines(out)
    assert "m.C.b" not in _lines(out)


def test_fixed_failures_pass(tmp_path):
    code, out = _run(tmp_path, "m.C.a\nm.C.b\n", "m.C.a\n")
    assert code == 0
    lines = _lines(out)
    assert "m.C.a" not in lines          # still failing: neither new nor fixed
    assert "m.C.b" in lines              # reported as now passing
    assert "now pass" in out


def test_blank_lines_ignored(tmp_path):
    # the baseline has no trailing newline, so a naive split("\n") of the
    # result would report "" and "  " as new failures
    code, out = _run(tmp_path, "m.C.a", "\nm.C.a\n  \n\n")
    assert code == 0
    assert "NEW failures" not in out
