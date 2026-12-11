from __future__ import annotations

import json

import pytest

from dd_sync import __main__ as cli, clients
from fake_store import FakeStore
from test_sync import DIVISIONS, _hundred_live, finding, set_products


def _env(fake):
    return {"DD_API_URL": fake.url, "DD_API_TOKEN": fake.token,
            "CLICKHOUSE_SYNC_USER": "u", "CLICKHOUSE_SYNC_PASSWORD": "p"}


def _use_store(monkeypatch, store):
    monkeypatch.setattr(clients, "FindingStore", lambda ch: store)


def test_cli_incremental_json_line(fake_dd, monkeypatch, capsys):
    set_products(fake_dd, {9: 1})
    fake_dd.findings = [finding(i, 9, 1, "2026-12-10T12:00:00Z") for i in range(1, 4)]
    _use_store(monkeypatch, FakeStore(DIVISIONS))

    assert cli.main(["incremental"], _env(fake_dd)) == 0

    out = capsys.readouterr().out
    assert len(out.strip().splitlines()) == 1
    result = json.loads(out)
    assert result["mode"] == "incremental->full"
    assert result["written"] == 3


def test_cli_guard_exit_2(fake_dd, monkeypatch, capsys):
    store = _hundred_live(fake_dd)
    fake_dd.findings = []
    _use_store(monkeypatch, store)

    assert cli.main(["full"], _env(fake_dd)) == 2

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "100" in captured.err


def test_cli_unexpected_error_exit_1(fake_dd, monkeypatch, capsys):
    env = _env(fake_dd)
    del env["DD_API_TOKEN"]  # no credentials at all -> ValueError
    assert cli.main(["incremental"], env) == 1
    assert "DD_API_TOKEN" in capsys.readouterr().err


def test_cli_bad_mode_exit_usage(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["foo"], {})
    assert exc.value.code == 2
