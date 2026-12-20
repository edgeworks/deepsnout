"""No real telemetry. The public report must be safe even with hostile field names."""
import json
from types import SimpleNamespace

import pytest
from sqlalchemy import event, select
from sqlalchemy.engine import Engine

from deepsnout import backlog, cli
from deepsnout.config import Config
from deepsnout.db import Finding, Host, transaction
from deepsnout.normalize import command_features

DAY = backlog.DAY
CLOCK = 25_000 * DAY
T = CLOCK - 2 * DAY
GUID = "12345678-0000-0000-0000-000000000001"
PRIVATE = "secret-canary"


def sample(host, name="tool.exe", *, parent="installer.exe", guid=GUID,
           namespace=PRIVATE, ts=T, state="new", priority="review",
           sha="a"*64, command="", detector="DS-BEH-001", partial=False):
    return SimpleNamespace(
        host_id=str(host), namespace=namespace, detector=detector, priority=priority,
        created=ts, first_seen=ts, state=state, closed=None,
        evidence={"process": {"image": "C:\\Temp\\" + name, "parent": parent,
                              "parent_guid": guid, "sha256": sha, "location": "temporary"},
                  "flags": command_features(command, name),
                  "reference": {"historical_reference_incomplete": partial},
                  "environment": {"category": "rare_application", "cohort_reference": {
                      "available": True, "peers_with_same_parent_and_location": 3}}})


def report(rows):
    return backlog._report([backlog._lead(r) for r in rows], CLOCK // DAY - 30)


def test_families_beyond_display_limit_and_tail():
    rows = [sample(i, f"{chr(97+i//5)}_app.exe") for i in range(155)]
    rows += [sample(200, "solo.exe"), sample(201)]
    rows[-1].evidence = {"process": None}
    data = report(rows)
    assert data["current_families"] == {
        "qualifying_families": 31, "in_visible_families": 150, "in_omitted_families": 5,
        "outside_all_families": 2, "singleton_shapes": 1, "without_process_shape": 1}
    assert data["outside_families"]["findings"] == 2
    assert data["open_scenarios"]["current_family_shape"]["reviews"] == 33


def test_temp_name_scope_and_protections():
    rows = [sample(i, f"ns{c}123.tmp.exe") for i, c in enumerate("abcdefghij")]
    for i, kw in enumerate([dict(parent="different"), dict(namespace="other"),
                            dict(priority="high"), dict(state="investigating"),
                            dict(state="malicious"), dict(command="-enc abc"),
                            dict(partial=True), dict(detector="DS-EXEC-001")]):
        rows.append(sample(20+i, f"nsz{i:03}.tmp.exe", **kw))
    data = report(rows)
    assert data["open"]["reasons"]["protected_priority_or_state"] == 3
    assert data["open"]["reasons"]["command_flags"] == 1
    assert data["open"]["reasons"]["partial_baseline"] == 1
    assert data["open"]["with_observed_peer_match"] == 18
    assert data["outside_scenarios"]["variable_temp_names"]["fewer_reviews"] == 9
    assert data["recent_intake"]["scenarios"]["variable_temp_wave_2h"]["reviews"] == 9
    assert data["recent_intake"]["scenarios"]["unchanged"]["days_at_or_above_12"] == 1


def test_disjoint_estimates_on_repeated_workflows_and_divergent_children():
    rows = [sample(i, name) for i in range(6) for name in ("app.exe", "helper.exe")]
    rows += [sample(5, "extra.exe"), sample(0, "other.exe", guid=""),
             sample(0, "late.exe", ts=T+601), sample(0, "changed.exe", command="https://example.test")]
    results = report(rows)["open_scenarios"]
    assert results["same_parent_10m"]["groups"] == 6
    assert results["repeated_sibling_sets_2h"]["fewer_reviews"] == 9
    assert results["exact_wave_2h"]["fewer_reviews"] == 10
    assert results["combined_timed"] == {"groups": 2, "fewer_reviews": 11, "reviews": 5}
    assert all(r["reviews"] + r["fewer_reviews"] == len(rows) for r in results.values())


def test_bounded_waves_and_missing_hash():
    rows = [sample(i, ts=T+t) for i, t in enumerate([0, 1, 2, 3, 7200, 7201])]
    rows += [sample(10, sha=""), sample(11, sha="b"*64), sample(12, parent="another.exe")]
    assert report(rows)["open_scenarios"]["exact_wave_2h"]["reviews"] == 5
    assert report([sample(1) for _ in range(6)])["open_scenarios"]["exact_wave_2h"]["groups"] == 0


def test_database_scope_and_counts_only_cli(engine, config, monkeypatch, capsys):
    with transaction(engine) as db:
        for i, (state, ts) in enumerate([
                ("new", T), ("expected", T-50), ("resolved", T), ("new", CLOCK),
                ("new", CLOCK-31*DAY), ("new", T), ("new", T-100)]):
            row = sample(PRIVATE+str(i), PRIVATE+".exe", parent=PRIVATE, ts=ts, state=state)
            row.evidence["source"] = {PRIVATE: "10.0.0.123"}
            if i == 3:
                row.evidence["flags"] = {PRIVATE: True}
            if i == 4:
                row.evidence["process"]["location"] = PRIVATE
                row.evidence["environment"]["category"] = PRIVATE
            db.add(Host(id=row.host_id, name=row.host_id, namespace="demo" if i == 5 else PRIVATE,
                        first_seen=T, last_seen=T))
            db.flush()
            db.add(Finding(host_id=row.host_id, context=PRIVATE, title=PRIVATE, summary=PRIVATE,
                           detector=row.detector, created=ts, first_seen=ts, last_seen=ts,
                           state=state, closed=ts+10 if state != "new" else None,
                           evidence=row.evidence))
    monkeypatch.setattr(backlog, "now", lambda: CLOCK)
    monkeypatch.setattr(cli, "Config", lambda: config)
    monkeypatch.setattr(cli, "initialize_secrets", lambda *_: pytest.fail("initialized"))
    monkeypatch.setattr("sys.argv", ["deepsnout", "analyze-backlog"])
    commands = []

    def capture(conn, cursor, statement, *args):
        commands.append(statement.split()[0].upper())

    event.listen(Engine, "before_cursor_execute", capture)
    try:
        cli.main()
    finally:
        event.remove(Engine, "before_cursor_execute", capture)
    assert commands in (["SET", "SELECT"], ["PRAGMA", "SELECT"])
    raw = capsys.readouterr().out
    for marker in [PRIVATE, "10.0.0.123", GUID, "a"*64, str(T), ".exe", "DS-BEH-001"]:
        assert marker not in raw
    data = json.loads(raw)

    def check_counts(value):
        if isinstance(value, dict):
            for item in value.values():
                check_counts(item)
        else:
            assert type(value) is int and value >= 0

    check_counts(data)
    assert data["open"]["findings"] == 4
    intake = data["recent_intake"]
    assert intake["findings_including_closed"] == 4
    assert intake["open_matching_earlier_expected"] == 1
    assert intake["days_with_arrivals"] == 2
    with transaction(engine) as db:
        assert len(db.scalars(select(Finding)).all()) == 7
    monkeypatch.setattr(backlog, "MAX_ROWS", 3)
    with pytest.raises(SystemExit, match="No partial report"):
        cli.main()
    assert not capsys.readouterr().out


def test_missing_db_no_bootstrap_or_exception_leaks(tmp_path, monkeypatch, capsys):
    directory = tmp_path / PRIVATE
    monkeypatch.setattr(cli, "Config", lambda: Config(data_dir=directory,
                        database_url="sqlite:///" + str(directory / "missing.db")))
    monkeypatch.setattr("sys.argv", ["deepsnout", "analyze-backlog"])
    with pytest.raises(SystemExit, match="analysis failed") as exc:
        cli.main()
    assert not directory.exists()
    assert PRIVATE not in str(exc.value)
    assert not capsys.readouterr().out


def test_early_outlier_and_renamed_binary():
    rows = [sample(i, ts=T+t) for i, t in enumerate([0, 7199, 7201, 7202, 7203, 7204])]
    assert report(rows)["open_scenarios"]["exact_wave_2h"]["reviews"] == 2
    rows = [sample(1), sample(2, "different.exe"), sample(3, "another.exe", sha=""),
            sample(4, "missing.exe", sha=""), sample(5, "different.exe", namespace="separate")]
    assert report(rows)["outside_scenarios"]["renamed_binary"]["reviews"] == 4


def test_empty_database_read_only(engine, config, monkeypatch):
    original = backlog._read

    def verify(conn, start_day):
        if conn.dialect.name == "postgresql":
            assert conn.exec_driver_sql("SHOW transaction_read_only").scalar_one() == "on"
        else:
            assert conn.exec_driver_sql("PRAGMA query_only").scalar_one() == 1
        return original(conn, start_day)

    monkeypatch.setattr(backlog, "_read", verify)
    data = backlog.analyze_backlog(config)
    assert data["open"]["findings"] == 0
    assert data["recent_intake"]["scenarios"]["combined_timed"]["peak_reviews"] == 0
