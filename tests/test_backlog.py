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


def test_binary_profiles_and_context_variation_keep_flagged_outliers():
    rows = [sample(i % 3, f"private-{i}.exe", ts=T+i*60) for i in range(6)]
    rows[-1].first_seen = T - DAY
    extra = sample(7, "extra.exe", parent="changed.exe", command="-enc foo")
    extra.evidence["process"]["location"] = "windows"
    rows += [extra, sample(8, namespace="another"), sample(9, sha="0"*64)]
    data = report(rows)
    analysis = data["open_binary_analysis"]
    assert analysis["largest_groups"] == {"rank_01": {
        "findings": 6, "hosts": 3, "event_days": 2, "distinct_names": 6,
        "temporary_findings": 6}}
    assert analysis["renamed_groups"] == 1
    assert analysis["renamed_findings"] == 6
    change = analysis["context_variation"]
    assert change["scoped_hashes"] == 2
    for field in ("name", "parent", "location", "command_flags"):
        assert change[field] == {"comparable_hashes": 1, "varying_hashes": 1,
                                 "findings_on_varying_hashes": 7}
    assert "private-" not in json.dumps(data)
    assert data["recent_intake"]["binary_analysis"] == analysis


def test_binary_first_finds_groups_consumed_by_siblings_and_counts_residuals():
    rows = [sample(i//2, f"variant{chr(97+i)}.exe") for i in range(10)]
    rows += [sample(8, sha="b"*64), sample(9, sha=""), sample(10, priority="high")]
    data = report(rows)
    for scenarios in (data["open_scenarios"], data["outside_scenarios"],
                      data["recent_intake"]["scenarios"]):
        assert scenarios["combined"]["reviews"] == 8
        assert scenarios["renamed_binary"]["reviews"] == 4
        first = scenarios["binary_first"]
        assert first["reviews"] == 4
        assert first["groups"] == 1
        assert first["held_separate"] == 1
        assert first["unmatched_eligible"]["findings"] == 2
        assert first["unmatched_binary_support"] == {
            "without_sha256": 1, "only_occurrence_in_scope": 1, "also_observed_in_scope": 0}
        assert scenarios["families_first"]["reviews"] == 4
        assert all(r["reviews"] + r["fewer_reviews"] == 13 for r in scenarios.values())


def test_simulation_uses_availability_and_never_current_disposition_as_input():
    seed = sample(0, "seed.exe", ts=T, state="expected")
    seed.closed = T+30
    rows = [sample(1, "next.exe", ts=T+31), sample(2, ts=T+30),
            sample(3, ts=T+20), sample(4, ts=T), seed]
    rows[0].first_seen = T-100  # Event order differs from arrival order.
    replay = report(rows)["recent_intake"]["replay"]
    for window in ("days_7", "days_14", "days_28"):
        assert replay["prior_expected"][window]["fewer_reviews"] == 1
        assert replay["prior_expected"][window]["matches_requiring_name_change"] == 1
        assert replay["prior_observation"][window]["fewer_reviews"] == 3
    rows[0].state = "malicious"
    rows[2].state = "investigating"
    new = report(list(reversed(rows)))["recent_intake"]["replay"]
    assert new["prior_expected"]["days_7"]["matched_now_malicious"] == 1
    assert new["prior_observation"]["days_7"]["matched_now_investigating"] == 1
    assert new["prior_observation"]["days_7"]["fewer_reviews"] == 3
    seed.closed = CLOCK
    assert report(rows)["recent_intake"]["replay"]["prior_expected"]["days_28"]["fewer_reviews"] == 0


def test_lookbacks_include_exact_boundary_and_warm_up_without_scoring_it():
    start = CLOCK-30*DAY
    rows = []
    for i, days in enumerate((7, 14, 28, 29)):
        sha = f"{i+1:064x}"
        seed = sample(i, "x.exe", ts=start-days*DAY, state="expected", sha=sha)
        seed.closed = seed.created
        rows += [seed, sample(6+i, "z.exe", ts=start, sha=sha)]
    data = report(rows)["recent_intake"]
    assert data["findings_including_closed"] == 4
    replay = data["replay"]
    assert replay["warmup_days_with_arrivals"] == 3
    for mode in ("prior_observation", "prior_expected"):
        assert [replay[mode][f"days_{n}"]["reviews"] for n in (7, 14, 28)] == [3, 2, 1]


def test_replay_context_boundaries_and_missing_evidence():
    rows = [sample(0, ts=T-60), sample(1, namespace="different"), sample(2, parent="changed"),
            sample(3, sha=""), sample(4, command="-enc x"), sample(5, partial=True),
            sample(6, priority="high"), sample(7), sample(8), sample(9), sample(10, sha="b"*64)]
    rows[7].evidence["process"]["location"] = "windows"
    rows[8].evidence["environment"]["category"] = "rare_launch_relationship"
    rows[9].evidence["flags"] = {"partial_flags": False}
    result = report(rows)["recent_intake"]["replay"]["prior_observation"]["days_28"]
    assert result["fewer_reviews"] == 0


def test_query_reads_older_closed_training_rows_and_late_decisions(engine, config):
    start = CLOCK - 30*DAY
    with transaction(engine) as db:
        db.add(Host(id="x", name=PRIVATE, namespace=PRIVATE, first_seen=T, last_seen=T))
        db.flush()
        for i, (created, closed, state) in enumerate([
                (start-45*DAY, start-2*DAY, "expected"),
                (start-12*DAY, start-10*DAY, "resolved"), (start, None, "new")]):
            db.add(Finding(host_id="x", context=str(i), title=PRIVATE, summary=PRIVATE,
                           detector="DS-BEH-001", created=created, first_seen=created,
                           state=state, closed=closed, last_seen=created,
                           evidence=sample(0, f"variant{i}.exe").evidence))
    result = backlog.analyze_backlog(config, clock=CLOCK)["recent_intake"]
    assert result["findings_including_closed"] == 1
    replay = result["replay"]
    assert replay["warmup_findings"] == 1
    assert replay["prior_observation"]["days_7"]["reviews"] == 1
    assert replay["prior_observation"]["days_14"]["reviews"] == 0
    assert replay["prior_expected"]["days_7"]["reviews"] == 0
