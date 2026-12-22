"""Durable opt-in triage uses the real SQLite ledger in isolated HERMES_HOME."""
import queue
import time
import json
from types import SimpleNamespace

from agent.subagents import background as ledger


def _finished(delegation_id, parent="parent-A", completed_at=None):
    now = completed_at or time.time()
    def _insert(conn):
        conn.execute("""INSERT INTO async_delegations
            (delegation_id, origin_session, parent_session_id, state, dispatched_at,
             completed_at, updated_at, event_json, result_json)
            VALUES (?, 'route', ?, 'completed', ?, ?, ?, ?, ?)""",
            (delegation_id, parent, now, now, now,
             '{"type":"async_delegation"}', '{"summary":"important correction"}'))
    with ledger._DB_LOCK:
        ledger._triage_write(_insert)


def test_exact_owner_opt_in_and_atomic_settlement(monkeypatch, tmp_path):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    _finished("a")
    _finished("b")
    assert ledger.late_result_disposition("parent-A", "a") == "wake"
    assert ledger.admit_late_result("parent-A", "a") is None
    assert ledger.finalize_parent_delegations("other", ["a"]) == []
    assert ledger.finalize_parent_delegations("parent-A", ["a", "missing", "a"]) == ["a"]
    assert ledger.late_result_disposition("parent-A", "a") == "triage"
    token = ledger.admit_late_result("parent-A", "a")
    assert token and ledger.admit_late_result("parent-A", "a") is None
    assert ledger.claim_completion_delivery("a", "normal") is False
    assert not ledger.settle_late_result("other", "a", token, "suppress")
    assert not ledger.settle_late_result("parent-A", "a", "wrong", "suppress")
    assert ledger.settle_late_result("parent-A", "a", token, "suppress")
    assert ledger.get_durable_delegation("a")["delivery_state"] == "suppressed"
    assert ledger.get_durable_delegation("a")["result"]["summary"] == "important correction"
    assert ledger.late_result_disposition("parent-A", "a") == "settled"
    assert ledger.late_result_disposition("other", "a") == "wake"
    assert ledger.late_result_disposition("parent-A", "b") == "wake"
    assert ledger.admit_late_result("parent-A", "a") is None


def test_retry_restart_and_preserve_unresolved(monkeypatch, tmp_path):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    _finished("old", completed_at=time.time() - 60 * 3600)
    ledger.finalize_parent_delegations("parent-A", ["old"])
    token = ledger.admit_late_result("parent-A", "old")
    assert token
    def _age_claim(conn):
        conn.execute("""UPDATE async_delegation_triage SET triage_claimed_at=0 WHERE delegation_id='old'""")
        conn.execute("""UPDATE async_delegations SET delivery_claimed_at=0 WHERE delegation_id='old'""")
    with ledger._DB_LOCK:
        ledger._triage_write(_age_claim)
    newer = ledger.admit_late_result("parent-A", "old")
    assert newer and newer != token
    assert not ledger.settle_late_result("parent-A", "old", token, "suppress")
    assert ledger.settle_late_result("parent-A", "old", newer, "wake")
    assert ledger.get_durable_delegation("old")["delivery_state"] == "pending"
    assert ledger.claim_completion_delivery("old", "normal")
    assert ledger.release_completion_delivery("old", "normal")
    from persistence.sqlite.authority import coordination as coordination_impl
    # The retention cap lives on the coordination implementation since the persistence refactor.
    monkeypatch.setattr(coordination_impl, "DELEGATION_MAX_RETAINED_TERMINAL", 0)
    monkeypatch.setattr(ledger, "_MAX_DURABLE_PENDING", 0)
    ledger._prune_durable_records()
    assert ledger.get_durable_delegation("old") is not None
    # Existing replay age policy remains visible and queryable rather than erasing results.
    ledger.restore_undelivered_completions(queue.Queue())
    assert ledger.get_durable_delegation("old")["delivery_state"] == "pending"
    assert ledger.get_durable_delegation("old")["result"]["summary"] == "important correction"


def test_replay_cutoff_preserves_only_unresolved_opted_in(monkeypatch, tmp_path):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    old = time.time() - 60 * 3600
    for ident in ("opted", "ordinary"):
        _finished(ident, completed_at=old)
    assert ledger.finalize_parent_delegations("parent-A", ["opted"]) == ["opted"]
    events = queue.Queue()
    assert ledger.restore_undelivered_completions(events) == 1
    assert events.get_nowait()["restored"] is True
    assert ledger.get_durable_delegation("opted")["delivery_state"] == "pending"
    assert ledger.get_durable_delegation("ordinary")["delivery_state"] == "dropped"


def test_old_opted_in_orphan_replays_while_ordinary_expires(monkeypatch, tmp_path):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    old = time.time() - 60 * 3600
    for ident in ("opted", "ordinary"):
        _finished(ident, completed_at=old)
    assert ledger.finalize_parent_delegations("parent-A", ["opted"]) == ["opted"]
    monkeypatch.setattr(ledger, "_offered", {
        (ledger.hermes_home_key(tmp_path), "opted"),
        (ledger.hermes_home_key(tmp_path), "ordinary"),
    })
    monkeypatch.setattr(ledger, "_reoffered_at", {})
    monkeypatch.setattr(ledger, "_owner_liveness", lambda: (lambda pid, started: False))
    monkeypatch.setattr(ledger, "recover_abandoned_delegations", lambda: 0)
    events = queue.Queue()
    assert ledger.sweep_orphaned_completions(events, now=time.time()) == 1
    event = events.get_nowait()
    assert event["restored"] is True
    assert events.empty()
    assert ledger.get_durable_delegation("opted")["delivery_state"] == "pending"
    assert ledger.get_durable_delegation("ordinary")["delivery_state"] == "dropped"


def test_old_opted_in_admitted_requeues_while_ordinary_expires(monkeypatch, tmp_path):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    old = time.time() - 60 * 3600
    for ident in ("opted", "ordinary"):
        _finished(ident, completed_at=old)
    assert ledger.finalize_parent_delegations("parent-A", ["opted"]) == ["opted"]
    def _acknowledge(conn):
        conn.execute("UPDATE async_delegations SET delivery_state='delivered'")
    with ledger._DB_LOCK:
        ledger._triage_write(_acknowledge)
    events = queue.Queue()
    assert ledger.requeue_admitted_completion("opted", events) is True
    assert ledger.requeue_admitted_completion("ordinary", events) is False
    assert events.qsize() == 1
    assert events.get_nowait()["restored"] is True
    assert ledger.get_durable_delegation("opted")["delivery_state"] == "pending"
    assert ledger.get_durable_delegation("ordinary")["delivery_state"] == "dropped"


def test_prune_removes_orphans_and_acknowledged_only(monkeypatch, tmp_path):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    for ident in ("pending", "delivered", "orphan"):
        _finished(ident)
    ledger.finalize_parent_delegations("parent-A", ["pending", "delivered", "orphan"])
    def _settle(conn):
        conn.execute("UPDATE async_delegations SET delivery_state='delivered' WHERE delegation_id='delivered'")
        conn.execute("DELETE FROM async_delegation_triage WHERE delegation_id='orphan'")
        conn.execute("DELETE FROM async_delegations WHERE delegation_id='orphan'")
    with ledger._DB_LOCK:
        ledger._triage_write(_settle)
    from persistence.sqlite.authority import coordination as coordination_impl
    monkeypatch.setattr(coordination_impl, "DELEGATION_MAX_RETAINED_TERMINAL", 0)
    ledger._prune_durable_records()
    def _rows(conn):
        assert [row[0] for row in conn.execute("SELECT delegation_id FROM async_delegation_triage")] == ["pending"]
    with ledger._DB_LOCK:
        ledger._triage_write(_rows)
    assert ledger.get_durable_delegation("pending") is not None
    assert ledger.get_durable_delegation("delivered") is None


def test_owner_inspects_quiet_result_after_ledger_restart(monkeypatch, tmp_path):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    _finished("mine", parent="parent-A")
    _finished("other", parent="parent-B")
    assert ledger.finalize_parent_delegations("parent-A", ["mine"]) == ["mine"]
    token = ledger.admit_late_result("parent-A", "mine")
    assert token is not None
    assert ledger.settle_late_result("parent-A", "mine", token, "suppress")
    # Clear the live registry. Inspection uses only the on-disk DB and exact owner.
    monkeypatch.setattr(ledger, "_records", {})
    from tools.delegate_task_tool import delegate_task
    parent = SimpleNamespace(session_id="parent-A")
    response = json.loads(delegate_task(action="inspect", delegation_ids=["mine", "other", "missing"], parent_agent=parent))
    assert response["action"] == "inspect"
    assert len(response["results"]) == 1
    mine = response["results"][0]
    assert mine["delegation_id"] == "mine"
    assert mine["delivery_state"] == "suppressed"
    assert mine["triage_decision"] == "suppress"
    assert mine["result"]["summary"] == "important correction"
    assert json.loads(delegate_task(action="inspect", delegation_ids=["mine"],
                                     parent_agent=SimpleNamespace(session_id="parent-B")))["results"] == []


def test_normal_claim_precedes_triage_and_blocks_suppression(monkeypatch, tmp_path):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    _finished("race")
    assert ledger.claim_completion_delivery("race", "normal")
    assert ledger.finalize_parent_delegations("parent-A", ["race"]) == ["race"]
    assert ledger.admit_late_result("parent-A", "race") is None
    assert ledger.get_durable_delegation("race")["delivery_state"] == "pending"
    assert ledger.release_completion_delivery("race", "normal")
    token = ledger.admit_late_result("parent-A", "race")
    assert token
    assert not ledger.claim_completion_delivery("race", "competing")
    assert ledger.settle_late_result("parent-A", "race", token, "suppress")


def test_terminal_capacity_preserves_quiet_and_suppressed_history(monkeypatch, tmp_path):
    """The ordinary terminal cap must not erase protected result lifetimes."""
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    _finished("dropped", completed_at=time.time() - 49 * 3600)
    ledger.restore_undelivered_completions(queue.Queue())
    protected = ("pending", "claimed", "wake", "suppressed")
    for ident in (*protected, "ordinary", "delivered"):
        _finished(ident)
    assert ledger.finalize_parent_delegations("parent-A", list(protected)) == list(protected)
    # Exercise all unresolved pending triage states through their normal writers.
    assert ledger.admit_late_result("parent-A", "claimed") is not None
    wake_token = ledger.admit_late_result("parent-A", "wake")
    assert wake_token and ledger.settle_late_result("parent-A", "wake", wake_token, "wake")
    suppress_token = ledger.admit_late_result("parent-A", "suppressed")
    assert suppress_token and ledger.settle_late_result("parent-A", "suppressed", suppress_token, "suppress")

    def _acknowledge(conn):
        conn.execute("UPDATE async_delegations SET delivery_state='delivered' WHERE delegation_id='delivered'")

    with ledger._DB_LOCK:
        ledger._triage_write(_acknowledge)
    from persistence.sqlite.authority import coordination as coordination_impl
    monkeypatch.setattr(coordination_impl, "DELEGATION_MAX_RETAINED_TERMINAL", 0)
    monkeypatch.setattr(ledger, "_MAX_DURABLE_PENDING", 0)
    ledger._prune_durable_records()
    for ident, expected in (
        ("pending", "pending"), ("claimed", "pending"), ("wake", "pending"),
        ("suppressed", "suppressed"), ("dropped", "dropped"),
    ):
        record = ledger.get_durable_delegation(ident)
        assert record is not None
        assert record["delivery_state"] == expected
    # A pending row is an outstanding report promise: the ledger bounds promises at
    # admission and never deletes them from the terminal history cap.
    ordinary = ledger.get_durable_delegation("ordinary")
    assert ordinary is not None
    assert ordinary["delivery_state"] == "pending"
    assert ledger.get_durable_delegation("delivered") is None
