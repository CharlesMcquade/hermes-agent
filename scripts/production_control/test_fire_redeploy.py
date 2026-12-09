import os, subprocess, sys
from pathlib import Path

PY = sys.executable
TOOL = Path(__file__).with_name("fire_redeploy.py")
# Never let a test inherit the calling chat's identity: fire/ship would start a real release.
ENV = {k: v for k, v in os.environ.items() if k != "HERMES_SESSION_ID"}


def _run(*args, timeout=60):
    return subprocess.run([PY, "-B", str(TOOL), *args], text=True, capture_output=True, env=ENV, timeout=timeout)


def test_release_subprocesses_and_runner_use_invoking_python(monkeypatch, tmp_path):
    import argparse, json, plistlib

    sys.path.insert(0, str(TOOL.parent))
    import fire_redeploy as fr

    calls = []

    def fake_run(cmd, **kwargs):
        calls.append([str(part) for part in cmd])
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(fr.subprocess, "run", fake_run)
    fr.phase_retire(None, None)
    assert calls[0][0] == sys.executable

    op = tmp_path / "op"
    op.mkdir()
    (op / "arm-state.json").write_text(json.dumps({"op_id": "a" * 32, "attempt": 1,
                                                    "plan_sha256": "b" * 64}))
    fr.phase_dispatch(op, argparse.Namespace(attempt=1))
    runner = plistlib.loads((op / "attempt1.plist").read_bytes())
    assert runner["ProgramArguments"][0] == sys.executable


def test_validation_scope_flags_map_onto_the_gate_config(tmp_path):
    sys.path.insert(0, str(TOOL.parent))
    import argparse, fire_redeploy as fr
    focused = tmp_path / "agent-focused.json"
    focused.write_text('["tests/test_overlay.py", "tests/test_overlay.py"]')
    a = argparse.Namespace(agent_discovery_base="a" * 40, webui_discovery_base=None,
                           agent_focused_tests=str(focused), webui_focused_tests=None,
                           webui_paired=True, validation_timeout=900)
    cfg = fr.apply_validation_scope({"validation": {"agent": {"tests": ["tests/test_x.py"]}}}, a)
    # discovery replaces the production-delta neighbor map (else focused ∪ discovered = whole suite);
    # the reviewed fork-overlay list is the only focused input
    assert cfg["validation"]["agent"] == {"tests": ["tests/test_overlay.py"], "TODO": ["tests/test_x.py"],
                                          "test_discovery_base_commit": "a" * 40}
    assert cfg["validation"]["webui"] == {"paired": True}
    assert cfg["validation"]["timeout_seconds"] == 900
    # default: nothing added, production->candidate scope stays the gate default
    none = argparse.Namespace(agent_discovery_base=None, webui_discovery_base=None,
                              agent_focused_tests=None, webui_focused_tests=None,
                              webui_paired=False, validation_timeout=None)
    assert fr.apply_validation_scope({"validation": {}}, none) == {"validation": {}}


def test_provision_webui_test_venv_reuses_existing_and_installs_dev_plus_playwright(tmp_path, monkeypatch):
    sys.path.insert(0, str(TOOL.parent))
    import fire_redeploy as fr
    webui = tmp_path / "webui"
    (webui / ".venv/bin").mkdir(parents=True)
    (webui / ".venv/bin/python").write_text("")
    (webui / "requirements-dev.txt").write_text("pytest\n")
    calls = []
    monkeypatch.setattr(fr.subprocess, "run", lambda cmd, **kw: calls.append([str(c) for c in cmd]))
    assert fr.provision_webui_test_venv(webui, "/usr/bin/python3") == webui / ".venv/bin/python"
    assert calls == []  # existing venv is used as-is, never rebuilt
    (webui / ".venv/bin/python").unlink()
    fr.provision_webui_test_venv(webui, "/usr/bin/python3")
    assert calls[0][:3] == ["/usr/bin/python3", "-m", "venv"]
    assert calls[1][-2:] == ["-r", str(webui / "requirements-dev.txt")]
    assert calls[2][-2:] == ["playwright", "requests"]


def test_evidence_files_pin_reports_and_logs_but_not_gate_scratch(tmp_path):
    sys.path.insert(0, str(TOOL.parent))
    import fire_redeploy as fr
    av = tmp_path / "application-validation"
    for rel in ["report.json", "canary/start-1.log", "application-validation/agent.log",
                "application-validation/webui.log", "application-validation/plan.json",
                "application-validation/home-agent/.cache/uv/.lock",
                "application-validation/home-webui/.hermes/x", "application-validation/tmp-agent/uv-1.lock",
                "application-validation/tmp-webui/pytest-of-u/requirements.txt"]:
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("x")
    got = [str(p.relative_to(tmp_path)) for p in fr.evidence_files(tmp_path)]
    assert got == ["application-validation/agent.log", "application-validation/plan.json",
                   "application-validation/webui.log", "canary/start-1.log", "report.json"]


def test_discovery_base_must_be_40_hex():
    r = _run("build", "--session", "s", "--agent-discovery-base", "fork/main",
             "--webui-commit", "b" * 40, "--agent-commit", "b" * 40)
    assert r.returncode != 0
    assert "40-hex" in r.stderr  # argparse rejects before any op dir or checkout exists


def test_build_with_unknown_ref_fails_before_creating_anything():
    before = set((Path.home() / ".hermes/releases").iterdir())
    r = _run("build", "--session", "s", "--webui-commit", "fork/no-such-branch-xyz", "--agent-commit", "b" * 40)
    assert r.returncode != 0
    assert set((Path.home() / ".hermes/releases").iterdir()) == before


def test_phase_without_op_is_a_usage_error():
    r = _run("plan", "--session", "s")
    assert r.returncode == 2 and "requires --op-id" in r.stderr


def test_fire_requires_session():
    r = _run("fire")
    assert r.returncode == 2 and "--session is required" in r.stderr


def test_ship_requires_explicit_session_even_inside_a_chat():
    env = dict(ENV, HERMES_SESSION_ID="would-start-a-release")
    r = subprocess.run([PY, "-B", str(TOOL), "ship"], text=True, capture_output=True, env=env, timeout=60)
    assert r.returncode == 2 and "--session is required" in r.stderr


def test_status_on_missing_op_is_empty_not_crash(tmp_path):
    r = _run("status", "--op-id", "deadbeef", "--day", "19700101")
    assert r.returncode == 0 and "outcome: None" in r.stdout
