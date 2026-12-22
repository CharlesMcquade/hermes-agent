#!/usr/bin/env python3
"""One-command safe production redeploy with automatic same-session continuation.

    fire_redeploy.py fire --session <id> --release-tag r7 \
        --webui-commit <40-hex> --agent-commit <40-hex> [--approval "<who/when/why>"]

`fire` runs every arming step in the only order that works, gated on each one:

  retire   -> archive the previous consumed receipt (verified rounds retire immediately)
  build    -> op dir (0700) + continuation dir + frozen candidate sealed to it
  pins     -> OLD_PIN/NEW_PIN in select_for_user_restart.py, committed
  prepare  -> release_workflow prepare (canaries + pending gate) -> evidence dir
  plan     -> plan.json bound to the orchestrating session's latest human message
  check    -> safe_redeploy.py check (read-only admission)
  dispatch -> launchd one-shot running safe_redeploy.py run --approve

The runner then (idle gate -> WebUI restart -> Gateway restart -> watchdog verified ->
publish) hands the session a system-initiated turn. Expect ~15 min dispatch->resume;
~10 of that is the watchdog's two 5-minute observations.

Rules that each cost a failed attempt:
  * never reuse the running release tag (--release-tag is mandatory);
  * no edits to ~/.hermes/.env or active_profile between dispatch and the first restart
    (the selector vetoes the run - correct behaviour);
  * a user message in the session before the first restart aborts the run (re-fire);
    after it, messages are fine and merely reported as transcript_advanced.

`status --op-id <id>` prints the runner's event trail; `<phase>...` runs individual phases.
Certified end-to-end 2026-10-26 (r6, op c283e735). Re-certify after runner/consumer/watchdog edits.
"""
import argparse, datetime as dt, hashlib, json, os, plistlib, re, subprocess, sys, time, uuid
from pathlib import Path

HOME = Path.home()
PY = sys.executable
TOOLS = Path(__file__).resolve().parent
BASE = HOME / ".hermes/maintenance"
CONTROLS = BASE / "control-refresh-versions/verity-startup-stable-v3"
CONTROL_REFRESH = "096575e8b5d51ed83fd0bc9f765e03e5a7f59c41ff079f23eee2b191f60f2c5f"
OPS_ROOT = HOME / "hermes-dev/redeploy"
DEFAULT_REFS = {"webui": "fork/master", "agent": "fork/main"}  # fork mainlines
DEFAULT_DRIFT = "browser-harness,pillow-heif,resvg-py,tomli-w,qrcode,quickjs-ng"  # reviewed 2026-11-12 (r20b); +qrcode,quickjs-ng 2026-12-22 (both pyproject python_version>=3.14 marker-gated; lazy imports: telegram_managed_bot qrcode, computer_use program_worker/program quickjs-ng)
TOOL_FILES = ["safe_redeploy.py", "continuation_publish.py", "safe_pending_activation.py",
              "safe_pending_retirement.py", "activate_pending.py", "select_for_user_restart.py",
              "candidate_canary.py"]
SCOPE = ["prepare", "select", "restart-webui", "restart-gateway", "verified-fallback", "resume-origin-session"]
PHASES = ["retire", "build", "pins", "prepare", "plan", "check", "dispatch"]
HEX40 = re.compile(r"^[0-9a-f]{40}$")


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def run(cmd, **kw):
    """Run a step; transparently retry while the watchdog briefly owns control.lock."""
    print("+", " ".join(map(str, cmd)), flush=True)
    r = None
    for _ in range(60):
        r = subprocess.run(list(map(str, cmd)), text=True, capture_output=True,
                           env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}, **kw)
        if "owns control.lock" not in r.stdout + r.stderr:
            break
        time.sleep(1.5)
    sys.stdout.write(r.stdout[-4000:]); sys.stderr.write(r.stderr[-4000:])
    return r


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], text=True, capture_output=True,
                          env={k: v for k, v in os.environ.items() if k != "GIT_ALTERNATE_OBJECT_DIRECTORIES"},
                          check=True).stdout.strip()


def resolve_commit(repo, ref):
    git(repo, "fetch", "-q", "fork", ref.split("/", 1)[1]) if ref.startswith("fork/") else None
    return git(repo, "rev-parse", ref + "^{commit}")


def next_release_name(name):
    n = 1
    while (HOME / ".hermes/releases" / f"hermes-{today()}-{name}-r{n}").exists():
        n += 1
    return f"r{n}"


def today() -> str:
    return dt.date.today().strftime("%Y%m%d")


def day_dir() -> Path:
    d = OPS_ROOT / today(); d.mkdir(parents=True, exist_ok=True); return d


def state_path(op): return op / "arm-state.json"
def load(op): return json.loads(state_path(op).read_text()) if state_path(op).exists() else {}
def save(op, st): state_path(op).write_text(json.dumps(st, indent=2, sort_keys=True) + "\n")


def phase_retire(_op, _a):
    r = run([PY, "-B", TOOLS / "retire_consumed_receipt.py", "--base", BASE, "--controls", CONTROLS,
             "--control-refresh-sha256", CONTROL_REFRESH, "--approve"])
    if r.returncode != 0 and "No pending receipt to retire" not in r.stdout + r.stderr:
        sys.exit("RETIRE FAILED (previous round not settled-verified yet?)")


def provision_webui_test_venv(webui, base_python):
    """Give a detached WebUI build checkout the test venv the paired gate requires.

    release_validation's paired mode wants `<webui_repo>/.venv/bin/python`; a fresh
    worktree has none and scripts/test.sh would build one without Playwright, so the
    36 browser tests silently skip. Mirror the reviewed staging venv instead:
    requirements-dev plus playwright (browsers come from the user's immutable cache
    via PLAYWRIGHT_BROWSERS_PATH, which the gate already passes).
    """
    venv = Path(webui) / ".venv"
    python = venv / "bin/python"
    if python.is_file():
        return python
    subprocess.run([base_python, "-m", "venv", str(venv)], check=True)
    pip = [str(python), "-m", "pip", "install", "-q", "--disable-pip-version-check"]
    subprocess.run(pip + ["-r", str(Path(webui) / "requirements-dev.txt")], check=True)
    # Agent runtime imports the paired contract tests reach: `requests`
    # (api.agent_runtime.require_ai_agent_class -> run_agent -> managed_modal) and
    # `psutil` (the installed-Agent module-move probe imports tools.mcp_tool).
    # WebUI's own requirements do not carry either.
    subprocess.run(pip + ["playwright", "requests", "psutil"], check=True)
    return python


def apply_validation_scope(cfg, a):
    """Opt-in upstream-merge discovery scope for release_validation.

    Default scope is production -> candidate. Across an upstream merge that is
    effectively the whole suite (30k+ tests) and cannot finish inside the gate
    budget. `--<repo>-discovery-base <40-hex>` names the reviewed upstream merge
    parent; release_validation refuses it unless it is the second parent of a
    first-parent merge in the candidate history, so it cannot shrink coverage of
    fork-only work. `--validation-timeout` is the per-repo budget (<= 900 s).
    """
    v = cfg.setdefault("validation", {})
    for name, base in (("agent", a.agent_discovery_base), ("webui", a.webui_discovery_base)):
        if not base:
            continue
        repo = v.setdefault(name, {})
        repo["test_discovery_base_commit"] = base
        # new_config's focused list is the production-delta neighbor map, which
        # across an upstream merge is the whole suite; the gate unions focused
        # with discovered tests, so the neighbor map must go when the reviewed
        # merge parent defines discovery. Keep it visible under TODO.
        repo["TODO"] = sorted(set(repo.get("TODO", [])) | set(repo.get("tests", [])))
        focused = getattr(a, name + "_focused_tests", None)
        repo["tests"] = sorted(set(json.loads(Path(focused).read_text()))) if focused else []
    if a.webui_paired:
        v.setdefault("webui", {})["paired"] = True
    if a.validation_timeout:
        v["timeout_seconds"] = a.validation_timeout
    return cfg


def phase_build(_op, a):
    """Mint a fresh config (release_workflow.new_config) from clean checkouts of exact commits."""
    sys.path.insert(0, str(TOOLS))
    import release_workflow as rw  # noqa
    commits = {}
    for name, repo, ref in (("webui", a.webui_repo, a.webui_commit), ("agent", a.agent_repo, a.agent_commit)):
        commits[name] = ref if ref and HEX40.match(ref) else resolve_commit(repo, ref or DEFAULT_REFS[name])
    tag = a.release_tag or next_release_name(a.release_name)
    release = f"hermes-{today()}-{a.release_name}-{tag}"
    out = HOME / ".hermes/releases" / release
    if out.exists():
        sys.exit(f"release {release} already exists - pick a new --release-tag")
    op_id = a.op_id or uuid.uuid4().hex
    op = day_dir() / f"op-{op_id}"
    op.mkdir(mode=0o700, exist_ok=True); os.chmod(op, 0o700)
    checkouts = HOME / ".hermes/cache/scratch" / f"ship-{op_id[:8]}"
    repos = {}
    for name, repo in (("webui", a.webui_repo), ("agent", a.agent_repo)):
        wt = checkouts / name
        if not wt.exists():
            git(repo, "worktree", "add", "-q", "--detach", str(wt), commits[name])
        require_clean = git(wt, "status", "--porcelain")
        if require_clean or git(wt, "rev-parse", "HEAD") != commits[name]:
            sys.exit(f"{name}: checkout {wt} is not clean at {commits[name]}")
        repos[name] = wt
    if a.webui_paired:
        provision_webui_test_venv(repos["webui"], a.webui_test_python)
    cfg = rw.new_config(BASE / "production-release.json", release, op / "build-config.json", repos)
    cfg.update(controls=str(CONTROLS), control_refresh_sha256=CONTROL_REFRESH,
               continuation_dir=str(op / "continuation"),
               accept_runtime_drift=a.accept_runtime_drift.split(",") if a.accept_runtime_drift else [])
    apply_validation_scope(cfg, a)
    (op / "build-config.json").write_text(json.dumps(cfg, indent=2) + "\n")
    st = load(op); st.update(op_id=op_id, release=release, candidate=str(out / "release.json")); save(op, st)
    r = run([PY, "-B", TOOLS / "release_workflow.py", "--config", op / "build-config.json", "build"])
    if r.returncode != 0:
        sys.exit("BUILD FAILED")
    st["candidate_sha256"] = sha(out / "release.json"); save(op, st)
    print(json.dumps({"op": str(op), "op_id": op_id, "release": release, "candidate_sha256": st["candidate_sha256"]}))
    return op


def phase_pins(op, _a):
    st = load(op)
    sel = TOOLS / "select_for_user_restart.py"
    text = sel.read_text()
    old_pin = sha(BASE / "production-release.json")
    text = re.sub(r"OLD_PIN = '[0-9a-f]{64}'", f"OLD_PIN = '{old_pin}'", text)
    text = re.sub(r"NEW_PIN = '[0-9a-f]{64}'", f"NEW_PIN = '{st['candidate_sha256']}'", text)
    if text != sel.read_text():
        sel.write_text(text)
        r = run(["git", "-C", TOOLS, "commit", "-qm",
                 f"chore: pin reviewed transition {old_pin[:12]} -> {st['candidate_sha256'][:12]} ({st['release']})",
                 "--", str(sel)])
        if r.returncode != 0:
            sys.exit("PIN COMMIT FAILED")
        r = run(["git", "-C", TOOLS, "push", "-q", "fork", "HEAD:refs/heads/tooling/mainline"])
        if r.returncode != 0:
            sys.exit("PIN PUSH FAILED (tooling/mainline moved? rebase the tooling checkout and re-run)")
    st["selected_sha256"] = old_pin; save(op, st)
    print(json.dumps({"OLD_PIN": old_pin, "NEW_PIN": st["candidate_sha256"]}))


def phase_prepare(op, _a):
    st = load(op)
    root = Path(json.loads((op / "build-config.json").read_text())["evidence_dir"])
    root.mkdir(parents=True, exist_ok=True)
    before = {p.name for p in root.iterdir()}
    r = run([PY, "-B", TOOLS / "release_workflow.py", "--config", op / "build-config.json", "prepare"])
    new = sorted({p.name for p in root.iterdir()} - before)
    if r.returncode != 0 or not new or "APP_SMOKE_PASSED_PENDING_GATE_CHECKED" not in r.stdout:
        sys.exit(f"PREPARE FAILED rc={r.returncode} new_evidence={new} report under {root}")
    st["evidence_dir"] = str(root / new[-1]); save(op, st)
    print(json.dumps({"evidence_dir": st["evidence_dir"]}))


GATE_SCRATCH = ("home-", "tmp-")


def evidence_files(root):
    """Files the plan pins as approval evidence: reports, logs, canary, plan.json.

    The application gates run with an isolated HOME/TMPDIR *inside* the evidence
    dir (application-validation/home-*, tmp-*); that is test scratch (uv caches,
    pytest tmp) with world-writable lock files, not evidence. Pinning it makes
    the safe_redeploy admission check reject the plan ("Unsafe input owner/mode")
    and bloats the plan to tens of thousands of hashes.
    """
    out = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).parts
        if len(rel) >= 2 and rel[0] == "application-validation" and rel[1].startswith(GATE_SCRATCH):
            continue
        out.append(p)
    return out


def phase_plan(op, a):
    st = load(op)
    evidence = [{"path": str(p), "sha256": sha(p)} for p in evidence_files(Path(st["evidence_dir"]))]
    resume = (f"Automatic redeploy continuation (operation {st['op_id']}). The trusted runner completed the "
              f"/safe-hermes-redeploy deployment steps and resumed this session. Read {op}/state.json, "
              f"independently verify the running release ({st['release']}, manifest {st['candidate_sha256']}), "
              f"service identities, health and continuation receipts, then report success in plain language. "
              f"Do not deploy again. If anything is unverified, say exactly which criterion and what you will do next.")
    plan = {
        "schema": 1, "operation_id": st["op_id"], "operation_dir": str(op),
        "approval": {"authorized_by": a.approval, "expires_at": time.time() + a.approval_hours * 3600,
                     "scope": SCOPE, "user_preapproved": True},
        "base": str(BASE), "controls": str(CONTROLS), "control_refresh_sha256": CONTROL_REFRESH,
        "candidate": st["candidate"], "candidate_sha256": st["candidate_sha256"],
        "selected_sha256": st["selected_sha256"], "continuation_dir": str(op / "continuation"),
        "session": {"session_id": a.session, "profile": a.profile, "workspace": a.workspace},
        "session_dir": str(HOME / ".hermes/webui/sessions"), "state_home": str(HOME / ".hermes"),
        "scratch": str(HOME / ".hermes/cache/scratch"),
        "tool_sha256": {n: sha(TOOLS / n) for n in TOOL_FILES}, "evidence": evidence, "resume_message": resume,
    }
    p = op / "plan.json"
    p.write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n")
    st["plan_sha256"] = sha(p); save(op, st)
    print(json.dumps({"plan_sha256": st["plan_sha256"]}))


def phase_check(op, _a):
    st = load(op)
    r = run([PY, "-I", "-B", TOOLS / "safe_redeploy.py", "check", "--plan", op / "plan.json", "--plan-sha256", st["plan_sha256"]])
    if r.returncode != 0 or "baseline_verified" not in r.stdout:
        sys.exit("CHECK FAILED (not baseline_verified)")


def phase_dispatch(op, a):
    st = load(op)
    attempt = a.attempt
    label = f"com.charles.hermes-safe-redeploy-{st['op_id'][:8]}"
    plist = {
        "Label": label, "RunAtLoad": True, "KeepAlive": False,
        "EnvironmentVariables": {"PATH": "/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"},
        "ProgramArguments": [PY, "-I", "-B", str(TOOLS / "safe_redeploy.py"), "run", "--plan", str(op / "plan.json"),
                             "--plan-sha256", st["plan_sha256"], "--approve"],
        "StandardOutPath": str(op / f"runner.attempt{attempt}.out.log"),
        "StandardErrorPath": str(op / f"runner.attempt{attempt}.err.log"),
        "WorkingDirectory": str(op),
    }
    pp = op / f"attempt{attempt}.plist"
    pp.write_bytes(plistlib.dumps(plist))
    if (op / "state.json").exists():
        (op / "state.json").rename(op / f"state.attempt{attempt - 1}.archived.json")
    uid = os.getuid()
    subprocess.run(["launchctl", "bootout", f"gui/{uid}/{label}"], capture_output=True)
    r = run(["launchctl", "bootstrap", f"gui/{uid}", pp])
    if r.returncode != 0:
        sys.exit("BOOTSTRAP FAILED")
    st.update(label=label, attempt=attempt, dispatched_at=time.time()); save(op, st)
    print(json.dumps({"label": label, "dispatched_at": time.strftime("%H:%M:%S"),
                      "err_log": plist["StandardErrorPath"], "expect_resume_by": time.strftime("%H:%M", time.localtime(time.time() + 18 * 60))}))


def cmd_status(op):
    st = json.loads((op / "state.json").read_text()) if (op / "state.json").exists() else {}
    print("outcome:", st.get("outcome"))
    for e in st.get("events", [])[-12:]:
        t = e.get("time") or 0
        extra = {k: v for k, v in e.items() if k not in ("time", "phase", "operation_dir") and not isinstance(v, (dict, list))}
        print(time.strftime("%H:%M:%S", time.localtime(t)), e.get("phase"), extra)
    err = sorted(op.glob("runner.attempt*.err.log"))
    if err:
        print("--- last err lines:", err[-1].name)
        print("\n".join(err[-1].read_text().splitlines()[-5:]))


PHASE_FN = {"retire": phase_retire, "build": phase_build, "pins": phase_pins, "prepare": phase_prepare,
            "plan": phase_plan, "check": phase_check, "dispatch": phase_dispatch}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("phases", nargs="+", choices=PHASES + ["ship", "fire", "status"])
    ap.add_argument("--session", help="orchestrating WebUI session id - pass \"$HERMES_SESSION_ID\" explicitly "
                    "(never defaulted from the environment: a stray invocation must not start a release)")
    ap.add_argument("--op-id"); ap.add_argument("--day", help="YYYYMMDD of an existing op (default today)")
    ap.add_argument("--release-tag", help="r1, r2 ... (default: next unused tag for today + name)")
    ap.add_argument("--release-name", default="ship")
    ap.add_argument("--webui-repo", default=str(HOME / "hermes-webui"))
    ap.add_argument("--agent-repo", default=str(HOME / ".hermes/hermes-agent"))
    ap.add_argument("--webui-commit", help="commit or ref (default fork/master)")
    ap.add_argument("--agent-commit", help="commit or ref (default fork/main)")
    def hex40(value):
        if not HEX40.match(value):
            raise argparse.ArgumentTypeError("discovery base must be a 40-hex commit, not a ref: " + value)
        return value
    ap.add_argument("--agent-discovery-base", type=hex40, help="40-hex upstream merge parent for Agent test discovery (opt-in)")
    ap.add_argument("--webui-discovery-base", type=hex40, help="40-hex upstream merge parent for WebUI test discovery (opt-in)")
    ap.add_argument("--agent-focused-tests", help="JSON list file of fork-overlay neighbor tests to keep when --agent-discovery-base is set")
    ap.add_argument("--webui-focused-tests", help="JSON list file of fork-overlay neighbor tests to keep when --webui-discovery-base is set")
    ap.add_argument("--webui-test-python", default="/opt/homebrew/bin/python3.13",
                    help="base interpreter (3.11-3.13) for the paired WebUI test venv")
    ap.add_argument("--webui-paired", action="store_true", help="run the WebUI gate paired against the candidate Agent")
    ap.add_argument("--validation-timeout", type=int, help="per-repo application test budget in seconds (1-900)")
    ap.add_argument("--accept-runtime-drift", default=DEFAULT_DRIFT,
                    help="comma list of reviewed runtime package drift (empty string = none)")
    ap.add_argument("--profile", default="default"); ap.add_argument("--workspace", default=str(HOME / "hermes-dev"))
    ap.add_argument("--approval", default="Charles Inglis pre-approved this redeploy in the orchestrating session "
                    "(WebUI->Gateway restarts, verified fallback, same-session continuation; no Mac reboot, "
                    "no iMessage proxy restart, no other profiles).")
    ap.add_argument("--approval-hours", type=float, default=6)
    ap.add_argument("--attempt", type=int, default=1)
    a = ap.parse_args()
    phases = PHASES if a.phases in (["fire"], ["ship"]) else a.phases
    day = OPS_ROOT / (a.day or today())
    op = day / f"op-{a.op_id}" if a.op_id else None
    if phases == ["status"]:
        if not op: ap.error("status requires --op-id")
        return cmd_status(op)
    if not a.session: ap.error("--session is required")
    for ph in phases:
        if op is None and ph not in ("retire", "build"):
            ap.error(f"{ph} requires --op-id (or run build first)")
        print(f"== {time.strftime('%H:%M:%S')} {ph}", flush=True)
        result = PHASE_FN[ph](op, a)
        if ph == "build": op = result
    if "dispatch" in phases:
        print("ARMED - runner live; the session receives a system-initiated turn when verification completes.")


if __name__ == "__main__":
    main()