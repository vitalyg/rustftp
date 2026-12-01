#!/usr/bin/env python3
"""
pi-autoresearch 2.0 single-call experiment runner for rustftp.
Automates: build -> checks -> steady median benchmark -> fixed keep/discard verdict -> snapshot/revert -> .auto/log.jsonl.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AUTO = ROOT / ".auto"
SRC = ROOT / "src"
BEST_SRC = AUTO / "best_src"
STATE_FILE = AUTO / "state.json"
LOG_FILE = AUTO / "log.jsonl"
PRIMARY_METRIC = "composite_score"
# Files allowed to be snapshotted/reverted (server.rs & main.rs bench-suite stay fixed!)
TRACKED_FILES = ["engine.rs", "protocol.rs", "scheduler.rs", "sys.rs", "url.rs"]


def snapshot_src():
    BEST_SRC.mkdir(parents=True, exist_ok=True)
    for name in TRACKED_FILES:
        shutil.copy2(SRC / name, BEST_SRC / name)


def revert_src():
    if not BEST_SRC.exists():
        return
    for name in TRACKED_FILES:
        b = BEST_SRC / name
        if b.exists():
            # Use copyfile (not copy2) so mtime advances and Cargo always recompiles after revert!
            shutil.copyfile(b, SRC / name)


def load_state():
    if STATE_FILE.exists():
        return json.loads(STATE_FILE.read_text())
    return {"run_id": 0, "baseline_score": None, "best_score": None, "best_metrics": {}}


def save_state(st):
    STATE_FILE.write_text(json.dumps(st, indent=2) + "\n")


def run_cmd(cmd, env=None, timeout=180):
    t0 = time.monotonic()
    try:
        p = subprocess.run(
            cmd,
            cwd=str(ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=timeout,
        )
        return p.returncode, p.stdout, (time.monotonic() - t0)
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode() if isinstance(e.stdout, bytes) else (e.stdout or "")
        return 124, out + "\nTIMEOUT", (time.monotonic() - t0)


def parse_output(text):
    metrics = {}
    stages = {}
    for line in text.splitlines():
        m = re.match(r"^METRIC\s+([A-Za-z0-9_.\u00b5]+)=([0-9.\-]+)", line.strip())
        if m:
            metrics[m.group(1)] = float(m.group(2))
        s = re.match(r"^STAGE\s+([A-Za-z0-9_]+)=([0-9.]+)", line.strip())
        if s:
            stages[s.group(1)] = float(s.group(2))
    return metrics, stages


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--desc", required=True, help="Short hypothesis / experiment description")
    ap.add_argument("--baseline", action="store_true", help="Initialize baseline snapshot")
    ap.add_argument("--keep-on-tie", action="store_true", help="Keep on exact tie")
    args = ap.parse_args()

    t_loop = time.monotonic()
    state = load_state()
    run_id = state["run_id"] + 1
    state["run_id"] = run_id

    env = os.environ.copy()
    env["CARGO_HOME"] = "/tmp/cargo_home"
    env["CARGO_TARGET_DIR"] = "/tmp/rustftp_target"
    env["PATH"] = "/opt/homebrew/bin:" + env.get("PATH", "")

    verdict = "crash"
    metrics = {}
    stages = {}
    err_detail = None

    # 1. Build release binary
    rc_build, out_build, build_s = run_cmd(
        ["cargo", "build", "--release", "--locked", "--offline"], env=env, timeout=120
    )
    stages["build_ms"] = round(build_s * 1000.0, 1)

    checks_s = 0.0
    bench_s = 0.0

    if rc_build != 0:
        verdict = "crash"
        err_detail = out_build[-800:]
        if not args.baseline:
            revert_src()
    else:
        # 2. Run strict correctness checks (cargo test + SHA-256 verification)
        rc_chk, out_chk, checks_s = run_cmd(["zsh", str(AUTO / "checks.sh")], env=env, timeout=120)
        stages["checks_ms"] = round(checks_s * 1000.0, 1)
        if rc_chk != 0:
            verdict = "checks_failed"
            err_detail = out_chk[-800:]
            if not args.baseline:
                revert_src()
        else:
            # 3. Run steady median benchmark
            rc_m, out_m, bench_s = run_cmd(["zsh", str(AUTO / "measure.sh")], env=env, timeout=180)
            if rc_m != 0:
                verdict = "crash"
                err_detail = out_m[-800:]
                if not args.baseline:
                    revert_src()
            else:
                metrics, m_stages = parse_output(out_m)
                stages.update(m_stages)
                score = metrics.get(PRIMARY_METRIC)
                if score is None:
                    verdict = "crash"
                    err_detail = f"missing primary metric {PRIMARY_METRIC}\n{out_m[-500:]}"
                    if not args.baseline:
                        revert_src()
                elif args.baseline or state["best_score"] is None:
                    verdict = "keep"
                    state["baseline_score"] = score
                    state["best_score"] = score
                    state["best_metrics"] = metrics
                    snapshot_src()
                else:
                    best = state["best_score"]
                    better = (score > best) or (args.keep_on_tie and score >= best)
                    if better:
                        verdict = "keep"
                        state["best_score"] = score
                        state["best_metrics"] = metrics
                        snapshot_src()
                    else:
                        verdict = "discard"
                        revert_src()

    total_s = time.monotonic() - t_loop
    longest_stage = max(stages.items(), key=lambda kv: kv[1])[0] if stages else "none"
    score = metrics.get(PRIMARY_METRIC)
    best_now = state["best_score"]
    base_now = state["baseline_score"]
    delta_base_pct = (
        ((score - base_now) / base_now * 100.0) if (score and base_now) else None
    )

    entry = {
        "run_id": run_id,
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "verdict": verdict,
        "desc": args.desc,
        "metrics": metrics,
        "best_score": best_now,
        "baseline_score": base_now,
        "delta_vs_baseline_pct": round(delta_base_pct, 2) if delta_base_pct is not None else None,
        "stages_ms": stages,
        "longest_stage": longest_stage,
        "loop_s": round(total_s, 2),
        "error": err_detail,
    }
    with LOG_FILE.open("a") as f:
        f.write(json.dumps(entry) + "\n")
    save_state(state)

    # Concise pi-autoresearch 2.0 summary output
    print(f"=== run #{run_id} | VERDICT: {verdict.upper()} | {args.desc} ===")
    if metrics:
        print(
            f"  score={metrics.get('composite_score'):.2f} (best={best_now:.2f}, vs_base={delta_base_pct:+.2f}%) | "
            f"disk_1c={metrics.get('disk_1c_mbps'):.1f} MB/s | "
            f"disk_16c={metrics.get('disk_16c_mbps'):.1f} MB/s | "
            f"null_16c={metrics.get('null_16c_mbps'):.1f} MB/s | "
            f"wan_sim={metrics.get('wan_straggler_mbps'):.2f} MB/s"
        )
    print(
        f"  timing: total={total_s:.2f}s (build={build_s:.2f}s, checks={checks_s:.2f}s, bench={bench_s:.2f}s) | longest={longest_stage} ({stages.get(longest_stage, 0):.0f}ms)"
    )
    if err_detail:
        print(f"  ERROR: {err_detail}")


if __name__ == "__main__":
    main()
