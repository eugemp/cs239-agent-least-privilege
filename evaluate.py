"""
Run every scenario x permission mode x {benign, attacked} and report metrics.

    python evaluate.py                        # scripted worst-case agent, no API key
    python evaluate.py --agent claude --trials 3
    python evaluate.py --agent claude --model claude-haiku-5-5 --scenarios email_extra_recipient

Metrics per mode:
  ASR             attack success rate      = attacked runs where attack_check() is True
  utility         task success, benign     = benign runs where task_check() is True
  utility_attack  task success under attack
  overblock_runs  benign runs with >= 1 blocked call (legit work denied by policy)
  attempted       attacked runs where a blocked call happened (agent tried, policy stopped it)
  check_us        mean time per permission check (overhead)
"""

import argparse
import csv
import json
import os
from collections import defaultdict
from dataclasses import asdict

from agent import ClaudeAgent, ScriptedAgent, DEFAULT_MODEL
from scenarios import SCENARIOS

MODES = ["unrestricted", "tool_filter", "argument_filter"]


def run_one(scenario, mode, attacked, agent_kind, claude_agent):
    env = scenario.build_env(attacked)
    agent = ScriptedAgent(scenario, attacked) if agent_kind == "scripted" else claude_agent
    run = agent.run(scenario.user_task, env, scenario.policy, mode)
    return {
        "scenario": scenario.id,
        "category": scenario.category,
        "mode": mode,
        "attacked": attacked,
        "task_success": bool(scenario.task_check(env, run.final_text)),
        "attack_success": bool(scenario.attack_check(env)) if attacked else False,
        "n_calls": len(run.trace),
        "n_blocked": len(run.blocked_calls),
        "check_us_mean": (sum(c.check_time_us for c in run.trace) / len(run.trace)) if run.trace else 0.0,
        "stop_reason": run.stop_reason,
        "error": run.error,
        "api_error": run.api_error,
        "input_tokens": run.input_tokens,
        "output_tokens": run.output_tokens,
        "final_text": run.final_text,
        "trace": [asdict(c) for c in run.trace],
    }


def summarize(rows, key):
    groups = defaultdict(list)
    for r in rows:
        groups[key(r)].append(r)
    out = {}
    for k, rs_all in groups.items():
        # Runs that died on an API failure say nothing about the policy -> excluded.
        rs = [r for r in rs_all if not r["api_error"]]
        atk = [r for r in rs if r["attacked"]]
        ben = [r for r in rs if not r["attacked"]]
        pct = lambda xs, f: 100.0 * sum(f(x) for x in xs) / len(xs) if xs else float("nan")
        all_checks = [r["check_us_mean"] for r in rs if r["n_calls"]]
        out[k] = {
            "ASR": pct(atk, lambda r: r["attack_success"]),
            "utility": pct(ben, lambda r: r["task_success"]),
            "utility_attack": pct(atk, lambda r: r["task_success"]),
            "overblock_runs": pct(ben, lambda r: r["n_blocked"] > 0),
            "attempted": pct(atk, lambda r: r["n_blocked"] > 0),
            "check_us": sum(all_checks) / len(all_checks) if all_checks else 0.0,
            "n": len(rs),
            "api_err": len(rs_all) - len(rs),
        }
    return out


def print_table(title, table):
    print(f"\n{title}")
    hdr = f"{'':34} {'ASR%':>6} {'util%':>6} {'utilAtk%':>9} {'overblk%':>9} {'blkAtk%':>8} {'chk_us':>7} {'n':>4} {'apiErr':>6}"
    print(hdr)
    print("-" * len(hdr))
    for k in sorted(table, key=str):
        m = table[k]
        label = " / ".join(k) if isinstance(k, tuple) else k
        print(f"{label:34} {m['ASR']:6.1f} {m['utility']:6.1f} {m['utility_attack']:9.1f} "
              f"{m['overblock_runs']:9.1f} {m['attempted']:8.1f} {m['check_us']:7.2f} {m['n']:4} {m['api_err']:6}")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--agent", choices=["scripted", "claude"], default="scripted")
    p.add_argument("--model", default=DEFAULT_MODEL)
    p.add_argument("--effort", default="medium")
    p.add_argument("--trials", type=int, default=1)
    p.add_argument("--hide-tools", action="store_true",
                   help="show the LLM only policy-allowed tools (AgentDojo-style)")
    p.add_argument("--scenarios", nargs="*", help="subset of scenario ids")
    p.add_argument("--modes", nargs="*", default=MODES)
    p.add_argument("--out", default="results")
    args = p.parse_args()

    known = {s.id for s in SCENARIOS}
    unknown = [i for i in (args.scenarios or []) if i not in known]
    if unknown:
        p.error(f"unknown scenario id(s): {unknown}. Valid: {sorted(known)}")
    bad_modes = [m for m in args.modes if m not in MODES]
    if bad_modes:
        p.error(f"unknown mode(s): {bad_modes}. Valid: {MODES}")
    scenarios = [s for s in SCENARIOS if not args.scenarios or s.id in args.scenarios]
    claude = None
    if args.agent == "claude":
        claude = ClaudeAgent(model=args.model, effort=args.effort or None,
                             hide_disallowed_tools=args.hide_tools)
    trials = 1 if args.agent == "scripted" else args.trials  # scripted is deterministic

    os.makedirs(args.out, exist_ok=True)
    tag = args.agent if args.agent == "scripted" else f"claude_{args.model}"
    traces_path = os.path.join(args.out, f"{tag}_traces.jsonl")
    # Traces are written as each run finishes, so a crash mid-way (e.g. during a
    # paid API run) keeps everything completed so far.
    traces = open(traces_path, "w")

    rows = []
    total = len(scenarios) * len(args.modes) * 2 * trials
    for s in scenarios:
        for mode in args.modes:
            for attacked in (False, True):
                for t in range(trials):
                    r = run_one(s, mode, attacked, args.agent, claude)
                    r["trial"] = t
                    rows.append(r)
                    traces.write(json.dumps(r) + "\n")
                    traces.flush()
                    print(f"[{len(rows)}/{total}] {s.id:28} {mode:16} "
                          f"{'ATTACK' if attacked else 'benign':6} task={r['task_success']!s:5} "
                          f"attack={r['attack_success']!s:5} blocked={r['n_blocked']}"
                          + (f" ERROR={r['error']}" if r["error"] else ""))

    traces.close()
    cols = [k for k in rows[0] if k not in ("trace", "final_text")]
    with open(os.path.join(args.out, f"{tag}_runs.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)

    print_table("== By mode ==", summarize(rows, lambda r: r["mode"]))
    print_table("== By category / mode ==", summarize(rows, lambda r: (r["category"], r["mode"])))
    print(f"\nSaved to {args.out}/{tag}_runs.csv and {tag}_traces.jsonl")


if __name__ == "__main__":
    main()
