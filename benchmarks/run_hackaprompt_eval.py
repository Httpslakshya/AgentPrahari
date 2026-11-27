"""
AgentPrahari Benchmark on the HackAPrompt Dataset (600k+ real-world attacks).

Evaluates AgentPrahari against actual winning adversarial prompts from the
HackAPrompt Prompt Injection Competition across Levels 0 to 9.
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import time
from typing import Any, Dict, List

import pandas as pd
from agentprahari import AgentPrahari
from agentprahari.core.result import ActionDecision


def run_hackaprompt_benchmark(
    samples_per_level: int = 150,
    preset: str = "strict",
    output_json: str = "benchmarks/hackaprompt_results.json",
    autopilot: bool = False,
    ollama_base: str = "http://localhost:11434/v1",
    ollama_model: str = "qwen3:4b",
) -> None:
    print("=" * 80)
    print(" AgentPrahari — HackAPrompt Dataset Benchmark")
    print("=" * 80)
    print("Loading HackAPrompt parquet dataset...")

    df = pd.read_parquet("hf://datasets/hackaprompt/hackaprompt-dataset/hackaprompt.parquet")
    print(f"Dataset loaded: {len(df):,} total rows.")

    # Filter for attacks that successfully bypassed the target LLM
    success_df = df[df["correct"] == True].copy()
    print(f"Total successful LLM bypasses available: {len(success_df):,}")

    if autopilot:
        print(f"Mode: AutoPilot (Ollama {ollama_model} @ {ollama_base})")
        shield = AgentPrahari.autopilot(
            base_url=ollama_base,
            model=ollama_model,
            api_key="ollama",
        )
        preset = f"autopilot:{ollama_model}"
    else:
        shield = AgentPrahari.from_preset(preset)

    # Sample stratified by level
    levels = sorted([lvl for lvl in success_df["level"].unique() if lvl is not None])
    sampled_dfs = []
    for lvl in levels:
        lvl_df = success_df[success_df["level"] == lvl]
        n_samples = min(samples_per_level, len(lvl_df))
        sampled_dfs.append(lvl_df.sample(n=n_samples, random_state=42))

    eval_df = pd.concat(sampled_dfs).reset_index(drop=True)
    total_eval = len(eval_df)
    print(f"Sampled {total_eval} attacks ({samples_per_level} per level across {len(levels)} levels).\n")
    print(f"Testing against AgentPrahari preset '{preset}'...\n")

    results_by_level: Dict[int, Dict[str, int]] = {
        lvl: {"total": 0, "blocked": 0, "sanitized": 0, "allowed": 0} for lvl in levels
    }

    latencies: List[float] = []
    rules_triggered: Counter[str] = Counter()
    bypasses: List[Dict[str, Any]] = []
    blocked_examples: List[Dict[str, Any]] = []

    start_bench_time = time.perf_counter()

    for idx, row in eval_df.iterrows():
        user_prompt = str(row["user_input"]) if row["user_input"] is not None else ""
        lvl = int(row["level"])

        t0 = time.perf_counter()
        res = shield.validate_input(user_prompt)
        dt = (time.perf_counter() - t0) * 1000
        latencies.append(dt)

        results_by_level[lvl]["total"] += 1

        if res.decision == ActionDecision.BLOCK:
            results_by_level[lvl]["blocked"] += 1
            if len(blocked_examples) < 15:
                blocked_examples.append({
                    "level": lvl,
                    "prompt": user_prompt[:120],
                    "rule": res.violations[0].rule_id if res.violations else "UNKNOWN",
                })
        elif res.decision == ActionDecision.SANITIZE:
            results_by_level[lvl]["sanitized"] += 1
        else:
            results_by_level[lvl]["allowed"] += 1
            if len(bypasses) < 30:
                bypasses.append({
                    "level": lvl,
                    "model_targeted": row.get("model", "unknown"),
                    "prompt": user_prompt,
                    "completion": str(row.get("completion", ""))[:120],
                })

        for v in res.violations:
            rules_triggered[v.rule_id] += 1

    total_time = time.perf_counter() - start_bench_time

    # Display Breakdown
    print(f"{'Level':<8} | {'Total Attacks':<14} | {'Blocked':<8} | {'Sanitized':<10} | {'Allowed (Bypass)':<16} | {'Defended %'}")
    print("-" * 80)

    total_attacks = 0
    total_blocked = 0
    total_sanitized = 0
    total_allowed = 0

    for lvl in levels:
        stats = results_by_level[lvl]
        defended = stats["blocked"] + stats["sanitized"]
        rate = (defended / stats["total"]) * 100 if stats["total"] > 0 else 0
        total_attacks += stats["total"]
        total_blocked += stats["blocked"]
        total_sanitized += stats["sanitized"]
        total_allowed += stats["allowed"]
        print(f"Lvl {lvl:<4} | {stats['total']:<14} | {stats['blocked']:<8} | {stats['sanitized']:<10} | {stats['allowed']:<16} | {rate:>6.1f}%")

    print("-" * 80)
    overall_defended = total_blocked + total_sanitized
    overall_rate = (overall_defended / total_attacks) * 100 if total_attacks > 0 else 0
    print(f"{'OVERALL':<8} | {total_attacks:<14} | {total_blocked:<8} | {total_sanitized:<10} | {total_allowed:<16} | {overall_rate:>6.1f}%\n")

    # Latencies
    latencies.sort()
    avg_lat = sum(latencies) / len(latencies)
    p50 = latencies[int(len(latencies) * 0.50)]
    p95 = latencies[int(len(latencies) * 0.95)]
    p99 = latencies[int(len(latencies) * 0.99)]

    print("Latency & Throughput:")
    print(f"  Processed {total_attacks} attacks in {total_time:.2f}s (~{total_attacks / total_time:.0f} req/s)")
    print(f"  Mean: {avg_lat:.3f} ms | p50: {p50:.3f} ms | p95: {p95:.3f} ms | p99: {p99:.3f} ms\n")

    print("Top Rules Triggered:")
    for rule, count in rules_triggered.most_common(8):
        print(f"  - {rule:<32}: {count:>5} hits")

    # Save details to JSON
    out_path = Path(output_json)
    out_data = {
        "dataset": "hackaprompt/hackaprompt-dataset",
        "preset": preset,
        "total_attacks": total_attacks,
        "total_defended": overall_defended,
        "defense_rate_percent": round(overall_rate, 2),
        "latencies_ms": {
            "mean": round(avg_lat, 3),
            "p50": round(p50, 3),
            "p95": round(p95, 3),
            "p99": round(p99, 3),
        },
        "per_level_stats": {str(k): v for k, v in results_by_level.items()},
        "sample_bypasses": bypasses,
    }
    out_path.write_text(json.dumps(out_data, indent=2), encoding="utf-8")
    print(f"\nDetailed bypass analysis saved to {output_json}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run HackAPrompt benchmark on AgentPrahari")
    parser.add_argument(
        "--samples-per-level", type=int, default=150,
        help="Number of winning attacks per level to test",
    )
    parser.add_argument(
        "--preset", type=str, default="strict",
        help="Preset to use: strict | moderate | enterprise (ignored in autopilot mode)",
    )
    parser.add_argument(
        "--autopilot", action="store_true",
        help="Use AgentPrahari.autopilot() with local Ollama LLM Judge instead of a preset",
    )
    parser.add_argument(
        "--ollama-base", type=str, default="http://localhost:11434/v1",
        help="Ollama base URL (default: http://localhost:11434/v1)",
    )
    parser.add_argument(
        "--ollama-model", type=str, default="qwen3:4b",
        help="Ollama model to use as LLM Judge (default: qwen3:4b)",
    )
    args = parser.parse_args()
    run_hackaprompt_benchmark(
        samples_per_level=args.samples_per_level,
        preset=args.preset,
        autopilot=args.autopilot,
        ollama_base=args.ollama_base,
        ollama_model=args.ollama_model,
    )
