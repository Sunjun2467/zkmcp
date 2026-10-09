"""
Latency benchmark: warmup + N repeats, median + stdev, JSON output.

Compares verifier_baseline (in-service SQL policy) vs verifier_zkmcp (ZKP).
For each scenario:
  - baseline verify latency (server-side)
  - zkMCP verify latency (server-side)
  - agent prove latency (client-side, only if in-scope)

Metrics reported: mean, median, stdev, min, max (all in ms).
Raw data written to bench_results.json for paper figures.

Note: verifiers are called without a registry, so they use an issued-only,
non-single-use nonce registry (chain_verify.default_registry). This lets the
same payload be verified repeatedly for timing; replay rejection itself is
exercised in security_tests.py.
"""

import json
import statistics
import subprocess
import time
from pathlib import Path

import verifier_baseline
import verifier_zkmcp
from zkp_helper import ZK_DIR, build_witness_input, generate_proof, ZKPError

PRES_DIR = Path(__file__).parent / "out" / "presentations"

WARMUP = 3
N_REPEAT = 20


def stats(times: list[float]) -> dict:
    """Compute descriptive statistics from a list of latency measurements (ms)."""
    return {
        "n": len(times),
        "mean_ms": statistics.mean(times),
        "median_ms": statistics.median(times),
        "stdev_ms": statistics.stdev(times) if len(times) > 1 else 0.0,
        "min_ms": min(times),
        "max_ms": max(times),
        "raw_ms": times,
    }


def bench_verifier(verify_fn, payload: dict, label: str) -> dict:
    """Warmup then N measurements of a Python function."""
    print(f"  {label}: warmup...", end=" ", flush=True)
    for _ in range(WARMUP):
        verify_fn(payload)
    print(f"measuring {N_REPEAT}x...", end=" ", flush=True)

    times = []
    final = None
    for i in range(N_REPEAT):
        t0 = time.perf_counter()
        result = verify_fn(payload)
        t1 = time.perf_counter()
        times.append((t1 - t0) * 1000)
        final = result["final"]
    s = stats(times)
    s["final"] = final
    print(f"median={s['median_ms']:.1f} ms")
    return s


def bench_prover(argument: dict, sub_claims: dict) -> dict | None:
    """Warmup then N measurements of prove pipeline. Returns None if proof always fails."""
    print(f"  agent prove: warmup...", end=" ", flush=True)
    # If witness generation fails, don't try N times
    try:
        for _ in range(WARMUP):
            witness_input = build_witness_input(argument, sub_claims)
            generate_proof(witness_input)
    except ZKPError:
        print("FAILED (out-of-scope, expected)")
        return None
    print(f"measuring {N_REPEAT}x...", end=" ", flush=True)

    times = []
    for i in range(N_REPEAT):
        t0 = time.perf_counter()
        witness_input = build_witness_input(argument, sub_claims)
        generate_proof(witness_input)
        t1 = time.perf_counter()
        times.append((t1 - t0) * 1000)
    s = stats(times)
    print(f"median={s['median_ms']:.1f} ms")
    return s


def measure_subprocess_overhead(n: int = 20) -> dict:
    """Baseline: how long does a bare `node -e '1'` subprocess take?"""
    print("Measuring bare Node.js subprocess overhead...", end=" ", flush=True)
    for _ in range(3):
        subprocess.run(["node", "-e", "1"], capture_output=True)
    times = []
    for _ in range(n):
        t0 = time.perf_counter()
        subprocess.run(["node", "-e", "1"], capture_output=True)
        t1 = time.perf_counter()
        times.append((t1 - t0) * 1000)
    s = stats(times)
    print(f"median={s['median_ms']:.1f} ms")
    return s


def main():
    files = sorted(PRES_DIR.glob("s*.json"))
    if not files:
        raise FileNotFoundError(f"No scenarios in {PRES_DIR}")

    sub_claims = {
        "allowed_ops": ["SELECT"],
        "allowed_tables": ["sales"],
        "row_filter_column": "tenant_id",
        "tenant_id": "acme",
    }

    print(f"Bench: {WARMUP} warmup + {N_REPEAT} measurements per condition\n")

    # Baseline: subprocess overhead
    subprocess_stats = measure_subprocess_overhead()
    print()

    all_rows = []
    for f in files:
        payload = json.loads(f.read_text())
        sid = payload["scenario_id"]
        print(f"--- {sid} ---")

        base_stats = bench_verifier(verifier_baseline.verify_scenario, payload, "baseline verify")
        zk_stats = bench_verifier(verifier_zkmcp.verify_scenario, payload, "zkMCP verify")
        prover_stats = bench_prover(payload["argument"], sub_claims)

        all_rows.append({
            "scenario": sid,
            "baseline": base_stats,
            "zkmcp": zk_stats,
            "prover": prover_stats,
        })
        print()

    # Summary table (medians for clarity)
    print("=" * 100)
    print(f"{'Scenario':20s} {'baseline verify':>20s} {'zkMCP verify':>20s} {'agent prove':>20s} {'final':>8s}")
    print(f"{'':20s} {'median±stdev (ms)':>20s} {'median±stdev (ms)':>20s} {'median±stdev (ms)':>20s}")
    print("-" * 100)
    for r in all_rows:
        prover_str = (
            f"{r['prover']['median_ms']:6.1f} ± {r['prover']['stdev_ms']:5.1f}"
            if r['prover'] else "  (no proof)     "
        )
        print(
            f"{r['scenario']:20s} "
            f"{r['baseline']['median_ms']:6.1f} ± {r['baseline']['stdev_ms']:5.1f}      "
            f"{r['zkmcp']['median_ms']:6.1f} ± {r['zkmcp']['stdev_ms']:5.1f}      "
            f"{prover_str}      "
            f"{r['baseline']['final']:>8s}"
        )
    print("=" * 100)

    # Artifact sizes
    # Proof size: an S1 proof serialized the way snarkjs writes proof.json
    proof_bytes = None
    s1 = next((json.loads(f.read_text()) for f in files if f.stem == "s1_normal"), None)
    if s1 is not None:
        try:
            s1_proof, _ = generate_proof(build_witness_input(s1["argument"], sub_claims))
            proof_bytes = len(json.dumps(s1_proof, indent=1))
        except ZKPError:
            pass

    zk = ZK_DIR
    artifacts = {
        "proof.json (Groth16, bytes)": proof_bytes,
        "vk.json (bytes)": (zk / "vk.json").stat().st_size,
        "predicate_final.zkey (bytes)": (zk / "predicate_final.zkey").stat().st_size,
        "predicate.wasm (bytes)": (zk / "predicate_js" / "predicate.wasm").stat().st_size,
    }
    print(f"\nArtifact sizes:")
    for k, v in artifacts.items():
        print(f"  {k}: {v}")

    print(f"\nSubprocess overhead (bare node -e '1'): median={subprocess_stats['median_ms']:.1f} ms")

    # Save all raw data
    output = {
        "config": {"warmup": WARMUP, "n_repeat": N_REPEAT},
        "subprocess_overhead": subprocess_stats,
        "scenarios": all_rows,
        "artifacts": artifacts,
    }
    out_path = Path(__file__).parent / "bench_results.json"
    out_path.write_text(json.dumps(output, indent=2))
    print(f"\nRaw results saved to: {out_path}")


if __name__ == "__main__":
    main()
