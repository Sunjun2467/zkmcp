#!/usr/bin/env python3
"""
Peak RSS memory measurement for the three zkMCP stages:
trusted setup (Phase 2), proving, and verification.

macOS only: uses `/usr/bin/time -l` to read the maximum resident set size.
Requires circuits/build/predicate.r1cs and pot12_final.ptau, which
circuits/setup.sh produces. The S1 witness/proof used for proving and
verification are generated once (not measured) into bench_tmp/.
"""
import json
import re
import statistics
import subprocess
import sys
from pathlib import Path

from zkp_helper import GEN_WITNESS, VK, WASM, ZK_DIR, ZKEY, build_witness_input

# --- Configuration ---
N_RUNS = 20
N_WARMUP = 3

HERE = Path(__file__).resolve().parent
R1CS = ZK_DIR / "predicate.r1cs"
PTAU = ZK_DIR / "pot12_final.ptau"

TMP_DIR = HERE / "bench_tmp"
WITNESS = TMP_DIR / "witness_s1.wtns"
PROOF = TMP_DIR / "proof_s1.json"
PUBLIC = TMP_DIR / "public_s1.json"

S1_ARG = {"op": "SELECT", "table": "sales", "where_col": "tenant_id", "where_val": "acme"}
S1_CLAIMS = {
    "allowed_ops": ["SELECT"],
    "allowed_tables": ["sales"],
    "row_filter_column": "tenant_id",
    "tenant_id": "acme",
}


def measure_peak_rss_mb(cmd, cwd=None):
    """Run cmd under /usr/bin/time -l and return peak RSS in MB (macOS)."""
    full_cmd = ["/usr/bin/time", "-l"] + cmd
    result = subprocess.run(full_cmd, cwd=cwd, capture_output=True, text=True)
    m = re.search(r"(\d+)\s+maximum resident set size", result.stderr)
    if not m:
        raise RuntimeError(
            f"Could not parse RSS. Return code: {result.returncode}\n"
            f"stdout: {result.stdout}\nstderr: {result.stderr}"
        )
    return int(m.group(1)) / (1024 * 1024)


def check_files():
    if sys.platform != "darwin":
        raise SystemExit("bench_memory.py relies on macOS `/usr/bin/time -l`.")
    missing = [p for p in (R1CS, PTAU, ZKEY, VK, WASM) if not p.exists()]
    if missing:
        print("Missing required files (run circuits/setup.sh first):")
        for p in missing:
            print(f"  - {p}")
        raise SystemExit(1)
    print("All required artifacts present.")


def prepare_s1_artifacts():
    """Generate the S1 witness, proof and public signals once (not measured)."""
    TMP_DIR.mkdir(exist_ok=True)
    input_path = TMP_DIR / "input_s1.json"
    input_path.write_text(json.dumps(build_witness_input(S1_ARG, S1_CLAIMS)))
    subprocess.run(["node", str(GEN_WITNESS), str(WASM), str(input_path), str(WITNESS)],
                   check=True, capture_output=True)
    subprocess.run(["npx", "snarkjs", "groth16", "prove",
                    str(ZKEY), str(WITNESS), str(PROOF), str(PUBLIC)],
                   check=True, capture_output=True, cwd=HERE)


def bench_setup():
    """Trusted setup Phase 2: fresh groth16 setup each run."""
    tmp_zkey = TMP_DIR / "bench_setup.zkey"
    return measure_peak_rss_mb(
        ["npx", "snarkjs", "groth16", "setup", str(R1CS), str(PTAU), str(tmp_zkey)], cwd=HERE)


def bench_prove():
    """Proving: groth16 prove using the S1 witness."""
    return measure_peak_rss_mb(
        ["npx", "snarkjs", "groth16", "prove", str(ZKEY), str(WITNESS),
         str(TMP_DIR / "bench_proof.json"), str(TMP_DIR / "bench_public.json")], cwd=HERE)


def bench_verify():
    """Verification: groth16 verify."""
    return measure_peak_rss_mb(
        ["npx", "snarkjs", "groth16", "verify", str(VK), str(PUBLIC), str(PROOF)], cwd=HERE)


def run_bench(name, fn):
    print(f"\n[{name}] warmup ({N_WARMUP} runs)...")
    for _ in range(N_WARMUP):
        fn()
    print(f"[{name}] measuring ({N_RUNS} runs)...")
    samples = []
    for i in range(N_RUNS):
        rss = fn()
        samples.append(rss)
        print(f"  run {i+1:2d}: {rss:.1f} MB")
    med = statistics.median(samples)
    std = statistics.stdev(samples) if len(samples) > 1 else 0.0
    print(f"[{name}] median = {med:.1f} MB, stdev = {std:.1f} MB")
    return {"stage": name, "median_mb": med, "stdev_mb": std, "samples": samples}


if __name__ == "__main__":
    check_files()
    prepare_s1_artifacts()

    results = [
        run_bench("trusted_setup_phase2", bench_setup),
        run_bench("proving", bench_prove),
        run_bench("verification", bench_verify),
    ]

    print("\n=== Summary ===")
    print(f"{'Stage':<28} {'Median (MB)':>12} {'Stdev (MB)':>12}")
    print("-" * 54)
    for r in results:
        print(f"{r['stage']:<28} {r['median_mb']:>12.1f} {r['stdev_mb']:>12.1f}")

    out_path = HERE / "memory_bench_results.json"
    out_path.write_text(json.dumps(results, indent=2))
    print(f"\nSaved to {out_path}")
