# Results reported in the paper

Measured on an Apple M3 MacBook Air (8 GB RAM), Python 3.11, Node.js v25.5.0,
Circom 2.2.3, snarkjs 0.7.6.

| File | Content | Paper |
|---|---|---|
| `bench_results.json` | Latency (3 warmup + 20 runs), artifact sizes, Node.js startup overhead | Table 3, Table 4 |
| `memory_bench_results.json` | Peak RSS of setup, proving, verification | Table 4 |
| `security_tests_output.txt` | Output of `pipeline/security_tests.py` | Table "Pipeline-level attacks" |

`bench_results.json` was produced before the benchmark labels were renamed:
the key `v2` is the baseline verifier and `v3` is the zkMCP verifier.
Re-running `pipeline/bench.py` now writes `baseline` and `zkmcp` instead.
