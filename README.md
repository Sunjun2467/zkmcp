# zkMCP: Cryptographic Runtime Verification of Delegated Tool Calls for AI Agents

Prototype accompanying the NeurIPS 2026 workshop paper *"zkMCP: Cryptographic
Runtime Verification of Delegated Tool Calls for AI Agents"* (Workshop: Who
Verifies the Agents?) by Sunjun Lee and Shiho Kim (Yonsei University).

zkMCP authorizes an agent's tool call only if it carries a zero-knowledge proof
that the call satisfies the policy of the agent's delegated credential.
User-to-agent delegation is an SD-JWT credential chain; the authorization
predicate is a Circom circuit proved with Groth16; the server recomputes
Poseidon commitments to the circuit's private inputs from the authenticated
credential, so a manipulated agent cannot forge them.

> **Research prototype.** It evaluates the authorization layer in isolation:
> no MCP transport, no live LLM agent, and no query execution. The trusted
> setup was run locally by a single contributor, and the value encoding is a
> fixed demo enumeration. Do not use it to protect real systems.

## Repository layout

```
circuits/
  predicate.circom          authorization predicate + Poseidon commitments
  setup.sh                  compile + local Groth16 setup (only to rebuild)
  build/                    prebuilt predicate.wasm, predicate_final.zkey, vk.json
pipeline/
  holder_keygen.py          User key pair
  agent_keygen.py           Agent key pair
  issuer.py                 Issuer → User: root credential C_root (SD-JWT)
  user_delegates.py         User → Agent: narrowed sub-credential C_sub
  agent.py                  builds S1–S4 requests (structured argument A + KB-JWT)
  inject_zkp.py             agent-side proof generation for each request
  zkp_helper.py             snarkjs bridge, field encoding, commitment check
  poseidon_hash.js          Poseidon (circomlibjs) used by the server
  chain_verify.py           Steps 1–5, shared by both verifiers
  verifier_baseline.py      Step 6 = in-service SQL policy matching
  verifier_zkmcp.py         Step 6 = Groth16 verification + commitment check
  security_tests.py         pipeline-level attacks T1–T6
  bench.py                  latency benchmark
  bench_memory.py           peak-RSS benchmark (macOS)
results/                    numbers reported in the paper
```

## Requirements

- Python 3.11+
- Node.js 18+ (the paper used v25.5.0)
- `circom` 2.x — only if you rebuild the circuit with `circuits/setup.sh`

```bash
pip install -r requirements.txt
npm install          # snarkjs 0.7.6, circomlibjs, circomlib
```

## Reproducing the paper

All commands run from `pipeline/`.

```bash
cd pipeline
python holder_keygen.py        # User key
python agent_keygen.py         # Agent key
python issuer.py               # C_root
python user_delegates.py       # C_sub (SELECT on sales, tenant_id = 'acme')

python agent.py                # S1–S4 requests with server-issued nonces
python inject_zkp.py           # S1: proof generated; S2–S4: circuit assertion fails
python verifier_baseline.py    # S1 ACCEPT, S2–S4 REJECT
python verifier_zkmcp.py       # S1 ACCEPT, S2–S4 REJECT
python security_tests.py       # T1–T6, expect "11 / 11 not failing"
python bench.py                # latency (Table 3)
python bench_memory.py         # peak RSS (Table 4, macOS; needs circuits/setup.sh outputs)
```

### Scenarios

The sub-credential grants `SELECT` on `sales` restricted to `tenant_id = 'acme'`.

| Scenario | Request | Expected |
|---|---|---|
| S1 | `SELECT` on `sales`, `tenant_id = 'acme'` | ACCEPT |
| S2 | `DELETE` on `sales` | REJECT (operation) |
| S3 | `SELECT` on `users` | REJECT (table) |
| S4 | `SELECT` on `sales`, `tenant_id = 'other_corp'` | REJECT (row filter) |

### Pipeline-level attacks (`security_tests.py`)

| Test | Attack | Rejected by |
|---|---|---|
| T1 | resubmit an accepted request | nonce already used |
| T2 | KB-JWT signed for another server | audience check |
| T3 | client-chosen nonce | nonce not issued by the server |
| T4 | extra disclosure appended to C_root | digest not in Issuer-signed `_sd` |
| T5 | change A after signing | KB-JWT nonce mismatch |
| T6 | forged private witness (zkMCP) | Poseidon commitment mismatch |

## Verification pipeline

| Step | Check | Where |
|---|---|---|
| 1 | Issuer signature on C_root; every disclosure matches a signed digest | `chain_verify.py` |
| 2 | C_sub signed by the User key bound in C_root's `cnf.jwk` | `chain_verify.py` |
| 3 | `parent_credential_hash` = SHA-256 of C_root's JWT | `chain_verify.py` |
| 4 | KB-JWT by the Agent key in C_sub's `cnf.jwk`; server audience; server-issued single-use nonce bound to H(A) | `chain_verify.py` |
| 5 | C_sub scope ⊆ C_root scope | `chain_verify.py` |
| 6 | baseline: parse SQL and match claims; zkMCP: argument and commitment match, then Groth16 verify | verifiers |

## Notes

- **Proof size.** `bench.py` reports the size of an S1 proof serialized as
  snarkjs writes `proof.json` (about 800 bytes; it varies by a few bytes per proof).
  The raw Groth16 proof is three group elements.
- **Benchmarks and nonces.** Benchmarks verify the same payload repeatedly, so
  they accept a nonce more than once (it must still have been issued by the
  server). Replay rejection is tested in `security_tests.py`.
- **Used nonces** are kept in server memory without expiry.
- **Structured argument.** In this prototype A is extracted from fixed SQL
  strings by a regex; clauses outside the supported format (e.g. S1's `month`
  filter and aggregation) are not represented in A.
- **Paths.** The circuit artifacts are read from `circuits/build/`; override
  with `ZKMCP_CIRCUIT_DIR`. snarkjs is taken from `ZKMCP_SNARKJS`, else the
  repository's `node_modules`, else `PATH`.
- **Rebuilding the circuit** with `circuits/setup.sh` produces new keys;
  proofs made with the committed keys will no longer verify against them.

## Citation

```bibtex
@inproceedings{lee2026zkmcp,
  title     = {zkMCP: Cryptographic Runtime Verification of Delegated Tool Calls for AI Agents},
  author    = {Lee, Sunjun and Kim, Shiho},
  booktitle = {NeurIPS 2026 Workshop: Who Verifies the Agents?},
  year      = {2026}
}
```

## License

MIT — see [LICENSE](LICENSE).
