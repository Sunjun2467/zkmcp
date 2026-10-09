"""
ZKP helper: Python ↔ snarkjs bridge.

Circuit artifacts live in circuits/build/ (override with ZKMCP_CIRCUIT_DIR).
The circuit proves:
  arg_op ∈ allowed_ops
  arg_table ∈ allowed_tables
  arg_where_col == allowed_row_filter_col
  arg_where_val == allowed_tenant_id

AND commits to the private-input claim values via Poseidon hashes,
exposed as public outputs. The server must match these hashes against
hashes recomputed from the parsed sub-credential, preventing a
compromised agent from feeding forged claim values into the circuit.
"""

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
ZK_DIR = Path(os.environ.get("ZKMCP_CIRCUIT_DIR", REPO / "circuits" / "build"))
WASM = ZK_DIR / "predicate_js" / "predicate.wasm"
GEN_WITNESS = ZK_DIR / "predicate_js" / "generate_witness.js"
ZKEY = ZK_DIR / "predicate_final.zkey"
VK = ZK_DIR / "vk.json"

POSEIDON_SCRIPT = Path(__file__).parent / "poseidon_hash.js"

# String → field element (demo enumeration; production uses hash-to-field)
OP_ENC = {"SELECT": 1, "INSERT": 2, "UPDATE": 3, "DELETE": 4}
TABLE_ENC = {"sales": 1, "products": 2, "customers": 3, "users": 4}
COL_ENC = {"tenant_id": 1, "user_id": 2}
TENANT_ENC = {"acme": 100, "other_corp": 200}

MAX_OPS = 4
MAX_TABLES = 4


class ZKPError(Exception):
    pass


def snarkjs_cmd() -> list[str]:
    """snarkjs executable: $ZKMCP_SNARKJS, else the repo's node_modules, else PATH."""
    env = os.environ.get("ZKMCP_SNARKJS")
    if env:
        return [env]
    local = REPO / "node_modules" / ".bin" / "snarkjs"
    if local.exists():
        return [str(local)]
    found = shutil.which("snarkjs")
    if found:
        return [found]
    raise ZKPError("snarkjs not found: run `npm install` at the repository root")


def _pad(lst, n):
    return lst + [0] * (n - len(lst))


def poseidon_hash(inputs: list[int]) -> str:
    """Compute a single Poseidon hash matching circomlib. Returns decimal string."""
    r = subprocess.run(
        ["node", str(POSEIDON_SCRIPT), json.dumps(inputs)],
        capture_output=True, text=True
    )
    if r.returncode != 0:
        raise ZKPError(f"Poseidon hash failed: {r.stderr.strip()}")
    return r.stdout.strip()


def poseidon_hash_batch(input_lists: list[list[int]]) -> list[str]:
    """Compute multiple Poseidon hashes in one Node.js subprocess call.
    Amortizes buildPoseidon() startup cost across all hashes."""
    r = subprocess.run(
        ["node", str(POSEIDON_SCRIPT), "--batch", json.dumps(input_lists)],
        capture_output=True, text=True
    )
    if r.returncode != 0:
        raise ZKPError(f"Poseidon batch hash failed: {r.stderr.strip()}")
    return json.loads(r.stdout.strip())


def build_witness_input(argument: dict, sub_claims: dict) -> dict:
    """Convert structured argument + sub-credential claims → circuit input JSON."""
    try:
        arg_op = OP_ENC[argument["op"]]
        arg_table = TABLE_ENC[argument["table"]]
        arg_where_col = COL_ENC[argument["where_col"]]
        arg_where_val = TENANT_ENC[argument["where_val"]]

        allowed_ops = _pad([OP_ENC[o] for o in sub_claims["allowed_ops"]], MAX_OPS)
        allowed_tables = _pad([TABLE_ENC[t] for t in sub_claims["allowed_tables"]], MAX_TABLES)
        allowed_row_col = COL_ENC[sub_claims["row_filter_column"]]
        allowed_tenant = TENANT_ENC[sub_claims["tenant_id"]]
    except KeyError as e:
        raise ZKPError(f"Unknown enum value: {e}")

    return {
        "arg_op": str(arg_op),
        "arg_table": str(arg_table),
        "arg_where_col": str(arg_where_col),
        "arg_where_val": str(arg_where_val),
        "allowed_ops": [str(x) for x in allowed_ops],
        "allowed_tables": [str(x) for x in allowed_tables],
        "allowed_row_filter_col": str(allowed_row_col),
        "allowed_tenant_id": str(allowed_tenant),
    }


def expected_hashes_from_claims(sub_claims: dict) -> dict:
    """
    Server-side: given the parsed sub-credential claims, compute the
    Poseidon hashes that MUST appear in the proof's public output.
    Order matches circuit's signal output declaration.
    """
    try:
        allowed_ops = _pad([OP_ENC[o] for o in sub_claims["allowed_ops"]], MAX_OPS)
        allowed_tables = _pad([TABLE_ENC[t] for t in sub_claims["allowed_tables"]], MAX_TABLES)
        allowed_row_col = COL_ENC[sub_claims["row_filter_column"]]
        allowed_tenant = TENANT_ENC[sub_claims["tenant_id"]]
    except KeyError as e:
        raise ZKPError(f"Unknown enum value in sub_claims: {e}")

    hashes = poseidon_hash_batch([
        allowed_ops,
        allowed_tables,
        [allowed_row_col],
        [allowed_tenant],
    ])
    return {
        "hash_allowed_ops": hashes[0],
        "hash_allowed_tables": hashes[1],
        "hash_allowed_row_filter_col": hashes[2],
        "hash_allowed_tenant_id": hashes[3],
    }


def generate_proof(witness_input: dict) -> tuple[dict, list]:
    """
    Given witness input JSON, generate Groth16 proof.
    Returns (proof, public_signals). public_signals has 8 elements:
      [0-3] = 4 Poseidon hash commitments (from signal outputs)
      [4-7] = arg_op, arg_table, arg_where_col, arg_where_val (from public inputs)
    Raises ZKPError on witness computation failure.
    """
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        input_path = td / "input.json"
        witness_path = td / "witness.wtns"
        proof_path = td / "proof.json"
        public_path = td / "public.json"

        input_path.write_text(json.dumps(witness_input))

        r = subprocess.run(
            ["node", str(GEN_WITNESS), str(WASM), str(input_path), str(witness_path)],
            capture_output=True, text=True
        )
        if r.returncode != 0:
            raise ZKPError(f"Witness generation failed: {r.stderr.strip()}")

        r = subprocess.run(
            [*snarkjs_cmd(), "groth16", "prove", str(ZKEY), str(witness_path),
             str(proof_path), str(public_path)],
            capture_output=True, text=True
        )
        if r.returncode != 0:
            raise ZKPError(f"Proof generation failed: {r.stderr.strip()}")

        proof = json.loads(proof_path.read_text())
        public_signals = json.loads(public_path.read_text())
        return proof, public_signals


def verify_proof(proof: dict, public_signals: list) -> bool:
    """Verifier-side: verify Groth16 proof against fixed vk."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        proof_path = td / "proof.json"
        public_path = td / "public.json"
        proof_path.write_text(json.dumps(proof))
        public_path.write_text(json.dumps(public_signals))

        r = subprocess.run(
            [*snarkjs_cmd(), "groth16", "verify", str(VK), str(public_path), str(proof_path)],
            capture_output=True, text=True
        )
        return "OK!" in r.stdout


def verify_public_matches(public_signals: list, argument: dict, sub_claims: dict) -> tuple[bool, str]:
    """
    Verifier-side: check that
      (a) public signals [4-7] match the argument the server will execute
          (prevents proof/argument mismatch)
      (b) public signals [0-3] match Poseidon hashes recomputed from the
          server-parsed sub-credential claims
          (prevents forged private inputs by a compromised agent)
    Returns (ok, reason).
    """
    if len(public_signals) != 8:
        return False, f"expected 8 public signals, got {len(public_signals)}"

    # (a) argument matching
    try:
        expected_arg = [
            OP_ENC[argument["op"]],
            TABLE_ENC[argument["table"]],
            COL_ENC[argument["where_col"]],
            TENANT_ENC[argument["where_val"]],
        ]
    except KeyError as e:
        return False, f"unknown enum value in argument: {e}"
    expected_arg_str = [str(x) for x in expected_arg]
    if public_signals[4:8] != expected_arg_str:
        return False, (f"argument mismatch: proof has {public_signals[4:8]}, "
                       f"server expects {expected_arg_str}")

    # (b) credential hash matching (one batched Poseidon call)
    try:
        expected_h = expected_hashes_from_claims(sub_claims)
    except ZKPError as e:
        return False, f"cannot compute expected hashes: {e}"

    if public_signals[0] != expected_h["hash_allowed_ops"]:
        return False, "hash_allowed_ops mismatch (forged allowed_ops?)"
    if public_signals[1] != expected_h["hash_allowed_tables"]:
        return False, "hash_allowed_tables mismatch (forged allowed_tables?)"
    if public_signals[2] != expected_h["hash_allowed_row_filter_col"]:
        return False, "hash_allowed_row_filter_col mismatch"
    if public_signals[3] != expected_h["hash_allowed_tenant_id"]:
        return False, "hash_allowed_tenant_id mismatch (forged tenant_id?)"

    return True, "all public signals match"


if __name__ == "__main__":
    # Smoke test
    arg = {"op": "SELECT", "table": "sales", "where_col": "tenant_id", "where_val": "acme"}
    claims = {
        "allowed_ops": ["SELECT"],
        "allowed_tables": ["sales"],
        "row_filter_column": "tenant_id",
        "tenant_id": "acme",
    }
    inp = build_witness_input(arg, claims)
    print("[test] Input:", json.dumps(inp, indent=2))

    proof, public = generate_proof(inp)
    print(f"[test] Public signals ({len(public)}):")
    for i, v in enumerate(public):
        print(f"  [{i}]: {v}")

    print(f"[test] Verify (Groth16 only): {verify_proof(proof, public)}")

    ok, reason = verify_public_matches(public, arg, claims)
    print(f"[test] Public matching: {ok} — {reason}")

    # Adversarial test: forge sub_claims (agent tries to prove out-of-scope by lying)
    print("\n[adv] Adversary tries to prove DELETE using forged allowed_ops:")
    adv_arg = {"op": "DELETE", "table": "sales", "where_col": "tenant_id", "where_val": "acme"}
    forged_claims = {
        "allowed_ops": ["SELECT", "DELETE"],  # forged: real credential only has SELECT
        "allowed_tables": ["sales"],
        "row_filter_column": "tenant_id",
        "tenant_id": "acme",
    }
    adv_inp = build_witness_input(adv_arg, forged_claims)
    adv_proof, adv_public = generate_proof(adv_inp)
    print("[adv] Adversary generated a proof successfully (with forged claims).")
    print(f"[adv] Verify (Groth16 only): {verify_proof(adv_proof, adv_public)}")
    # Now server uses the REAL sub_claims (from actual credential) for matching:
    ok, reason = verify_public_matches(adv_public, adv_arg, claims)  # `claims` = real
    print(f"[adv] Public matching against REAL claims: {ok} — {reason}")
