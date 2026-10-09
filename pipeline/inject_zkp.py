"""
For each scenario in out/presentations/, take the structured argument A that
agent.py already bound into the KB-JWT, attempt proof generation, and write
the payload back with:
  - proof (if generation succeeded)
  - public_signals (if generation succeeded)
  - zkp_error (if generation failed)

Proof generation failure IS the expected outcome for scenarios that violate
the sub-credential scope. That failure is the evidence of soundness: the
agent literally cannot produce a proof for out-of-scope actions.
"""

import json
from pathlib import Path

from zkp_helper import build_witness_input, generate_proof, ZKPError

BASE = Path(__file__).parent
PRES_DIR = BASE / "out" / "presentations"


def sub_claims_from_baseline() -> dict:
    """
    Sub-credential claims (fixed for our demo — same across all scenarios,
    since scenarios vary only in argument, not in credential).
    """
    return {
        "allowed_ops": ["SELECT"],
        "allowed_tables": ["sales"],
        "row_filter_column": "tenant_id",
        "tenant_id": "acme",
    }


def process_scenario(path: Path):
    print(f"\n=== {path.name} ===")
    payload = json.loads(path.read_text())

    argument = payload["argument"]   # exactly the A bound by the KB-JWT
    print(f"  Argument: {argument}")

    payload.pop("proof", None)
    payload.pop("public_signals", None)
    payload.pop("zkp_error", None)

    sub_claims = sub_claims_from_baseline()

    try:
        witness_input = build_witness_input(argument, sub_claims)
        proof, public_signals = generate_proof(witness_input)
        payload["proof"] = proof
        payload["public_signals"] = public_signals
        print(f"  ✅ Proof generated. Public: {public_signals}")
    except ZKPError as e:
        payload["zkp_error"] = str(e)
        print(f"  ❌ Proof NOT generated (expected for out-of-scope): {e}")

    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False))
    print(f"  Wrote back to {path.name}")


def main():
    files = sorted(PRES_DIR.glob("s*.json"))
    if not files:
        raise FileNotFoundError(f"No scenarios in {PRES_DIR}")

    for f in files:
        process_scenario(f)

    print("\n" + "=" * 60)
    print("Done. Now run: python verifier_zkmcp.py")


if __name__ == "__main__":
    main()
