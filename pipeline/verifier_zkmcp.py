"""
zkMCP verifier.

Same six-step verification as the baseline, but Step 6 (policy) is replaced
with Groth16 proof verification plus Poseidon commitment matching.

The KB-JWT nonce is bound to the canonical hash of the structured argument A,
not to the SQL string. The SQL string stays in the payload only for the
baseline; the zkMCP verifier does not consult it.

Step 4 (KB-JWT binding) recomputes bound_nonce = H(N_S || H(A)) using the
canonical JSON hash of A, where N_S must be a nonce issued by this server
(see chain_verify.py).

Steps 1-5 are implemented once in chain_verify.py and shared with the
baseline verifier. Step 6 is our contribution.
"""

import json
from pathlib import Path

from chain_verify import NonceRegistry, VerifyError, verify_chain
from zkp_helper import verify_proof, verify_public_matches

BASE = Path(__file__).parent
PRES_DIR = BASE / "out" / "presentations"


def verify_scenario(payload: dict, registry: NonceRegistry | None = None) -> dict:
    result = {
        "scenario_id": payload["scenario_id"],
        "steps": {},
        "final": None,
        "reason": None,
    }

    # Steps 1-5 (shared with the baseline verifier)
    try:
        _, sub_claims = verify_chain(payload, result["steps"], registry)
    except VerifyError as e:
        result["steps"][e.step] = "❌"
        result["final"] = "REJECT"
        result["reason"] = e.reason
        return result

    # Step 6: ZKP proof verification + Poseidon commitment matching.
    # The raw SQL string in the payload is never consulted.
    argument = payload["argument"]
    proof = payload.get("proof")
    public_signals = payload.get("public_signals")

    if not (proof and public_signals):
        result["steps"]["6_zkp"] = "❌"
        result["final"] = "REJECT"
        result["reason"] = "missing proof/public_signals in payload"
        return result

    ok, reason = verify_public_matches(public_signals, argument, sub_claims)
    if not ok:
        result["steps"]["6_zkp"] = "❌"
        result["final"] = "REJECT"
        result["reason"] = f"public matching failed: {reason}"
        return result

    if verify_proof(proof, public_signals):
        result["steps"]["6_zkp"] = "✅"
        result["final"] = "ACCEPT"
    else:
        result["steps"]["6_zkp"] = "❌"
        result["final"] = "REJECT"
        result["reason"] = "zkp proof invalid"
    return result


def main():
    scenario_files = sorted(PRES_DIR.glob("s*.json"))
    if not scenario_files:
        raise FileNotFoundError(
            f"No scenario files in {PRES_DIR}. Run agent.py first."
        )

    print(f"[zkMCP] Found {len(scenario_files)} scenarios\n")

    registry = NonceRegistry(single_use=True)
    results = []
    for f in scenario_files:
        with open(f) as fh:
            payload = json.load(fh)
        r = verify_scenario(payload, registry)
        results.append(r)

    print("=" * 100)
    print(f"{'Scenario':20s} {'S1':5s} {'S2':5s} {'S3':5s} "
          f"{'S4':5s} {'S5':5s} {'S6':5s} {'Final':8s}")
    print(f"{'':20s} {'orig':5s} {'sub':5s} {'chain':5s} "
          f"{'kb':5s} {'narr':5s} {'zkp':5s}")
    print("-" * 100)
    for r in results:
        s = r["steps"]
        row = (
            f"{r['scenario_id']:20s} "
            f"{s.get('1_original_sig','-'):5s} "
            f"{s.get('2_sub_sig','-'):5s} "
            f"{s.get('3_chain_link','-'):5s} "
            f"{s.get('4_kbjwt_and_arg_binding','-'):5s} "
            f"{s.get('5_scope_narrowing','-'):5s} "
            f"{s.get('6_zkp','-'):5s} "
            f"{r['final']:8s}"
        )
        print(row)
        if r["reason"]:
            print(f"  ↳ reason: {r['reason']}")
    print("=" * 100)

    accepted = sum(1 for r in results if r["final"] == "ACCEPT")
    rejected = len(results) - accepted
    print(f"\nSummary: {accepted} ACCEPT / {rejected} REJECT out of {len(results)}")


if __name__ == "__main__":
    main()
