"""
Security tests for the full verification pipeline (Steps 1-6).

Run after issuer.py, user_delegates.py, agent.py and inject_zkp.py.
Each test builds a request the way an attacker (or a manipulated agent)
would and checks the verdict of both verifiers.

  T1 replay              : the same accepted request is submitted twice
  T2 wrong audience      : KB-JWT signed for another server
  T3 unissued nonce      : nonce chosen by the client, not issued by the server
  T4 forged root claim   : extra disclosure appended to C_root
  T5 argument swap       : argument changed after signing (hash recomputed)
  T6 forged witness      : full-pipeline version of the private-input forgery
                           (zkMCP only; needs snarkjs + circuit artifacts)
"""

import base64
import copy
import json
import secrets
from pathlib import Path

import agent
import verifier_baseline
import verifier_zkmcp
from chain_verify import NonceRegistry, issue_nonce

PRES_DIR = Path(__file__).parent / "out" / "presentations"

S1_SQL = ("SELECT product, SUM(amount) AS total_sales FROM sales "
          "WHERE tenant_id = 'acme' AND month = '2026-07' "
          "GROUP BY product ORDER BY total_sales DESC;")
S1_ARG = {"op": "SELECT", "table": "sales", "where_col": "tenant_id", "where_val": "acme"}

REAL_CLAIMS = {
    "allowed_ops": ["SELECT"],
    "allowed_tables": ["sales"],
    "row_filter_column": "tenant_id",
    "tenant_id": "acme",
}


def build_payload(sid, argument, sql, nonce, aud=agent.VERIFIER_AUD):
    agent_key = agent.load_agent_key()
    sub_cred = agent.load_sub_credential()
    original = (agent.OUT / "credential.sdjwt").read_text().strip()
    arg_hash = agent.hash_argument_canonical(argument)
    pres = agent.make_presentation(sub_cred, agent_key, arg_hash, nonce, aud=aud)
    return {
        "scenario_id": sid,
        "sql": sql,
        "sql_hash": agent.sha256_hex(sql),
        "argument": argument,
        "argument_hash": arg_hash,
        "verifier_nonce": nonce,
        "verifier_aud": aud,
        "sub_presentation": pres,
        "original_credential": original,
    }


def s1_proof():
    p = json.loads((PRES_DIR / "s1_normal.json").read_text())
    return p.get("proof"), p.get("public_signals")


def run(verifier, payloads, registry):
    return [verifier.verify_scenario(p, registry) for p in payloads]


def fmt(results):
    return " → ".join(f"{r['final']}" + (f" ({r['reason']})" if r["reason"] else "") for r in results)


def main():
    rows = []
    proof, public = s1_proof()

    def both(name, make_payloads, expected):
        for label, ver in (("baseline", verifier_baseline), ("zkMCP", verifier_zkmcp)):
            payloads = make_payloads()          # issue nonces first ...
            registry = NonceRegistry(single_use=True)   # ... then the server loads them
            res = run(ver, payloads, registry)
            got = [r["final"] for r in res]
            rows.append((name, label, expected, got, fmt(res)))

    # T1 replay: first submission accepted, identical resubmission rejected
    def t1():
        p = build_payload("t1_replay", S1_ARG, S1_SQL, issue_nonce())
        p["proof"], p["public_signals"] = proof, public
        return [p, copy.deepcopy(p)]
    both("T1 replay", t1, ["ACCEPT", "REJECT"])

    # T2 wrong audience
    def t2():
        p = build_payload("t2_aud", S1_ARG, S1_SQL, issue_nonce(), aud="https://other-server.example")
        p["proof"], p["public_signals"] = proof, public
        return [p]
    both("T2 wrong aud", t2, ["REJECT"])

    # T3 nonce never issued by the server
    def t3():
        p = build_payload("t3_nonce", S1_ARG, S1_SQL, "client-chosen-" + secrets.token_hex(4))
        p["proof"], p["public_signals"] = proof, public
        return [p]
    both("T3 unissued nonce", t3, ["REJECT"])

    # T4 forged disclosure appended to the root credential
    def t4():
        p = build_payload("t4_root", S1_ARG, S1_SQL, issue_nonce())
        p["proof"], p["public_signals"] = proof, public
        fake = base64.urlsafe_b64encode(json.dumps(
            ["salt", "allowed_ops", ["SELECT", "DELETE"]]).encode()).rstrip(b"=").decode()
        p["original_credential"] = p["original_credential"].rstrip("~") + "~" + fake + "~"
        return [p]
    both("T4 forged root disclosure", t4, ["REJECT"])

    # T5 argument changed after signing (attacker recomputes argument_hash)
    def t5():
        p = build_payload("t5_swap", S1_ARG, S1_SQL, issue_nonce())
        p["proof"], p["public_signals"] = proof, public
        p["argument"] = dict(S1_ARG, where_val="other_corp")
        p["argument_hash"] = agent.hash_argument_canonical(p["argument"])
        return [p]
    both("T5 argument swap", t5, ["REJECT"])

    # T6 forged private witness through the full pipeline (zkMCP only)
    try:
        from zkp_helper import build_witness_input, generate_proof
        del_arg = {"op": "DELETE", "table": "sales", "where_col": "tenant_id", "where_val": "acme"}
        forged = dict(REAL_CLAIMS, allowed_ops=["SELECT", "DELETE"])
        f_proof, f_public = generate_proof(build_witness_input(del_arg, forged))
        p = build_payload("t6_forged", del_arg, "DELETE FROM sales WHERE tenant_id = 'acme';", issue_nonce())
        p["proof"], p["public_signals"] = f_proof, f_public
        res = run(verifier_zkmcp, [p], NonceRegistry(single_use=True))
        rows.append(("T6 forged witness", "zkMCP", ["REJECT"], [r["final"] for r in res], fmt(res)))
    except Exception as e:
        rows.append(("T6 forged witness", "zkMCP", ["REJECT"], None, f"SKIPPED: {str(e).splitlines()[0]}"))

    print("=" * 110)
    n_fail = 0
    for name, label, exp, got, detail in rows:
        status = "SKIP" if got is None else ("PASS" if got == exp else "FAIL")
        n_fail += status == "FAIL"
        print(f"[{status}] {name:28s} {label:9s} expected {exp}")
        print(f"         {detail}")
    print("=" * 110)
    print(f"{len(rows) - n_fail} / {len(rows)} not failing")


if __name__ == "__main__":
    main()
