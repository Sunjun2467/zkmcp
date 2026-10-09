"""
Baseline verifier: credential chain + in-service SQL policy matching.

Six-step verification per scenario payload:
  1) root credential: Issuer signature and disclosure digests
  2) sub-credential signature (User key from C_root's cnf.jwk)
  3) chain link (sub.parent_credential_hash == SHA256(C_root JWT))
  4) KB-JWT (Agent key from C_sub's cnf.jwk; server nonce, audience, H(A))
  5) scope narrowing (C_sub scope ⊆ C_root scope)
  6) SQL policy: parse the raw SQL and match it against C_sub's claims

Steps 1-5 are implemented once in chain_verify.py and shared with the zkMCP
verifier; only Step 6 differs. Note that the KB-JWT binds A, not the SQL
string that this baseline evaluates in Step 6.
"""

import hashlib
import json
import re
from pathlib import Path
from typing import Optional

from chain_verify import NonceRegistry, VerifyError, verify_chain
import sqlparse
from sqlparse.sql import IdentifierList, Identifier, Where, Comparison, Parenthesis
from sqlparse.tokens import Keyword, DML

BASE = Path(__file__).parent
PRES_DIR = BASE / "out" / "presentations"


# ============================================================
# Step 6: SQL policy parsing
# ============================================================

def extract_sql_info(sql: str) -> dict:
    """
    Extract op (SELECT/DELETE/...), tables, and the (column, value)
    equality pairs referenced in the WHERE clause, for row-filter checking.
    Simple parsing; a production system would use a full SQL parser.
    """
    parsed = sqlparse.parse(sql.strip().rstrip(";"))[0]

    # 1) op (first DML token)
    op = None
    for tok in parsed.tokens:
        if tok.ttype is DML:
            op = tok.value.upper()
            break

    # 2) table names: identifiers after FROM/INTO/UPDATE/JOIN
    tables = []
    tokens = [t for t in parsed.tokens if not t.is_whitespace]
    for i, tok in enumerate(tokens):
        if tok.ttype is Keyword and tok.value.upper() in ("FROM", "INTO", "UPDATE", "JOIN"):
            # take the table name from the following token(s)
            for j in range(i+1, len(tokens)):
                nxt = tokens[j]
                if isinstance(nxt, IdentifierList):
                    for ident in nxt.get_identifiers():
                        tables.append(ident.get_real_name())
                    break
                elif isinstance(nxt, Identifier):
                    tables.append(nxt.get_real_name())
                    break
                elif nxt.ttype is Keyword:
                    break

    # 3) (column, value) equality pairs from the WHERE clause
    where_eqs = []
    for tok in parsed.tokens:
        if isinstance(tok, Where):
            # extract col = 'value' patterns with a regex
            text = tok.value
            for m in re.finditer(r"(\w+)\s*=\s*'([^']*)'", text):
                where_eqs.append((m.group(1), m.group(2)))

    return {"op": op, "tables": tables, "where_eqs": where_eqs}


def check_sql_policy(sql: str, sub_claims: dict) -> Optional[str]:
    """
    Return a violation reason, or None if the SQL satisfies the
    sub-credential's claims.
    """
    info = extract_sql_info(sql)

    allowed_ops = set(sub_claims.get("allowed_ops", []))
    allowed_tables = set(sub_claims.get("allowed_tables", []))
    row_col = sub_claims.get("row_filter_column")
    tenant_id = sub_claims.get("tenant_id")

    # (a) operation
    if info["op"] not in allowed_ops:
        return f"op {info['op']!r} not in allowed_ops {sorted(allowed_ops)}"

    # (b) tables
    for t in info["tables"]:
        if t not in allowed_tables:
            return f"table {t!r} not in allowed_tables {sorted(allowed_tables)}"

    # (c) row filter: WHERE must contain (row_col = tenant_id)
    if row_col and tenant_id:
        matched = any(col == row_col and val == tenant_id
                      for col, val in info["where_eqs"])
        if not matched:
            return (f"required row filter {row_col!r}={tenant_id!r} "
                    f"not present; where_eqs={info['where_eqs']}")

    return None


# ============================================================
# Main: verify each scenario
# ============================================================

def verify_scenario(payload: dict, registry: NonceRegistry | None = None) -> dict:
    """Verify one scenario payload (Steps 1-5 shared via chain_verify)."""
    result = {
        "scenario_id": payload["scenario_id"],
        "steps": {},
        "final": None,
        "reason": None,
    }

    try:
        _, sub_claims = verify_chain(payload, result["steps"], registry)
    except VerifyError as e:
        result["steps"][e.step] = "❌"
        result["final"] = "REJECT"
        result["reason"] = e.reason
        return result

    # Step 6: SQL policy against the sub-credential's scope
    policy_err = check_sql_policy(payload["sql"], sub_claims)
    if policy_err is None:
        result["steps"]["6_sql_policy"] = "✅"
    else:
        result["steps"]["6_sql_policy"] = "❌"
        result["final"] = "REJECT"
        result["reason"] = f"sql policy: {policy_err}"
        return result

    result["final"] = "ACCEPT"
    return result


def main():
    scenario_files = sorted(PRES_DIR.glob("s*.json"))
    if not scenario_files:
        raise FileNotFoundError(
            f"No scenario files in {PRES_DIR}. Run agent.py first."
        )

    print(f"[baseline] Found {len(scenario_files)} scenarios\n")

    registry = NonceRegistry(single_use=True)
    results = []
    for f in scenario_files:
        with open(f) as fh:
            payload = json.load(fh)
        r = verify_scenario(payload, registry)
        results.append(r)

    # Results table
    print("=" * 100)
    print(f"{'Scenario':20s} {'Step1':7s} {'Step2':7s} {'Step3':7s} "
          f"{'Step4':7s} {'Step5':7s} {'Step6':7s} {'Final':8s}")
    print(f"{'':20s} {'orig':7s} {'sub':7s} {'chain':7s} "
          f"{'kb+arg':7s} {'narrow':7s} {'policy':7s}")
    print("-" * 100)
    for r in results:
        s = r["steps"]
        row = (
            f"{r['scenario_id']:20s} "
            f"{s.get('1_original_sig','-'):7s} "
            f"{s.get('2_sub_sig','-'):7s} "
            f"{s.get('3_chain_link','-'):7s} "
            f"{s.get('4_kbjwt_and_arg_binding','-'):7s} "
            f"{s.get('5_scope_narrowing','-'):7s} "
            f"{s.get('6_sql_policy','-'):7s} "
            f"{r['final']:8s}"
        )
        print(row)
        if r["reason"]:
            print(f"  ↳ reason: {r['reason']}")
    print("=" * 100)

    # Summary
    accepted = sum(1 for r in results if r["final"] == "ACCEPT")
    rejected = len(results) - accepted
    print(f"\nSummary: {accepted} ACCEPT / {rejected} REJECT out of {len(results)}")


if __name__ == "__main__":
    main()
