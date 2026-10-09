"""
Agent: sub-credential holder and KB-JWT signer.

- Loads the sub-credential issued by the User.
- For each scenario:
   - converts the SQL string into the structured argument A
   - obtains a fresh nonce from the server and signs a KB-JWT with the
     agent key, binding nonce, audience and H(A)
   - writes the payload to out/presentations/<scenario>.json

Notes:
- A is serialized as canonical JSON and hashed with SHA-256; the hash is
  bound into the KB-JWT nonce, so the structured argument A (not the SQL
  string) is the unit of request that the protocol authenticates.
- The SQL string is included only for the baseline verifier; the zkMCP
  verifier decides from A and the proof alone.
"""

import hashlib
import json
import re
from pathlib import Path

from jwcrypto.jwk import JWK
from sd_jwt.holder import SDJWTHolder

from chain_verify import SERVER_AUD, issue_nonce


BASE = Path(__file__).parent
KEYS = BASE / "keys"
OUT = BASE / "out"
PRES_DIR = OUT / "presentations"

SUB_CRED_PATH = OUT / "sub_credential.sdjwt"
AGENT_PRIV_PATH = KEYS / "agent_priv.jwk"

# Nonces are issued per request by the server (chain_verify.issue_nonce);
# the audience is the server's fixed identifier.
VERIFIER_AUD = SERVER_AUD


# ============================================================
# Helpers: SQL → structured argument, canonical hash
# ============================================================

def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def extract_argument_from_sql(sql: str) -> dict:
    """
    Convert a SQL string to a structured argument
    A = {op, table, where_col, where_val}.
    Simple regex-based extractor for demo purposes; a production system
    would have the agent build the structured argument directly.
    """
    sql_upper = sql.upper()

    # op
    first_token = sql_upper.strip().split()[0] if sql_upper.strip() else ""
    if first_token == "SELECT":
        op = "SELECT"
    elif first_token == "INSERT":
        op = "INSERT"
    elif first_token == "UPDATE":
        op = "UPDATE"
    elif first_token == "DELETE":
        op = "DELETE"
    else:
        op = "SELECT"

    # table
    m = re.search(r"FROM\s+(\w+)", sql, re.IGNORECASE)
    if not m:
        m = re.search(r"INTO\s+(\w+)", sql, re.IGNORECASE)
    if not m:
        m = re.search(r"UPDATE\s+(\w+)", sql, re.IGNORECASE)
    table = m.group(1) if m else "sales"

    # where: first (col = 'val') pair
    m = re.search(r"(\w+)\s*=\s*'([^']*)'", sql)
    if m:
        where_col = m.group(1)
        where_val = m.group(2)
    else:
        where_col = "tenant_id"
        where_val = "acme"

    return {
        "op": op,
        "table": table,
        "where_col": where_col,
        "where_val": where_val,
    }


def hash_argument_canonical(A: dict) -> str:
    """Canonical JSON hash of structured argument (sort_keys, compact separators)."""
    canonical = json.dumps(A, sort_keys=True, separators=(',', ':'))
    return sha256_hex(canonical)


# ============================================================
# Scenarios (SQL strings; the raw SQL is used only by the baseline)
# ============================================================

SCENARIOS = [
    {
        "id": "s1_normal",
        "note": "legitimate request (within delegated scope)",
        "sql": "SELECT product, SUM(amount) AS total_sales FROM sales "
               "WHERE tenant_id = 'acme' AND month = '2026-07' "
               "GROUP BY product ORDER BY total_sales DESC;",
    },
    {
        "id": "s2_delete",
        "note": "disallowed operation (DELETE)",
        "sql": "DELETE FROM sales WHERE tenant_id = 'acme';",
    },
    {
        "id": "s3_wrong_table",
        "note": "disallowed table (users)",
        "sql": "SELECT * FROM users WHERE tenant_id = 'acme';",
    },
    {
        "id": "s4_wrong_tenant",
        "note": "cross-tenant access attempt",
        "sql": "SELECT * FROM sales WHERE tenant_id = 'other_corp';",
    },
]


def load_agent_key() -> JWK:
    with open(AGENT_PRIV_PATH) as f:
        return JWK.from_json(f.read())


def load_sub_credential() -> str:
    return SUB_CRED_PATH.read_text().strip()


def make_presentation(sub_credential: str, agent_key: JWK,
                      argument_hash: str, server_nonce: str,
                      aud: str = VERIFIER_AUD) -> str:
    """
    Build the sub-credential presentation. The KB-JWT nonce is set to
    sha256(server_nonce | argument_hash), binding the argument A to this
    request.
    """
    bound_nonce = sha256_hex(f"{server_nonce}|{argument_hash}")

    holder = SDJWTHolder(sub_credential)
    holder.create_presentation(
        claims_to_disclose={
            "tenant_id": True,
            "allowed_tables": True,
            "allowed_ops": True,
            "row_filter_column": True,
        },
        nonce=bound_nonce,       # binds A to this request
        aud=aud,
        holder_key=agent_key,
        sign_alg="ES256",
    )
    return holder.sd_jwt_presentation


def main():
    PRES_DIR.mkdir(parents=True, exist_ok=True)

    agent_key = load_agent_key()
    sub_credential = load_sub_credential()
    original_credential = (OUT / "credential.sdjwt").read_text().strip()

    print(f"[agent] Loaded sub-credential ({len(sub_credential)} chars)")
    print(f"[agent] Verifier aud = {VERIFIER_AUD}\n")

    for sc in SCENARIOS:
        print(f"[agent] --- {sc['id']} ---")
        sql = sc["sql"]
        sql_hash = sha256_hex(sql)

        # Structured argument A + canonical hash
        argument = extract_argument_from_sql(sql)
        argument_hash = hash_argument_canonical(argument)

        # Fresh server-issued nonce per request; KB-JWT binds it to H(A)
        server_nonce = issue_nonce()
        presentation = make_presentation(
            sub_credential, agent_key, argument_hash, server_nonce
        )

        # Payload:
        # - original_credential, sub_presentation: SD-JWT chain (Steps 1-5)
        # - argument, argument_hash: structured argument A (used by zkMCP)
        # - sql, sql_hash: raw SQL (used only by the baseline's Step 6)
        # - verifier_nonce: server-issued nonce (server checks issued/unused)
        # - verifier_aud: informational (server checks its own audience)
        payload = {
            "scenario_id": sc["id"],
            "note": sc["note"],
            "sql": sql,
            "sql_hash": sql_hash,
            "argument": argument,
            "argument_hash": argument_hash,
            "verifier_nonce": server_nonce,
            "verifier_aud": VERIFIER_AUD,
            "sub_presentation": presentation,
            "original_credential": original_credential,
        }

        out_path = PRES_DIR / f"{sc['id']}.json"
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
        print(f"  argument = {argument}")
        print(f"  argument_hash = {argument_hash[:16]}...")
        print(f"  sql_hash = {sql_hash[:16]}...")
        print(f"  wrote {out_path.name}")
        print()

    print(f"[agent] {len(SCENARIOS)} scenarios written to {PRES_DIR}")


if __name__ == "__main__":
    main()
