"""
User delegates to Agent.

The User acts as a mini-issuer and issues a sub-credential C_sub to the Agent:
- loads the root credential C_root issued by the Issuer
- scope narrowing: C_sub carries a subset of C_root's scope
- binds the Agent public key in cnf.jwk (holder binding)
- signs with the User's key (the User is the issuer of C_sub)
- keeps the chain: parent_credential_hash = SHA256(C_root JWT)

The verifier later checks the whole chain:
  Issuer signs original → original.cnf.jwk (=User pubkey)
  User pubkey signs sub → sub.cnf.jwk (=Agent pubkey)
  Agent pubkey signs KB-JWT
"""

import hashlib
import json
from pathlib import Path

from jwcrypto.jwk import JWK
from sd_jwt.issuer import SDJWTIssuer
from sd_jwt.common import SDObj

BASE = Path(__file__).parent
KEYS = BASE / "keys"
OUT = BASE / "out"
OUT.mkdir(exist_ok=True)

USER_PRIV_PATH = KEYS / "holder_priv.jwk"   # the User holds C_root
USER_PUB_PATH = KEYS / "holder_pub.jwk"
AGENT_PUB_PATH = KEYS / "agent_pub.jwk"
ORIGINAL_CRED_PATH = OUT / "credential.sdjwt"
SUB_CRED_OUT_PATH = OUT / "sub_credential.sdjwt"


# ---- Scope delegated to the Agent (narrowing) ----
# C_root: allowed_tables=[sales,products,customers], allowed_ops=[SELECT,INSERT,UPDATE]
# C_sub : allowed_tables=[sales],                    allowed_ops=[SELECT]
# tenant_id and row_filter_column are inherited unchanged
DELEGATED_SCOPE = {
    "allowed_tables": ["sales"],
    "allowed_ops": ["SELECT"],
}


def sha256_hex_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def load_original_credential_jwt(cred_path: Path) -> str:
    """
    Combined SD-JWT format: <JWT>~<d1>~<d2>~...~<empty or KB>
    Return only the JWT part (first segment), used for the parent hash.
    """
    with open(cred_path) as f:
        combined = f.read().strip()
    jwt_part = combined.split("~", 1)[0]
    return jwt_part


def main():
    # 1) Load keys and C_root
    with open(USER_PRIV_PATH) as f:
        user_key = JWK.from_json(f.read())
    with open(AGENT_PUB_PATH) as f:
        agent_pub = json.loads(f.read())

    if not ORIGINAL_CRED_PATH.exists():
        raise FileNotFoundError(
            f"{ORIGINAL_CRED_PATH} not found. Run issuer.py first."
        )
    parent_jwt = load_original_credential_jwt(ORIGINAL_CRED_PATH)
    parent_hash = sha256_hex_bytes(parent_jwt.encode())

    print(f"[user_delegates] Loaded user (delegator) key: {USER_PRIV_PATH}")
    print(f"[user_delegates] Loaded agent (delegatee) pubkey: {AGENT_PUB_PATH}")
    print(f"[user_delegates] Parent credential JWT hash: {parent_hash[:16]}...")

    # 2) Build C_sub claims
    # The User is the issuer, so iss identifies the User;
    # cnf.jwk names the Agent as the holder.
    sub_claims = {
        # Always-visible
        "iss": "urn:user:user_sj",           # User as mini-issuer
        "sub": "urn:agent:agent_007",         # Agent identifier
        "cnf": {"jwk": agent_pub},            # Agent public key (holder binding)
        "exp": 1_900_000_000,
        "parent_credential_hash": parent_hash,  # chain link, checked by the verifier
        "delegation_purpose": "monthly sales analytics",

        # Selectively-disclosable
        SDObj("tenant_id"): "acme",                              # inherited
        SDObj("allowed_tables"): DELEGATED_SCOPE["allowed_tables"],  # narrowed
        SDObj("allowed_ops"): DELEGATED_SCOPE["allowed_ops"],        # narrowed
        SDObj("row_filter_column"): "tenant_id",                  # inherited
    }

    print("\n[user_delegates] Sub-credential claims:")
    for k, v in sub_claims.items():
        marker = " [SD]" if isinstance(k, SDObj) else ""
        key_str = k.value if isinstance(k, SDObj) else k
        print(f"  {key_str}{marker}: {v}")

    # 3) Issue the SD-JWT signed with the User's key
    # (SDJWTIssuer works for any signer; here the User is the issuer).
    sub_sdjwt = SDJWTIssuer(
        user_claims=sub_claims,
        issuer_key=user_key,   # signed by the User
        holder_key=None,
        sign_alg="ES256",
        add_decoy_claims=False,
    )

    combined = sub_sdjwt.sd_jwt_issuance
    with open(SUB_CRED_OUT_PATH, "w") as f:
        f.write(combined)

    print(f"\n[user_delegates] Sub-credential saved to {SUB_CRED_OUT_PATH}")
    print(f"[user_delegates] Total length: {len(combined)} chars")

    parts = combined.split("~")
    print(f"\n[user_delegates] Structure: {len(parts)} part(s)")
    for i, p in enumerate(parts):
        preview = p[:70] + "..." if len(p) > 70 else p
        print(f"  [{i}] len={len(p):4d}  {preview!r}")

    # 4) Summary of what the verifier will check
    print("\n[user_delegates] Chain summary (what verifier will check):")
    print("  Issuer.pubkey  --signs-->  original credential")
    print("                            (cnf.jwk = User pubkey)")
    print("  User.pubkey    --signs-->  sub-credential")
    print("                            (cnf.jwk = Agent pubkey)")
    print("  Agent.pubkey   --will sign--> KB-JWT (Phase 2B)")
    print(f"  sub.parent_credential_hash = SHA256(original JWT) = {parent_hash[:16]}...")


if __name__ == "__main__":
    main()
