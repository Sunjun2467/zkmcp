"""
Issuer: issue the root credential C_root (sd-jwt 0.10.x).
- Creates the Issuer key pair if missing.
- Loads the User (holder) public key and binds it in cnf.jwk.
- Builds the claims; SDObj wraps the KEY (not the value) of
  selectively disclosable claims.
- Issues and stores the SD-JWT.
"""

import json
from pathlib import Path

from jwcrypto.jwk import JWK
from sd_jwt.issuer import SDJWTIssuer
from sd_jwt.common import SDObj

KEYS_DIR = Path(__file__).parent / "keys"
OUT_DIR = Path(__file__).parent / "out"
KEYS_DIR.mkdir(exist_ok=True)
OUT_DIR.mkdir(exist_ok=True)

ISSUER_PRIV_PATH = KEYS_DIR / "issuer_priv.jwk"
ISSUER_PUB_PATH = KEYS_DIR / "issuer_pub.jwk"
HOLDER_PUB_PATH = KEYS_DIR / "holder_pub.jwk"

SDJWT_OUT_PATH = OUT_DIR / "credential.sdjwt"


def load_or_create_issuer_key() -> JWK:
    if ISSUER_PRIV_PATH.exists():
        with open(ISSUER_PRIV_PATH) as f:
            priv = JWK.from_json(f.read())
        print(f"[issuer] Loaded existing key: {ISSUER_PRIV_PATH}")
        return priv

    priv = JWK.generate(kty="EC", crv="P-256")
    with open(ISSUER_PRIV_PATH, "w") as f:
        f.write(priv.export(private_key=True))
    with open(ISSUER_PUB_PATH, "w") as f:
        f.write(priv.export(private_key=False))
    print(f"[issuer] Generated new key: {ISSUER_PRIV_PATH}")
    return priv


def load_holder_public_key() -> dict:
    if not HOLDER_PUB_PATH.exists():
        raise FileNotFoundError(
            f"{HOLDER_PUB_PATH} not found. Run holder_keygen.py first."
        )
    with open(HOLDER_PUB_PATH) as f:
        return json.loads(f.read())


def build_user_claims(holder_pub_jwk: dict) -> dict:
    """
    sd-jwt 0.10.x: using SDObj(key_name) as a dict KEY makes that field
    selectively disclosable; the value is left as is.
    """
    return {
        # Always-visible claims
        "iss": "https://issuer.local",
        "sub": "user_sj",
        "cnf": {"jwk": holder_pub_jwk},
        "exp": 1_900_000_000,
        # Selectively-disclosable claims (KEY wrapped in SDObj)
        SDObj("tenant_id"): "acme",
        SDObj("allowed_tables"): ["sales", "products", "customers"],
        SDObj("allowed_ops"): ["SELECT", "INSERT", "UPDATE"],
        SDObj("row_filter_column"): "tenant_id",
    }


def main():
    issuer_key = load_or_create_issuer_key()
    holder_pub = load_holder_public_key()

    user_claims = build_user_claims(holder_pub)

    print("\n[issuer] User claims (SDObj keys = selectively disclosable):")
    for k, v in user_claims.items():
        marker = " [SD]" if isinstance(k, SDObj) else ""
        key_str = k.value if isinstance(k, SDObj) else k
        print(f"  {key_str}{marker}: {v}")

    sdjwt = SDJWTIssuer(
        user_claims=user_claims,
        issuer_key=issuer_key,
        holder_key=None,
        sign_alg="ES256",
        add_decoy_claims=False,
    )

    combined = sdjwt.sd_jwt_issuance
    with open(SDJWT_OUT_PATH, "w") as f:
        f.write(combined)

    print(f"\n[issuer] SD-JWT issued and saved to {SDJWT_OUT_PATH}")
    print(f"[issuer] Total length: {len(combined)} chars")

    parts = combined.split("~")
    print(f"\n[issuer] Structure: {len(parts)} part(s) separated by '~'")
    print(f"  Part 0     = signed JWT")
    print(f"  Parts 1..  = disclosures (base64url-encoded [salt, key, value])")
    print(f"  Last part  = empty (KB-JWT placeholder for holder to fill in)\n")

    for i, p in enumerate(parts):
        preview = p[:70] + "..." if len(p) > 70 else p
        print(f"  [{i}] len={len(p):4d}  {preview!r}")


if __name__ == "__main__":
    main()
