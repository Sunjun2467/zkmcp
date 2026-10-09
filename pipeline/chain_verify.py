"""
Shared Steps 1-5 of the verification pipeline.

Both verifier_baseline.py and verifier_zkmcp.py call verify_chain(), so
Steps 1-5 are literally the same code in both systems; only Step 6 differs.

Changes over the original per-verifier implementation:
  * Nonce: the server issues nonces (issue_nonce) and accepts only nonces it
    issued; with single_use=True each nonce is accepted at most once
    (used-nonce set held in server memory).
  * Audience: the expected `aud` is the server's own identifier (SERVER_AUD),
    not a value taken from the client payload.
  * Root credential: every disclosure attached to C_root must hash to a
    digest listed in the Issuer-signed `_sd` array (SD-JWT, sha-256).
  * User key: the key that must have signed C_sub is taken from C_root's
    `cnf.jwk`, not from a locally stored file.
  * Argument binding: payload.argument_hash must equal the canonical hash of
    payload.argument (previously checked only by the zkMCP verifier).
"""

import base64
import hashlib
import json
import secrets
import time
from pathlib import Path

from jwcrypto.jwk import JWK
from jwcrypto.jws import JWS
from sd_jwt.verifier import SDJWTVerifier

BASE = Path(__file__).parent
KEYS = BASE / "keys"
OUT = BASE / "out"

ISSUER_PUB_PATH = KEYS / "issuer_pub.jwk"
NONCE_DB = OUT / "issued_nonces.json"

SERVER_AUD = "https://mcp-server.local"


class VerifyError(Exception):
    def __init__(self, step: str, reason: str):
        super().__init__(reason)
        self.step = step
        self.reason = reason


# ============================================================
# Helpers
# ============================================================

def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def canonical_hash_argument(A: dict) -> str:
    """Canonical JSON hash of structured argument (must match agent.py)."""
    return sha256_hex(json.dumps(A, sort_keys=True, separators=(",", ":")))


def _b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _b64url_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


# ============================================================
# Server-issued nonces
# ============================================================

def _load_nonce_db() -> dict:
    if NONCE_DB.exists():
        return json.loads(NONCE_DB.read_text())
    return {}


def issue_nonce() -> str:
    """Server endpoint (simulated): issue a fresh random nonce and record it."""
    OUT.mkdir(parents=True, exist_ok=True)
    db = _load_nonce_db()
    n = secrets.token_urlsafe(16)
    db[n] = {"issued_at": time.time()}
    NONCE_DB.write_text(json.dumps(db, indent=2))
    return n


class NonceRegistry:
    """Server-side nonce state: accepts only issued nonces; optionally single-use."""

    def __init__(self, single_use: bool = True):
        self.issued = set(_load_nonce_db().keys())
        self.used: set[str] = set()
        self.single_use = single_use

    def check_and_consume(self, nonce: str) -> None:
        if nonce not in self.issued:
            raise VerifyError("4_kbjwt_and_arg_binding", "nonce was not issued by this server")
        if self.single_use:
            if nonce in self.used:
                raise VerifyError("4_kbjwt_and_arg_binding", "nonce replay")
            self.used.add(nonce)


_default_registry: NonceRegistry | None = None


def default_registry() -> NonceRegistry:
    """Registry used when the caller passes none (benchmarks): issued-only, not single-use,
    so the same payload can be verified repeatedly for timing."""
    global _default_registry
    if _default_registry is None:
        _default_registry = NonceRegistry(single_use=False)
    return _default_registry


# ============================================================
# Step 1: root credential (signature + disclosure digests)
# ============================================================

def verify_root_credential(sdjwt_str: str, issuer_pub: JWK) -> dict:
    parts = sdjwt_str.split("~")
    jwt_str = parts[0]
    disclosures = [p for p in parts[1:] if p]

    jws = JWS()
    jws.deserialize(jwt_str)
    jws.verify(issuer_pub)
    payload = json.loads(jws.payload)

    if payload.get("_sd_alg", "sha-256") != "sha-256":
        raise ValueError(f"unsupported _sd_alg {payload.get('_sd_alg')!r}")
    committed = set(payload.get("_sd", []))

    claims = {k: v for k, v in payload.items() if k not in ("_sd", "_sd_alg")}
    for d in disclosures:
        digest = _b64url_encode(hashlib.sha256(d.encode("ascii")).digest())
        if digest not in committed:
            raise ValueError("disclosure not committed in Issuer-signed _sd")
        arr = json.loads(_b64url_decode(d))
        if not (isinstance(arr, list) and len(arr) == 3):
            raise ValueError("unsupported disclosure format")
        _, key, value = arr
        if key in claims:
            raise ValueError(f"duplicate claim {key!r}")
        claims[key] = value
    return claims


# ============================================================
# Steps 2 + 4: sub-credential + KB-JWT (library)
# ============================================================

def verify_sub_presentation(presentation: str, user_pub: JWK,
                            expected_nonce: str, expected_aud: str) -> dict:
    def cb_get_issuer_key(issuer: str, header_params: dict) -> JWK:
        return user_pub

    v = SDJWTVerifier(
        sd_jwt_presentation=presentation,
        cb_get_issuer_key=cb_get_issuer_key,
        expected_aud=expected_aud,
        expected_nonce=expected_nonce,
    )
    return v.get_verified_payload()


# ============================================================
# Steps 1-5
# ============================================================

def verify_chain(payload: dict, steps: dict,
                 registry: NonceRegistry | None = None) -> tuple[dict, dict]:
    """
    Run Steps 1-5. Records ✅/❌ into `steps`. Returns (orig_claims, sub_claims)
    or raises VerifyError(step, reason).
    """
    registry = registry or default_registry()

    argument = payload.get("argument")
    argument_hash = payload.get("argument_hash")
    nonce = payload.get("verifier_nonce")
    if not (argument and argument_hash and nonce):
        raise VerifyError("4_kbjwt_and_arg_binding", "missing argument, argument_hash or nonce")

    # Request binding pre-checks (part of Step 4)
    if argument_hash != canonical_hash_argument(argument):
        raise VerifyError("4_kbjwt_and_arg_binding", "argument_hash does not match argument")
    registry.check_and_consume(nonce)

    # Step 1: root credential
    with open(ISSUER_PUB_PATH) as f:
        issuer_pub = JWK.from_json(f.read())
    try:
        orig_claims = verify_root_credential(payload["original_credential"], issuer_pub)
    except Exception as e:
        raise VerifyError("1_original_sig", f"original credential: {e}")
    steps["1_original_sig"] = "✅"

    # User key comes from C_root's cnf.jwk
    try:
        user_pub = JWK(**orig_claims["cnf"]["jwk"])
    except Exception as e:
        raise VerifyError("2_sub_sig", f"no usable cnf.jwk in original credential: {e}")

    # Steps 2 + 4: sub-credential signature (User key) + KB-JWT (Agent key)
    bound_nonce = sha256_hex(f"{nonce}|{argument_hash}")
    try:
        sub_claims = verify_sub_presentation(
            payload["sub_presentation"], user_pub,
            expected_nonce=bound_nonce, expected_aud=SERVER_AUD,
        )
    except Exception as e:
        raise VerifyError("2_sub_sig", f"sub or KB-JWT verification: {e}")
    steps["2_sub_sig"] = "✅"
    steps["4_kbjwt_and_arg_binding"] = "✅"

    # Step 3: chain link
    expected_parent = sha256_hex(payload["original_credential"].split("~", 1)[0])
    if sub_claims.get("parent_credential_hash") != expected_parent:
        raise VerifyError("3_chain_link", "parent_credential_hash mismatch")
    steps["3_chain_link"] = "✅"

    # Step 5: scope narrowing (sub ⊆ orig)
    detail = []
    for field in ("allowed_tables", "allowed_ops"):
        sub_set = set(sub_claims.get(field, []))
        orig_set = set(orig_claims.get(field, []))
        if not sub_set.issubset(orig_set):
            detail.append(f"{field}: sub={sub_set} not ⊆ orig={orig_set}")
    for field in ("tenant_id", "row_filter_column"):
        if sub_claims.get(field) != orig_claims.get(field):
            detail.append(f"{field}: sub={sub_claims.get(field)!r} != orig={orig_claims.get(field)!r}")
    if detail:
        raise VerifyError("5_scope_narrowing", "; ".join(detail))
    steps["5_scope_narrowing"] = "✅"

    return orig_claims, sub_claims
