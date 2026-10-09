"""
Generate the User (holder) key pair (P-256).
The Issuer binds this public key into the root credential's cnf.jwk claim,
so run this before issuer.py.
"""

from pathlib import Path
from jwcrypto.jwk import JWK

KEYS_DIR = Path(__file__).parent / "keys"
KEYS_DIR.mkdir(exist_ok=True)

HOLDER_PRIV_PATH = KEYS_DIR / "holder_priv.jwk"
HOLDER_PUB_PATH = KEYS_DIR / "holder_pub.jwk"


def main():
    if HOLDER_PRIV_PATH.exists():
        print(f"[holder_keygen] Holder key already exists at {HOLDER_PRIV_PATH}")
        print("[holder_keygen] Delete it manually if you want to regenerate.")
        return

    priv = JWK.generate(kty="EC", crv="P-256")
    with open(HOLDER_PRIV_PATH, "w") as f:
        f.write(priv.export(private_key=True))
    with open(HOLDER_PUB_PATH, "w") as f:
        f.write(priv.export(private_key=False))

    print(f"[holder_keygen] Generated new holder key.")
    print(f"  priv: {HOLDER_PRIV_PATH}")
    print(f"  pub : {HOLDER_PUB_PATH}")


if __name__ == "__main__":
    main()
