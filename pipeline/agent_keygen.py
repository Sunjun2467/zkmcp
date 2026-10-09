"""
Generate the Agent key pair (P-256).
The agent holds the sub-credential delegated by the User; the User binds
this public key into the sub-credential's cnf.jwk claim.
"""

from pathlib import Path
from jwcrypto.jwk import JWK

KEYS_DIR = Path(__file__).parent / "keys"
KEYS_DIR.mkdir(exist_ok=True)

AGENT_PRIV_PATH = KEYS_DIR / "agent_priv.jwk"
AGENT_PUB_PATH = KEYS_DIR / "agent_pub.jwk"


def main():
    if AGENT_PRIV_PATH.exists():
        print(f"[agent_keygen] Agent key already exists at {AGENT_PRIV_PATH}")
        print("[agent_keygen] Delete it manually if you want to regenerate.")
        return

    priv = JWK.generate(kty="EC", crv="P-256")
    with open(AGENT_PRIV_PATH, "w") as f:
        f.write(priv.export(private_key=True))
    with open(AGENT_PUB_PATH, "w") as f:
        f.write(priv.export(private_key=False))

    print(f"[agent_keygen] Generated new agent key.")
    print(f"  priv: {AGENT_PRIV_PATH}")
    print(f"  pub : {AGENT_PUB_PATH}")


if __name__ == "__main__":
    main()
