"""Generate fresh local cryptographic keys for Veltro (.env)."""

from __future__ import annotations

import base64
import secrets

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def generate_env_keys() -> dict[str, str]:
    """Return base64-encoded Ed25519 keypair, AES-256-GCM key, and CSRF secret."""
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    private_der = private_key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    return {
        "ED25519_PRIVATE_KEY": base64.b64encode(private_der).decode("ascii"),
        "ED25519_PUBLIC_KEY": base64.b64encode(public_der).decode("ascii"),
        "ENCRYPTION_KEY": base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
        "ENCRYPTION_KEY_ID": "k1",
        "CSRF_SECRET_KEY": base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
    }


def main() -> None:
    keys = generate_env_keys()
    print("# Copy these generated values into your local .env (never commit .env):")
    for name, value in keys.items():
        print(f"{name}={value}")


if __name__ == "__main__":
    main()
