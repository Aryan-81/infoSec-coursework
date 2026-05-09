"""
Key exchange module supporting ECDHE and RSA-based key transport.
Provides:
    - ECDHEKeyExchange (supports X25519 and NIST curves)
    - hkdf_derive_aes_key(shared_secret, info=b"chat AES key", length=16)
    - Automatic ephemeral key rotation
"""

from typing import Optional
import os
import time
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.serialization import (
    Encoding, PrivateFormat, PublicFormat, NoEncryption
)
# ----------------------
# Key Derivation Function
# ----------------------

def hkdf_derive_aes_key(shared_secret: bytes, info: bytes = b"chat AES key", length: int = 16) -> bytes:
    """Derive AES key (default AES-128) from shared_secret using HKDF-SHA256."""
    hkdf = HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info)
    return hkdf.derive(shared_secret)


# ----------------------
# ECDHE Key Exchange with Rotation
# ----------------------

class ECDHEKeyExchange:
    """
    Supports:
      - Persistent identity key (long-term)
      - Ephemeral key (rotates every N sessions/messages)
      - X25519 or P-256 curves
    """

    def __init__(self, curve_name="x25519", identity_key_path=None, ephemeral=False, rotation_threshold=10):
        self.curve_name = curve_name.lower()
        self.identity_key_path = identity_key_path
        self.ephemeral = ephemeral
        self.rotation_threshold = rotation_threshold
        self._rotation_counter = 0  # tracks how many uses so far
        self._last_rotation = time.time()

        # Generate key
        if ephemeral:
            self._priv = self._generate_ephemeral_key()
        else:
            self._priv = self._load_or_create_identity_key()

    # -----------------------------
    # Key generation helpers
    # -----------------------------
    def _generate_ephemeral_key(self):
        if self.curve_name == "x25519":
            return x25519.X25519PrivateKey.generate()
        return ec.generate_private_key(ec.SECP256R1())

    def _load_or_create_identity_key(self):
        """Load long-term identity key from file or generate/save one."""
        if not self.identity_key_path:
            return self._generate_ephemeral_key()

        if os.path.exists(self.identity_key_path):
            with open(self.identity_key_path, "rb") as f:
                return serialization.load_pem_private_key(f.read(), password=None)

        priv = self._generate_ephemeral_key()
        pem = priv.private_bytes(
            Encoding.PEM,
            PrivateFormat.PKCS8,
            NoEncryption()
        )
        with open(self.identity_key_path, "wb") as f:
            f.write(pem)

        return priv

    # ------------------------------------------
    # Public key serialization
    # ------------------------------------------
    def public_bytes(self) -> bytes:
        pub = self._priv.public_key()
        if self.curve_name == "x25519":
            return pub.public_bytes(encoding=Encoding.Raw, format=PublicFormat.Raw)
        return pub.public_bytes(encoding=Encoding.X962, format=PublicFormat.UncompressedPoint)

    def public_hex(self) -> str:
        """Return the current public key as a hex string (for API upload)."""
        return self.public_bytes().hex()

    # ------------------------------------------
    # Shared secret and AES derivation
    # ------------------------------------------
    def derive_shared_key(self, peer_public_bytes: bytes,
                          hkdf_info: bytes = b"chat AES key",
                          length: int = 16) -> bytes:
        """
        Derive AES key from ECDH shared secret using HKDF-SHA256.
        """
        if self.curve_name == "x25519":
            peer_pub = x25519.X25519PublicKey.from_public_bytes(peer_public_bytes)
            shared_secret = self._priv.exchange(peer_pub)
        else:
            peer_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), peer_public_bytes)
            shared_secret = self._priv.exchange(ec.ECDH(), peer_pub)

        # Increment rotation counter each time we derive a key
        self._rotation_counter += 1

        return hkdf_derive_aes_key(shared_secret, info=hkdf_info, length=length)

    # ------------------------------------------
    # Rotation logic
    # ------------------------------------------
    def should_rotate(self) -> bool:
        """Returns True if ephemeral key should be rotated."""
        return self.ephemeral and self._rotation_counter >= self.rotation_threshold

    def rotate_ephemeral_key(self) -> str:
        """Regenerate ephemeral keypair and reset counters. Returns new public hex."""
        if not self.ephemeral:
            raise ValueError("Rotation only applies to ephemeral keys")

        self._priv = self._generate_ephemeral_key()
        self._rotation_counter = 0
        self._last_rotation = time.time()
        return self.public_hex()

    def get_rotation_info(self) -> dict:
        """Debug helper: return rotation state."""
        return {
            "uses": self._rotation_counter,
            "threshold": self.rotation_threshold,
            "last_rotation": self._last_rotation,
            "should_rotate": self.should_rotate()
        }

def derive_next_aes_key(prev_key: bytes, step_info: bytes = b"ratchet-step", length: int = 16) -> bytes:
    """Derive next AES key deterministically from previous one (no key exchange needed)."""
    if not isinstance(prev_key, (bytes, bytearray)) or len(prev_key) < 16:
        raise ValueError("prev_key must be bytes (>=16 bytes).")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=None,
        info=step_info,
    )
    return hkdf.derive(prev_key)