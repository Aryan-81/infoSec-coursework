# eim.py - Encryption and Integrity module using AES and RSA


from typing import Optional, Tuple, Union
import os
import base64

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.exceptions import InvalidSignature

# Type hints for RSA key inputs: accept bytes (PEM) or cryptography key objects
RSAPrivateOrBytes = Union[rsa.RSAPrivateKey, bytes]
RSAPublicOrBytes = Union[rsa.RSAPublicKey, bytes]


class IntegrityVerificationError(Exception):
    pass


class EIM:
    """
        What it does:
        - Encrypts messages with AES-128 in various modes
        - Provides integrity protection via GCM, HMAC, or RSA signatures

        3 Security Modes to choose from:
        - mode='gcm' (default): uses AES-GCM (128-bit key). Outputs nonce + ciphertext + tag.(AEAD)
        - mode='cbc+hmac': uses AES-CBC + HMAC-SHA256. **Requires hmac_key**.
        - mode='cbc+sig': uses AES-CBC and signs ciphertext with provided rsa_private_key.

        Basic Usage:
        - Provide a 16-byte AES key (required)
        - Choose your security mode
        - Use encrypt_for_send() to secure messages
        - Use receive_and_decrypt() to read messages
    """

    def __init__(self,
                aes_key: bytes,
                mode: str = "gcm",
                hmac_key: Optional[bytes] = None,
                rsa_private_key: Optional[RSAPrivateOrBytes] = None,
                rsa_peer_public_key: Optional[RSAPublicOrBytes] = None):
        """
        :param aes_key: 16-byte AES key (AES-128).
        :param mode: 'gcm' | 'cbc+hmac' | 'cbc+sig'
        :param hmac_key: required if mode == 'cbc+hmac' (at least 32 bytes recommended)
        :param rsa_private_key: private key (PEM bytes or RSAPrivateKey) used to sign (mode == 'cbc+sig')
        :param rsa_peer_public_key: public key (PEM bytes or RSAPublicKey) used to verify signatures
        """
        if not isinstance(aes_key, (bytes, bytearray)) or len(aes_key) != 16:
            raise ValueError("aes_key must be 16 bytes (AES-128).")
        if mode not in ("gcm", "cbc+hmac", "cbc+sig"):
            raise ValueError("mode must be 'gcm', 'cbc+hmac', or 'cbc+sig'.")

        self.aes_key = bytes(aes_key)
        self.mode = mode
        self.hmac_key = hmac_key
        self.rsa_private_key = self._load_rsa_private(rsa_private_key) if rsa_private_key else None
        self.rsa_peer_public_key = self._load_rsa_public(rsa_peer_public_key) if rsa_peer_public_key else None

        if self.mode == "cbc+hmac" and not self.hmac_key:
            raise ValueError("hmac_key is required for 'cbc+hmac' mode.")
        if self.mode == "cbc+sig" and not self.rsa_private_key:
            raise ValueError("rsa_private_key is required for 'cbc+sig' (signing) mode.")
        # Note: to verify signatures from peer, rsa_peer_public_key must be provided at receive time.

    # ---------- Helpers for RSA loading ----------
    def _load_rsa_private(self, key_or_bytes: RSAPrivateOrBytes):
        if isinstance(key_or_bytes, bytes):
            return serialization.load_pem_private_key(key_or_bytes, password=None)        # password=None for unencrypted PEM
        return key_or_bytes

    def _load_rsa_public(self, key_or_bytes: RSAPublicOrBytes):
        if isinstance(key_or_bytes, bytes):
            return serialization.load_pem_public_key(key_or_bytes)
        return key_or_bytes

    # ---------- Encryption (sender) ----------
    def encrypt_for_send(self, plaintext: str, associated_data: Optional[str] = None) -> dict:
        """
        Encrypts and applies integrity protection. Returns a dict package ready to send (JSON-serializable
        if you base64 the pieces externally). Package contains:
          - mode
          - iv/nonce
          - ciphertext
          - tag (for GCM) OR hmac/signature
        """

        # convert inputs
        if not isinstance(plaintext, str):
            raise ValueError("plaintext must be a string.")

        plaintext_bytes = plaintext.encode("utf-8")
        ad = (associated_data or "").encode("utf-8")

        if self.mode == "gcm":
            aesgcm = AESGCM(self.aes_key)
            nonce = os.urandom(12)
            ct = aesgcm.encrypt(nonce, plaintext_bytes, ad)
            tag = ct[-16:]
            ciphertext = ct[:-16]

            return {
                "mode": "gcm",
                "nonce": base64.b64encode(nonce).decode(),
                "ciphertext": base64.b64encode(ciphertext).decode(),
                "tag": base64.b64encode(tag).decode(),
                "ad": associated_data or ""
            }

        # AES-CBC flow
        iv = os.urandom(16)
        pad_len = 16 - (len(plaintext_bytes) % 16)
        padded = plaintext_bytes + bytes([pad_len]) * pad_len

        cipher = Cipher(algorithms.AES(self.aes_key), modes.CBC(iv))
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(padded) + encryptor.finalize()

        if self.mode == "cbc+hmac":
            hm = hmac.HMAC(self.hmac_key, hashes.SHA256())
            hm.update(iv)
            hm.update(ad)
            hm.update(ciphertext)
            mac = hm.finalize()

            return {
                "mode": "cbc+hmac",
                "iv": base64.b64encode(iv).decode(),
                "ciphertext": base64.b64encode(ciphertext).decode(),
                "mac": base64.b64encode(mac).decode(),
                "ad": associated_data or ""
            }

        elif self.mode == "cbc+sig":
            if not self.rsa_private_key:
                raise ValueError("rsa_private_key missing for signing mode.")

            signer = self.rsa_private_key
            to_sign = iv + ad + ciphertext
            signature = signer.sign(
                to_sign,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )

            return {
                "mode": "cbc+sig",
                "iv": base64.b64encode(iv).decode(),
                "ciphertext": base64.b64encode(ciphertext).decode(),
                "signature": base64.b64encode(signature).decode(),
                "ad": associated_data or ""
            }

        raise RuntimeError("Unsupported mode in encrypt_for_send")

    
    # ---------- Receive (verify + decrypt) ----------
    def receive_and_decrypt(self, package: dict, peer_public_key: Optional[bytes] = None) -> str:
        """
        Given a package (as produced by encrypt_for_send), verify integrity and decrypt.
        Accepts normal text (Base64-encoded fields). Returns decrypted plaintext as string.
        """

        mode = package.get("mode")
        ad = (package.get("ad") or "").encode("utf-8")

        # === AES-GCM MODE ===
        if mode == "gcm":
            nonce = base64.b64decode(package["nonce"])
            ciphertext = base64.b64decode(package["ciphertext"])
            tag = base64.b64decode(package["tag"])

            aesgcm = AESGCM(self.aes_key)
            combined = ciphertext + tag
            try:
                pt = aesgcm.decrypt(nonce, combined, ad)
                return pt.decode("utf-8")
            except Exception as e:
                raise IntegrityVerificationError("AES-GCM authentication failed or decryption error.") from e

        # === AES-CBC + HMAC MODE ===
        if mode == "cbc+hmac":
            iv = base64.b64decode(package["iv"])
            ciphertext = base64.b64decode(package["ciphertext"])
            mac = base64.b64decode(package["mac"])

            if not self.hmac_key:
                raise ValueError("hmac_key required to verify package in 'cbc+hmac' mode.")

            hm = hmac.HMAC(self.hmac_key, hashes.SHA256())
            hm.update(iv)
            hm.update(ad)
            hm.update(ciphertext)
            try:
                hm.verify(mac)
            except Exception as e:
                raise IntegrityVerificationError("HMAC verification failed.") from e

            cipher = Cipher(algorithms.AES(self.aes_key), modes.CBC(iv))
            decryptor = cipher.decryptor()
            padded = decryptor.update(ciphertext) + decryptor.finalize()

            pad_len = padded[-1]
            if pad_len < 1 or pad_len > 16:
                raise IntegrityVerificationError("Invalid padding.")
            return padded[:-pad_len].decode("utf-8")

        # === AES-CBC + RSA SIGNATURE MODE ===
        if mode == "cbc+sig":
            iv = base64.b64decode(package["iv"])
            ciphertext = base64.b64decode(package["ciphertext"])
            signature = base64.b64decode(package["signature"])

            peer_pub = (
                self.rsa_peer_public_key
                or (self._load_rsa_public(peer_public_key) if peer_public_key else None)
            )
            if not peer_pub:
                raise ValueError("Peer public key required to verify signature in 'cbc+sig' mode.")

            to_verify = iv + ad + ciphertext
            try:
                peer_pub.verify(
                    signature,
                    to_verify,
                    padding.PSS(
                        mgf=padding.MGF1(hashes.SHA256()),
                        salt_length=padding.PSS.MAX_LENGTH
                    ),
                    hashes.SHA256()
                )
            except InvalidSignature as e:
                raise IntegrityVerificationError("RSA signature verification failed.") from e

            cipher = Cipher(algorithms.AES(self.aes_key), modes.CBC(iv))
            decryptor = cipher.decryptor()
            padded = decryptor.update(ciphertext) + decryptor.finalize()

            pad_len = padded[-1]
            if pad_len < 1 or pad_len > 16:
                raise IntegrityVerificationError("Invalid padding.")
            return padded[:-pad_len].decode("utf-8")

        raise RuntimeError("Unsupported package mode for receive_and_decrypt")

