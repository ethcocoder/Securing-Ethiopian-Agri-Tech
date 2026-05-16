"""
====================================================================
ETHIOPIAN AGRI-TECH IoT SECURITY — ENCRYPTION MODULE
ENSA Cybersecurity Project
====================================================================
Module: Data Encryption & Key Management
Description: AES-256-GCM encryption for IoT data in transit/at rest,
             plus ECDH key exchange for device onboarding.
====================================================================
"""

import os
import base64
import json
import logging
from typing import Tuple, Optional
from dataclasses import dataclass

# Using cryptography library (pip install cryptography)
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes, serialization
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False
    print("[WARNING] 'cryptography' package not installed. Run: pip install cryptography")

logger = logging.getLogger("ENSA.Encryption")


@dataclass
class EncryptedPayload:
    ciphertext: str    # base64
    nonce: str         # base64
    tag_included: bool  # AESGCM includes auth tag in ciphertext
    device_id: str
    version: str = "AES256GCM-v1"


class AESGCMEncryptor:
    """
    AES-256-GCM authenticated encryption for IoT sensor payloads.
    Each packet gets a fresh 96-bit random nonce.
    """

    def __init__(self, key: Optional[bytes] = None):
        if not CRYPTO_AVAILABLE:
            raise RuntimeError("cryptography package required.")
        # Generate or load 256-bit key
        self.key = key if key else os.urandom(32)
        self._engine = AESGCM(self.key)
        logger.info("AES-256-GCM encryptor initialized.")

    def encrypt(self, plaintext: str, device_id: str) -> EncryptedPayload:
        nonce = os.urandom(12)   # 96-bit nonce — NIST recommended for GCM
        data = plaintext.encode("utf-8")
        # AAD = device_id (binds ciphertext to this device, prevents replay)
        aad = device_id.encode("utf-8")
        ciphertext = self._engine.encrypt(nonce, data, aad)
        return EncryptedPayload(
            ciphertext=base64.b64encode(ciphertext).decode(),
            nonce=base64.b64encode(nonce).decode(),
            tag_included=True,
            device_id=device_id,
        )

    def decrypt(self, payload: EncryptedPayload) -> str:
        nonce = base64.b64decode(payload.nonce)
        ciphertext = base64.b64decode(payload.ciphertext)
        aad = payload.device_id.encode("utf-8")
        plaintext = self._engine.decrypt(nonce, ciphertext, aad)
        return plaintext.decode("utf-8")

    def export_key_b64(self) -> str:
        return base64.b64encode(self.key).decode()


class X25519KeyExchange:
    """
    ECDH key exchange using Curve25519 for secure device onboarding.
    Used when a new Ethiopian farm sensor registers with the ENSA gateway.
    """

    def __init__(self):
        if not CRYPTO_AVAILABLE:
            raise RuntimeError("cryptography package required.")
        self._private_key = X25519PrivateKey.generate()
        self.public_key_bytes = self._private_key.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        logger.info("X25519 key pair generated for device onboarding.")

    def get_public_key_b64(self) -> str:
        return base64.b64encode(self.public_key_bytes).decode()

    def derive_shared_key(self, peer_public_key_b64: str) -> bytes:
        """Derive a 256-bit shared AES key from peer's public key."""
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
        peer_bytes = base64.b64decode(peer_public_key_b64)
        peer_key = X25519PublicKey.from_public_bytes(peer_bytes)
        shared_secret = self._private_key.exchange(peer_key)
        # HKDF to derive a proper 256-bit AES key
        derived = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"ENSA-AgriTech-IoT-Session-Key",
        ).derive(shared_secret)
        return derived


class KeyRotationManager:
    """
    Manages periodic key rotation for long-running IoT deployments.
    Ethiopian farm sensors rotate keys every 24 hours.
    """

    ROTATION_INTERVAL = 86400  # 24 hours in seconds

    def __init__(self):
        self._keys: dict = {}  # device_id -> {key, issued_at}
        self._rotation_count = 0

    def issue_key(self, device_id: str) -> bytes:
        import time
        key = os.urandom(32)
        self._keys[device_id] = {"key": key, "issued_at": time.time()}
        logger.info(f"New AES-256 key issued for device: {device_id}")
        return key

    def get_key(self, device_id: str) -> Optional[bytes]:
        import time
        if device_id not in self._keys:
            return None
        entry = self._keys[device_id]
        age = time.time() - entry["issued_at"]
        if age > self.ROTATION_INTERVAL:
            logger.warning(f"Key expired for {device_id}. Rotation required.")
            return None
        return entry["key"]

    def rotate_key(self, device_id: str) -> bytes:
        self._rotation_count += 1
        logger.info(f"[Key Rotation #{self._rotation_count}] Rotating key for {device_id}")
        return self.issue_key(device_id)

    def needs_rotation(self, device_id: str) -> bool:
        import time
        if device_id not in self._keys:
            return True
        age = time.time() - self._keys[device_id]["issued_at"]
        return age > self.ROTATION_INTERVAL


# ─── Demo ─────────────────────────────────────────────────────────
if __name__ == "__main__":
    if not CRYPTO_AVAILABLE:
        print("Install required: pip install cryptography")
        exit(1)

    print("\n══════════════════════════════════════════")
    print("  ENSA Encryption Module Demo")
    print("══════════════════════════════════════════")

    # AES-GCM encrypt/decrypt
    enc = AESGCMEncryptor()
    sensor_data = json.dumps({
        "device": "ETH-SOIL-001",
        "region": "Oromia",
        "soil_moisture": 42.5,
        "timestamp": "2024-07-15T10:30:00Z",
    })

    payload = enc.encrypt(sensor_data, "ETH-SOIL-001")
    print(f"\n  Encrypted: {payload.ciphertext[:40]}...")
    recovered = enc.decrypt(payload)
    print(f"  Decrypted: {recovered[:60]}...")
    print(f"  Integrity: {'✓ PASS' if recovered == sensor_data else '✗ FAIL'}")

    # X25519 key exchange simulation
    gateway = X25519KeyExchange()
    device = X25519KeyExchange()
    gw_shared = gateway.derive_shared_key(device.get_public_key_b64())
    dev_shared = device.derive_shared_key(gateway.get_public_key_b64())
    print(f"\n  Key Exchange: {'✓ Keys match' if gw_shared == dev_shared else '✗ Mismatch'}")

    print("══════════════════════════════════════════\n")
