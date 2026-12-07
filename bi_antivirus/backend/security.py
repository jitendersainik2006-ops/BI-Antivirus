"""
BI Antivirus - Centralized Backend Cryptography, Encryption-at-Rest,
Ed25519 Update Package Signing, and Admin Two-Factor Authentication (2FA).
"""

import base64
import ctypes
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import struct
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

logger = logging.getLogger("bi_antivirus.backend.security")

_ENC_MAGIC = b"BIENC1"
_SENSITIVE_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)(api[_-]?key|secret|password|totp_secret|signing_key|session_token|authorization|x-bi-api-key)\s*[:=]\s*['\"]?([^\s,'\";\}]+)"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9\-_\.=]+"),
]


def redact_sensitive_data(text: str) -> str:
    """Redact API keys, private keys, tokens, passwords, and TOTP secrets from log text."""
    if not text:
        return text
    sanitized = str(text)
    sanitized = _SENSITIVE_PATTERNS[0].sub("[REDACTED_PRIVATE_KEY]", sanitized)
    sanitized = _SENSITIVE_PATTERNS[1].sub(r"\1=[REDACTED]", sanitized)
    sanitized = _SENSITIVE_PATTERNS[2].sub("Bearer [REDACTED]", sanitized)
    return sanitized


def _dpapi_protect(raw_bytes: bytes) -> Optional[bytes]:
    """Protect bytes using Windows DPAPI when running on Windows."""
    if os.name != "nt":
        return None
    try:
        class DATA_BLOB(ctypes.Structure):
            _fields_ = [("cbData", ctypes.c_ulong), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        buf = (ctypes.c_ubyte * len(raw_bytes)).from_buffer_copy(raw_bytes)
        in_blob = DATA_BLOB(len(raw_bytes), buf)
        out_blob = DATA_BLOB()
        if crypt32.CryptProtectData(ctypes.byref(in_blob), "BI_BACKEND_KEY", None, None, None, 0, ctypes.byref(out_blob)):
            try:
                return ctypes.string_at(out_blob.pbData, out_blob.cbData)
            finally:
                kernel32.LocalFree(out_blob.pbData)
    except Exception as e:
        logger.debug("DPAPI protect unavailable: %s", redact_sensitive_data(str(e)))
    return None


def _dpapi_unprotect(enc_bytes: bytes) -> Optional[bytes]:
    """Unprotect Windows DPAPI-protected bytes."""
    if os.name != "nt":
        return None
    try:
        class DATA_BLOB(ctypes.Structure):
            _fields_ = [("cbData", ctypes.c_ulong), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        buf = (ctypes.c_ubyte * len(enc_bytes)).from_buffer_copy(enc_bytes)
        in_blob = DATA_BLOB(len(enc_bytes), buf)
        out_blob = DATA_BLOB()
        if crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob)):
            try:
                return ctypes.string_at(out_blob.pbData, out_blob.cbData)
            finally:
                kernel32.LocalFree(out_blob.pbData)
    except Exception as e:
        logger.debug("DPAPI unprotect unavailable: %s", redact_sensitive_data(str(e)))
    return None


class EncryptedAtRestStore:
    """AES-256-GCM authenticated encryption for sensitive backend data at rest."""

    def __init__(self, key_path: Optional[Path] = None, master_key: Optional[bytes] = None):
        self.key_path = Path(key_path) if key_path else None
        self._lock = threading.Lock()
        self._master_key = self._resolve_master_key(master_key)
        self._aesgcm = AESGCM(self._master_key)

    def _resolve_master_key(self, explicit_key: Optional[bytes]) -> bytes:
        if explicit_key is not None:
            if len(explicit_key) != 32:
                raise ValueError("Master key must be exactly 32 bytes for AES-256-GCM.")
            return explicit_key

        env_b64 = os.environ.get("BI_BACKEND_MASTER_KEY", "").strip()
        if env_b64:
            raw = base64.b64decode(env_b64)
            if len(raw) != 32:
                raise ValueError("BI_BACKEND_MASTER_KEY must decode to 32 bytes.")
            return raw

        if self.key_path and self.key_path.exists():
            raw_file = self.key_path.read_bytes()
            if raw_file.startswith(b"DPAPI1:"):
                unprotected = _dpapi_unprotect(raw_file[7:])
                if unprotected and len(unprotected) == 32:
                    return unprotected
            elif raw_file.startswith(b"RAW1:") and len(raw_file) == 37:
                return raw_file[5:]

        fresh_key = secrets.token_bytes(32)
        if self.key_path:
            self.key_path.parent.mkdir(parents=True, exist_ok=True)
            protected = _dpapi_protect(fresh_key)
            blob = (b"DPAPI1:" + protected) if protected else (b"RAW1:" + fresh_key)
            self.key_path.write_bytes(blob)
            try:
                os.chmod(self.key_path, 0o600)
            except Exception:
                pass
        return fresh_key

    def encrypt_bytes(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        """Encrypt bytes with AES-256-GCM and a fresh 96-bit random nonce."""
        nonce = secrets.token_bytes(12)
        ct = self._aesgcm.encrypt(nonce, plaintext, aad)
        return _ENC_MAGIC + nonce + ct

    def decrypt_bytes(self, blob: bytes, aad: bytes = b"") -> bytes:
        """Decrypt and authenticate AES-256-GCM payload; raises ValueError on tamper."""
        if not isinstance(blob, (bytes, bytearray)) or len(blob) < len(_ENC_MAGIC) + 12 + 16:
            raise ValueError("Encrypted payload is truncated or invalid.")
        if not blob.startswith(_ENC_MAGIC):
            raise ValueError("Invalid encrypted container header.")
        nonce = blob[len(_ENC_MAGIC):len(_ENC_MAGIC) + 12]
        ct = blob[len(_ENC_MAGIC) + 12:]
        try:
            return self._aesgcm.decrypt(nonce, ct, aad)
        except Exception as exc:
            raise ValueError("At-rest decryption authentication failed (data tampered or wrong key).") from exc

    def encrypt_json(self, data: Any, aad: bytes = b"") -> str:
        """Serialize JSON and encrypt at rest, returning a base64 string."""
        raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return base64.b64encode(self.encrypt_bytes(raw, aad=aad)).decode("ascii")

    def decrypt_json(self, token: str, aad: bytes = b"") -> Any:
        """Decrypt and deserialize an encrypted-at-rest JSON string."""
        blob = base64.b64decode(token.encode("ascii"))
        raw = self.decrypt_bytes(blob, aad=aad)
        return json.loads(raw.decode("utf-8"))


class Ed25519PackageVerifier:
    """Client-side asymmetric Ed25519 verifier (holds ONLY public keys, never private keys)."""

    def __init__(self, public_keys_pem: Optional[List[str]] = None):
        self._public_keys: List[Ed25519PublicKey] = []
        for pem in (public_keys_pem or []):
            self.add_trusted_public_key_pem(pem)

    def add_trusted_public_key_pem(self, pem_str: str) -> None:
        """Register a trusted Ed25519 public key PEM."""
        pub = serialization.load_pem_public_key(pem_str.encode("utf-8"))
        if not isinstance(pub, Ed25519PublicKey):
            raise ValueError("Trusted key must be an Ed25519 public key.")
        self._public_keys.append(pub)

    @property
    def trusted_key_count(self) -> int:
        return len(self._public_keys)

    @staticmethod
    def canonical_manifest(manifest: Dict[str, Any]) -> bytes:
        return json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @staticmethod
    def compute_payload_sha256(payload: Dict[str, Any]) -> str:
        payload_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(payload_bytes).hexdigest()

    def verify_package(
        self,
        package: Dict[str, Any],
        min_sequence: int = 0,
        now_ts: Optional[float] = None,
    ) -> Tuple[bool, str]:
        """
        Verify signed update package fail-closed:
        1. Required structure (manifest, payload, signature_ed25519)
        2. At least one trusted Ed25519 public key loaded
        3. Valid Ed25519 signature over canonical manifest
        4. Exact SHA-256 payload digest match
        5. Expiration check (if expires_at present)
        6. Monotonic anti-rollback sequence check (sequence > min_sequence)
        """
        if not isinstance(package, dict):
            return False, "Update package must be a JSON object."
        if not self._public_keys:
            return False, "No trusted Ed25519 public signing key is configured."

        manifest = package.get("manifest")
        payload = package.get("payload")
        sig_b64 = package.get("signature_ed25519")
        if not isinstance(manifest, dict) or not isinstance(payload, dict) or not sig_b64:
            return False, "Unsigned or malformed update package (missing manifest, payload, or Ed25519 signature)."

        try:
            sig_bytes = base64.b64decode(sig_b64.encode("ascii"), validate=True)
        except Exception:
            return False, "Malformed base64 Ed25519 signature."

        manifest_bytes = self.canonical_manifest(manifest)
        verified = False
        for pub in self._public_keys:
            try:
                pub.verify(sig_bytes, manifest_bytes)
                verified = True
                break
            except Exception:
                continue
        if not verified:
            return False, "Untrusted or invalid Ed25519 digital signature; package rejected."

        expected_sha = manifest.get("payload_sha256", "")
        actual_sha = self.compute_payload_sha256(payload)
        if not expected_sha or not hmac.compare_digest(str(expected_sha), actual_sha):
            return False, "Payload integrity check failed (SHA-256 mismatch)."

        expires_at = manifest.get("expires_at")
        current_time = now_ts if now_ts is not None else time.time()
        if expires_at is not None and current_time > float(expires_at):
            return False, f"Update package expired at {expires_at}."

        seq = manifest.get("sequence")
        if seq is None or not isinstance(seq, int):
            return False, "Update manifest missing monotonic integer sequence."
        if seq <= min_sequence:
            return False, f"Anti-rollback check failed: package sequence {seq} <= current sequence {min_sequence}."

        return True, "Signature and payload integrity verified."


class Ed25519PackageSigner:
    """Backend-only asymmetric Ed25519 signer; private key stored encrypted at rest."""

    def __init__(self, store: EncryptedAtRestStore, key_file: Optional[Path] = None):
        self.store = store
        self.key_file = Path(key_file) if key_file else None
        self._private_key: Ed25519PrivateKey
        self._previous_public_pems: List[str] = []
        self._load_or_create_keypair()

    def _load_or_create_keypair(self) -> None:
        if self.key_file and self.key_file.exists():
            enc_payload = json.loads(self.key_file.read_text(encoding="utf-8"))
            priv_pem = self.store.decrypt_json(enc_payload["encrypted_private_pem"], aad=b"ed25519_signing_key")
            self._private_key = serialization.load_pem_private_key(priv_pem.encode("utf-8"), password=None)
            self._previous_public_pems = enc_payload.get("previous_public_pems", [])
            return

        self._private_key = Ed25519PrivateKey.generate()
        self._persist_keypair()

    def _persist_keypair(self) -> None:
        if not self.key_file:
            return
        self.key_file.parent.mkdir(parents=True, exist_ok=True)
        priv_pem = self._private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("utf-8")
        record = {
            "encrypted_private_pem": self.store.encrypt_json(priv_pem, aad=b"ed25519_signing_key"),
            "public_key_pem": self.get_public_key_pem(),
            "previous_public_pems": self._previous_public_pems[-3:],
        }
        self.key_file.write_text(json.dumps(record, indent=2), encoding="utf-8")
        try:
            os.chmod(self.key_file, 0o600)
        except Exception:
            pass

    def get_public_key_pem(self) -> str:
        return self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")

    def get_trusted_public_keys_pem(self) -> List[str]:
        return [self.get_public_key_pem()] + list(self._previous_public_pems)

    def rotate_keypair(self) -> str:
        """Rotate signing keypair while retaining prior public key for staged verification."""
        self._previous_public_pems.insert(0, self.get_public_key_pem())
        self._previous_public_pems = self._previous_public_pems[:3]
        self._private_key = Ed25519PrivateKey.generate()
        self._persist_keypair()
        return self.get_public_key_pem()

    def sign_package(
        self,
        version: str,
        sequence: int,
        signatures: List[Dict[str, Any]],
        cve_advisories: Optional[List[Dict[str, Any]]] = None,
        domain_reputations: Optional[List[str]] = None,
        channel: str = "WEEKLY",
        stage: str = "GA",
        emergency: bool = False,
        ttl_seconds: Optional[float] = None,
        publisher: str = "BI Antivirus Central Security Authority",
    ) -> Dict[str, Any]:
        """Build and digitally sign a threat definition update package using Ed25519."""
        payload = {
            "signatures": signatures,
            "cve_advisories": cve_advisories or [],
            "domain_reputations": domain_reputations or [],
        }
        payload_sha256 = Ed25519PackageVerifier.compute_payload_sha256(payload)
        now_ts = int(time.time())
        manifest = {
            "feed_id": "BI_CENTRAL_DEFINITIONS",
            "version": version,
            "sequence": int(sequence),
            "channel": channel.upper(),
            "stage": stage.upper(),
            "emergency": bool(emergency),
            "publisher": publisher,
            "timestamp": now_ts,
            "expires_at": int(now_ts + ttl_seconds) if ttl_seconds else None,
            "signatures_count": len(signatures),
            "advisories_count": len(cve_advisories or []),
            "payload_sha256": payload_sha256,
            "signature_alg": "Ed25519",
        }
        manifest_bytes = Ed25519PackageVerifier.canonical_manifest(manifest)
        sig_b64 = base64.b64encode(self._private_key.sign(manifest_bytes)).decode("ascii")
        return {
            "manifest": manifest,
            "signature_ed25519": sig_b64,
            "payload": payload,
        }


def generate_totp_secret(num_bytes: int = 20) -> str:
    """Generate a base32-encoded RFC 6238 TOTP secret."""
    return base64.b32encode(secrets.token_bytes(num_bytes)).decode("ascii").rstrip("=")


def compute_totp(secret_b32: str, for_time: Optional[float] = None, period: int = 30, digits: int = 6) -> str:
    """Compute a 6-digit RFC 6238 TOTP code using HMAC-SHA1."""
    padded = secret_b32.strip().upper().replace(" ", "")
    padded += "=" * ((8 - len(padded) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    counter = int((for_time if for_time is not None else time.time()) // period)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code_int).zfill(digits)


def verify_totp(secret_b32: str, code: str, for_time: Optional[float] = None, drift_steps: int = 1, period: int = 30) -> bool:
    """Verify a TOTP code within +/- drift_steps 30-second windows using constant-time comparison."""
    cleaned = str(code or "").strip().replace(" ", "")
    if not cleaned.isdigit() or len(cleaned) != 6:
        return False
    base_ts = for_time if for_time is not None else time.time()
    for step in range(-drift_steps, drift_steps + 1):
        candidate = compute_totp(secret_b32, for_time=base_ts + (step * period), period=period)
        if hmac.compare_digest(cleaned, candidate):
            return True
    return False


def get_totp_provisioning_uri(username: str, secret_b32: str, issuer: str = "BI Antivirus Central") -> str:
    """Generate an otpauth:// URI compatible with Google Authenticator, Authy, and hardware TOTP apps."""
    label = f"{quote(issuer)}:{quote(username)}"
    return f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"


class AdminAuth2FAManager:
    """
    Manages backend administrator accounts with PBKDF2 password hashing,
    encrypted-at-rest TOTP 2FA secrets, single-use backup recovery codes,
    brute-force lockout protection, and short-lived HMAC-signed sessions.
    """

    def __init__(
        self,
        store: EncryptedAtRestStore,
        auth_state_path: Optional[Path] = None,
        max_failed_attempts: int = 5,
        lockout_seconds: int = 300,
        session_ttl_seconds: int = 1800,
    ):
        self.store = store
        self.auth_state_path = Path(auth_state_path) if auth_state_path else None
        self.max_failed_attempts = max_failed_attempts
        self.lockout_seconds = lockout_seconds
        self.session_ttl_seconds = session_ttl_seconds
        self._lock = threading.Lock()
        self._admins: Dict[str, Dict[str, Any]] = {}
        self._sessions: Dict[str, Dict[str, Any]] = {}
        self._challenges: Dict[str, Dict[str, Any]] = {}
        self._session_secret = secrets.token_bytes(32)
        self._load_state()

    def _load_state(self) -> None:
        if not self.auth_state_path or not self.auth_state_path.exists():
            return
        try:
            wrapper = json.loads(self.auth_state_path.read_text(encoding="utf-8"))
            self._admins = self.store.decrypt_json(wrapper["encrypted_admins"], aad=b"admin_accounts_v1")
        except Exception as e:
            logger.error("Failed loading encrypted admin store: %s", redact_sensitive_data(str(e)))
            self._admins = {}

    def _save_state(self) -> None:
        if not self.auth_state_path:
            return
        self.auth_state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "encrypted_admins": self.store.encrypt_json(self._admins, aad=b"admin_accounts_v1"),
            "updated_at": time.time(),
        }
        self.auth_state_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        try:
            os.chmod(self.auth_state_path, 0o600)
        except Exception:
            pass

    @staticmethod
    def _hash_password(password: str, salt_hex: str) -> str:
        return hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt_hex.encode("utf-8"),
            200_000,
        ).hex()

    def create_admin(
        self,
        username: str,
        password: str,
        role: str = "SUPER_ADMIN",
        totp_secret: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Create an admin account with mandatory TOTP 2FA secret and 8 backup recovery codes."""
        uname = username.strip().lower()
        if not uname or len(password) < 10:
            raise ValueError("Admin username required and password must be at least 10 characters.")
        if role not in ("SUPER_ADMIN", "SEC_OPS", "AUDITOR"):
            raise ValueError("Invalid admin role.")

        salt = secrets.token_hex(16)
        secret_b32 = totp_secret or generate_totp_secret()
        backup_codes = [f"{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}" for _ in range(8)]
        backup_hashes = [hashlib.sha256(c.encode("utf-8")).hexdigest() for c in backup_codes]

        with self._lock:
            self._admins[uname] = {
                "username": uname,
                "role": role,
                "salt": salt,
                "password_hash": self._hash_password(password, salt),
                "totp_secret_enc": self.store.encrypt_json(secret_b32, aad=f"totp:{uname}".encode("utf-8")),
                "backup_code_hashes": backup_hashes,
                "failed_attempts": 0,
                "locked_until": 0.0,
                "created_at": time.time(),
            }
            self._save_state()

        return {
            "username": uname,
            "role": role,
            "totp_secret": secret_b32,
            "provisioning_uri": get_totp_provisioning_uri(uname, secret_b32),
            "backup_codes": backup_codes,
        }

    def _record_failure(self, admin: Dict[str, Any]) -> None:
        admin["failed_attempts"] = int(admin.get("failed_attempts", 0)) + 1
        if admin["failed_attempts"] >= self.max_failed_attempts:
            admin["locked_until"] = time.time() + self.lockout_seconds
        self._save_state()

    def begin_login(self, username: str, password: str) -> Tuple[bool, Dict[str, Any]]:
        """Step 1 of Admin Login: verify password and issue short-lived 2FA challenge."""
        uname = username.strip().lower()
        with self._lock:
            admin = self._admins.get(uname)
            if not admin:
                return False, {"error": "Invalid credentials."}

            now = time.time()
            if float(admin.get("locked_until", 0.0)) > now:
                remaining = int(admin["locked_until"] - now)
                return False, {"error": f"Account temporarily locked due to failed attempts. Retry in {remaining}s."}

            expected = self._hash_password(password, admin["salt"])
            if not hmac.compare_digest(expected, admin["password_hash"]):
                self._record_failure(admin)
                return False, {"error": "Invalid credentials."}

            challenge_id = secrets.token_urlsafe(24)
            self._challenges[challenge_id] = {
                "username": uname,
                "expires_at": now + 300.0,
            }
            return True, {
                "requires_2fa": True,
                "challenge_token": challenge_id,
                "expires_in": 300,
            }

    def complete_2fa(
        self,
        challenge_token: str,
        totp_code: Optional[str] = None,
        backup_code: Optional[str] = None,
        now_ts: Optional[float] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        """Step 2 of Admin Login: verify TOTP or single-use backup recovery code and issue 2FA session."""
        now = now_ts if now_ts is not None else time.time()
        with self._lock:
            challenge = self._challenges.get(challenge_token)
            if not challenge or float(challenge["expires_at"]) < time.time():
                self._challenges.pop(challenge_token, None)
                return False, {"error": "2FA challenge expired or invalid."}

            uname = challenge["username"]
            admin = self._admins.get(uname)
            if not admin:
                return False, {"error": "Admin account not found."}

            if float(admin.get("locked_until", 0.0)) > time.time():
                return False, {"error": "Account is temporarily locked."}

            verified = False
            used_backup = False
            if totp_code:
                secret_b32 = self.store.decrypt_json(admin["totp_secret_enc"], aad=f"totp:{uname}".encode("utf-8"))
                verified = verify_totp(secret_b32, totp_code, for_time=now)
            elif backup_code:
                code_hash = hashlib.sha256(backup_code.strip().upper().encode("utf-8")).hexdigest()
                for idx, stored_hash in enumerate(admin.get("backup_code_hashes", [])):
                    if hmac.compare_digest(code_hash, stored_hash):
                        verified = True
                        used_backup = True
                        admin["backup_code_hashes"].pop(idx)
                        break

            if not verified:
                self._record_failure(admin)
                return False, {"error": "Invalid 2FA verification code."}

            self._challenges.pop(challenge_token, None)
            admin["failed_attempts"] = 0
            admin["locked_until"] = 0.0
            self._save_state()

            session_id = secrets.token_urlsafe(32)
            sig = hmac.new(self._session_secret, session_id.encode("utf-8"), hashlib.sha256).hexdigest()
            signed_token = f"{session_id}.{sig}"
            issued_at = time.time()
            expires_at = issued_at + self.session_ttl_seconds
            self._sessions[session_id] = {
                "session_id": session_id,
                "username": uname,
                "role": admin["role"],
                "2fa_verified": True,
                "used_backup_code": used_backup,
                "issued_at": issued_at,
                "expires_at": expires_at,
            }
            return True, {
                "session_token": signed_token,
                "username": uname,
                "role": admin["role"],
                "2fa_verified": True,
                "expires_at": expires_at,
            }

    def validate_2fa_session(
        self,
        session_token: str,
        required_roles: Optional[List[str]] = None,
    ) -> Tuple[bool, Optional[Dict[str, Any]], str]:
        """Validate signed admin session token and ensure 2FA verification was completed."""
        if not session_token or "." not in session_token:
            return False, None, "Missing or malformed admin session token."
        session_id, sig = session_token.rsplit(".", 1)
        expected_sig = hmac.new(self._session_secret, session_id.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return False, None, "Session token signature invalid."

        with self._lock:
            sess = self._sessions.get(session_id)
            if not sess:
                return False, None, "Session not found or revoked."
            if time.time() > float(sess["expires_at"]):
                self._sessions.pop(session_id, None)
                return False, None, "Admin session expired."
            if not sess.get("2fa_verified"):
                return False, None, "Two-factor authentication required."
            if required_roles and sess["role"] not in required_roles:
                return False, None, f"Role {sess['role']} lacks permission for this action."
            return True, dict(sess), "Authenticated"

    def revoke_session(self, session_token: str) -> bool:
        """Invalidate an active admin session."""
        if not session_token or "." not in session_token:
            return False
        session_id = session_token.rsplit(".", 1)[0]
        with self._lock:
            return self._sessions.pop(session_id, None) is not None
