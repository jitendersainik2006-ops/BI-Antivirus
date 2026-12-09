"""
BI Antivirus - Central Licensing & Feature Entitlement System
=============================================================
Enforces Free vs Premium edition policies, configurable daily scan allowances,
tamper-evident local entitlement verification, and cryptographically secure
asymmetric license verification (RSA-2048 with SHA-256 PKCS#1 v1.5).

SECURITY ARCHITECTURE & NON-TAMPERING GUARANTEES:
  1. Asymmetric Cryptography:
     - The private signing key (`license_private_key.pem`) resides strictly on
       offline administrative systems (in `scripts/issuer/`) and is NEVER bundled
       into client installers, portable packages, or APKs.
     - Distributed Windows and Android clients contain ONLY the corresponding
       RSA-2048 public key and perform local, offline verification.
     - Reverse engineering or decompiling the client yields only public verification
       parameters; an adversary CANNOT forge valid license tokens.

  2. Local Entitlement Integrity:
     - On load and application startup, active Premium entitlements are re-validated
       against the embedded RSA public key.
     - Out-of-band modification of the local entitlement cache (`license_entitlement.json`)
       or SharedPreferences is detected, causing immediate safe fallback to Free tier.

  3. Offline Quota & Trust Boundaries:
     - Free edition daily scan limits (5 scans/day) and local midnight resets are
       managed client-side.
     - Documented Boundary: On an offline machine without a hardware monotonic clock
       or network time server, local OS clock manipulation or administrator-level cache
       deletion can reset the daily scan counter. This is a known, inescapable constraint
       of offline client-side metering without kernel-enforced hardware security.
"""

import os
import json
import time
import base64
import hmac
import hashlib
import datetime
from pathlib import Path
from typing import Dict, Any, Optional, Tuple

from bi_antivirus.config import (
    DATA_DIR,
    EDITION_FREE,
    EDITION_PREMIUM,
    SCAN_TYPE_QUICK,
    SCAN_TYPE_FULL,
    SCAN_TYPE_CUSTOM,
    SCAN_TYPE_DEEP,
    DEFAULT_MAX_FREE_SCANS_PER_DAY,
    LICENSE_ENTITLEMENT_PATH,
    load_settings,
)

# =============================================================================
# Asymmetric Public Key (RSA-2048 / SHA-256 PKCS#1 v1.5)
# Public verification key embedded in client — NO private signing keys are distributed!
# =============================================================================
ISSUER_RSA_PUBLIC_MODULUS_HEX = (
    "ace564f619faa14d4b4b083b67f14db7a8957d46339f21968189546d2adef1c5"
    "91ac6e7a8d290d50e4ae336b9c03b29278793f9d2e293a47dc815bc71e47d393"
    "88aa7169205a7a65529bb64419e83b02743094710eea32f7b89bfd1db5423451"
    "d961302fe3848843c0351adeb2eaf632414f2d48fa8a82dc912bf0016b457646"
    "e410a385f28712b5d2c1c77cd6de147830ec8b78c3b557691a30610b5b1d7905"
    "202d8220d28d0fc5b0fc57e8f75cf5c6218c1e2febfc43f69b6df0b7d919ac0d"
    "f9608c413e0e85b4096bfd790b7840e9315a1e5d9e833066bc2ba1664b7ca971"
    "e7fd8760ff6bc994bd9d016066f658b30c57d0bf5ac0b5f1fe6110aab7a6aec3"
)
ISSUER_RSA_PUBLIC_EXPONENT = 65537

# ASN.1 DigestInfo prefix for SHA-256
_ASN1_SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def _b64url_decode(s: str) -> bytes:
    """Decode base64url string with flexible padding."""
    s = s.replace("-", "+").replace("_", "/")
    pad = 4 - (len(s) % 4)
    if pad != 4:
        s += "=" * pad
    return base64.b64decode(s)


def _b64url_encode(b: bytes) -> str:
    """Encode bytes to unpadded base64url string."""
    return base64.b64encode(b).decode("utf-8").replace("+", "-").replace("/", "_").rstrip("=")


def verify_rsa_signature(payload_bytes: bytes, sig_bytes: bytes) -> bool:
    """
    Verify RSA-2048 PKCS#1 v1.5 with SHA-256 signature using Python built-in big-int pow().
    Requires zero third-party cryptography libraries.
    """
    if len(sig_bytes) != 256:
        return False
    try:
        n = int(ISSUER_RSA_PUBLIC_MODULUS_HEX, 16)
        e = ISSUER_RSA_PUBLIC_EXPONENT
        s = int.from_bytes(sig_bytes, "big")
        if s <= 0 or s >= n:
            return False

        # Modular exponentiation: m = s^e mod n
        m = pow(s, e, n)
        m_bytes = m.to_bytes(256, "big")

        # Expected PKCS#1 v1.5 padded SHA-256 digest
        h = hashlib.sha256(payload_bytes).digest()
        ps_len = 256 - 3 - len(_ASN1_SHA256_PREFIX) - len(h)
        expected = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + _ASN1_SHA256_PREFIX + h

        return hmac.compare_digest(m_bytes, expected)
    except Exception:
        return False


def validate_license_token(token: str) -> Tuple[bool, str, Dict[str, Any], str]:
    """
    Cryptographic verification of an asymmetric RSA-2048 signed license token.
    Format: BI-LIC-V2.<base64url_payload>.<base64url_signature>
    Returns: (is_valid: bool, tier: str, payload_dict: dict, message: str)
    """
    if not token or not isinstance(token, str):
        return False, "", {}, "Empty or invalid license token string."

    clean_token = token.strip()
    if not clean_token.startswith("BI-LIC-V2."):
        return False, "", {}, "Invalid token format. Expected BI-LIC-V2.<payload>.<sig>"

    parts = clean_token.split(".")
    if len(parts) != 3:
        return False, "", {}, "Malformed license token: expected 3 dot-separated segments."

    try:
        payload_bytes = _b64url_decode(parts[1])
        sig_bytes = _b64url_decode(parts[2])
    except Exception:
        return False, "", {}, "Failed to decode base64url token segments."

    if not verify_rsa_signature(payload_bytes, sig_bytes):
        return False, "", {}, "Cryptographic signature validation failed. Token is invalid, modified, or forged."

    try:
        payload = json.loads(payload_bytes.decode("utf-8"))
    except Exception:
        return False, "", {}, "License token payload is not valid JSON."

    if payload.get("product") != "BI-ANTIVIRUS":
        return False, "", payload, "License product mismatch: token is not for BI Antivirus."

    tier = payload.get("tier", "").upper()
    if tier not in (EDITION_PREMIUM, "ENTERPRISE"):
        return False, "", payload, f"License tier '{tier}' does not grant Premium access."

    expires_at = payload.get("expires_at", 0)
    issued_at = payload.get("issued_at", 0)
    now = int(time.time())

    # Validate timestamps safely (guard against malformed/non-numeric or future-dated anomalies)
    try:
        if expires_at is not None and expires_at != 0:
            expires_at = int(expires_at)
            if expires_at < 0:
                return False, tier, payload, "Invalid license expiration timestamp."
        if issued_at is not None and issued_at != 0:
            issued_at = int(issued_at)
            # Allow up to 24h clock skew for newly issued tokens
            if issued_at > now + 86400:
                return False, tier, payload, "System clock anomaly or future-dated license token."
            if expires_at and expires_at > 0 and expires_at < issued_at:
                return False, tier, payload, "Malformed license: expiration precedes issue date."
    except (TypeError, ValueError):
        return False, tier, payload, "Malformed license timestamp fields."

    if expires_at and expires_at > 0 and now > expires_at:
        exp_date = datetime.datetime.fromtimestamp(expires_at).strftime("%Y-%m-%d")
        return False, tier, payload, f"License expired on {exp_date}."

    issued_to = payload.get("issued_to", "Registered Endpoint")
    return True, tier, payload, f"Valid {tier} license issued to {issued_to}."


def validate_license_key(key: str) -> Tuple[bool, str, str]:
    """
    Production cryptographic license validator.
    Enforces asymmetric RSA-2048 signed tokens (`BI-LIC-V2.<payload>.<signature>`).
    Unsigned legacy `BI-PREM-*` / `BI-ENTP-*` keys are strictly rejected.
    Returns: (is_valid: bool, tier: str, message: str)
    """
    if not key or not isinstance(key, str):
        return False, "", "Empty or invalid license token string."

    clean_token = key.strip()
    if clean_token.startswith("BI-LIC-V2."):
        ok, tier, _, msg = validate_license_token(clean_token)
        return ok, tier, msg

    clean_upper = clean_token.upper()
    if clean_upper.startswith("BI-PREM-") or clean_upper.startswith("BI-ENTP-"):
        return False, "", (
            "Unsigned legacy license keys are no longer accepted. "
            "Please enter a cryptographically signed BI-LIC-V2 license token."
        )

    return False, "", "Invalid license format. Expected a signed BI-LIC-V2.<payload>.<signature> token."


def generate_license_key(tier: str = "PREMIUM", seed: Optional[str] = None) -> str:
    """Deprecated unsigned key format helper (kept only for negative-test fixture generation)."""
    prefix = "BI-PREM" if tier.upper() == "PREMIUM" else "BI-ENTP"
    rnd = (hashlib.sha256(seed.encode()).hexdigest() if seed else os.urandom(8).hex()).upper()
    return f"{prefix}-7170-{rnd[:4]}-{rnd[4:8]}-CAFE"


class PaymentVerificationClient:
    """
    Server-side payment receipt verification contract.
    Never unlocks Premium based on a client-side UI event or unverified receipt.
    Requires a configured trusted verification endpoint (BI_PAYMENT_VERIFY_URL)
    that returns a cryptographically signed BI-LIC-V2.* token upon verified payment.
    """

    def __init__(self, endpoint_url: Optional[str] = None, transactions_path: Optional[Path] = None):
        self.endpoint_url = (endpoint_url or os.environ.get("BI_PAYMENT_VERIFY_URL", "")).strip()
        self.transactions_path = Path(transactions_path or (DATA_DIR / "payment_transactions.json"))

    def is_configured(self) -> bool:
        return bool(self.endpoint_url and self.endpoint_url.startswith("https://"))

    def _load_transactions(self) -> list:
        if not self.transactions_path.exists():
            return []
        try:
            data = json.loads(self.transactions_path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def _save_transaction(self, receipt_id: str, plan_id: str, status: str, message: str) -> None:
        txs = self._load_transactions()
        txs.insert(0, {
            "transaction_id": receipt_id.strip(),
            "plan_id": plan_id,
            "status": status,
            "message": message,
            "timestamp": int(time.time()),
        })
        self.transactions_path.parent.mkdir(parents=True, exist_ok=True)
        self.transactions_path.write_text(json.dumps(txs[:100], indent=2), encoding="utf-8")

    def get_transaction_history(self) -> list:
        return self._load_transactions()

    def is_duplicate_receipt(self, receipt_id: str) -> bool:
        clean = (receipt_id or "").strip()
        if not clean:
            return False
        return any(tx.get("transaction_id") == clean and tx.get("status") == "VERIFIED" for tx in self._load_transactions())

    def verify_receipt(self, plan_id: str, receipt_id: str) -> Dict[str, Any]:
        """
        Verify a payment receipt with the trusted backend.
        Enforces duplicate receipt protection, never stores raw card data,
        and never fabricates payment success when unconfigured.
        """
        plan_clean = (plan_id or "").strip().lower()
        if plan_clean not in ("monthly", "yearly"):
            return {
                "status": "INVALID_PLAN",
                "verified": False,
                "message": "Invalid subscription plan. Select 'monthly' or 'yearly'.",
                "license_token": None,
            }

        if not self.is_configured():
            return {
                "status": "INTEGRATION_READY",
                "verified": False,
                "message": (
                    "Online payment verification backend is not configured in this offline build "
                    "(set HTTPS BI_PAYMENT_VERIFY_URL to enable server-side receipt verification). "
                    "Please activate using an official RSA-2048 signed BI-LIC-V2 license token."
                ),
                "license_token": None,
            }

        if not receipt_id or not receipt_id.strip():
            return {
                "status": "MISSING_RECEIPT",
                "verified": False,
                "message": "A valid payment receipt or order reference is required.",
                "license_token": None,
            }

        clean_receipt = receipt_id.strip()
        if self.is_duplicate_receipt(clean_receipt):
            return {
                "status": "DUPLICATE_TRANSACTION",
                "verified": False,
                "message": f"Receipt '{clean_receipt}' was already verified and processed.",
                "license_token": None,
            }

        try:
            import urllib.request
            req = urllib.request.Request(
                self.endpoint_url,
                data=json.dumps({"plan_id": plan_clean, "receipt_id": clean_receipt}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                token = body.get("license_token")
                srv_status = str(body.get("status", "")).upper()
                if body.get("verified") and token:
                    msg = body.get("message", "Payment receipt verified by server.")
                    self._save_transaction(clean_receipt, plan_clean, "VERIFIED", msg)
                    return {
                        "status": "VERIFIED",
                        "verified": True,
                        "message": msg,
                        "license_token": token,
                    }
                if srv_status == "PENDING":
                    msg = body.get("message", "Payment is pending confirmation from provider.")
                    self._save_transaction(clean_receipt, plan_clean, "PENDING", msg)
                    return {"status": "PENDING", "verified": False, "message": msg, "license_token": None}
                msg = body.get("message", "Server rejected payment receipt.")
                self._save_transaction(clean_receipt, plan_clean, "FAILED", msg)
                return {
                    "status": "REJECTED",
                    "verified": False,
                    "message": msg,
                    "license_token": None,
                }
        except Exception as e:
            return {
                "status": "BACKEND_UNAVAILABLE",
                "verified": False,
                "message": f"Unable to reach payment verification server: {e}",
                "license_token": None,
            }

    def restore_purchase(self, receipt_or_token: str, plan_id: str = "yearly") -> Dict[str, Any]:
        """Restore Premium membership via a signed BI-LIC-V2 token or server-verified receipt."""
        clean = (receipt_or_token or "").strip()
        if clean.startswith("BI-LIC-V2."):
            valid, tier, payload, msg = validate_license_token(clean)
            if valid and tier == EDITION_PREMIUM:
                return {"status": "RESTORED", "verified": True, "message": msg, "license_token": clean}
            return {"status": "INVALID_TOKEN", "verified": False, "message": msg, "license_token": None}
        return self.verify_receipt(plan_id=plan_id, receipt_id=clean)


class LicenseManager:
    """
    Manages edition state, subscription start/expiry lifecycle, membership history,
    daily scan usage counters, and tamper-resistant local cache.
    Re-verifies asymmetric cryptographic signatures on all stored entitlements.
    """

    def __init__(self, entitlement_path: Optional[Path] = None):
        self.entitlement_path = entitlement_path or LICENSE_ENTITLEMENT_PATH
        self.payment_client = PaymentVerificationClient()
        self._state: Dict[str, Any] = {
            "edition": EDITION_FREE,
            "license_key": None,
            "license_id": None,
            "issued_to": None,
            "plan_type": "FREE",
            "activated_at": None,
            "expires_at": None,
            "scans_used_today": 0,
            "last_reset_date": datetime.date.today().isoformat(),
            "max_free_scans_per_day": DEFAULT_MAX_FREE_SCANS_PER_DAY,
            "tamper_detected": False,
            "membership_history": [],
        }
        self.load_entitlement()

    def _append_history(self, event: str, edition: str, details: str, license_id: Optional[str] = None, expires_at: Optional[int] = None) -> None:
        history = self._state.setdefault("membership_history", [])
        history.append({
            "timestamp": time.time(),
            "date": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "event": event,
            "edition": edition,
            "license_id": license_id,
            "expires_at": expires_at,
            "details": details,
        })
        if len(history) > 50:
            self._state["membership_history"] = history[-50:]

    @staticmethod
    def _infer_plan_type(issued_at: Optional[int], expires_at: Optional[int]) -> str:
        if not expires_at or expires_at <= 0:
            return "PERPETUAL"
        base = issued_at if (issued_at and issued_at > 0) else int(time.time())
        days = max(0, (expires_at - base) / 86400.0)
        if days <= 45:
            return "MONTHLY"
        if days >= 300:
            return "YEARLY"
        return f"{int(round(days))}-DAY"

    def load_entitlement(self) -> None:
        """Load and cryptographically verify the local entitlement file."""
        settings = load_settings()
        self._state["max_free_scans_per_day"] = settings.get("max_free_scans_per_day", DEFAULT_MAX_FREE_SCANS_PER_DAY)

        if not self.entitlement_path.exists():
            self._check_daily_reset()
            self.save_entitlement()
            return

        try:
            with open(self.entitlement_path, "r", encoding="utf-8") as f:
                data = json.load(f)

            history = data.get("membership_history", [])
            if isinstance(history, list):
                self._state["membership_history"] = history[-50:]

            active_key = data.get("license_key")
            stored_edition = data.get("edition", EDITION_FREE)

            # Security verification: If stored as Premium, re-verify the RSA-2048 token
            if stored_edition in (EDITION_PREMIUM, "ENTERPRISE"):
                if not active_key or not str(active_key).strip().startswith("BI-LIC-V2."):
                    self._state["edition"] = EDITION_FREE
                    self._state["license_key"] = None
                    self._state["license_id"] = None
                    self._state["issued_to"] = None
                    self._state["plan_type"] = "FREE"
                    self._state["activated_at"] = None
                    self._state["expires_at"] = None
                    self._state["tamper_detected"] = True
                    self._append_history("TAMPER_REVERT", EDITION_FREE, "Unsigned or missing license token detected on load.")
                    self._check_daily_reset()
                    self.save_entitlement()
                    return

                is_valid, tier, payload, msg = validate_license_token(active_key)
                if not is_valid:
                    # Tamper detected or license invalid/expired: revert to Free safely
                    is_expired = "expired" in msg.lower()
                    self._state["edition"] = EDITION_FREE
                    self._state["license_key"] = None
                    self._state["license_id"] = None
                    self._state["issued_to"] = None
                    self._state["plan_type"] = "FREE"
                    self._state["activated_at"] = None
                    self._state["expires_at"] = None
                    self._state["tamper_detected"] = not is_expired
                    self._append_history(
                        "EXPIRED" if is_expired else "TAMPER_REVERT",
                        EDITION_FREE,
                        msg,
                        license_id=payload.get("license_id") if isinstance(payload, dict) else None,
                    )
                    self._check_daily_reset()
                    self.save_entitlement()
                    return

                exp_val = payload.get("expires_at")
                iss_val = payload.get("issued_at")
                self._state["edition"] = tier
                self._state["license_key"] = active_key
                self._state["license_id"] = payload.get("license_id")
                self._state["issued_to"] = payload.get("issued_to", "Registered Endpoint")
                self._state["plan_type"] = self._infer_plan_type(iss_val, exp_val)
                self._state["activated_at"] = data.get("activated_at") or iss_val or time.time()
                self._state["expires_at"] = int(exp_val) if exp_val else None
                self._state["tamper_detected"] = False
            else:
                self._state["edition"] = EDITION_FREE
                self._state["license_key"] = None
                self._state["license_id"] = None
                self._state["issued_to"] = None
                self._state["plan_type"] = "FREE"
                self._state["activated_at"] = None
                self._state["expires_at"] = None
                self._state["tamper_detected"] = False

            # Restore daily scan usage with validation
            self._state["scans_used_today"] = max(0, int(data.get("scans_used_today", 0)))
            self._state["last_reset_date"] = data.get("last_reset_date", datetime.date.today().isoformat())
            self._check_daily_reset()
        except Exception:
            self._state["edition"] = EDITION_FREE
            self._state["license_key"] = None
            self._state["tamper_detected"] = True
            self._check_daily_reset()
            self.save_entitlement()

    def save_entitlement(self) -> bool:
        """Persist current entitlement state and membership history to disk."""
        try:
            payload = {
                "edition": self._state["edition"],
                "license_key": self._state["license_key"],
                "license_id": self._state.get("license_id"),
                "issued_to": self._state.get("issued_to"),
                "plan_type": self._state.get("plan_type", "FREE"),
                "activated_at": self._state["activated_at"],
                "expires_at": self._state["expires_at"],
                "scans_used_today": self._state["scans_used_today"],
                "last_reset_date": self._state["last_reset_date"],
                "max_free_scans_per_day": self._state["max_free_scans_per_day"],
                "membership_history": self._state.get("membership_history", []),
                "updated_at": time.time(),
            }

            self.entitlement_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.entitlement_path, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=4)
            return True
        except Exception:
            return False

    def _check_subscription_expiry(self) -> None:
        """Automatically downgrade active Premium subscription if expires_at has passed."""
        if self._state.get("edition") in (EDITION_PREMIUM, "ENTERPRISE"):
            expires_at = self._state.get("expires_at")
            if expires_at is not None and expires_at > 0 and time.time() > expires_at:
                exp_date = datetime.datetime.fromtimestamp(expires_at).strftime("%Y-%m-%d")
                old_id = self._state.get("license_id")
                self._state["edition"] = EDITION_FREE
                self._state["license_key"] = None
                self._state["license_id"] = None
                self._state["issued_to"] = None
                self._state["plan_type"] = "FREE"
                self._state["activated_at"] = None
                self._state["expires_at"] = None
                self._append_history("EXPIRED", EDITION_FREE, f"Subscription expired automatically on {exp_date}.", license_id=old_id, expires_at=expires_at)
                self.save_entitlement()

    def _check_daily_reset(self) -> None:
        """Reset scan allowance if today is a new calendar day (handles clock rollback safely)."""
        today_str = datetime.date.today().isoformat()
        last_str = self._state.get("last_reset_date")
        if last_str != today_str:
            try:
                last_date = datetime.date.fromisoformat(str(last_str))
                if datetime.date.today() < last_date:
                    # Clock moved backwards: do not grant extra free scans by rolling back date
                    return
            except Exception:
                pass
            self._state["scans_used_today"] = 0
            self._state["last_reset_date"] = today_str

    def get_edition(self) -> str:
        """Return current active edition: FREE or PREMIUM."""
        self._check_subscription_expiry()
        self._check_daily_reset()
        return self._state.get("edition", EDITION_FREE)

    def is_premium(self) -> bool:
        """Return True if user holds active, non-expired Premium entitlement."""
        return self.get_edition() in (EDITION_PREMIUM, "ENTERPRISE")

    def get_remaining_scans(self) -> int:
        """
        Return remaining scans for today.
        Returns -1 for unlimited (Premium).
        """
        if self.is_premium():
            return -1
        self._check_daily_reset()
        max_scans = self._state.get("max_free_scans_per_day", DEFAULT_MAX_FREE_SCANS_PER_DAY)
        used = self._state.get("scans_used_today", 0)
        return max(0, max_scans - used)

    def get_seconds_until_reset(self) -> int:
        """Calculate seconds until midnight local time."""
        now = datetime.datetime.now()
        tomorrow = now.date() + datetime.timedelta(days=1)
        midnight = datetime.datetime.combine(tomorrow, datetime.time.min)
        return int((midnight - now).total_seconds())

    def can_perform_scan(self, scan_type: str = SCAN_TYPE_QUICK) -> Tuple[bool, str]:
        """
        Enforce scan policy according to edition rules.
        Returns: (allowed: bool, explanation_or_error_msg: str)
        """
        self._check_subscription_expiry()
        self._check_daily_reset()

        # Rule 1: Deep Scan is strictly a Premium feature
        if scan_type.upper() == SCAN_TYPE_DEEP:
            if not self.is_premium():
                return False, (
                    "Deep Scan is an exclusive BI Antivirus Premium capability.\n"
                    "It performs comprehensive recursive heuristics, ransomware indicator parsing, "
                    "and PE deep classification.\n\n"
                    "Upgrade to Premium to unlock Deep Scan."
                )
            return True, ""

        # Rule 2: Premium users have unlimited Quick, Full, and Custom scans
        if self.is_premium():
            return True, ""

        # Rule 3: Free users have a daily scan quota
        max_scans = self._state.get("max_free_scans_per_day", DEFAULT_MAX_FREE_SCANS_PER_DAY)
        used = self._state.get("scans_used_today", 0)

        if used >= max_scans:
            secs = self.get_seconds_until_reset()
            hours = secs // 3600
            mins = (secs % 3600) // 60
            return False, (
                f"Free edition daily scan allowance reached ({used}/{max_scans} scans used today).\n"
                f"Your scan allowance resets in {hours}h {mins}m at midnight.\n\n"
                "Activate BI Antivirus Premium for unlimited real-time scanning."
            )

        return True, ""

    def record_scan_performed(self, scan_type: str) -> None:
        """Increment scan counter and persist state."""
        self._check_subscription_expiry()
        self._check_daily_reset()
        if not self.is_premium():
            self._state["scans_used_today"] = self._state.get("scans_used_today", 0) + 1
            self.save_entitlement()

    def activate(self, license_key: str) -> Tuple[bool, str]:
        """
        Cryptographically validate and apply an asymmetric RSA-2048 BI-LIC-V2 token.
        Returns: (success: bool, user_message: str)
        """
        if not license_key or not isinstance(license_key, str) or not license_key.strip().startswith("BI-LIC-V2."):
            ok, _, msg = validate_license_key(license_key)
            return False, msg

        is_valid, tier, payload, msg = validate_license_token(license_key)
        if not is_valid:
            return False, msg

        was_premium = self.is_premium()
        exp_val = int(payload.get("expires_at")) if payload.get("expires_at") else None
        iss_val = int(payload.get("issued_at")) if payload.get("issued_at") else None
        plan_type = self._infer_plan_type(iss_val, exp_val)
        lic_id = payload.get("license_id", "BI-LIC-V2")
        issued_to = payload.get("issued_to", "Registered Endpoint")

        self._state["edition"] = tier
        self._state["license_key"] = license_key.strip()
        self._state["license_id"] = lic_id
        self._state["issued_to"] = issued_to
        self._state["plan_type"] = plan_type
        self._state["activated_at"] = int(time.time())
        self._state["expires_at"] = exp_val
        self._state["tamper_detected"] = False

        event_name = "RENEWED" if was_premium else "ACTIVATED"
        exp_str = datetime.datetime.fromtimestamp(exp_val).strftime("%Y-%m-%d") if exp_val else "Perpetual"
        self._append_history(
            event_name,
            tier,
            f"{plan_type} subscription {event_name.lower()} for {issued_to} (Expires: {exp_str}).",
            license_id=lic_id,
            expires_at=exp_val,
        )
        self.save_entitlement()

        return True, f"BI Antivirus {tier.capitalize()} ({plan_type}) successfully activated! Expires: {exp_str}."

    def deactivate(self) -> Tuple[bool, str]:
        """Revert back to Free edition and record deactivation in membership history."""
        old_id = self._state.get("license_id")
        self._state["edition"] = EDITION_FREE
        self._state["license_key"] = None
        self._state["license_id"] = None
        self._state["issued_to"] = None
        self._state["plan_type"] = "FREE"
        self._state["activated_at"] = None
        self._state["expires_at"] = None
        self._append_history("DEACTIVATED", EDITION_FREE, "Subscription manually deactivated by user.", license_id=old_id)
        self.save_entitlement()
        return True, "Reverted to BI Antivirus Free edition."

    def get_membership_history(self) -> list:
        """Return chronological list of membership events (newest first)."""
        return list(reversed(self._state.get("membership_history", [])))

    def get_status_summary(self) -> Dict[str, Any]:
        """Provide structured dictionary for UI consumption."""
        self._check_subscription_expiry()
        self._check_daily_reset()
        is_prem = self.is_premium()
        remaining = self.get_remaining_scans()
        max_scans = self._state.get("max_free_scans_per_day", DEFAULT_MAX_FREE_SCANS_PER_DAY)
        used = self._state.get("scans_used_today", 0)
        secs = self.get_seconds_until_reset()

        act_ts = self._state.get("activated_at")
        exp_ts = self._state.get("expires_at")
        act_text = datetime.datetime.fromtimestamp(act_ts).strftime("%Y-%m-%d") if act_ts else "N/A"
        if exp_ts and exp_ts > 0:
            exp_text = datetime.datetime.fromtimestamp(exp_ts).strftime("%Y-%m-%d")
            rem_days = max(0, int((exp_ts - time.time()) // 86400))
        else:
            exp_text = "Perpetual" if is_prem else "N/A"
            rem_days = -1 if is_prem else 0

        return {
            "edition": self.get_edition(),
            "is_premium": is_prem,
            "license_key": self._state.get("license_key"),
            "license_id": self._state.get("license_id"),
            "issued_to": self._state.get("issued_to"),
            "plan_type": self._state.get("plan_type", "FREE"),
            "activated_at": act_ts,
            "expires_at": exp_ts,
            "activated_date_text": act_text,
            "expiry_date_text": exp_text,
            "remaining_days": rem_days,
            "scans_used_today": used,
            "max_free_scans_per_day": max_scans,
            "remaining_scans": remaining,
            "seconds_until_reset": secs,
            "reset_time_text": f"{secs // 3600}h {(secs % 3600) // 60}m",
            "tamper_detected": self._state.get("tamper_detected", False),
            "membership_history": self.get_membership_history(),
            "payment_backend_configured": self.payment_client.is_configured(),
        }
