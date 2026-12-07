"""
BI Antivirus - Centralized Update HTTPS Client & Offline Verifier
Handles:
- Strict HTTPS/TLS 1.2+ communication with the Centralized Update Backend
- Truthful UNCONFIGURED status when no backend server URL is configured
- Asymmetric Ed25519 digital signature + SHA-256 + anti-rollback verification
- Weekly and emergency update checks
- Offline signed package verification (.biu / .json) for restricted Government networks
- Local update version history and failure/rollback tracking
"""

import json
import logging
import os
import platform
import socket
import ssl
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from bi_antivirus.backend.security import Ed25519PackageVerifier, redact_sensitive_data
from bi_antivirus.config import DATA_DIR, SIGNATURE_DB_VERSION

logger = logging.getLogger("bi_antivirus.core.central_update_client")


class CentralUpdateClient:
    """Secure HTTPS client and offline verifier for BI Antivirus centralized updates."""

    def __init__(
        self,
        backend_url: str = "",
        public_keys_pem: Optional[List[str]] = None,
        ca_bundle_path: Optional[Path] = None,
        state_path: Optional[Path] = None,
        endpoint_id: Optional[str] = None,
        ring: str = "GA",
        timeout_seconds: float = 10.0,
    ):
        self.backend_url = (backend_url or "").strip().rstrip("/")
        self.ca_bundle_path = Path(ca_bundle_path) if ca_bundle_path else None
        self.state_path = Path(state_path or (DATA_DIR / "central_update_state.json"))
        self.endpoint_id = endpoint_id or f"PC-{socket.gethostname()}"
        self.ring = (ring or "GA").upper()
        self.timeout_seconds = timeout_seconds

        self.verifier = Ed25519PackageVerifier(public_keys_pem=public_keys_pem)
        self._state = self._load_state()

    def _load_state(self) -> Dict[str, Any]:
        default_state = {
            "current_version": SIGNATURE_DB_VERSION,
            "current_sequence": 1,
            "last_weekly_check": 0.0,
            "last_emergency_check": 0.0,
            "history": [],
            "failures": [],
        }
        if not self.state_path.exists():
            return default_state
        try:
            loaded = json.loads(self.state_path.read_text(encoding="utf-8"))
            for k, v in default_state.items():
                loaded.setdefault(k, v)
            return loaded
        except Exception:
            return default_state

    def _save_state(self) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self.state_path.write_text(json.dumps(self._state, indent=2), encoding="utf-8")

    @property
    def current_sequence(self) -> int:
        return int(self._state.get("current_sequence", 1))

    @property
    def current_version(self) -> str:
        return str(self._state.get("current_version", SIGNATURE_DB_VERSION))

    def is_configured(self) -> bool:
        return bool(self.backend_url)

    def validate_backend_url(self) -> Tuple[bool, str]:
        """Ensure backend URL uses HTTPS/TLS; reject plaintext HTTP."""
        if not self.backend_url:
            return False, "UNCONFIGURED: No centralized update backend URL is configured."
        parsed = urlparse(self.backend_url)
        if parsed.scheme.lower() != "https" or not parsed.netloc:
            return False, f"INSECURE_URL_REJECTED: Centralized backend must use https:// (got '{self.backend_url}')."
        return True, "Valid HTTPS backend URL."

    def _build_tls_context(self) -> ssl.SSLContext:
        if self.ca_bundle_path and self.ca_bundle_path.exists():
            ctx = ssl.create_default_context(cafile=str(self.ca_bundle_path))
        else:
            ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx

    def _https_post(self, endpoint_path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        ok, msg = self.validate_backend_url()
        if not ok:
            raise ValueError(msg)

        url = f"{self.backend_url}{endpoint_path}"
        req = urllib.request.Request(
            url=url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        ctx = self._build_tls_context()
        with urllib.request.urlopen(req, context=ctx, timeout=self.timeout_seconds) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def is_weekly_check_due(self, now_ts: Optional[float] = None) -> bool:
        """Return True if at least 7 days have passed since the last weekly update check."""
        now = now_ts if now_ts is not None else time.time()
        last = float(self._state.get("last_weekly_check", 0.0))
        return (now - last) >= (7 * 86400.0)

    def check_for_updates(self, emergency_only: bool = False) -> Dict[str, Any]:
        """
        Query the centralized HTTPS backend for weekly or emergency updates.
        Returns UNCONFIGURED truthfully if no server URL is set.
        """
        if not self.is_configured():
            return {
                "status": "UNCONFIGURED",
                "update_available": False,
                "message": "Centralized update backend is not configured. Using local/offline mode.",
            }

        ok, msg = self.validate_backend_url()
        if not ok:
            return {
                "status": "REJECTED_INSECURE_URL",
                "update_available": False,
                "error": msg,
            }

        try:
            resp = self._https_post(
                "/api/v1/updates/check",
                {
                    "endpoint_id": self.endpoint_id,
                    "hostname": socket.gethostname(),
                    "os_version": platform.platform(),
                    "current_version": self.current_version,
                    "current_sequence": self.current_sequence,
                    "ring": self.ring,
                    "emergency_only": bool(emergency_only),
                },
            )
            now = time.time()
            if emergency_only:
                self._state["last_emergency_check"] = now
            else:
                self._state["last_weekly_check"] = now
            self._save_state()

            for pem in resp.get("public_keys_pem", []):
                if self.verifier.trusted_key_count == 0:
                    self.verifier.add_trusted_public_key_pem(pem)

            resp["status"] = "OK"
            return resp
        except urllib.error.URLError as e:
            err = redact_sensitive_data(str(e))
            logger.warning("Central update check failed: %s", err)
            return {"status": "CONNECTION_ERROR", "update_available": False, "error": err}
        except Exception as e:
            err = redact_sensitive_data(str(e))
            logger.error("Central update check error: %s", err)
            return {"status": "ERROR", "update_available": False, "error": err}

    def verify_signed_package(self, package: Dict[str, Any]) -> Tuple[bool, str]:
        """Verify Ed25519 signature, SHA-256 payload digest, expiration, and monotonic sequence."""
        return self.verifier.verify_package(package, min_sequence=self.current_sequence)

    def record_apply_success(self, package: Dict[str, Any], source: str = "CENTRAL_HTTPS") -> None:
        manifest = package["manifest"]
        self._state["current_version"] = manifest["version"]
        self._state["current_sequence"] = int(manifest["sequence"])
        self._state["history"].insert(
            0,
            {
                "version": manifest["version"],
                "sequence": int(manifest["sequence"]),
                "channel": manifest.get("channel", "WEEKLY"),
                "emergency": bool(manifest.get("emergency", False)),
                "source": source,
                "status": "APPLIED",
                "timestamp": time.time(),
            },
        )
        self._state["history"] = self._state["history"][:50]
        self._save_state()

    def record_apply_failure(
        self,
        version: str,
        sequence: int,
        reason: str,
        rolled_back: bool = False,
        source: str = "CENTRAL_HTTPS",
    ) -> None:
        clean_reason = redact_sensitive_data(reason)
        self._state["failures"].insert(
            0,
            {
                "version": version,
                "sequence": int(sequence),
                "reason": clean_reason,
                "rolled_back": bool(rolled_back),
                "source": source,
                "timestamp": time.time(),
            },
        )
        self._state["failures"] = self._state["failures"][:50]
        self._save_state()

    def report_status_to_backend(
        self,
        version: str,
        sequence: int,
        status: str,
        error_message: str = "",
        rolled_back: bool = False,
    ) -> Dict[str, Any]:
        """Report update installation outcome or failure/rollback back to the HTTPS backend."""
        if not self.is_configured():
            return {"reported": False, "status": "UNCONFIGURED"}
        ok, msg = self.validate_backend_url()
        if not ok:
            return {"reported": False, "status": "REJECTED_INSECURE_URL", "error": msg}
        try:
            return self._https_post(
                "/api/v1/endpoints/report",
                {
                    "endpoint_id": self.endpoint_id,
                    "hostname": socket.gethostname(),
                    "version": version,
                    "sequence": int(sequence),
                    "status": status,
                    "error_message": redact_sensitive_data(error_message),
                    "rolled_back": bool(rolled_back),
                },
            )
        except Exception as e:
            return {"reported": False, "error": redact_sensitive_data(str(e))}

    def load_offline_package_file(self, file_path: Path) -> Dict[str, Any]:
        """Load an offline signed update package (.biu / .json) from disk."""
        raw = Path(file_path).read_text(encoding="utf-8")
        return json.loads(raw)

    def get_status_summary(self) -> Dict[str, Any]:
        """Return client update status, version history, and failure reports."""
        valid_url, url_msg = self.validate_backend_url()
        return {
            "configured": self.is_configured(),
            "tls_valid": valid_url,
            "backend_status": "READY" if valid_url else ("UNCONFIGURED" if not self.is_configured() else "INSECURE_URL"),
            "status_detail": url_msg,
            "current_version": self.current_version,
            "current_sequence": self.current_sequence,
            "ring": self.ring,
            "trusted_keys_loaded": self.verifier.trusted_key_count,
            "last_weekly_check": self._state.get("last_weekly_check", 0.0),
            "last_emergency_check": self._state.get("last_emergency_check", 0.0),
            "history": list(self._state.get("history", [])),
            "failures": list(self._state.get("failures", [])),
        }
