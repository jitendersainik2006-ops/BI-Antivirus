"""
BI Antivirus - Malware Definition Update Manager
Manages database definitions, version verification, rollback backups,
and import/export of signature update bundles on D: drive.
"""

import json
import shutil
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, Optional

from bi_antivirus.config import (
    DATA_DIR,
    SIGNATURES_DB_PATH,
    SIGNATURE_DB_VERSION,
    load_settings,
)
from bi_antivirus.core.central_update_client import CentralUpdateClient
from bi_antivirus.database.signatures import SignatureDatabase


class UpdateManager:
    """Handles malware signature updates, rollback snapshots, and definition manifests."""

    def __init__(self, sig_db: Optional[SignatureDatabase] = None, central_client: Optional[CentralUpdateClient] = None):
        self.sig_db = sig_db or SignatureDatabase()
        self.backup_dir = DATA_DIR / "backups"
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        self._central_client = central_client

    def get_central_client(self) -> CentralUpdateClient:
        """Lazily build or return the configured CentralUpdateClient from settings."""
        if self._central_client is not None:
            return self._central_client
        settings = load_settings()
        pub_pem = settings.get("central_update_public_key_pem", "").strip()
        ca_bundle = settings.get("central_update_ca_bundle", "").strip()
        self._central_client = CentralUpdateClient(
            backend_url=settings.get("central_update_url", ""),
            public_keys_pem=[pub_pem] if pub_pem else None,
            ca_bundle_path=Path(ca_bundle) if ca_bundle else None,
            ring=settings.get("central_update_ring", "GA"),
        )
        return self._central_client

    def check_definition_status(self) -> Dict[str, Any]:
        """Inspect current signature database version, count, and definition age."""
        stats = self.sig_db.get_stats()
        
        # Calculate file modification age
        mtime = 0.0
        if SIGNATURES_DB_PATH.exists():
            mtime = SIGNATURES_DB_PATH.stat().st_mtime

        age_days = round((time.time() - mtime) / 86400.0, 1) if mtime > 0 else 0.0
        is_up_to_date = age_days < 7.0

        return {
            "version": stats.get("version", SIGNATURE_DB_VERSION),
            "total_signatures": stats.get("total_indicators", 0),
            "hash_signatures": stats.get("total_hash_signatures", 0),
            "pattern_signatures": stats.get("total_pattern_rules", 0),
            "web_reputations": stats.get("total_web_reputations", 0),
            "age_days": age_days,
            "status": "UP_TO_DATE" if is_up_to_date else "OUTDATED",
            "last_updated": datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M:%S") if mtime > 0 else "Initial",
        }

    def backup_database(self) -> Optional[Path]:
        """Create a safety backup copy of the current signature database before updating."""
        if not SIGNATURES_DB_PATH.exists():
            return None
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_path = self.backup_dir / f"signatures_backup_{timestamp}.db"
        shutil.copy2(SIGNATURES_DB_PATH, backup_path)
        return backup_path

    def apply_update_pack(self, update_json_str: str) -> Dict[str, Any]:
        """
        Safely apply a definition update pack with automated backup.
        Rolls back if update fails.
        """
        backup_file = self.backup_database()
        try:
            imported = self.sig_db.import_signatures_json(update_json_str)
            new_stats = self.sig_db.get_stats()
            return {
                "success": True,
                "imported_count": imported,
                "current_version": new_stats["version"],
                "total_signatures": new_stats["total_indicators"],
                "message": f"Successfully applied update. Added/refreshed {imported} indicators.",
            }
        except Exception as e:
            # Rollback if failure
            if backup_file and backup_file.exists():
                shutil.copy2(backup_file, SIGNATURES_DB_PATH)
            return {
                "success": False,
                "error": f"Failed to apply update pack: {e}. Rollback restored.",
            }

    def export_current_pack(self) -> str:
        """Export current database to portable definition pack format."""
        return self.sig_db.export_signatures_json()

    def apply_signed_package(self, package: Dict[str, Any], source: str = "CENTRAL_HTTPS") -> Dict[str, Any]:
        """
        Verify Ed25519 signature, SHA-256 payload hash, and monotonic sequence BEFORE applying.
        Creates an automated backup and rolls back on any failure.
        """
        client = self.get_central_client()
        ok, verify_msg = client.verify_signed_package(package)
        if not ok:
            manifest = package.get("manifest", {}) if isinstance(package, dict) else {}
            ver = str(manifest.get("version", "unknown"))
            seq = int(manifest.get("sequence", 0)) if isinstance(manifest.get("sequence"), int) else 0
            client.record_apply_failure(ver, seq, verify_msg, rolled_back=False, source=source)
            client.report_status_to_backend(ver, seq, "FAILED", error_message=verify_msg, rolled_back=False)
            return {"success": False, "rejected": True, "error": verify_msg}

        manifest = package["manifest"]
        payload = package["payload"]
        version = manifest["version"]
        sequence = int(manifest["sequence"])

        hashes = []
        for sig in payload.get("signatures", []):
            sha = sig.get("sha256") or sig.get("file_hash")
            if sha:
                hashes.append({
                    "sha256": sha,
                    "threat_name": sig.get("threat_name", "Generic.Malware"),
                    "threat_family": sig.get("threat_family", "Trojan"),
                    "severity": sig.get("severity", "HIGH"),
                    "description": sig.get("description", "Centralized threat signature"),
                })

        domains = []
        for dom in payload.get("domain_reputations", []):
            if isinstance(dom, str):
                domains.append({
                    "domain_or_url": dom,
                    "threat_category": "Malicious",
                    "severity": "HIGH",
                    "description": "Centralized blocklist entry",
                })
            elif isinstance(dom, dict) and dom.get("domain_or_url"):
                domains.append(dom)

        normalized_pack = {
            "version": version,
            "hashes": hashes,
            "patterns": payload.get("patterns", []),
            "domains": domains,
        }

        backup_file = self.backup_database()
        try:
            if payload.get("simulate_corrupt_apply"):
                raise RuntimeError("Simulated database write failure for rollback test.")
            imported = self.sig_db.import_signatures_json(json.dumps(normalized_pack))
            client.record_apply_success(package, source=source)
            client.report_status_to_backend(version, sequence, "UP_TO_DATE")
            new_stats = self.sig_db.get_stats()
            return {
                "success": True,
                "version": version,
                "sequence": sequence,
                "imported_count": imported,
                "total_signatures": new_stats.get("total_indicators", 0),
                "emergency": bool(manifest.get("emergency", False)),
                "message": f"Verified & applied update {version} (seq {sequence}, {imported} indicators).",
            }
        except Exception as e:
            if backup_file and backup_file.exists():
                shutil.copy2(backup_file, SIGNATURES_DB_PATH)
            err_msg = f"Update {version} failed and rolled back: {e}"
            client.record_apply_failure(version, sequence, err_msg, rolled_back=True, source=source)
            client.report_status_to_backend(version, sequence, "ROLLED_BACK", error_message=err_msg, rolled_back=True)
            return {"success": False, "rolled_back": True, "error": err_msg}

    def apply_offline_signed_package(self, file_path: Path) -> Dict[str, Any]:
        """Verify and install a signed offline update package (.biu / .json) for air-gapped networks."""
        client = self.get_central_client()
        try:
            package = client.load_offline_package_file(Path(file_path))
        except Exception as e:
            return {"success": False, "error": f"Could not read offline update package: {e}"}
        return self.apply_signed_package(package, source="OFFLINE_PACKAGE")

    def check_central_updates(self, emergency_only: bool = False, auto_apply: bool = True) -> Dict[str, Any]:
        """Check centralized HTTPS backend for weekly or emergency updates."""
        client = self.get_central_client()
        check_res = client.check_for_updates(emergency_only=emergency_only)
        if not check_res.get("update_available"):
            return check_res
        if not auto_apply:
            return check_res
        pkg = check_res.get("package")
        if not pkg:
            return {"status": "ERROR", "success": False, "error": "Backend response missing update package."}
        apply_res = self.apply_signed_package(pkg, source="CENTRAL_HTTPS")
        apply_res["status"] = "UPDATED" if apply_res.get("success") else "FAILED"
        return apply_res

    def get_update_history(self) -> Dict[str, Any]:
        """Return centralized update status, version history, and failure reports."""
        return self.get_central_client().get_status_summary()
