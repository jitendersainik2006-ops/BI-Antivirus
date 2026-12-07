"""
BI Antivirus - Centralized Update Backend Database, Orchestrator, and HTTPS/TLS Server.
Provides:
- Encrypted-at-rest release package storage and tamper-evident hash-chained admin audit logs
- Weekly & Emergency signed update publishing (Ed25519)
- Staged rollouts (CANARY -> PILOT -> GA) with automatic halt on failure threshold
- Rollback & failure reporting
- Connected PC monitoring
- Offline Government network signed package export (.biu / .json)
- Strict TLS 1.2+ HTTPS server with Admin 2FA session gating
"""

import hashlib
import hmac
import json
import logging
import secrets
import sqlite3
import ssl
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from socketserver import ThreadingMixIn
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from bi_antivirus.backend.security import (
    AdminAuth2FAManager,
    Ed25519PackageSigner,
    EncryptedAtRestStore,
    redact_sensitive_data,
)
from bi_antivirus.config import DATA_DIR

logger = logging.getLogger("bi_antivirus.backend.update_server")

VALID_STAGES = ("CANARY", "PILOT", "GA", "HALTED", "ROLLED_BACK")
VALID_CHANNELS = ("WEEKLY", "EMERGENCY")


class CentralUpdateDatabase:
    """SQLite database for centralized updates, endpoints, failure reports, and hash-chained admin audit logs."""

    def __init__(self, db_path: Path, store: EncryptedAtRestStore):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.store = store
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS releases (
                    release_id TEXT PRIMARY KEY,
                    version TEXT NOT NULL,
                    sequence INTEGER UNIQUE NOT NULL,
                    channel TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    canary_percent INTEGER NOT NULL DEFAULT 100,
                    emergency INTEGER NOT NULL DEFAULT 0,
                    halted INTEGER NOT NULL DEFAULT 0,
                    failure_count INTEGER NOT NULL DEFAULT 0,
                    success_count INTEGER NOT NULL DEFAULT 0,
                    failure_threshold INTEGER NOT NULL DEFAULT 2,
                    package_enc TEXT NOT NULL,
                    created_by TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    notes TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS endpoints (
                    endpoint_id TEXT PRIMARY KEY,
                    hostname TEXT NOT NULL,
                    os_version TEXT DEFAULT '',
                    ring TEXT NOT NULL DEFAULT 'GA',
                    current_version TEXT DEFAULT '',
                    current_sequence INTEGER NOT NULL DEFAULT 0,
                    update_status TEXT NOT NULL DEFAULT 'UNKNOWN',
                    last_error TEXT DEFAULT '',
                    last_checkin REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS failure_reports (
                    report_id TEXT PRIMARY KEY,
                    endpoint_id TEXT NOT NULL,
                    version TEXT NOT NULL,
                    sequence INTEGER NOT NULL,
                    reason TEXT NOT NULL,
                    rolled_back INTEGER NOT NULL DEFAULT 0,
                    reported_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS admin_audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    username TEXT NOT NULL,
                    role TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    details TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );
                """
            )

    def append_audit(self, username: str, role: str, action: str, target: str, details: str) -> str:
        """Append a tamper-evident hash-chained admin audit entry."""
        clean_details = redact_sensitive_data(details)
        now = time.time()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT entry_hash FROM admin_audit_log ORDER BY id DESC LIMIT 1").fetchone()
            prev_hash = row["entry_hash"] if row else ("0" * 64)
            canonical = f"{now:.6f}|{username}|{role}|{action}|{target}|{clean_details}|{prev_hash}"
            entry_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            conn.execute(
                """
                INSERT INTO admin_audit_log (timestamp, username, role, action, target, details, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (now, username, role, action, target, clean_details, prev_hash, entry_hash),
            )
            return entry_hash

    def verify_audit_chain(self) -> Tuple[bool, int]:
        """Verify cryptographic hash chain across all admin audit log entries."""
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM admin_audit_log ORDER BY id ASC").fetchall()
        expected_prev = "0" * 64
        for row in rows:
            if row["prev_hash"] != expected_prev:
                return False, row["id"]
            canonical = (
                f"{row['timestamp']:.6f}|{row['username']}|{row['role']}|"
                f"{row['action']}|{row['target']}|{row['details']}|{row['prev_hash']}"
            )
            calc = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            if not hmac.compare_digest(calc, row["entry_hash"]):
                return False, row["id"]
            expected_prev = row["entry_hash"]
        return True, len(rows)

    def list_audit_entries(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM admin_audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def get_next_sequence(self) -> int:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT MAX(sequence) AS max_seq FROM releases").fetchone()
            return int(row["max_seq"] or 1) + 1

    def save_release(
        self,
        release_id: str,
        package: Dict[str, Any],
        channel: str,
        stage: str,
        canary_percent: int,
        emergency: bool,
        failure_threshold: int,
        created_by: str,
        notes: str = "",
    ) -> None:
        manifest = package["manifest"]
        enc_pkg = self.store.encrypt_json(package, aad=f"release:{release_id}".encode("utf-8"))
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO releases (
                    release_id, version, sequence, channel, stage, canary_percent,
                    emergency, halted, failure_count, success_count, failure_threshold,
                    package_enc, created_by, created_at, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, 0, ?, ?, ?, ?, ?)
                """,
                (
                    release_id,
                    manifest["version"],
                    int(manifest["sequence"]),
                    channel.upper(),
                    stage.upper(),
                    int(canary_percent),
                    1 if emergency else 0,
                    int(failure_threshold),
                    enc_pkg,
                    created_by,
                    time.time(),
                    notes,
                ),
            )

    def get_release_package(self, release_id: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM releases WHERE release_id = ?", (release_id,)).fetchone()
        if not row:
            return None
        return self.store.decrypt_json(row["package_enc"], aad=f"release:{release_id}".encode("utf-8"))

    def list_releases(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT release_id, version, sequence, channel, stage, canary_percent,
                       emergency, halted, failure_count, success_count, failure_threshold,
                       created_by, created_at, notes
                FROM releases ORDER BY sequence DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def update_release_stage(self, release_id: str, stage: str, canary_percent: Optional[int] = None, halted: Optional[bool] = None) -> bool:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT release_id FROM releases WHERE release_id = ?", (release_id,)).fetchone()
            if not row:
                return False
            if canary_percent is not None and halted is not None:
                conn.execute(
                    "UPDATE releases SET stage = ?, canary_percent = ?, halted = ? WHERE release_id = ?",
                    (stage.upper(), int(canary_percent), 1 if halted else 0, release_id),
                )
            elif halted is not None:
                conn.execute(
                    "UPDATE releases SET stage = ?, halted = ? WHERE release_id = ?",
                    (stage.upper(), 1 if halted else 0, release_id),
                )
            else:
                conn.execute("UPDATE releases SET stage = ? WHERE release_id = ?", (stage.upper(), release_id))
            return True

    def upsert_endpoint(
        self,
        endpoint_id: str,
        hostname: str,
        os_version: str = "",
        ring: str = "GA",
        current_version: str = "",
        current_sequence: int = 0,
        update_status: str = "UP_TO_DATE",
        last_error: str = "",
    ) -> None:
        now = time.time()
        clean_err = redact_sensitive_data(last_error)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO endpoints (
                    endpoint_id, hostname, os_version, ring, current_version,
                    current_sequence, update_status, last_error, last_checkin
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(endpoint_id) DO UPDATE SET
                    hostname = excluded.hostname,
                    os_version = CASE WHEN excluded.os_version != '' THEN excluded.os_version ELSE endpoints.os_version END,
                    ring = excluded.ring,
                    current_version = CASE WHEN excluded.current_version != '' THEN excluded.current_version ELSE endpoints.current_version END,
                    current_sequence = CASE WHEN excluded.current_sequence > 0 THEN excluded.current_sequence ELSE endpoints.current_sequence END,
                    update_status = excluded.update_status,
                    last_error = excluded.last_error,
                    last_checkin = excluded.last_checkin
                """,
                (endpoint_id, hostname, os_version, ring.upper(), current_version, int(current_sequence), update_status, clean_err, now),
            )

    def list_endpoints(self) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM endpoints ORDER BY last_checkin DESC").fetchall()
        return [dict(r) for r in rows]

    def record_failure_and_maybe_halt(
        self,
        endpoint_id: str,
        version: str,
        sequence: int,
        reason: str,
        rolled_back: bool,
    ) -> Tuple[bool, str]:
        report_id = f"FAIL-{uuid.uuid4().hex[:10].upper()}"
        clean_reason = redact_sensitive_data(reason)
        halted_now = False
        release_id = ""
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO failure_reports (report_id, endpoint_id, version, sequence, reason, rolled_back, reported_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (report_id, endpoint_id, version, int(sequence), clean_reason, 1 if rolled_back else 0, time.time()),
            )
            rel = conn.execute(
                "SELECT release_id, failure_count, failure_threshold FROM releases WHERE sequence = ?",
                (int(sequence),),
            ).fetchone()
            if rel:
                release_id = rel["release_id"]
                new_failures = int(rel["failure_count"]) + 1
                threshold = int(rel["failure_threshold"])
                if new_failures >= threshold:
                    halted_now = True
                    conn.execute(
                        "UPDATE releases SET failure_count = ?, halted = 1, stage = 'HALTED' WHERE release_id = ?",
                        (new_failures, release_id),
                    )
                else:
                    conn.execute(
                        "UPDATE releases SET failure_count = ? WHERE release_id = ?",
                        (new_failures, release_id),
                    )
        return halted_now, release_id

    def increment_release_success(self, sequence: int) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE releases SET success_count = success_count + 1 WHERE sequence = ?",
                (int(sequence),),
            )

    def list_failure_reports(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM failure_reports ORDER BY reported_at DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]


class CentralUpdateBackend:
    """Orchestrates weekly/emergency signed updates, staged rollouts, 2FA admin actions, and endpoint monitoring."""

    def __init__(self, backend_dir: Optional[Path] = None):
        self.backend_dir = Path(backend_dir or (DATA_DIR / "central_backend"))
        self.backend_dir.mkdir(parents=True, exist_ok=True)
        self.store = EncryptedAtRestStore(key_path=self.backend_dir / "backend_master.key")
        self.signer = Ed25519PackageSigner(store=self.store, key_file=self.backend_dir / "signing_key.enc.json")
        self.auth = AdminAuth2FAManager(store=self.store, auth_state_path=self.backend_dir / "admins.enc.json")
        self.db = CentralUpdateDatabase(db_path=self.backend_dir / "central_updates.db", store=self.store)

    def get_public_keys_pem(self) -> List[str]:
        return self.signer.get_trusted_public_keys_pem()

    def _require_admin(self, session_token: str, roles: Optional[List[str]] = None) -> Dict[str, Any]:
        ok, sess, msg = self.auth.validate_2fa_session(session_token, required_roles=roles)
        if not ok or not sess:
            raise PermissionError(msg)
        return sess

    def publish_update(
        self,
        session_token: str,
        version: str,
        signatures: List[Dict[str, Any]],
        cve_advisories: Optional[List[Dict[str, Any]]] = None,
        domain_reputations: Optional[List[str]] = None,
        channel: str = "WEEKLY",
        stage: str = "CANARY",
        canary_percent: int = 25,
        emergency: bool = False,
        failure_threshold: int = 2,
        notes: str = "",
    ) -> Dict[str, Any]:
        """Publish a signed update package (requires 2FA-verified SUPER_ADMIN or SEC_OPS session)."""
        sess = self._require_admin(session_token, roles=["SUPER_ADMIN", "SEC_OPS"])
        ch = channel.upper()
        st = stage.upper()
        if ch not in VALID_CHANNELS:
            raise ValueError(f"Invalid channel: {channel}")
        if st not in ("CANARY", "PILOT", "GA"):
            raise ValueError(f"Initial stage must be CANARY, PILOT, or GA (got {stage})")

        sequence = self.db.get_next_sequence()
        package = self.signer.sign_package(
            version=version,
            sequence=sequence,
            signatures=signatures,
            cve_advisories=cve_advisories,
            domain_reputations=domain_reputations,
            channel=ch,
            stage=st,
            emergency=emergency,
        )
        release_id = f"REL-{sequence:05d}-{uuid.uuid4().hex[:6].upper()}"
        self.db.save_release(
            release_id=release_id,
            package=package,
            channel=ch,
            stage=st,
            canary_percent=canary_percent,
            emergency=emergency,
            failure_threshold=failure_threshold,
            created_by=sess["username"],
            notes=notes,
        )
        self.db.append_audit(
            username=sess["username"],
            role=sess["role"],
            action="PUBLISH_EMERGENCY_UPDATE" if emergency else "PUBLISH_UPDATE",
            target=release_id,
            details=f"version={version} sequence={sequence} channel={ch} stage={st}",
        )
        return {
            "release_id": release_id,
            "version": version,
            "sequence": sequence,
            "channel": ch,
            "stage": st,
            "emergency": emergency,
            "public_key_pem": self.signer.get_public_key_pem(),
        }

    def trigger_emergency_update(
        self,
        session_token: str,
        version: str,
        signatures: List[Dict[str, Any]],
        cve_advisories: Optional[List[Dict[str, Any]]] = None,
        domain_reputations: Optional[List[str]] = None,
        notes: str = "Emergency zero-day signature push",
    ) -> Dict[str, Any]:
        """Immediately publish an emergency security update bypassing the weekly cadence."""
        return self.publish_update(
            session_token=session_token,
            version=version,
            signatures=signatures,
            cve_advisories=cve_advisories,
            domain_reputations=domain_reputations,
            channel="EMERGENCY",
            stage="GA",
            canary_percent=100,
            emergency=True,
            failure_threshold=2,
            notes=notes,
        )

    def advance_stage(self, session_token: str, release_id: str, new_stage: str, canary_percent: int = 100) -> bool:
        """Promote a staged release (e.g., CANARY -> PILOT -> GA)."""
        sess = self._require_admin(session_token, roles=["SUPER_ADMIN", "SEC_OPS"])
        st = new_stage.upper()
        if st not in ("CANARY", "PILOT", "GA"):
            raise ValueError(f"Cannot advance to stage {new_stage}")
        ok = self.db.update_release_stage(release_id, st, canary_percent=canary_percent, halted=False)
        if ok:
            self.db.append_audit(sess["username"], sess["role"], "ADVANCE_STAGE", release_id, f"stage={st} canary_percent={canary_percent}")
        return ok

    def rollback_release(self, session_token: str, release_id: str, reason: str = "Admin rollback") -> bool:
        """Halt and mark a release as ROLLED_BACK so no further endpoints install it."""
        sess = self._require_admin(session_token, roles=["SUPER_ADMIN", "SEC_OPS"])
        ok = self.db.update_release_stage(release_id, "ROLLED_BACK", halted=True)
        if ok:
            self.db.append_audit(sess["username"], sess["role"], "ROLLBACK_RELEASE", release_id, reason)
        return ok

    def export_offline_package(self, session_token: str, release_id: str) -> Optional[Dict[str, Any]]:
        """Export a signed update package for air-gapped / restricted Government networks (no private keys)."""
        sess = self._require_admin(session_token, roles=["SUPER_ADMIN", "SEC_OPS", "AUDITOR"])
        pkg = self.db.get_release_package(release_id)
        if not pkg:
            return None
        self.db.append_audit(sess["username"], sess["role"], "EXPORT_OFFLINE_PACKAGE", release_id, f"version={pkg['manifest']['version']}")
        return pkg

    def get_fleet_update_status(self, session_token: str) -> Dict[str, Any]:
        """Return centralized PC update statuses, release history, and failure reports."""
        self._require_admin(session_token, roles=["SUPER_ADMIN", "SEC_OPS", "AUDITOR"])
        return {
            "endpoints": self.db.list_endpoints(),
            "releases": self.db.list_releases(),
            "failure_reports": self.db.list_failure_reports(),
        }

    def get_audit_log(self, session_token: str) -> Dict[str, Any]:
        """Return tamper-evident admin audit log and chain integrity status."""
        self._require_admin(session_token, roles=["SUPER_ADMIN", "AUDITOR"])
        valid, count = self.db.verify_audit_chain()
        return {
            "chain_valid": valid,
            "verified_entries": count,
            "entries": self.db.list_audit_entries(),
        }

    @staticmethod
    def _endpoint_eligible_for_release(endpoint_id: str, ring: str, release: Dict[str, Any]) -> bool:
        if release["halted"] or release["stage"] in ("HALTED", "ROLLED_BACK"):
            return False
        stage = release["stage"]
        if stage == "GA":
            return True
        if stage == "PILOT":
            return ring.upper() in ("CANARY", "PILOT")
        if stage == "CANARY":
            if ring.upper() == "CANARY":
                return True
            bucket = int(hashlib.sha256(endpoint_id.encode("utf-8")).hexdigest()[:8], 16) % 100
            return bucket < int(release.get("canary_percent", 0))
        return False

    def check_for_updates(
        self,
        endpoint_id: str,
        hostname: str = "",
        os_version: str = "",
        current_version: str = "",
        current_sequence: int = 0,
        ring: str = "GA",
        emergency_only: bool = False,
    ) -> Dict[str, Any]:
        """Endpoint check-in and signed update retrieval."""
        self.db.upsert_endpoint(
            endpoint_id=endpoint_id,
            hostname=hostname or endpoint_id,
            os_version=os_version,
            ring=ring,
            current_version=current_version,
            current_sequence=current_sequence,
            update_status="CHECKING",
        )
        releases = self.db.list_releases(limit=25)
        for rel in releases:
            if int(rel["sequence"]) <= int(current_sequence):
                continue
            if emergency_only and not rel["emergency"]:
                continue
            if self._endpoint_eligible_for_release(endpoint_id, ring, rel):
                pkg = self.db.get_release_package(rel["release_id"])
                if pkg:
                    return {
                        "update_available": True,
                        "emergency": bool(rel["emergency"]),
                        "release_id": rel["release_id"],
                        "package": pkg,
                        "public_keys_pem": self.get_public_keys_pem(),
                    }
        return {
            "update_available": False,
            "emergency": False,
            "public_keys_pem": self.get_public_keys_pem(),
        }

    def record_endpoint_report(
        self,
        endpoint_id: str,
        hostname: str,
        version: str,
        sequence: int,
        status: str,
        error_message: str = "",
        rolled_back: bool = False,
    ) -> Dict[str, Any]:
        """Record endpoint update outcome; auto-halts staged rollout if failures exceed threshold."""
        st = status.upper()
        self.db.upsert_endpoint(
            endpoint_id=endpoint_id,
            hostname=hostname or endpoint_id,
            current_version=version if st == "UP_TO_DATE" else "",
            current_sequence=sequence if st == "UP_TO_DATE" else 0,
            update_status=st,
            last_error=error_message,
        )
        halted = False
        release_id = ""
        if st in ("FAILED", "ROLLED_BACK"):
            halted, release_id = self.db.record_failure_and_maybe_halt(
                endpoint_id=endpoint_id,
                version=version,
                sequence=sequence,
                reason=error_message or st,
                rolled_back=rolled_back,
            )
            if halted and release_id:
                self.db.append_audit(
                    "SYSTEM_WATCHDOG",
                    "AUTO_GUARD",
                    "AUTO_HALT_ROLLOUT",
                    release_id,
                    f"Halted sequence={sequence} after failure from {endpoint_id}",
                )
        elif st == "UP_TO_DATE":
            self.db.increment_release_success(sequence)

        return {"recorded": True, "rollout_halted": halted, "release_id": release_id}


class _ThreadedHTTPSServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class CentralUpdateHTTPSServer:
    """Strict TLS 1.2+ HTTPS server exposing the Centralized Update Backend API."""

    def __init__(
        self,
        backend: CentralUpdateBackend,
        certfile: Path,
        keyfile: Path,
        host: str = "127.0.0.1",
        port: int = 8443,
        ca_certfile: Optional[Path] = None,
        require_client_cert: bool = False,
    ):
        self.backend = backend
        self.host = host
        self.port = port
        self.certfile = Path(certfile)
        self.keyfile = Path(keyfile)
        self.ca_certfile = Path(ca_certfile) if ca_certfile else None
        self.require_client_cert = require_client_cert
        self._httpd: Optional[_ThreadedHTTPSServer] = None
        self._thread: Optional[threading.Thread] = None

    def _build_ssl_context(self) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(self.certfile), keyfile=str(self.keyfile))
        if self.require_client_cert and self.ca_certfile:
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.load_verify_locations(cafile=str(self.ca_certfile))
        else:
            ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def start(self) -> int:
        if self._httpd:
            return self.port
        backend_ref = self.backend

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                logger.debug("HTTPS %s %s", self.client_address[0], redact_sensitive_data(format % args))

            def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

            def _read_json(self) -> Dict[str, Any]:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 2 * 1024 * 1024:
                    return {}
                raw = self.rfile.read(length)
                return json.loads(raw.decode("utf-8"))

            def _bearer_token(self) -> str:
                auth_hdr = self.headers.get("Authorization", "")
                if auth_hdr.startswith("Bearer "):
                    return auth_hdr[7:].strip()
                return ""

            def do_GET(self) -> None:
                path = urlparse(self.path).path
                try:
                    if path == "/api/v1/health":
                        self._send_json(200, {"status": "ok", "tls": True, "service": "BI-Central-Update"})
                    elif path == "/api/v1/admin/fleet":
                        res = backend_ref.get_fleet_update_status(self._bearer_token())
                        self._send_json(200, res)
                    elif path == "/api/v1/admin/audit":
                        res = backend_ref.get_audit_log(self._bearer_token())
                        self._send_json(200, res)
                    else:
                        self._send_json(404, {"error": "Not found"})
                except PermissionError as e:
                    self._send_json(403, {"error": str(e)})
                except Exception as e:
                    self._send_json(500, {"error": redact_sensitive_data(str(e))})

            def do_POST(self) -> None:
                path = urlparse(self.path).path
                try:
                    data = self._read_json()
                    if path == "/api/v1/updates/check":
                        res = backend_ref.check_for_updates(
                            endpoint_id=data.get("endpoint_id", "unknown"),
                            hostname=data.get("hostname", ""),
                            os_version=data.get("os_version", ""),
                            current_version=data.get("current_version", ""),
                            current_sequence=int(data.get("current_sequence", 0)),
                            ring=data.get("ring", "GA"),
                            emergency_only=bool(data.get("emergency_only", False)),
                        )
                        self._send_json(200, res)
                    elif path == "/api/v1/endpoints/report":
                        res = backend_ref.record_endpoint_report(
                            endpoint_id=data.get("endpoint_id", "unknown"),
                            hostname=data.get("hostname", ""),
                            version=data.get("version", ""),
                            sequence=int(data.get("sequence", 0)),
                            status=data.get("status", "UNKNOWN"),
                            error_message=data.get("error_message", ""),
                            rolled_back=bool(data.get("rolled_back", False)),
                        )
                        self._send_json(200, res)
                    elif path == "/api/v1/admin/login":
                        ok, res = backend_ref.auth.begin_login(data.get("username", ""), data.get("password", ""))
                        self._send_json(200 if ok else 401, res)
                    elif path == "/api/v1/admin/2fa/verify":
                        ok, res = backend_ref.auth.complete_2fa(
                            challenge_token=data.get("challenge_token", ""),
                            totp_code=data.get("totp_code"),
                            backup_code=data.get("backup_code"),
                        )
                        self._send_json(200 if ok else 401, res)
                    elif path == "/api/v1/admin/logout":
                        revoked = backend_ref.auth.revoke_session(self._bearer_token())
                        self._send_json(200, {"revoked": revoked})
                    elif path == "/api/v1/admin/publish":
                        res = backend_ref.publish_update(
                            session_token=self._bearer_token(),
                            version=data["version"],
                            signatures=data.get("signatures", []),
                            cve_advisories=data.get("cve_advisories"),
                            domain_reputations=data.get("domain_reputations"),
                            channel=data.get("channel", "WEEKLY"),
                            stage=data.get("stage", "CANARY"),
                            canary_percent=int(data.get("canary_percent", 25)),
                            emergency=bool(data.get("emergency", False)),
                            failure_threshold=int(data.get("failure_threshold", 2)),
                            notes=data.get("notes", ""),
                        )
                        self._send_json(200, res)
                    elif path == "/api/v1/admin/emergency":
                        res = backend_ref.trigger_emergency_update(
                            session_token=self._bearer_token(),
                            version=data["version"],
                            signatures=data.get("signatures", []),
                            cve_advisories=data.get("cve_advisories"),
                            domain_reputations=data.get("domain_reputations"),
                            notes=data.get("notes", "Emergency security update"),
                        )
                        self._send_json(200, res)
                    elif path == "/api/v1/admin/stage":
                        ok = backend_ref.advance_stage(
                            session_token=self._bearer_token(),
                            release_id=data["release_id"],
                            new_stage=data["stage"],
                            canary_percent=int(data.get("canary_percent", 100)),
                        )
                        self._send_json(200 if ok else 404, {"updated": ok})
                    elif path == "/api/v1/admin/rollback":
                        ok = backend_ref.rollback_release(
                            session_token=self._bearer_token(),
                            release_id=data["release_id"],
                            reason=data.get("reason", "Admin rollback"),
                        )
                        self._send_json(200 if ok else 404, {"rolled_back": ok})
                    else:
                        self._send_json(404, {"error": "Not found"})
                except PermissionError as e:
                    self._send_json(403, {"error": str(e)})
                except (KeyError, ValueError) as e:
                    self._send_json(400, {"error": redact_sensitive_data(str(e))})
                except Exception as e:
                    self._send_json(500, {"error": redact_sensitive_data(str(e))})

        httpd = _ThreadedHTTPSServer((self.host, self.port), Handler)
        ssl_ctx = self._build_ssl_context()
        httpd.socket = ssl_ctx.wrap_socket(httpd.socket, server_side=True)
        self._httpd = httpd
        self.port = httpd.server_address[1]
        self._thread = threading.Thread(target=httpd.serve_forever, daemon=True, name="BI-CentralUpdateHTTPS")
        self._thread.start()
        return self.port

    def stop(self) -> None:
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
            self._thread = None
