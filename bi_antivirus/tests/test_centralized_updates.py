"""
BI Antivirus - Centralized Backend Update System Security & Integration Tests
Verifies:
- AES-256-GCM encryption at rest & tamper detection
- Ed25519 asymmetric update package signing & rejection of tampered/unsigned/untrusted/rollback packs
- Admin TOTP 2FA, backup recovery codes, brute-force lockout, and 2FA gating of admin actions
- Hash-chained admin audit log integrity
- Strict HTTPS/TLS 1.2+ transport (rejecting http://, truthful UNCONFIGURED mode, live HTTPS sync)
- Weekly & Emergency updates, staged rollouts, auto-halt on failure threshold, and client rollback
- Offline Government network .biu package import & log secret redaction
"""

import datetime
import ipaddress
import json
import secrets
import shutil
import time
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from bi_antivirus.backend.security import (
    AdminAuth2FAManager,
    Ed25519PackageSigner,
    Ed25519PackageVerifier,
    EncryptedAtRestStore,
    compute_totp,
    redact_sensitive_data,
)
from bi_antivirus.backend.update_server import CentralUpdateBackend, CentralUpdateHTTPSServer
from bi_antivirus.config import SCRATCH_DIR
from bi_antivirus.core.central_update_client import CentralUpdateClient
from bi_antivirus.core.updater import UpdateManager
from bi_antivirus.database.signatures import SignatureDatabase


def _generate_localhost_tls_cert(cert_dir: Path) -> tuple[Path, Path]:
    """Generate a temporary RSA 2048 self-signed TLS certificate for 127.0.0.1 / localhost."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
            ]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = cert_dir / "server.crt"
    key_path = cert_dir / "server.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


class TestCentralizedUpdates(unittest.TestCase):
    """Security and functional tests for the Centralized Backend Update System."""

    def setUp(self):
        self.test_dir = SCRATCH_DIR / f"central_upd_{secrets.token_hex(4)}"
        self.test_dir.mkdir(parents=True, exist_ok=True)
        self.backend_dir = self.test_dir / "backend"
        self.client_dir = self.test_dir / "client"
        self.client_dir.mkdir(parents=True, exist_ok=True)
        self.sig_db = SignatureDatabase(db_path=self.client_dir / "signatures.db")

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_01_at_rest_aes256_gcm_encryption_and_tamper_rejection(self):
        store = EncryptedAtRestStore(key_path=self.test_dir / "master.key")
        secret_obj = {"totp_secret": "JBSWY3DPEHPK3PXP", "api_key": "sensitive_token_123"}
        enc = store.encrypt_json(secret_obj, aad=b"admin:root")
        self.assertNotIn("JBSWY3DPEHPK3PXP", enc)
        self.assertEqual(store.decrypt_json(enc, aad=b"admin:root"), secret_obj)

        # Wrong AAD must fail authentication
        with self.assertRaises(ValueError):
            store.decrypt_json(enc, aad=b"admin:other")

        # Tampered ciphertext must fail authentication
        raw = bytearray(enc.encode("ascii"))
        raw[-2] = ord("A") if raw[-2] != ord("A") else ord("B")
        with self.assertRaises(Exception):
            store.decrypt_json(raw.decode("ascii"), aad=b"admin:root")

    def test_02_ed25519_signing_and_rejection_of_tampered_unsigned_untrusted_rollback(self):
        store = EncryptedAtRestStore(key_path=self.test_dir / "k1.key")
        signer = Ed25519PackageSigner(store=store, key_file=self.test_dir / "sign.enc.json")
        verifier = Ed25519PackageVerifier(public_keys_pem=[signer.get_public_key_pem()])

        pkg = signer.sign_package(
            version="2026.12.07.1",
            sequence=10,
            signatures=[{"sha256": "a" * 64, "threat_name": "Trojan.Test.Ed25519"}],
        )
        ok, msg = verifier.verify_package(pkg, min_sequence=5)
        self.assertTrue(ok, msg)

        # 1. Unsigned package rejected
        unsigned = {"manifest": pkg["manifest"], "payload": pkg["payload"]}
        ok_u, _ = verifier.verify_package(unsigned, min_sequence=5)
        self.assertFalse(ok_u)

        # 2. Tampered payload rejected
        tampered = json.loads(json.dumps(pkg))
        tampered["payload"]["signatures"][0]["threat_name"] = "Evil.Tampered"
        ok_t, _ = verifier.verify_package(tampered, min_sequence=5)
        self.assertFalse(ok_t)

        # 3. Untrusted key rejected
        other_signer = Ed25519PackageSigner(store=store)
        untrusted_pkg = other_signer.sign_package(version="2026.12.07.2", sequence=11, signatures=[])
        ok_un, _ = verifier.verify_package(untrusted_pkg, min_sequence=5)
        self.assertFalse(ok_un)

        # 4. Rollback sequence rejected
        ok_rb, _ = verifier.verify_package(pkg, min_sequence=10)
        self.assertFalse(ok_rb)

        # 5. Expired package rejected
        expired_pkg = signer.sign_package(version="2026.12.07.3", sequence=12, signatures=[], ttl_seconds=-10)
        ok_ex, _ = verifier.verify_package(expired_pkg, min_sequence=5)
        self.assertFalse(ok_ex)

    def test_03_admin_2fa_totp_backup_codes_and_lockout(self):
        store = EncryptedAtRestStore(key_path=self.test_dir / "auth.key")
        auth = AdminAuth2FAManager(store=store, auth_state_path=self.test_dir / "admins.enc.json", max_failed_attempts=3)
        reg = auth.create_admin("secadmin", "StrongAdminPass#2026", role="SUPER_ADMIN")
        self.assertIn("otpauth://totp/", reg["provisioning_uri"])
        self.assertEqual(len(reg["backup_codes"]), 8)

        # Encrypted at rest check: raw file must not contain plaintext TOTP secret
        raw_disk = (self.test_dir / "admins.enc.json").read_text(encoding="utf-8")
        self.assertNotIn(reg["totp_secret"], raw_disk)

        # Valid 2-step login with TOTP
        ok1, ch = auth.begin_login("secadmin", "StrongAdminPass#2026")
        self.assertTrue(ok1)
        code = compute_totp(reg["totp_secret"])
        ok2, sess = auth.complete_2fa(ch["challenge_token"], totp_code=code)
        self.assertTrue(ok2)
        self.assertTrue(sess["2fa_verified"])

        valid, _, _ = auth.validate_2fa_session(sess["session_token"], required_roles=["SUPER_ADMIN"])
        self.assertTrue(valid)

        # Single-use backup code works once, fails on reuse
        ok3, ch2 = auth.begin_login("secadmin", "StrongAdminPass#2026")
        self.assertTrue(ok3)
        backup = reg["backup_codes"][0]
        ok4, _ = auth.complete_2fa(ch2["challenge_token"], backup_code=backup)
        self.assertTrue(ok4)

        ok5, ch3 = auth.begin_login("secadmin", "StrongAdminPass#2026")
        self.assertTrue(ok5)
        ok6, _ = auth.complete_2fa(ch3["challenge_token"], backup_code=backup)
        self.assertFalse(ok6)

        # Brute-force lockout after 3 failures
        for _ in range(3):
            auth.begin_login("secadmin", "WrongPassword!")
        ok_locked, locked_res = auth.begin_login("secadmin", "StrongAdminPass#2026")
        self.assertFalse(ok_locked)
        self.assertIn("locked", locked_res["error"].lower())

    def test_04_sensitive_admin_actions_require_2fa_and_audit_chain(self):
        backend = CentralUpdateBackend(backend_dir=self.backend_dir)
        reg = backend.auth.create_admin("rootadmin", "RootAdminPass#2026", role="SUPER_ADMIN")

        # Missing/fake session must be rejected
        with self.assertRaises(PermissionError):
            backend.publish_update("invalid.token", "2026.12.07.1", signatures=[])

        _, ch = backend.auth.begin_login("rootadmin", "RootAdminPass#2026")
        _, sess = backend.auth.complete_2fa(ch["challenge_token"], totp_code=compute_totp(reg["totp_secret"]))
        tok = sess["session_token"]

        pub = backend.publish_update(tok, "2026.12.07.1", signatures=[{"sha256": "c" * 64, "threat_name": "Worm.Test"}])
        backend.advance_stage(tok, pub["release_id"], "GA", canary_percent=100)
        backend.rollback_release(tok, pub["release_id"], reason="Verification rollback")

        audit = backend.get_audit_log(tok)
        self.assertTrue(audit["chain_valid"])
        self.assertGreaterEqual(audit["verified_entries"], 3)

    def test_05_https_tls_server_and_client_weekly_and_emergency_flow(self):
        backend = CentralUpdateBackend(backend_dir=self.backend_dir)
        reg = backend.auth.create_admin("opsadmin", "OpsAdminPass#2026", role="SUPER_ADMIN")
        _, ch = backend.auth.begin_login("opsadmin", "OpsAdminPass#2026")
        _, sess = backend.auth.complete_2fa(ch["challenge_token"], totp_code=compute_totp(reg["totp_secret"]))
        tok = sess["session_token"]

        backend.publish_update(
            tok,
            version="2026.12.07.10",
            signatures=[{"sha256": "d" * 64, "threat_name": "Trojan.HTTPS.Weekly"}],
            channel="WEEKLY",
            stage="GA",
        )

        cert_path, key_path = _generate_localhost_tls_cert(self.test_dir)
        server = CentralUpdateHTTPSServer(backend, certfile=cert_path, keyfile=key_path, host="127.0.0.1", port=0)
        port = server.start()
        try:
            # 1. Unconfigured client reports UNCONFIGURED honestly
            unconf = CentralUpdateClient(backend_url="", state_path=self.client_dir / "u_state.json")
            self.assertEqual(unconf.check_for_updates()["status"], "UNCONFIGURED")

            # 2. HTTP (non-HTTPS) URL is rejected
            http_cli = CentralUpdateClient(backend_url=f"http://localhost:{port}", state_path=self.client_dir / "h_state.json")
            self.assertEqual(http_cli.check_for_updates()["status"], "REJECTED_INSECURE_URL")

            # 3. Valid HTTPS client checks, verifies Ed25519 signature, and applies weekly update
            client = CentralUpdateClient(
                backend_url=f"https://localhost:{port}",
                public_keys_pem=backend.get_public_keys_pem(),
                ca_bundle_path=cert_path,
                state_path=self.client_dir / "c_state.json",
                endpoint_id="PC-LAB-01",
            )
            updater = UpdateManager(sig_db=self.sig_db, central_client=client)
            res = updater.check_central_updates(emergency_only=False)
            self.assertTrue(res.get("success"), res)
            self.assertEqual(res["version"], "2026.12.07.10")

            # 4. Emergency update bypasses weekly schedule
            backend.trigger_emergency_update(
                tok,
                version="2026.12.07.99",
                signatures=[{"sha256": "e" * 64, "threat_name": "ZeroDay.Emergency"}],
            )
            em_res = updater.check_central_updates(emergency_only=True)
            self.assertTrue(em_res.get("success"), em_res)
            self.assertTrue(em_res.get("emergency"))
            self.assertEqual(em_res["version"], "2026.12.07.99")

            fleet_status = backend.get_fleet_update_status(tok)
            self.assertEqual(len(fleet_status["endpoints"]), 1)
            self.assertEqual(fleet_status["endpoints"][0]["current_version"], "2026.12.07.99")
        finally:
            server.stop()

    def test_06_staged_rollout_auto_halt_and_client_rollback(self):
        backend = CentralUpdateBackend(backend_dir=self.backend_dir)
        reg = backend.auth.create_admin("reladmin", "RelAdminPass#2026", role="SUPER_ADMIN")
        _, ch = backend.auth.begin_login("reladmin", "RelAdminPass#2026")
        _, sess = backend.auth.complete_2fa(ch["challenge_token"], totp_code=compute_totp(reg["totp_secret"]))
        tok = sess["session_token"]

        pub = backend.publish_update(
            tok,
            version="2026.12.07.50",
            signatures=[{"sha256": "f" * 64, "threat_name": "Test.Canary"}],
            stage="CANARY",
            canary_percent=100,
            failure_threshold=1,
        )
        pkg = backend.export_offline_package(tok, pub["release_id"])
        # Simulate apply failure during installation (client-side rollback)
        corrupt_pkg = backend.signer.sign_package(
            version="2026.12.07.51",
            sequence=pub["sequence"] + 1,
            signatures=[{"sha256": "1" * 64, "threat_name": "Test.Rollback"}],
        )
        # Re-sign with simulate_corrupt_apply inside payload
        corrupt_pkg = backend.signer.sign_package(
            version="2026.12.07.51",
            sequence=pub["sequence"] + 1,
            signatures=[],
        )
        corrupt_pkg["payload"]["simulate_corrupt_apply"] = True
        corrupt_pkg["manifest"]["payload_sha256"] = Ed25519PackageVerifier.compute_payload_sha256(corrupt_pkg["payload"])
        import base64
        corrupt_pkg["signature_ed25519"] = base64.b64encode(
            backend.signer._private_key.sign(Ed25519PackageVerifier.canonical_manifest(corrupt_pkg["manifest"]))
        ).decode("ascii")

        client = CentralUpdateClient(
            backend_url="",
            public_keys_pem=backend.get_public_keys_pem(),
            state_path=self.client_dir / "rb_state.json",
        )
        updater = UpdateManager(sig_db=self.sig_db, central_client=client)
        res = updater.apply_signed_package(corrupt_pkg)
        self.assertFalse(res["success"])
        self.assertTrue(res.get("rolled_back"))

        # Backend failure report auto-halts release when threshold=1
        rep = backend.record_endpoint_report(
            endpoint_id="PC-CANARY-01",
            hostname="CANARY-HOST",
            version="2026.12.07.50",
            sequence=pub["sequence"],
            status="ROLLED_BACK",
            error_message="Simulated apply failure",
            rolled_back=True,
        )
        self.assertTrue(rep["rollout_halted"])
        chk = backend.check_for_updates(endpoint_id="PC-GA-02", current_sequence=0, ring="GA")
        self.assertFalse(chk["update_available"])

    def test_07_offline_government_package_and_secret_redaction(self):
        backend = CentralUpdateBackend(backend_dir=self.backend_dir)
        reg = backend.auth.create_admin("govadmin", "GovAdminPass#2026", role="SUPER_ADMIN")
        _, ch = backend.auth.begin_login("govadmin", "GovAdminPass#2026")
        _, sess = backend.auth.complete_2fa(ch["challenge_token"], totp_code=compute_totp(reg["totp_secret"]))
        tok = sess["session_token"]

        pub = backend.publish_update(
            tok,
            version="2026.12.07.77",
            signatures=[{"sha256": "9" * 64, "threat_name": "Gov.Offline.Threat"}],
            stage="GA",
        )
        pkg = backend.export_offline_package(tok, pub["release_id"])
        pkg_text = json.dumps(pkg)
        self.assertNotIn("PRIVATE KEY", pkg_text)

        biu_path = self.test_dir / "gov_offline_update.biu"
        biu_path.write_text(pkg_text, encoding="utf-8")

        offline_client = CentralUpdateClient(
            backend_url="",
            public_keys_pem=backend.get_public_keys_pem(),
            state_path=self.client_dir / "gov_state.json",
        )
        updater = UpdateManager(sig_db=self.sig_db, central_client=offline_client)
        res = updater.apply_offline_signed_package(biu_path)
        self.assertTrue(res.get("success"), res)
        self.assertEqual(res["version"], "2026.12.07.77")

        # Secret redaction verification
        raw_log = "Connecting with api_key=abc123secret password=MyPass! totp_secret=JBSWY3DPEHPK3PXP Bearer tok123"
        redacted = redact_sensitive_data(raw_log)
        self.assertNotIn("abc123secret", redacted)
        self.assertNotIn("MyPass!", redacted)
        self.assertNotIn("JBSWY3DPEHPK3PXP", redacted)
        self.assertNotIn("tok123", redacted)


if __name__ == "__main__":
    unittest.main()
