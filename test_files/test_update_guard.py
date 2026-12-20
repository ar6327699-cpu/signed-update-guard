"""
Automated security tests for Signed Update Guard.

Run from the project folder:
    python test_files/test_update_guard.py

Every test builds its own temporary keys, update packages and version state,
so the real keys/, updates/ and installed_app/ folders are never touched.
"""

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

PROJECT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_DIR))

import key_manager  # noqa: E402
import rollback  # noqa: E402
import signer  # noqa: E402
import updater  # noqa: E402
from verifier import verify_update  # noqa: E402


ADMIN_PASSWORD = "test-admin-pass"


def save_key_pair(private_key, private_path, public_path, password=None):
    encryption = (
        serialization.BestAvailableEncryption(password.encode())
        if password else serialization.NoEncryption()
    )
    private_path.write_bytes(private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption
    ))
    public_path.write_bytes(private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ))


def make_package(folder, version, private_key, app_text=None):
    """Create a harmless update folder and sign its manifest."""

    folder.mkdir(parents=True)
    (folder / "app.txt").write_text(
        app_text or f"Welcome to Signed Update Guard.\nApplication Version {version}.\n",
        encoding="utf-8"
    )
    (folder / "config.txt").write_text(
        "Application Name: Demo App\nSecurity: Enabled\n",
        encoding="utf-8"
    )

    manifest = signer.create_manifest(folder, version)
    manifest_bytes = json.dumps(
        manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")

    (folder / "manifest.json").write_bytes(manifest_bytes)
    (folder / "manifest.sig").write_bytes(private_key.sign(manifest_bytes))
    return folder


class UpdateGuardTests(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="sug_test_"))
        keys = self.tmp / "keys"
        keys.mkdir()

        # Trusted update-signing key, separate admin key, attacker key
        self.trusted_key = Ed25519PrivateKey.generate()
        self.admin_key = Ed25519PrivateKey.generate()
        self.untrusted_key = Ed25519PrivateKey.generate()

        save_key_pair(self.trusted_key, keys / "private_key.pem", keys / "public_key.pem")
        save_key_pair(self.admin_key, keys / "admin_private_key.pem",
                      keys / "admin_public_key.pem", password=ADMIN_PASSWORD)

        self.state_file = self.tmp / "version_state.json"
        self.write_state(highest=0, installed=0)

        auth_file = self.tmp / "rollback_authorization.json"
        sig_file = self.tmp / "rollback_authorization.sig"

        patches = [
            mock.patch.object(key_manager, "PRIVATE_KEY_PATH", str(keys / "private_key.pem")),
            mock.patch.object(key_manager, "PUBLIC_KEY_PATH", str(keys / "public_key.pem")),
            mock.patch.object(rollback, "STATE_FILE", self.state_file),
            mock.patch.object(rollback, "ADMIN_PRIVATE_KEY", keys / "admin_private_key.pem"),
            mock.patch.object(rollback, "ADMIN_PUBLIC_KEY", keys / "admin_public_key.pem"),
            mock.patch.object(rollback, "AUTH_FILE", auth_file),
            mock.patch.object(rollback, "SIGNATURE_FILE", sig_file),
            mock.patch.object(updater, "BASE_DIR", self.tmp),
            mock.patch.object(updater, "STATE_FILE", self.state_file),
            mock.patch.object(updater, "INSTALLED_DIR", self.tmp / "installed_app"),
            mock.patch.object(updater, "AUTH_FILE", auth_file),
            mock.patch.object(updater, "SIGNATURE_FILE", sig_file),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

        self.auth_file = auth_file
        self.sig_file = sig_file
        self.updates = self.tmp / "updates"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # helpers
    def write_state(self, highest, installed):
        self.state_file.write_text(json.dumps({
            "highest_accepted_version": highest,
            "installed_version": installed
        }))

    def read_state(self):
        return json.loads(self.state_file.read_text())

    def package(self, name, version, key=None, **kwargs):
        return make_package(self.updates / name, version, key or self.trusted_key, **kwargs)

    # 1. Verification of a correctly signed update
    def test_valid_signed_update_is_verified(self):
        pkg = self.package("v1", 1)
        ok, msg = verify_update(str(pkg))
        self.assertTrue(ok, msg)

    # 2. Modified files
    def test_modified_file_is_rejected(self):
        pkg = self.package("v2", 2)
        (pkg / "app.txt").write_text("MALICIOUS CHANGE", encoding="utf-8")
        ok, msg = verify_update(str(pkg))
        self.assertFalse(ok)
        self.assertIn("File modified", msg)

    def test_altered_manifest_is_rejected(self):
        pkg = self.package("v2", 2)
        manifest = json.loads((pkg / "manifest.json").read_text())
        manifest["version"] = 99  # attacker tries to bump the version
        (pkg / "manifest.json").write_text(json.dumps(manifest))
        ok, msg = verify_update(str(pkg))
        self.assertFalse(ok)
        self.assertIn("signature", msg.lower())

    def test_missing_file_is_rejected(self):
        pkg = self.package("v2", 2)
        (pkg / "config.txt").unlink()
        ok, msg = verify_update(str(pkg))
        self.assertFalse(ok)
        self.assertIn("Missing file", msg)

    def test_altered_update_is_not_installed(self):
        pkg = self.package("v2", 2)
        (pkg / "app.txt").write_text("MALICIOUS CHANGE", encoding="utf-8")
        ok, _ = updater.install_update(str(pkg))
        self.assertFalse(ok)
        self.assertEqual(self.read_state()["highest_accepted_version"], 0)

    # 3. Untrusted signing keys
    def test_untrusted_signing_key_is_rejected(self):
        pkg = self.package("evil", 5, key=self.untrusted_key)
        ok, msg = verify_update(str(pkg))
        self.assertFalse(ok)
        self.assertIn("INVALID", msg)

        ok, _ = updater.install_update(str(pkg))
        self.assertFalse(ok)

    def test_admin_key_cannot_sign_updates(self):
        pkg = self.package("admin_signed", 5, key=self.admin_key)
        ok, _ = verify_update(str(pkg))
        self.assertFalse(ok)

    # 4. Old correctly signed versions (anti-downgrade)
    def test_newer_update_raises_highest_accepted_version(self):
        ok, msg = updater.install_update(str(self.package("v4", 4)))
        self.assertTrue(ok, msg)
        self.assertEqual(self.read_state(), {
            "highest_accepted_version": 4, "installed_version": 4
        })

    def test_old_correctly_signed_update_is_blocked(self):
        v1 = self.package("v1", 1)
        v4 = self.package("v4", 4)
        self.assertTrue(updater.install_update(str(v4))[0])

        # v1 has a perfectly valid signature...
        self.assertTrue(verify_update(str(v1))[0])

        # ...but the version counter still refuses it
        ok, msg = updater.install_update(str(v1))
        self.assertFalse(ok)
        self.assertIn("Downgrade blocked", msg)
        self.assertEqual(self.read_state()["installed_version"], 4)

    # 5. Separately authorised rollback
    def test_admin_authorized_rollback_is_allowed_once(self):
        v1 = self.package("v1", 1)
        v4 = self.package("v4", 4)
        updater.install_update(str(v4))

        rollback.create_rollback_authorization(1, "Critical bug in v4", ADMIN_PASSWORD)
        ok, msg = updater.install_update(str(v1))
        self.assertTrue(ok, msg)

        state = self.read_state()
        self.assertEqual(state["installed_version"], 1)
        # Highest accepted counter is NOT lowered by a rollback
        self.assertEqual(state["highest_accepted_version"], 4)
        # Authorization is consumed: it cannot be replayed
        self.assertFalse(self.auth_file.exists())

        updater.install_update(str(v4))
        ok, msg = updater.install_update(str(v1))
        self.assertFalse(ok)
        self.assertIn("Downgrade blocked", msg)

    def test_rollback_authorization_for_other_version_is_rejected(self):
        v1 = self.package("v1", 1)
        self.package("v2", 2)
        updater.install_update(str(self.package("v4", 4)))

        rollback.create_rollback_authorization(2, "Roll back to v2 only", ADMIN_PASSWORD)
        ok, msg = updater.install_update(str(v1))
        self.assertFalse(ok)
        self.assertIn("target mismatch", msg)

    def test_forged_rollback_authorization_is_rejected(self):
        v1 = self.package("v1", 1)
        updater.install_update(str(self.package("v4", 4)))

        # Attacker writes an authorization and signs it with a non-admin key
        auth = {"target_version": 1, "highest_version": 4, "reason": "forged"}
        data = rollback.canonical_json(auth)
        self.auth_file.write_bytes(data)
        self.sig_file.write_bytes(self.untrusted_key.sign(data))

        ok, msg = updater.install_update(str(v1))
        self.assertFalse(ok)
        self.assertIn("Invalid admin signature", msg)

    def test_tampered_rollback_authorization_is_rejected(self):
        v1 = self.package("v1", 1)
        self.package("v2", 2)
        updater.install_update(str(self.package("v4", 4)))

        rollback.create_rollback_authorization(2, "Roll back to v2", ADMIN_PASSWORD)
        auth = json.loads(self.auth_file.read_text())
        auth["target_version"] = 1  # change target after admin signed
        self.auth_file.write_bytes(rollback.canonical_json(auth))

        ok, msg = updater.install_update(str(v1))
        self.assertFalse(ok)
        self.assertIn("Invalid admin signature", msg)

    def test_stale_rollback_authorization_is_rejected(self):
        v1 = self.package("v1", 1)
        updater.install_update(str(self.package("v4", 4)))
        rollback.create_rollback_authorization(1, "Made while v4 was highest", ADMIN_PASSWORD)

        # A newer version is installed; the old authorization no longer matches
        updater.install_update(str(self.package("v5", 5)))
        ok, msg = updater.install_update(str(v1))
        self.assertFalse(ok)
        self.assertIn("does not match current version state", msg)

    def test_rollback_with_wrong_admin_password_is_rejected(self):
        v1 = self.package("v1", 1)
        updater.install_update(str(self.package("v4", 4)))

        # User / attacker has the key file but not the admin password
        with self.assertRaises(rollback.WrongAdminPassword):
            rollback.create_rollback_authorization(1, "No password", "guess123")

        self.assertFalse(self.auth_file.exists())
        ok, msg = updater.install_update(str(v1))
        self.assertFalse(ok)
        self.assertIn("Downgrade blocked", msg)

    def test_admin_password_can_be_changed(self):
        rollback.change_admin_password(ADMIN_PASSWORD, "new-secret-1")
        updater.install_update(str(self.package("v4", 4)))

        with self.assertRaises(rollback.WrongAdminPassword):
            rollback.create_rollback_authorization(1, "Old password", ADMIN_PASSWORD)

        rollback.create_rollback_authorization(1, "New password", "new-secret-1")
        self.assertTrue(rollback.verify_rollback_authorization()[0])

    # 6. Failure and recovery
    def test_failed_installation_keeps_old_version(self):
        self.assertTrue(updater.install_update(str(self.package("v1", 1)))[0])
        installed_before = (self.tmp / "installed_app" / "app.txt").read_text()

        # Simulate a crash (e.g. disk error) while copying the new files
        with mock.patch.object(updater.shutil, "copy2", side_effect=OSError("disk error")):
            ok, msg = updater.install_update(str(self.package("v4", 4)))

        self.assertFalse(ok)
        self.assertIn("Installation failed", msg)
        # Old installation and version state are unchanged, no staging left over
        self.assertEqual((self.tmp / "installed_app" / "app.txt").read_text(), installed_before)
        self.assertEqual(self.read_state(), {
            "highest_accepted_version": 1, "installed_version": 1
        })
        self.assertFalse((self.tmp / "installed_app_staging").exists())

        # Recovery: retrying after the fault works
        ok, msg = updater.install_update(str(self.package("v4_retry", 4)))
        self.assertTrue(ok, msg)

    def test_missing_version_state_fails_closed(self):
        self.state_file.unlink()
        with self.assertRaises(FileNotFoundError):
            updater.install_update(str(self.package("v4", 4)))

    def test_tampered_version_state_is_rejected(self):
        self.state_file.write_text('{"highest_accepted_version": "zero"}')
        with self.assertRaises(ValueError):
            updater.install_update(str(self.package("v4", 4)))

    def test_missing_signature_file_is_rejected(self):
        pkg = self.package("v2", 2)
        (pkg / "manifest.sig").unlink()
        ok, msg = verify_update(str(pkg))
        self.assertFalse(ok)
        self.assertIn("missing", msg)

    # 7. Key replacement
    def test_key_replacement_old_key_rejected_new_key_accepted(self):
        old_signed = self.package("v5_old_key", 5)
        self.assertTrue(verify_update(str(old_signed))[0])

        # Replace the trusted public key with a new one
        new_key = Ed25519PrivateKey.generate()
        Path(key_manager.PUBLIC_KEY_PATH).write_bytes(new_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))

        self.assertFalse(verify_update(str(old_signed))[0])
        new_signed = self.package("v5_new_key", 5, key=new_key)
        self.assertTrue(verify_update(str(new_signed))[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
