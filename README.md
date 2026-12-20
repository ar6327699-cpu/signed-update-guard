# Signed Update Guard

A simulated local updater that installs an update only if its manifest is signed by a trusted Ed25519 key and every file matches its SHA-256 hash. It keeps a **highest-accepted version counter** to block old (but correctly signed) updates, and allows a downgrade only with a **separately signed admin rollback authorization**.

Policy, signer trust, key replacement and the CCP comparison are in [SECURITY_POLICY.md](SECURITY_POLICY.md).

## Files

| File | Role |
|------|------|
| `key_manager.py` | Generates / loads the update-signing key pair |
| `generate_admin_keys.py` | Generates the separate admin (rollback) key pair, encrypted with an admin password |
| `signer.py` | Developer tool: builds `manifest.json` (SHA-256 of each file) and signs it into `manifest.sig` |
| `verifier.py` | Checks the signature, manifest format, paths and file hashes |
| `updater.py` | Update policy: verify, anti-downgrade check, staged install, version counter |
| `rollback.py` | **Admin tool**: creates / verifies a one-time signed rollback authorization; changes the admin password |
| `replace_key.py` | Key replacement: `new` switches to the replacement key pair, `old` switches back, `status` shows the active key |
| `main.py` | GUI: select, verify, install, emergency rollback (verify-only), security log |
| `version_state.json` | `highest_accepted_version` and `installed_version` |
| `test_files/test_update_guard.py` | Automated security tests |
| `updates/` | Demo packages: `version_1`, `version_4`, `altered_update_test`, `untrusted_key_test`, `version_4_replacement_test` |

## Setup

```
pip install -r requirements.txt
```

Private keys are intentionally excluded from version control. To sign updates, provide a local `keys/private_key.pem` that matches `keys/public_key.pem`. If you create a new signing pair, replace the demo public key and sign packages with the new private key. Before using admin rollback, generate a local admin key pair with `python generate_admin_keys.py` and choose an admin password.

## Run the tests

```
python test_files/test_update_guard.py
```

## Demo with the GUI

```
python main.py
```

1. Install `updates/version_4`: accepted, the counter becomes 4.
2. Install `updates/altered_update_test`: rejected, "File modified: app.txt".
3. Install `updates/untrusted_key_test`: rejected, "Digital signature is INVALID".
4. Install `updates/version_1`: rejected, "Downgrade blocked" (old but correctly signed).
5. Click **Emergency Rollback** with `updates/version_1`. The GUI asks for a reason and the **admin password**. Enter a wrong password: rejected, "Wrong admin password".
6. Click **Emergency Rollback** again and enter the admin password configured during local admin key setup: v1 installs, the counter stays at 4, and the one-time authorization is used up.

The admin password protects the encrypted admin private key. Only the admin knows it: a user who needs a rollback asks the admin, who enters the password. The admin changes it with the separate admin tool (not available in the user GUI):

```
python rollback.py
```

Choose `3`, then enter the current and new password. Option `1` creates a rollback authorization from the command line instead of the GUI.

## Key replacement demo

```
python replace_key.py status
python replace_key.py new
```

Now `updates/version_4_replacement_test` (signed with the new key) verifies, and `updates/version_4` (old key) is rejected. Switch back with:

```
python replace_key.py old
```

## Signing a new update

```
python signer.py
```

Enter the update folder and a version number higher than the current one.
