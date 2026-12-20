# Signed Update Guard: Update Policy and CCP Analysis

## 1. Update policy

An update is installed **only if every rule below passes**, in this order.

| # | Rule | Where it is enforced |
|---|------|----------------------|
| 1 | The update folder contains `manifest.json` and `manifest.sig`. | `verifier.py` |
| 2 | `manifest.sig` is a valid **Ed25519** signature over the exact bytes of `manifest.json`, made by the **trusted update-signing key** (`keys/public_key.pem`). | `verifier.py` |
| 3 | The manifest uses SHA-256, has an integer version ≥ 1 and a non-empty file list. | `verifier.py` |
| 4 | Every listed path is relative, has no `..`, stays inside the update folder, and appears only once. | `verifier.py` |
| 5 | Every listed file exists and its SHA-256 hash matches the signed manifest. | `verifier.py` |
| 6 | **Anti-downgrade:** the update version must be **≥ `highest_accepted_version`** in `version_state.json`. | `updater.py` |
| 7 | **Exception, emergency rollback:** an older version is allowed only with a valid **admin-signed rollback authorization** for exactly that target version. Signing it requires the **admin password**, which decrypts the admin private key (see section 3). | `updater.py`, `rollback.py` |
| 8 | Only files listed in the signed manifest are copied, through a staging folder, and the old install is restored if the swap fails. | `updater.py` |
| 9 | After a normal install, `highest_accepted_version` is raised. After a rollback it is **not** lowered, and the authorization is deleted (one-time use). | `updater.py` |

Every verify, install, rejection and rollback is written with a timestamp to `logs/security.log`.

## 2. Signer trust

There are two separate keys with separate jobs.

| Key | Private half held by | Public half used by | Can do | Cannot do |
|-----|---------------------|---------------------|--------|-----------|
| **Update-signing key** (`private_key.pem` / `public_key.pem`) | Developer / release signer (`signer.py`) | Installer (`verifier.py`) | Sign update manifests | Authorize a downgrade |
| **Admin rollback key** (`admin_private_key.pem` / `admin_public_key.pem`) | Security administrator (`rollback.py`) | Installer (`rollback.py` verify) | Authorize one rollback to one older version | Sign an installable update |

* The installer trusts **only** the public keys in `keys/`. A package signed by any other key, including the admin key, is rejected (`updates/untrusted_key_test`).
* Separation of duties: a developer who can sign updates cannot force a downgrade alone, and an admin who can authorize a rollback cannot create a new update.
* The admin private key is stored **encrypted** (PKCS#8, password-based). The user can *request* a rollback in the GUI, but it is only signed if the **admin** enters the admin password. Someone who copies the key file (a hacker, or a user who is not the admin) cannot sign without the password. Only the admin can change the password, using the separate admin tool (`python rollback.py`, option 3, not exposed in the user GUI), and changing it requires the current password. A user who needs a rollback must go to the admin, who enters the password.
* In a real deployment, private keys would never be stored on the client machine. They are kept in this folder only so the demo runs on one computer. They would live on the signer's / admin's machine, ideally encrypted or in a hardware token.

## 3. CCP: emergency rollback vs protection against old signed versions

**The conflict.** An old update is still *correctly signed*. Signature checks alone cannot tell "the vendor's v1" from "an attacker replaying the vendor's v1 to bring back a fixed vulnerability". So integrity (signatures) is not enough. We also need *freshness* (the version counter). But a strict counter makes it impossible to recover when a new release is broken.

| | Strict anti-downgrade (counter only) | Unrestricted rollback | **Our design: counter + separately authorized rollback** |
|---|---|---|---|
| Blocks replay of old, vulnerable signed versions | ✅ | ❌ | ✅ |
| Can recover from a broken release | ❌ | ✅ | ✅ |
| Who can downgrade | Nobody | Anyone with a signed old package | Only the holder of the admin key, once, for one named version |
| Main risk | Outage if a release is bad | Downgrade attacks | Admin key compromise; misuse by an insider admin |

**How the design limits rollback risk:**

1. **Separate key, protected by a password.** The rollback authorization is signed with the admin key, not the update key, and the admin key only unlocks with the admin password. Stealing the update key, or copying the admin key file, is not enough to downgrade.
2. **Bound to state.** The authorization includes `highest_version`. If a newer version has been installed since, the authorization no longer matches and is rejected (stale authorizations die).
3. **Bound to target.** It names one `target_version`. It cannot be reused for a different, older version.
4. **One-time use.** It is deleted after a successful rollback, so it cannot be replayed.
5. **Counter is never lowered.** After rolling back to v1, `highest_accepted_version` stays at 4, so any *other* old version is still blocked, and the next normal update must be ≥ 4.
6. **Reason is recorded and signed**, giving an audit trail together with `security.log`.

**Remaining limitations (honest assessment):** `version_state.json` is a plain file. Its trust depends on the install folder being writable only by the installer (in a real system: OS permissions, a TPM monotonic counter, or a signed state file). The authorization is tied to a version number, not to the hash of a specific package. That is acceptable here because the package must also pass the update-key signature check.

## 4. Key replacement (rotation)

**When:** the update-signing key is suspected compromised, or on a scheduled rotation.

**Procedure:**

1. Generate a new Ed25519 key pair offline and place it in `keys/replacement/`.
2. Distribute the new public key to clients through a trusted channel. In a real system the new key is announced in a statement **signed by the old key (or the admin key)**, so clients can accept it without trusting the network.
3. Run `python replace_key.py new`. It backs up the old key pair (`keys/old_public_key_backup.pem`, `keys/old_private_key_backup.pem`), checks that the new private and public keys match, activates the new pair and logs the change.
4. Re-sign current releases with the new private key (`signer.py` now uses it automatically).
5. Destroy or archive the old private key. (`python replace_key.py old` restores the old pair, for the demo only.)

**Effect (tested):** after replacement, packages signed with the old key are rejected and packages signed with the new key are accepted (`test_key_replacement_old_key_rejected_new_key_accepted`; demo: `python replace_key.py new`, then `updates/version_4_replacement_test` verifies and `updates/version_4` is rejected). Key replacement does **not** reset the version counter, so an attacker who stole the *old* key still cannot install anything, old or new.

**If the key is compromised:** rotate immediately (steps above). Until clients receive the new key, the version counter still blocks the attacker from replaying older releases. They could only sign a *new* higher version, which is why fast rotation matters.

## 5. Evidence: tests

Run: `python test_files/test_update_guard.py` (21 tests, all passing).

| Brief requirement | Automated test(s) | Demo package for the GUI |
|---|---|---|
| Valid signed update verifies | `test_valid_signed_update_is_verified` | `updates/version_4` |
| **Modified files** | `test_modified_file_is_rejected`, `test_altered_manifest_is_rejected`, `test_missing_file_is_rejected`, `test_altered_update_is_not_installed` | `updates/altered_update_test` |
| **Old correctly signed version** | `test_old_correctly_signed_update_is_blocked` | `updates/version_1` (after v4) |
| **Untrusted signing keys** | `test_untrusted_signing_key_is_rejected`, `test_admin_key_cannot_sign_updates` | `updates/untrusted_key_test` |
| Counter raised by newer update | `test_newer_update_raises_highest_accepted_version` | |
| **Separately authorized rollback** | `test_admin_authorized_rollback_is_allowed_once`, `test_rollback_authorization_for_other_version_is_rejected`, `test_forged_rollback_authorization_is_rejected`, `test_tampered_rollback_authorization_is_rejected`, `test_stale_rollback_authorization_is_rejected`, `test_rollback_with_wrong_admin_password_is_rejected`, `test_admin_password_can_be_changed` | `python rollback.py`, then GUI "Emergency Rollback" with `updates/version_1` |
| Key replacement | `test_key_replacement_old_key_rejected_new_key_accepted` | `python replace_key.py new` / `old` with `updates/version_4_replacement_test` |
