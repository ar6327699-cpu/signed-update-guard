# Signed Update Guard: Project Report

**Task 047, Signed Update Downgrade Guard** · Cryptography and Key Management · CLO 1, 2, 3

This report covers the seven common requirements. The update policy, signer trust and key replacement procedure are described in detail in [SECURITY_POLICY.md](SECURITY_POLICY.md). How to run everything is in [README.md](README.md).

---

## 1. Problem definition

**Problem.** A local application receives update packages. An attacker may try to install a modified update, a fake update signed with another key, or an **old but correctly signed** update that brings back a fixed vulnerability (a downgrade/replay attack). At the same time, an organisation sometimes needs an **emergency rollback** when a new release is broken.

### 1.1 Stakeholders

| Stakeholder | Interest |
|---|---|
| Software developer / vendor | Only their updates are installed; their signing key stays secret |
| Security administrator | Can approve an emergency rollback; nobody else can |
| End user of the application | Gets working, untampered, up-to-date software |
| Organisation / IT owner | Availability of the app; audit trail of changes |
| Attacker (adversary) | Wants to install modified, fake or old vulnerable versions |

### 1.2 Assets and CIA requirements

| # | Asset / information element | C | I | A | Why |
|---|---|---|---|---|---|
| A1 | Update package files (`app.txt`, `config.txt`) | Low | **High** | Med | Content is public, but must not be altered |
| A2 | Signed manifest (`manifest.json` + `manifest.sig`) | Low | **High** | Med | Binds the version number and every file hash to the developer |
| A3 | Developer private signing key | **High** | **High** | Med | Whoever has it can sign "real" updates |
| A4 | Admin private key + admin password | **High** | **High** | Med | Whoever has both can authorise downgrades |
| A5 | Trusted public keys on the client | Low | **High** | **High** | If replaced, the client trusts an attacker |
| A6 | Version state (`version_state.json`) | Low | **High** | **High** | The anti-downgrade counter; lowering it re-enables replay |
| A7 | Rollback authorization (`rollback_authorization.json/.sig`) | Low | **High** | Low | One-time permission for one older version |
| A8 | Installed application (`installed_app/`) | Low | **High** | **High** | What the user actually runs |
| A9 | Security log (`logs/security.log`) | Med | **High** | Med | Audit trail; contains local file paths |

### 1.3 Trust boundaries

1. **Developer environment → distribution channel.** Updates leave the developer signed. The channel (download, USB, shared folder) is **untrusted**.
2. **Distribution channel → client installer.** Nothing is trusted until `verifier.py` checks the signature and hashes.
3. **User → admin.** A normal user can *request* a rollback. Only the admin (admin key + password) can *authorise* it.
4. **Installer → installed application and state.** Only the installer writes `installed_app/` and `version_state.json`.

### 1.4 Data-flow diagram

```mermaid
flowchart LR
    subgraph DEV["Developer environment (trusted)"]
        F[Application files] --> S[signer.py<br/>SHA-256 + Ed25519 sign]
        K1[(Developer<br/>private key)] --> S
    end

    S -->|update folder<br/>manifest.json + manifest.sig| CH{{Distribution channel<br/>UNTRUSTED}}

    subgraph CLIENT["Client device"]
        CH --> V[verifier.py<br/>signature + hashes]
        PK[(Trusted<br/>public key)] --> V
        V -->|valid| U[updater.py<br/>anti-downgrade policy]
        VS[(version_state.json<br/>highest accepted)] <--> U
        U -->|staged copy| APP[(installed_app)]
        U --> LOG[(security.log)]
        GUI[main.py GUI] --> V
        GUI --> U
    end

    subgraph ADMIN["Admin (separate authority)"]
        AK[(Admin private key<br/>password encrypted)] --> R[rollback.py<br/>sign one-time authorization]
        PW[/Admin password/] --> R
    end

    R -->|rollback_authorization + .sig| U
    APK[(Admin public key)] --> U
```

*(GitHub renders this diagram automatically. In plain text: Developer signs → untrusted channel → client verifies → update policy checks the version counter → staged install → log. The admin path signs a one-time rollback authorization that the update policy checks.)*

### 1.5 Explicit assumptions

1. Ed25519 and SHA-256 are secure. The `cryptography` library is implemented correctly.
2. The developer's private key is not on the client. In this demo it is in the same folder only for convenience.
3. Only the installer can write `installed_app/`, `version_state.json` and `keys/` on a real client (OS permissions). The demo does not enforce this.
4. Trusted public keys reach the client once through a trusted channel (shipped with the installer).
5. Version numbers increase with every release, and a higher version is never older.
6. The admin keeps the admin password secret and chooses a strong one. `admin123` is a demo value only.
7. All data is synthetic. Update "applications" are harmless text files.

---

## 2. Threat analysis

### 2.1 Scoring scale

- **Likelihood (L):** 1 = unlikely (needs rare access or skill), 2 = possible, 3 = likely (easy, commonly attempted).
- **Impact (I):** 1 = minor (no security effect), 2 = moderate (temporary loss of service or integrity of one install), 3 = severe (attacker code runs, or trust in all updates is lost).
- **Risk = L × I** (1 to 9). **High** = 6 to 9, **Medium** = 3 to 4, **Low** = 1 to 2.
- **Prioritisation:** controls are implemented for High risks first. Residual risk is re-scored after controls.

### 2.2 Risk register

| ID | Threat | L | I | Risk | Controls implemented | Residual L×I | Residual |
|---|---|---|---|---|---|---|---|
| T1 | Attacker modifies files of a real update | 3 | 3 | **9 High** | SHA-256 per file in a signed manifest; missing/extra-path checks | 1×3 | **3 Med** (only if SHA-256 broken) |
| T2 | Fake update signed with an untrusted key | 3 | 3 | **9 High** | Ed25519 verification against the trusted public key only; admin key cannot sign updates | 1×3 | **3 Med** |
| T3 | Replay of an old, correctly signed vulnerable version | 3 | 3 | **9 High** | Highest-accepted version counter; downgrade blocked unless admin-authorised | 1×3 | **3 Med** |
| T4 | Unauthorised / forged / reused rollback authorization | 2 | 3 | **6 High** | Separate admin key, password-encrypted; bound to target and current highest version; one-time use | 1×3 | **3 Med** (weak admin password) |
| T5 | Developer signing key stolen | 1 | 3 | **3 Med** | Key replacement (`replace_key.py`); counter still blocks replay of old versions | 1×2 | **2 Low** |
| T6 | Attacker edits `version_state.json` to lower the counter | 2 | 3 | **6 High** | Strict type checks; fail closed if missing/invalid | 2×3 | **6 High** (needs OS protection or a signed state; see limitations) |
| T7 | Path traversal in manifest (`../` writes outside the app) | 2 | 3 | **6 High** | Relative-path, `..`, duplicate and resolved-path checks in verifier and updater | 1×3 | **3 Med** |
| T8 | Crash during installation leaves a broken app | 2 | 2 | **4 Med** | Staging folder, backup and restore; state only written after success | 1×2 | **2 Low** |
| T9 | Security log altered or deleted (repudiation) | 2 | 2 | **4 Med** | Timestamped append-only writes | 2×2 | **4 Med** (log is not tamper-evident) |

The three highest residual risks (T6, T9, T4) are listed as limitations in section 5.4.

---

## 3. The PBL artefact

A working Python tool (GUI + command-line tools + automated tests). The **distinctive feature**, the trusted highest-accepted version counter with a separately authorised rollback, is part of the core install path in `updater.py`. It is not an optional extension.

**Security concepts used together:**

1. **Digital signatures** (Ed25519): authenticity of updates and of rollback approvals.
2. **Cryptographic hashing** (SHA-256): integrity of every file.
3. **Key management**: separate developer and admin keys, password-based key encryption (PKCS#8), key replacement and backup.
4. **Anti-rollback / freshness**: monotonic version counter.
5. **Access control and separation of duties**: user requests, admin approves.
6. **Secure logging**: timestamped security events.

---

## 4. CCP analysis

### 4.1 Conflicting requirements

The brief demands **protection against old signed versions** *and* an **emergency rollback**. A signature alone cannot tell a legitimate old release from a replayed one, so freshness needs a counter. A strict counter, however, makes recovery from a broken release impossible.

### 4.2 Alternatives compared (score 1 = poor, 3 = good)

| Criterion | A: Strict counter, no rollback | B: Allow previous version (N-1) automatically | **C: Counter + admin-signed one-time rollback (chosen)** |
|---|---|---|---|
| Blocks replay of old vulnerable versions | 3 | 1 (N-1 can be replayed by anyone) | 3 |
| Recovery from a broken release | 1 | 3 | 3 |
| Separation of duties / accountability | 2 | 1 | 3 (signed reason + log) |
| Implementation and operating cost | 3 | 3 | 2 (extra key, password, tool) |
| **Total** | 9 | 8 | **11** |

**Decision: C.** It is the only option that satisfies both conflicting requirements. Its extra cost (an admin key and password) is acceptable for a security-critical updater.

### 4.3 Resource constraint

The project runs on **one student laptop**, in Python, with **no server, hardware security module (HSM) or TPM**, and with limited time. Consequences and decisions:

- A real system would keep the admin key in an HSM or smart card. We instead **encrypt the admin key with a password** (PKCS#8 + best available encryption). This is the strongest protection available without extra hardware.
- A real system would use a TPM monotonic counter. We use a **JSON state file that fails closed** if missing or invalid, and document the residual risk (T6).
- Key distribution is simulated by files in `keys/` instead of a signed key-distribution service.

### 4.4 Incomplete information

We do not know: who the real admin is, how updates and public keys are distributed, whether the OS protects the install folder, and whether a given old version actually contains a vulnerability. Decisions under this uncertainty:

- **Treat every old version as potentially vulnerable.** Block all downgrades by default.
- **Fail closed.** Missing or invalid state, signature or authorization means rejection, never installation.
- **Write assumptions down** (section 1.5), so they can be checked in deployment.
- **Bind authorizations tightly** (target version + current highest version + one-time use), so a wrong guess about the environment cannot be exploited repeatedly.

### 4.5 Changed condition and revised design (with evidence)

**Changed condition:** *"An attacker (or a non-admin user) can read and run files on the client, including the `keys/` folder."*

| | Original design (v1) | Revised design (v2) |
|---|---|---|
| Who creates the rollback approval | The GUI signed it automatically with the admin key | The admin must enter the **admin password** |
| Admin private key storage | Unencrypted PEM | **Encrypted** with the admin password |
| Password management | None | Admin-only tool (`rollback.py` option 3), needs the current password; not in the user GUI |
| Result under the changed condition | Anyone who can click "Emergency Rollback" can downgrade ❌ | Copying the key file is not enough ✅ |

**Evidence:**

- `test_rollback_with_wrong_admin_password_is_rejected`: with the key file but a wrong password, no authorization is created and the downgrade stays blocked.
- `test_admin_password_can_be_changed`: after a change, the old password stops working.
- `test_forged_rollback_authorization_is_rejected`: an authorization signed with any other key is rejected.
- Live demo: in the GUI, Emergency Rollback with a wrong password logs `ROLLBACK REJECTED: Wrong admin password.`, and only the correct password leads to `ROLLBACK SUCCESS`.

A second changed condition, **"the developer signing key is stolen"**, is handled by key replacement (`replace_key.py`; `test_key_replacement_old_key_rejected_new_key_accepted`), see SECURITY_POLICY.md section 4.

---

## 5. Test and evaluation

Run: `python test_files/test_update_guard.py`. Each test builds its own temporary keys and packages, so the real project files are never changed.

### 5.1 Documented tests (expected vs actual)

| # | Type | Test | Input | Expected | Actual |
|---|---|---|---|---|---|
| 1 | Normal | `test_valid_signed_update_is_verified` | Correctly signed v1 | Verified | ✅ Pass |
| 2 | Normal | `test_newer_update_raises_highest_accepted_version` | Install v4 | Installed, counter = 4 | ✅ Pass |
| 3 | Adversarial: modified file | `test_modified_file_is_rejected` | `app.txt` changed after signing | "File modified" | ✅ Pass |
| 4 | Adversarial: modified file | `test_altered_manifest_is_rejected` | Version in manifest changed to 99 | Signature invalid | ✅ Pass |
| 5 | Adversarial: modified file | `test_missing_file_is_rejected` | `config.txt` deleted | "Missing file" | ✅ Pass |
| 6 | Adversarial: modified file | `test_altered_update_is_not_installed` | Install altered package | Rejected, counter unchanged | ✅ Pass |
| 7 | Invalid input | `test_missing_signature_file_is_rejected` | `manifest.sig` deleted | "Manifest or signature missing" | ✅ Pass |
| 8 | Adversarial: untrusted key | `test_untrusted_signing_key_is_rejected` | Package signed by attacker key | "Signature INVALID", not installed | ✅ Pass |
| 9 | Adversarial: untrusted key | `test_admin_key_cannot_sign_updates` | Package signed with admin key | Rejected | ✅ Pass |
| 10 | Adversarial: old version | `test_old_correctly_signed_update_is_blocked` | Valid v1 after v4 | "Downgrade blocked" | ✅ Pass |
| 11 | Normal (rollback) | `test_admin_authorized_rollback_is_allowed_once` | Admin approval for v1 | Installed once, counter stays 4, replay blocked | ✅ Pass |
| 12 | Adversarial | `test_rollback_authorization_for_other_version_is_rejected` | Approval for v2, install v1 | "Target mismatch" | ✅ Pass |
| 13 | Adversarial | `test_forged_rollback_authorization_is_rejected` | Approval signed by attacker key | "Invalid admin signature" | ✅ Pass |
| 14 | Adversarial | `test_tampered_rollback_authorization_is_rejected` | Target changed after signing | "Invalid admin signature" | ✅ Pass |
| 15 | Adversarial | `test_stale_rollback_authorization_is_rejected` | Approval made before v5 installed | "Does not match current version state" | ✅ Pass |
| 16 | Adversarial | `test_rollback_with_wrong_admin_password_is_rejected` | Key file + wrong password | No approval, downgrade blocked | ✅ Pass |
| 17 | Normal | `test_admin_password_can_be_changed` | Change password | Old fails, new works | ✅ Pass |
| 18 | Failure + recovery | `test_failed_installation_keeps_old_version` | Disk error while copying v4 | Old app and state unchanged, no staging left; retry succeeds | ✅ Pass |
| 19 | Failure | `test_missing_version_state_fails_closed` | State file deleted | Install refused | ✅ Pass |
| 20 | Invalid input | `test_tampered_version_state_is_rejected` | Counter = `"zero"` | Install refused | ✅ Pass |
| 21 | Key replacement | `test_key_replacement_old_key_rejected_new_key_accepted` | Swap trusted key | Old-key package rejected, new-key accepted | ✅ Pass |

**Brief-specific counts:** modified files: tests 3 to 6; old versions: tests 10 and 15; untrusted signing keys: tests 8 and 9.

### 5.2 Manual GUI tests (same scenarios on the real demo packages)

| Package / action | Expected | Actual (security.log, 20 Dec 2026) |
|---|---|---|
| `version_4` install | Installed | `INSTALLATION SUCCESS: Version 4 installed successfully.` |
| `altered_update_test` install | Rejected | `INSTALLATION REJECTED: File modified: app.txt` |
| `untrusted_key_test` verify | Rejected | `VERIFICATION FAILED: Digital signature is INVALID.` |
| `version_1` install after v4 | Rejected | `INSTALLATION REJECTED: Downgrade blocked. Rollback authorization files missing.` (earlier run, before timestamps were added) |
| Emergency rollback without approval | Rejected | `ROLLBACK REJECTED: Rollback authorization files missing.` |
| Emergency rollback with admin password | Installed v1, counter stays 4 | `ROLLBACK SUCCESS: Version 1 installed successfully.` |

### 5.3 Metrics

| Metric | Result |
|---|---|
| Automated tests passed | **21 / 21** (100 %) |
| Time for the whole test suite | ≈ 0.1 s |
| Average verification time for one package | ≈ 0.2 ms |
| Tamper detection: 100 random single-bit flips in files, manifest or signature | **100 / 100 detected** |
| False rejections of valid packages in the runs above | 0 |

### 5.4 Limitations (honest)

1. `version_state.json` is a plain file. An attacker with write access to the install folder could lower the counter (T6). A real system needs OS permissions, a signed state file or a TPM counter.
2. All keys are on one machine, and the demo keys are published in the group repository so members can run the demo. In reality the developer and admin keys must be kept secret and elsewhere.
3. The demo admin password `admin123` is weak. Password-encrypted keys can be brute-forced offline if the password is weak.
4. The security log is not tamper-evident (no hash chain or remote log).
5. A rollback approval is tied to a version number, not to the hash of a specific package. The package must still pass the developer signature check, so this is acceptable here.
6. Key replacement is local. Distributing a new public key securely (signed by the old key) is described but not implemented.
7. Two demo files are named `config,txt` (comma). This has no security effect.

---

## 6. Responsible practice

- **Synthetic data and isolated system.** All "applications" are harmless text files. Everything runs locally on the student's own computer. No network, no real software, no real user data.
- **Key and secret handling.** The admin key is password encrypted. The developer and admin keys are separate (separation of duties). Old keys are backed up before replacement. **Deliberate exception for the coursework:** the demo keys are committed to the group's repository so every member can run and present the demo. They are synthetic, protect nothing real, and must never be reused. In a real deployment, private keys would never be stored in a repository; they would be kept offline or in a hardware token, and a key that was ever published would be treated as compromised and replaced (`replace_key.py`).
- **Logging.** Every selection, verification, installation, rejection, rollback, password change and key switch is written with a timestamp to `logs/security.log`, and shown in the GUI.
- **Privacy.** No personal data is processed. The log contains local file paths, which can include the Windows user name. Logs should therefore not be shared publicly, or the paths should be shortened before sharing.

### Incident response procedure (short)

| Incident | Detect | Contain | Recover | Learn |
|---|---|---|---|---|
| Developer key suspected stolen | Unexpected signed package, or key found outside the vault | Stop publishing; `python replace_key.py new` on clients | Re-sign current release with the new key; destroy the old private key | Record in log; review key storage |
| Admin password leaked / misused rollback | `ROLLBACK` entries in the log not approved by the admin | Change the password (`rollback.py` → 3); reinstall the latest version | Re-check `version_state.json` and `installed_app` | Choose a stronger password; limit admin access |
| Malicious or broken update reported | `VERIFICATION FAILED` / user report | Do not install; keep the package for analysis | Install the last good version (admin rollback if needed) | Add a test case for the new attack |

---

## 7. Ownership

### 7.1 Contribution log

The work is split equally: each member owns one part of the code, its tests, one part of the PBL report and one part of the CCP report.

| Area | Ahmad Pasha (2023-Bs-Cs-138) | Fahad Aziz (2023-Bs-Cs-117) | Abdul Rehman (2023-Bs-Cs-127) |
|---|---|---|---|
| Code | Key management: `key_manager.py`, `generate_admin_keys.py`, `signer.py`, `replace_key.py` | Verification and update policy: `verifier.py`, `updater.py` (counter, staged install, recovery) | Rollback and interface: `rollback.py`, `main.py` (GUI, security status, logging) |
| Tests | Untrusted keys and key replacement (tests 8, 9, 21) | Modified files, old versions, failure and recovery (tests 1–7, 10, 18–20) | Rollback approval and admin password (tests 11–17) |
| PBL report | Problem definition and data-flow diagram | Testing and evaluation, metrics | Threat analysis; responsible practice |
| CCP report | Signer trust and key replacement | Conflicting requirements; alternatives and decision | Resource constraint and incomplete information; changed condition |
| Shared | GitHub repository, demo and final review | GitHub repository, demo and final review | GitHub repository, demo and final review |

### 7.2 Version history

The project is kept in a Git repository. The commit history shows how the design evolved (for example v1 → v2 rollback redesign in section 4.5).

### 7.3 Viva preparation: one design choice and one test result per member

| Member | Design choice to explain | Matching test result |
|---|---|---|
| Ahmad Pasha | The admin key is separate from the developer key | Test 9: admin key cannot sign updates |
| Ahmad Pasha | Keys can be replaced without resetting the counter | Test 21: old key rejected, new key accepted |
| Fahad Aziz | A version counter is needed even with signatures | Test 10: valid v1 blocked after v4 |
| Fahad Aziz | Installs go through a staging folder | Test 18: disk error, old version kept |
| Abdul Rehman | A rollback is one-time and never lowers the counter | Test 11: replay blocked after rollback |
| Abdul Rehman | The admin key is password encrypted (changed condition) | Test 16: wrong password, no rollback |
