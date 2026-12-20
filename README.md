# 🛡 Signed Update Guard

A small Python project that shows how software updates can be installed **safely**.
It only installs an update if it is **really from the developer**, **not modified**, and **not an old version**. An **admin** can approve an emergency rollback.

> **Asaan alfaaz mein:** Jaise WhatsApp ya Windows ka update aata hai, waise hi ye app update install karti hai. Lekin pehle check karti hai ke update asli company ka hai, kisi ne usmein chherkhani to nahi ki, aur ye purana version to nahi. Purane version par wapas jana (rollback) sirf admin ke password se hota hai.

Course project: *Cryptography and Key Management, 047 Signed Update Downgrade Guard*.

**Group:** Ahmad Pasha (2023-Bs-Cs-138) · Fahad Aziz (2023-Bs-Cs-117) · Abdul Rehman (2023-Bs-Cs-127)

---

## 🤔 What problem does it solve?

Hackers attack software updates in three common ways:

| Attack | Example | How this project stops it |
|---|---|---|
| **Modify an update** | Add a virus to a real update file | Every file has a SHA-256 hash in a signed manifest. One changed byte → rejected |
| **Fake update** | Sign an update with the hacker's own key | Only the developer's trusted public key is accepted → rejected |
| **Old version (downgrade)** | Re-install an old *real* update that has a known bug | A "highest accepted version" counter blocks anything older → rejected |

Sometimes a new version is broken and you **need** to go back. That is the **emergency rollback**. It is allowed only with a one-time approval signed by a separate **admin key**, and that key is locked with an **admin password**.

---

## 🔑 Keys in simple words

Think of a **private key as a stamp** and a **public key as a photo of that stamp**.
Only the owner has the stamp, so only they can sign. Anyone with the photo can check whether a stamp is real, but cannot make a new stamp.

| Key | Who owns it | Used for |
|---|---|---|
| Developer key (`private_key.pem` / `public_key.pem`) | The software company | Signing updates / checking updates |
| Admin key (`admin_private_key.pem` / `admin_public_key.pem`) | The admin (password protected) | Approving a rollback / checking the approval |
| Replacement key (`keys/replacement/`) | The company, if the old key is stolen | Switching to a new trusted key |

> ⚠ **Demo keys are included on purpose** so every group member can run the full demo right after cloning. They protect nothing real. In a real product, private keys would **never** be put in a repository (see REPORT.md section 6). Never reuse these keys anywhere else.
>
> **Demo admin password:** `admin123`

---

## 📁 What is in this project

| File / Folder | What it does |
|---|---|
| `main.py` | The app (GUI): select, verify, install, emergency rollback, live security status and log |
| `verifier.py` | Checks the signature and the hash of every file |
| `updater.py` | Update policy: verify → block old versions → install safely → update the version counter |
| `signer.py` | Developer tool: creates `manifest.json` (file hashes) and signs it (`manifest.sig`) |
| `rollback.py` | Admin tool: approve a rollback, check an approval, change the admin password |
| `replace_key.py` | Switch to the new key (`new`), back to the old key (`old`), or see which is active (`status`) |
| `key_manager.py` | Creates / loads the developer key pair |
| `generate_admin_keys.py` | Creates the admin key pair with a password |
| `version_state.json` | Remembers the installed version and the highest accepted version |
| `updates/` | Demo update packages (see below) |
| `installed_app/` | The "installed" application files |
| `logs/security.log` | Every security event with date and time |
| `test_files/test_update_guard.py` | 21 automated security tests |
| `SECURITY_POLICY.md` | Full update policy, signer trust, key replacement and CCP analysis |
| `REPORT.md` | Project report: problem, threats, CCP, tests and metrics, responsible practice |

### Demo update packages (`updates/`)

| Package | What it is | Expected result |
|---|---|---|
| `version_1` | Real, old version | ✅ Verifies, ❌ blocked as a downgrade |
| `version_4` | Real, current version | ✅ Installs |
| `altered_update_test` | v4 with `app.txt` changed after signing | ❌ "File modified" |
| `untrusted_key_test` | v4 signed by a hacker's key | ❌ "Signature INVALID" |
| `version_4_replacement_test` | v4 signed with the new replacement key | ❌ with the old key, ✅ after `replace_key.py new` |

---

## ⚙ Setup

Requires **Python 3.10+**.

```
git clone https://github.com/ar6327699-cpu/signed-update-guard.git
cd signed-update-guard
pip install -r requirements.txt
```

That's it. Keys, demo packages and the version state are already included. The app starts at version 1.

> ⚠ Do not open and re-save files inside `updates/` in an editor. Changing even the line endings changes the hash, and the package is rejected as modified.

### Want your own keys instead? (optional)

1. Delete `keys/private_key.pem`, `keys/public_key.pem`, `keys/admin_private_key.pem` and `keys/admin_public_key.pem`.
2. Run `python key_manager.py` and `python generate_admin_keys.py` (sets your own admin password).
3. Re-sign the packages: `python signer.py` for `updates/version_1` (version 1) and `updates/version_4` (version 4), then copy the new `manifest.json` and `manifest.sig` of `version_4` into `updates/altered_update_test`.

---

## ▶ How to run

### 1. Automated tests

```
python test_files/test_update_guard.py
```

You should see `Ran 21 tests ... OK`. The tests create their own temporary keys, so they work even without the setup step.

### 2. The app

```
python main.py
```

1. **Select Update Folder** → `updates/version_4` → **Install Update** → status 🟢 *Up to Date*
2. `updates/altered_update_test` → **Install Update** → 🔴 *Threat Blocked* (file modified)
3. `updates/untrusted_key_test` → **Install Update** → 🔴 *Threat Blocked* (invalid signature)
4. `updates/version_1` → **Install Update** → 🔴 *Threat Blocked* (downgrade)
5. `updates/version_1` → **Emergency Rollback** → wrong password → 🔴 rejected
6. **Emergency Rollback** again → correct admin password → 🟠 *Rolled Back* (installed v1, highest stays v4)

### 3. Key replacement

```
python replace_key.py status
python replace_key.py new      # now version_4_replacement_test passes, version_4 fails
python replace_key.py old      # switch back
```

### 4. Change the admin password (admin only)

```
python rollback.py             # choose 3
```

---

## 🧪 What the tests prove

| Test | Proves |
|---|---|
| Valid update | A correctly signed update is accepted |
| Modified file / manifest / missing file | Any change after signing is caught |
| Untrusted key / admin key | Only the developer key can sign updates |
| Old signed version | Downgrades are blocked even with a valid signature |
| Rollback tests | Rollback needs admin approval, works once, and can't be forged, changed, reused or done with a wrong password |
| Password change | The admin password can be changed, and the old one stops working |
| Failure / recovery | A crash during install keeps the old version; a missing or broken state file blocks installs |
| Key replacement | After switching keys, old-key updates are rejected and new-key updates are accepted |

---

## 📚 More detail

See **[SECURITY_POLICY.md](SECURITY_POLICY.md)** for the full update policy, signer trust, the key replacement procedure, and the comparison of emergency rollback vs protection against old signed versions.
