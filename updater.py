
import json
import shutil
import os

from pathlib import Path

from verifier import verify_update
from rollback import verify_rollback_authorization


BASE_DIR = Path(__file__).parent

STATE_FILE = BASE_DIR / "version_state.json"
INSTALLED_DIR = BASE_DIR / "installed_app"

AUTH_FILE = BASE_DIR / "rollback_authorization.json"
SIGNATURE_FILE = BASE_DIR / "rollback_authorization.sig"


def read_state():

    if not STATE_FILE.exists():
        raise FileNotFoundError("Version state file missing.")

    with open(STATE_FILE, "r") as file:
        state = json.load(file)

    highest = state.get("highest_accepted_version")
    installed = state.get("installed_version", highest)

    if type(highest) is not int or highest < 0:
        raise ValueError("Invalid highest accepted version.")

    if type(installed) is not int or installed < 0:
        raise ValueError("Invalid installed version.")

    return state


def save_state(state):

    temp_file = STATE_FILE.with_suffix(".tmp")

    with open(temp_file, "w") as file:
        json.dump(state, file, indent=4)

    os.replace(temp_file, STATE_FILE)


def install_update(update_folder):

    folder = Path(update_folder).resolve()

    # 1. Verify signature and file integrity
    valid, message = verify_update(str(folder))

    if not valid:
        return False, message

    manifest_path = folder / "manifest.json"

    with open(manifest_path, "r") as file:
        manifest = json.load(file)

    new_version = manifest["version"]

    # 2. Read trusted version state
    state = read_state()
    highest = state["highest_accepted_version"]

    rollback_used = False

    # 3. Apply anti-downgrade policy
    if new_version < highest:

        authorized, auth_message = verify_rollback_authorization()

        if not authorized:
            return False, (
                f"Downgrade blocked. {auth_message}"
            )

        with open(AUTH_FILE, "r") as file:
            authorization = json.load(file)

        if authorization["target_version"] != new_version:
            return False, "Admin authorization target mismatch."

        rollback_used = True

    # 4. Prepare a temporary installation folder
    staging = BASE_DIR / "installed_app_staging"
    backup = BASE_DIR / "installed_app_backup"

    if staging.exists():
        shutil.rmtree(staging)

    if backup.exists():
        shutil.rmtree(backup)

    staging.mkdir()

    try:

        # Copy only files listed in signed manifest
        for item in manifest["files"]:

            relative_path = Path(item["path"])
            source = (folder / relative_path).resolve()
            destination = (staging / relative_path).resolve()

            if not source.is_relative_to(folder):
                raise ValueError("Unsafe source path.")

            if not destination.is_relative_to(staging):
                raise ValueError("Unsafe installation path.")

            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination)

        # 5. Replace installed application
        if INSTALLED_DIR.exists():
            INSTALLED_DIR.rename(backup)

        try:
            staging.rename(INSTALLED_DIR)

        except Exception:
            if backup.exists():
                backup.rename(INSTALLED_DIR)
            raise

        # 6. Update version state
        state["installed_version"] = new_version

        if not rollback_used:
            state["highest_accepted_version"] = new_version

        save_state(state)

        if backup.exists():
            shutil.rmtree(backup)

        # Consume rollback authorization after successful use
        if rollback_used:
            AUTH_FILE.unlink(missing_ok=True)
            SIGNATURE_FILE.unlink(missing_ok=True)

        return True, (
            f"Version {new_version} installed successfully."
        )

    except Exception as error:

        if staging.exists():
            shutil.rmtree(staging)

        return False, f"Installation failed: {error}"


if __name__ == "__main__":

    print("\n===== SIGNED UPDATE INSTALLER =====")

    update_folder = input(
        "Enter update folder path: "
    ).strip().strip('"')

    success, message = install_update(update_folder)

    print("\n", message)

    if success:
        print("RESULT: UPDATE INSTALLED")
    else:
        print("RESULT: UPDATE REJECTED")
