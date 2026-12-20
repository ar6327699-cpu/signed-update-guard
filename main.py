
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog
from pathlib import Path
from datetime import datetime
import json

from verifier import verify_update
from updater import install_update
from rollback import (
    verify_rollback_authorization,
    create_rollback_authorization,
    WrongAdminPassword
)


BASE_DIR = Path(__file__).parent
STATE_FILE = BASE_DIR / "version_state.json"
LOG_FILE = BASE_DIR / "logs" / "security.log"

selected_folder = None

DARK = "#17243A"
BLUE = "#2563EB"
BG = "#F3F6FA"
WHITE = "#FFFFFF"
GREEN = "#16A34A"
TEXT = "#263449"
MUTED = "#718096"
RED = "#DC2626"
ORANGE = "#D97706"


# Security logging
def write_log(message):

    update_status_from_event(message)

    LOG_FILE.parent.mkdir(exist_ok=True)

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    message = f"[{timestamp}] {message}"

    with open(LOG_FILE, "a", encoding="utf-8") as file:
        file.write(message + "\n")

    log_box.insert("end", message + "\n")
    log_box.see("end")


# Security status card
def set_status(text, color):
    status_label.config(text=text, fg=color)


def update_status_from_event(message):
    """Show the result of the last security check on the status card."""

    if message.startswith("VERIFICATION PASSED"):
        set_status("Verified", GREEN)

    elif message.startswith((
        "VERIFICATION FAILED",
        "INSTALLATION REJECTED",
        "ROLLBACK REJECTED",
        "ROLLBACK ERROR"
    )):
        set_status("Threat Blocked", RED)


def status_from_versions(highest, installed):
    """Status based on the trusted version state."""

    if highest == 0:
        set_status("Ready", GREEN)
    elif installed < highest:
        set_status("Rolled Back", ORANGE)
    else:
        set_status("Up to Date", GREEN)


# Read version information
def get_versions():

    if not STATE_FILE.exists():
        return 0, 0

    with open(STATE_FILE, "r") as file:
        data = json.load(file)

    highest = data.get("highest_accepted_version", 0)
    installed = data.get("installed_version", highest)

    return highest, installed


def refresh_dashboard():

    try:
        highest, installed = get_versions()

        highest_label.config(text=f"v{highest}")
        current_label.config(text=f"v{installed}")

        status_from_versions(highest, installed)

    except Exception as error:
        messagebox.showerror("State Error", str(error))


# Select update package
def select_update():

    global selected_folder

    folder = filedialog.askdirectory(
        title="Select Signed Update Folder"
    )

    if folder:
        selected_folder = Path(folder)

        folder_label.config(
            text=str(selected_folder),
            fg=GREEN
        )

        write_log(f"Update selected: {selected_folder}")


# Verify signature and files
def verify_selected():

    if not selected_folder:
        messagebox.showwarning(
            "No Update",
            "Please select an update folder first."
        )
        return

    success, message = verify_update(str(selected_folder))

    if success:
        write_log("VERIFICATION PASSED: " + message)

        messagebox.showinfo(
            "Verification Successful",
            message
        )

    else:
        write_log("VERIFICATION FAILED: " + message)

        messagebox.showerror(
            "Verification Failed",
            message
        )


# Normal update installation
def install_selected():

    if not selected_folder:
        messagebox.showwarning(
            "No Update",
            "Please select an update folder first."
        )
        return

    success, message = install_update(str(selected_folder))

    if success:
        write_log("INSTALLATION SUCCESS: " + message)

        messagebox.showinfo(
            "Update Installed",
            message
        )

        refresh_dashboard()

    else:
        write_log("INSTALLATION REJECTED: " + message)

        messagebox.showerror(
            "Update Rejected",
            message
        )


# Emergency rollback
#
# A downgrade needs a separate ADMIN decision. The user cannot roll back
# alone: the admin must enter the admin password, which unlocks the
# encrypted admin private key to sign a one-time rollback authorization.
# (An admin can also create the authorization offline: python rollback.py)
def emergency_rollback():

    if not selected_folder:
        messagebox.showwarning(
            "No Update",
            "Select the older update folder first."
        )
        return

    try:
        manifest_path = selected_folder / "manifest.json"

        with open(manifest_path, "r") as file:
            manifest = json.load(file)

        target_version = manifest["version"]

        authorized, auth_message = verify_rollback_authorization()

        if not authorized:

            reason = simpledialog.askstring(
                "Admin Authorization Required",
                f"Rollback to Version {target_version} needs admin approval.\n\n"
                "Enter emergency reason:"
            )

            if not reason or not reason.strip():
                write_log("ROLLBACK CANCELLED: no reason given.")
                return

            password = simpledialog.askstring(
                "Admin Password",
                "Admin: enter the admin password to authorize this rollback:",
                show="*"
            )

            if not password:
                write_log("ROLLBACK CANCELLED: no admin password given.")
                return

            try:
                create_rollback_authorization(
                    target_version, reason, password
                )
            except WrongAdminPassword as error:
                write_log("ROLLBACK REJECTED: " + str(error))
                messagebox.showerror("Rollback Not Authorized", str(error))
                return

            authorized, auth_message = verify_rollback_authorization()

            if not authorized:
                write_log("ROLLBACK REJECTED: " + auth_message)
                messagebox.showerror("Rollback Not Authorized", auth_message)
                return

        write_log("ROLLBACK AUTHORIZATION: " + auth_message)

        success, message = install_update(str(selected_folder))

        if success:
            write_log("ROLLBACK SUCCESS: " + message)

            messagebox.showinfo(
                "Rollback Successful",
                message
            )

            refresh_dashboard()

        else:
            write_log("ROLLBACK REJECTED: " + message)

            messagebox.showerror(
                "Rollback Failed",
                message
            )

    except Exception as error:

        write_log("ROLLBACK ERROR: " + str(error))

        messagebox.showerror(
            "Rollback Error",
            str(error)
        )


# Main window
root = tk.Tk()

root.title("Signed Update Guard")
root.geometry("1100x750")
root.minsize(950, 650)
root.configure(bg=BG)


# Sidebar
sidebar = tk.Frame(root, bg=DARK, width=235)
sidebar.pack(side="left", fill="y")
sidebar.pack_propagate(False)

tk.Label(
    sidebar,
    text="🛡 Signed Update\n     Guard",
    font=("Segoe UI", 19, "bold"),
    bg=DARK,
    fg=WHITE,
    justify="left"
).pack(pady=(35, 45), padx=20, anchor="w")

tk.Label(
    sidebar,
    text="INFORMATION SECURITY",
    font=("Segoe UI", 9, "bold"),
    bg=DARK,
    fg="#8FA3BA"
).pack(anchor="w", padx=22, pady=10)

tk.Label(
    sidebar,
    text="Secure Update Management",
    font=("Segoe UI", 10),
    bg=DARK,
    fg=WHITE
).pack(anchor="w", padx=22)

tk.Label(
    sidebar,
    text="Signed Update Downgrade Guard",
    font=("Segoe UI", 8),
    bg=DARK,
    fg="#8FA3BA"
).pack(side="bottom", pady=20)


# Main content
main = tk.Frame(root, bg=BG)
main.pack(side="left", fill="both", expand=True, padx=28, pady=25)

tk.Label(
    main,
    text="Security Dashboard",
    font=("Segoe UI", 24, "bold"),
    bg=BG,
    fg=TEXT
).pack(anchor="w")

tk.Label(
    main,
    text="Manage, verify and install signed application updates.",
    font=("Segoe UI", 10),
    bg=BG,
    fg=MUTED
).pack(anchor="w", pady=(5, 22))


# Status cards
cards = tk.Frame(main, bg=BG)
cards.pack(fill="x")

def create_card(title, value, color):

    card = tk.Frame(
        cards,
        bg=WHITE,
        padx=18,
        pady=18,
        highlightbackground="#E2E8F0",
        highlightthickness=1
    )

    card.pack(side="left", fill="both", expand=True, padx=(0, 12))

    tk.Label(
        card,
        text=title,
        bg=WHITE,
        fg=MUTED,
        font=("Segoe UI", 10)
    ).pack(anchor="w")

    label = tk.Label(
        card,
        text=value,
        bg=WHITE,
        fg=color,
        font=("Segoe UI", 22, "bold")
    )

    label.pack(anchor="w", pady=(8, 0))

    return label


current_label = create_card(
    "Installed Version", "v0", BLUE
)

highest_label = create_card(
    "Highest Accepted", "v0", GREEN
)

status_label = create_card(
    "Security Status", "Ready", GREEN
)
status_label.config(font=("Segoe UI", 18, "bold"))


# Update management panel
panel = tk.Frame(
    main,
    bg=WHITE,
    padx=22,
    pady=20,
    highlightbackground="#E2E8F0",
    highlightthickness=1
)

panel.pack(fill="x", pady=22)

tk.Label(
    panel,
    text="Update Management",
    font=("Segoe UI", 15, "bold"),
    bg=WHITE,
    fg=TEXT
).pack(anchor="w")

tk.Label(
    panel,
    text="Select an update folder containing a signed manifest.",
    font=("Segoe UI", 10),
    bg=WHITE,
    fg=MUTED
).pack(anchor="w", pady=(5, 12))


folder_label = tk.Label(
    panel,
    text="No update selected",
    font=("Segoe UI", 9),
    bg=WHITE,
    fg=MUTED,
    wraplength=700
)

folder_label.pack(anchor="w", pady=(0, 12))


def make_button(parent, text, command, color):

    return tk.Button(
        parent,
        text=text,
        command=command,
        bg=color,
        fg=WHITE,
        activebackground=color,
        activeforeground=WHITE,
        font=("Segoe UI", 10, "bold"),
        relief="flat",
        padx=16,
        pady=10,
        cursor="hand2"
    )


make_button(
    panel,
    "Select Update Folder",
    select_update,
    BLUE
).pack(anchor="w", pady=5)


buttons = tk.Frame(panel, bg=WHITE)
buttons.pack(fill="x", pady=10)

make_button(
    buttons,
    "Verify Update",
    verify_selected,
    BLUE
).pack(side="left", padx=(0, 10))

make_button(
    buttons,
    "Install Update",
    install_selected,
    GREEN
).pack(side="left", padx=(0, 10))

make_button(
    buttons,
    "Emergency Rollback",
    emergency_rollback,
    "#D97706"
).pack(side="left")


# Security logs
log_panel = tk.Frame(
    main,
    bg=WHITE,
    padx=18,
    pady=15
)

log_panel.pack(fill="both", expand=True)

tk.Label(
    log_panel,
    text="Security Activity Logs",
    font=("Segoe UI", 14, "bold"),
    bg=WHITE,
    fg=TEXT
).pack(anchor="w", pady=(0, 10))

log_box = tk.Text(
    log_panel,
    height=9,
    font=("Consolas", 9),
    bg="#F8FAFC",
    fg=TEXT,
    relief="flat",
    wrap="word"
)

log_box.pack(fill="both", expand=True)

# Load previous logs
if LOG_FILE.exists():
    with open(LOG_FILE, "r", encoding="utf-8") as file:
        log_box.insert("end", file.read())

refresh_dashboard()

root.mainloop()
