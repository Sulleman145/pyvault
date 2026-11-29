import os
import sys
import json
import base64
import getpass
import secrets
import string
import unicodedata

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

VAULT_FILE = "vault.json"
SALT_SIZE = 16
MIN_MASTER_LEN = 12

# OWASP-recommended minimum: N=2^17, r=8, p=1 (128 MiB)
DEFAULT_SCRYPT = {"n": 2**17, "r": 8, "p": 1}

# Upper bounds cap peak memory at ~256 MiB per derivation.
# Anything higher is rejected — a hand-edited vault.json could
# otherwise force multi-GB allocations and hang the machine.
SCRYPT_BOUNDS = {
    "n": (2**14, 2**18),
    "r": (1, 8),
    "p": (1, 4),
}


# ---------- Validation of untrusted data from vault.json ----------

def validate_params(p) -> None:
    if not isinstance(p, dict):
        raise ValueError("scrypt parameters missing or not an object")
    for k, (lo, hi) in SCRYPT_BOUNDS.items():
        v = p.get(k)
        if not isinstance(v, int) or isinstance(v, bool):
            raise ValueError(f"scrypt param {k!r} is not an integer")
        if not (lo <= v <= hi):
            raise ValueError(f"scrypt param {k!r}={v} outside [{lo}, {hi}]")
    if p["n"] & (p["n"] - 1) != 0:
        raise ValueError("scrypt param 'n' must be a power of two")


def validate_vault(vault) -> None:
    if not isinstance(vault, dict):
        raise ValueError("vault root is not a JSON object")

    required = ("salt", "scrypt", "check", "entries")
    for k in required:
        if k not in vault:
            raise ValueError(f"vault missing required field: {k!r}")

    for k in ("check", "entries", "salt"):
        if not isinstance(vault[k], str):
            raise ValueError(f"vault field {k!r} must be a string")

    try:
        salt = base64.b64decode(vault["salt"])
    except Exception as e:
        raise ValueError(f"vault salt is not valid base64: {e}")
    if len(salt) != SALT_SIZE:
        raise ValueError(f"vault salt has wrong length ({len(salt)} != {SALT_SIZE})")

    validate_params(vault["scrypt"])


# ---------- Key derivation ----------

def derive_key(master: str, salt: bytes, params: dict) -> bytes:
    # NFKC normalization so visually-identical passwords produce the
    # same key across systems (composed vs. decomposed Unicode).
    normalized = unicodedata.normalize("NFKC", master)
    kdf = Scrypt(
        salt=salt,
        length=32,
        n=params["n"],
        r=params["r"],
        p=params["p"],
    )
    return base64.urlsafe_b64encode(kdf.derive(normalized.encode()))


# ---------- Atomic file I/O ----------

def save_vault(vault: dict) -> None:
    tmp = VAULT_FILE + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(vault, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, VAULT_FILE)


def load_vault():
    if not os.path.exists(VAULT_FILE):
        return None
    try:
        with open(VAULT_FILE, "r") as f:
            vault = json.load(f)
    except (json.JSONDecodeError, OSError) as e:
        print(f"❌ Vault file is unreadable or corrupted: {e}")
        return False
    try:
        validate_vault(vault)
    except ValueError as e:
        print(f"❌ Vault file failed validation: {e}")
        return False
    return vault


# ---------- Vault creation / authentication ----------

def init_vault(master: str) -> tuple[dict, bytes]:
    salt = os.urandom(SALT_SIZE)
    params = dict(DEFAULT_SCRYPT)
    key = derive_key(master, salt, params)

    vault = {
        "version": 1,
        "salt": base64.b64encode(salt).decode(),
        "scrypt": params,
        "check": Fernet(key).encrypt(b"vault-ok").decode(),
        "entries": Fernet(key).encrypt(json.dumps([]).encode()).decode(),
    }
    save_vault(vault)
    return vault, key


def authenticate(vault: dict, master: str) -> bytes | None:
    salt = base64.b64decode(vault["salt"])
    key = derive_key(master, salt, vault["scrypt"])
    try:
        Fernet(key).decrypt(vault["check"].encode())
    except InvalidToken:
        return None
    return key


# ---------- Entry helpers ----------

def decrypt_entries(vault: dict, key: bytes) -> list:
    try:
        raw = Fernet(key).decrypt(vault["entries"].encode())
    except InvalidToken:
        raise RuntimeError(
            "Vault entries are corrupted or have been tampered with."
        )
    return json.loads(raw.decode())


def encrypt_entries(vault: dict, key: bytes, entries: list) -> None:
    vault["entries"] = Fernet(key).encrypt(json.dumps(entries).encode()).decode()
    save_vault(vault)


# ---------- Commands ----------

def cmd_add(vault, key):
    site = input("Site: ").strip()
    username = input("Username: ").strip()
    password = getpass.getpass("Password (blank = generate): ")
    if not password:
        password = generate_password()
        print(f"Generated: {password}")
    entries = decrypt_entries(vault, key)
    entries.append({"site": site, "username": username, "password": password})
    encrypt_entries(vault, key, entries)
    print("✅ Entry saved.")


def cmd_list(vault, key) -> list:
    entries = decrypt_entries(vault, key)
    if not entries:
        print("Vault is empty.")
    for i, e in enumerate(entries, 1):
        print(f"{i}. {e['site']} ({e['username']})")
    return entries


def cmd_reveal(vault, key):
    entries = cmd_list(vault, key)
    if not entries:
        return
    try:
        idx = int(input("Number to reveal: ")) - 1
    except ValueError:
        print("Not a number.")
        return
    if not (0 <= idx < len(entries)):
        print("Out of range.")
        return
    e = entries[idx]
    print(f"Site:     {e['site']}")
    print(f"Username: {e['username']}")
    print(f"Password: {e['password']}")


def cmd_delete(vault, key):
    entries = cmd_list(vault, key)
    if not entries:
        return
    try:
        idx = int(input("Number to delete: ")) - 1
    except ValueError:
        print("Not a number.")
        return
    if not (0 <= idx < len(entries)):
        print("Out of range.")
        return
    confirm = input(f"Delete '{entries[idx]['site']}'? (y/N): ").strip().lower()
    if confirm != "y":
        print("Cancelled.")
        return
    del entries[idx]
    encrypt_entries(vault, key, entries)
    print("🗑️ Deleted.")


def cmd_edit(vault, key):
    entries = cmd_list(vault, key)
    if not entries:
        return
    try:
        idx = int(input("Number to edit: ")) - 1
    except ValueError:
        print("Not a number.")
        return
    if not (0 <= idx < len(entries)):
        print("Out of range.")
        return
    e = entries[idx]
    print("Leave blank to keep current value.")
    site = input(f"Site [{e['site']}]: ").strip() or e["site"]
    username = input(f"Username [{e['username']}]: ").strip() or e["username"]
    password = getpass.getpass("Password (blank = keep): ")
    if not password:
        password = e["password"]
    entries[idx] = {"site": site, "username": username, "password": password}
    encrypt_entries(vault, key, entries)
    print("✅ Updated.")


def generate_password(length: int = 20) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    return "".join(secrets.choice(alphabet) for _ in range(length))


# ---------- Main ----------

def prompt_master_new() -> str:
    while True:
        pw = getpass.getpass(f"Choose a master password (min {MIN_MASTER_LEN} chars): ")
        if len(pw) < MIN_MASTER_LEN:
            print(f"Too short — need at least {MIN_MASTER_LEN} characters.")
            continue
        if pw != getpass.getpass("Confirm: "):
            print("Passwords do not match.")
            continue
        return pw


def run_menu(vault: dict, key: bytes) -> None:
    while True:
        print("\n1. Add\n2. List\n3. Reveal\n4. Edit\n5. Delete\n6. Generate\n7. Quit")
        choice = input("Choose: ").strip()
        try:
            if choice == "1":
                cmd_add(vault, key)
            elif choice == "2":
                cmd_list(vault, key)
            elif choice == "3":
                cmd_reveal(vault, key)
            elif choice == "4":
                cmd_edit(vault, key)
            elif choice == "5":
                cmd_delete(vault, key)
            elif choice == "6":
                print("Generated:", generate_password())
            elif choice == "7":
                return
            else:
                print("Invalid choice.")
        except RuntimeError as e:
            print(f"❌ {e}")


def main():
    vault = load_vault()
    if vault is False:
        return

    if vault is None:
        print("No vault found — creating a new one.")
        master = prompt_master_new()
        vault, key = init_vault(master)
        print("🔐 Vault created.")
        run_menu(vault, key)
        return

    master = getpass.getpass("Master password: ")
    key = authenticate(vault, master)
    if key is None:
        print("❌ Wrong master password.")
        return
    run_menu(vault, key)


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print()
        sys.exit(0)
