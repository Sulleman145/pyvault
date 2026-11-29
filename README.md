# Educational Password Vault

A small command-line password vault written in Python, built as a learning
project. It demonstrates the core design ideas behind real password managers:
master-password key derivation, authenticated encryption, atomic writes, and
treating on-disk data as untrusted input.

**This is a teaching project, not a password manager.** See
[What this is NOT](#what-this-is-not) before using it for anything real.

---

## Features

- **Master-password key derivation** with scrypt (OWASP-recommended
  `N=2^17, r=8, p=1`)
- **Authenticated encryption** of all entries via Fernet
  (AES-128-CBC + HMAC-SHA256)
- **Verification token** — a wrong master password is rejected even when the
  vault is empty
- **Atomic file writes** (`fsync` + `os.replace`) so a crash mid-write cannot
  corrupt the vault
- **`0o600` permissions** set at file creation — no readable window
- **Validation of untrusted input** read back from `vault.json` (scrypt
  bounds, field types, salt length)
- **Unicode NFKC normalization** of the master password so visually identical
  passwords produce the same key across systems
- **No secrets on disk** — the key is derived from the master password on
  every login and never stored
- **CRUD operations** — add, list, reveal, edit, delete
- **Password generator** using Python's `secrets` module

---

## Requirements

- Python 3.10 or newer
- [`cryptography`](https://cryptography.io/)

---

## Installation

```bash
git clone https://github.com/YOURNAME/educational-password-vault.git
cd educational-password-vault
pip install cryptography
