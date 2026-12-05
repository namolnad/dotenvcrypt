# dotenvcrypt 🛡️🔐

**Securely encrypt, manage, and load your `.env` files in public repositories.**

> Inspired by `rails credentials`, `dotenvcrypt` ensures your API keys and other `.env` secrets are encrypted while keeping your workflow simple.

---

## 🚀 Features

- ✅ Encrypt `.env` files into `.env.enc` for safe storage in Git.
- ✅ Decrypt and load environment variables securely into the shell.
- ✅ Edit encrypted `.env.enc`, then re-encrypt after saving.
- ✅ Derive keys with scrypt, so a stolen `.env.enc` is slow to attack offline.
- ✅ Generate strong random keys with `dotenvcrypt keygen`.

---

## 📦 Installation

### Using Homebrew (recommended)

```bash
brew install namolnad/formulae/dotenvcrypt
```

## 🔧 Usage

### Basic Commands

```bash
# Encrypt a .env file
dotenvcrypt encrypt .env .env.enc

# Decrypt an encrypted file
dotenvcrypt decrypt .env.enc

# Edit an encrypted file (decrypts, opens editor, re-encrypts)
dotenvcrypt edit .env.enc

# Load encrypted environment variables into your shell
eval "$(dotenvcrypt decrypt .env.enc)"

# Generate a random key (recommended over a passphrase)
dotenvcrypt keygen
```

### Choosing a Key

Use a random key from `dotenvcrypt keygen` rather than a passphrase:

```bash
dotenvcrypt keygen    # prints 64 hex characters (256 random bits)
```

An `.env.enc` committed to a public repository can be downloaded by anyone and
attacked offline, with no limit on guesses. dotenvcrypt slows each guess down
with scrypt, but a human-chosen passphrase can still fall to a dictionary
attack; a key from `keygen` cannot be guessed.

### Key Management

dotenvcrypt looks for your encryption key in these locations (in order):

1. Command line argument: `--key YOUR_SECRET_KEY`
1. Environment variable: `DOTENVCRYPT_KEY`
1. File: `./.dotenvcrypt.key` (in the current directory)
1. File: `$XDG_CONFIG_HOME/dotenvcrypt/secret.key` (or `$HOME/.config/dotenvcrypt/secret.key`)
1. File: `$HOME/.dotenvcrypt.key`
1. Interactive prompt (if no key is found)

### Real-World Example

```bash
# One-time setup: generate a random key and store it in 1Password
op item create --category=password --title=dotenvcrypt "password=$(dotenvcrypt keygen)"
```

Then add this to your shell profile (`.zshrc`, `.bashrc`, etc.) to automatically load variables:

```bash
# Fetch the key into a file only you can read (example using 1Password CLI)
dotenvcrypt_key_path="${XDG_CONFIG_HOME:-$HOME/.config}/dotenvcrypt/secret.key"
if [[ ! -s $dotenvcrypt_key_path ]]; then
  mkdir -p "$(dirname "$dotenvcrypt_key_path")"
  # Replace with your preferred key storage method
  (umask 077 && op read "op://Private/dotenvcrypt/password" > "$dotenvcrypt_key_path")
fi

# Load encrypted environment variables if dotenvcrypt is installed
if command -v dotenvcrypt &> /dev/null; then
  set -a  # automatically export all variables
  eval "$(dotenvcrypt decrypt $HOME/.env.enc)"
  set +a  # stop automatically exporting
fi
```

### Upgrading Encrypted Files

Since 0.8.0, dotenvcrypt writes a versioned format (`dotenvcrypt:v2:...`) that
derives the encryption key with scrypt and a random salt. Files from earlier
releases still decrypt as before. `dotenvcrypt edit` re-saves an older file in
the new format, even if you make no changes, and says so on stderr. Anyone
reading the upgraded file needs dotenvcrypt 0.8.0 or later.

Upgrading does not protect copies already committed: older versions of
`.env.enc` stay in your Git history in the old format. If the key was a
passphrase rather than a random key, generate a new key with
`dotenvcrypt keygen`, re-encrypt with it, and rotate the secrets in the file.

The byte layout is documented in [docs/format.md](https://github.com/namolnad/dotenvcrypt/blob/main/docs/format.md).
