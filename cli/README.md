# dotenvcrypt

**Securely encrypt, manage, and load your `.env` files in public repositories.**

> Inspired by `rails credentials`, `dotenvcrypt` ensures your API keys and other `.env` secrets are encrypted while keeping your workflow simple.

---

## Features

- Encrypt `.env` files into `.env.enc` for safe storage in Git
- Decrypt and load environment variables securely into the shell
- Edit encrypted `.env.enc`, then re-encrypt after saving
- Derive keys with scrypt, so a stolen `.env.enc` is slow to attack offline
- Generate strong random keys with `dotenvcrypt keygen`
- Use as a CLI tool or as a Ruby library

---

## Installation

### Using Homebrew (recommended)

```bash
brew install namolnad/formulae/dotenvcrypt
```

### Using RubyGems

```bash
gem install dotenvcrypt
```

---

## CLI Usage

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

# Re-encrypt with a new key (see "Rotating the Key" below)
dotenvcrypt rekey --new-key-file ~/new.key .env.enc

# Move a file written before 0.8.0 to the current format, same key
dotenvcrypt upgrade .env.enc
```

### Choosing a Key

Use a random key from `dotenvcrypt keygen` rather than a passphrase:

```bash
dotenvcrypt keygen    # prints dck1_ and 64 hex characters (256 random bits)
```

An `.env.enc` committed to a public repository can be downloaded by anyone and
attacked offline, with no limit on guesses. dotenvcrypt slows each guess down
with scrypt, but a human-chosen passphrase can still fall to a dictionary
attack; a key from `keygen` cannot be guessed.

Keys from `keygen` also decrypt fast. A key of exactly that shape (`dck1_`
followed by 64 hex digits) is derived with HKDF instead of scrypt: it is
already random, so slowing each guess down adds nothing, and shell startup
skips scrypt's work. That makes the `dck1_` prefix a promise that the key is
random. A hand-made `dck1_` key gets no slowing down at all and is only as
strong as its randomness, so only ever use keys that `keygen` printed. Any
other key, including 64-hex keys from earlier releases, keeps scrypt. A key
that starts with `dck1_` but has the wrong shape (for example, cut short when
copied) also keeps scrypt, and dotenvcrypt warns about it.

When you encrypt with a key that looks weak (shorter than 32 characters, or
containing spaces like a passphrase), `encrypt`, `edit`, `upgrade` and `rekey`
print a warning on stderr. `decrypt` never does, since it runs in every new
shell. Any long key without spaces passes, including random keys from a
password manager.

### Key Management

dotenvcrypt looks for your encryption key in these locations (in order):

1. Command line argument: `--key YOUR_SECRET_KEY`
2. Environment variable: `DOTENVCRYPT_KEY`
3. File: `./.dotenvcrypt.key` (in the current directory)
4. File: `$XDG_CONFIG_HOME/dotenvcrypt/secret.key` (or `$HOME/.config/dotenvcrypt/secret.key`)
5. File: `$HOME/.dotenvcrypt.key`
6. Interactive prompt (if no key is found)

### Shell Integration Example

```bash
# One-time setup: generate a random key and store it in 1Password. The key
# travels through pipes as a JSON item template on stdin, never as a
# command-line argument, where other processes could see it.
dotenvcrypt keygen |
  jq -R '{title: "dotenvcrypt", category: "PASSWORD",
          fields: [{id: "password", type: "CONCEALED", purpose: "PASSWORD",
                    label: "password", value: .}]}' |
  op item create -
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
releases still decrypt as before, and stay in the old format until you
upgrade them:

```bash
dotenvcrypt upgrade .env.enc
```

`upgrade` re-encrypts with the same key, in memory, and replaces the file in
one step. It does nothing to a file that is already current. Anyone reading
the upgraded file needs dotenvcrypt 0.8.0 or later, so upgrade teammates and
CI first.

`dotenvcrypt edit` does not upgrade a file you leave unchanged; it points you
to `upgrade` instead. If you do change the contents, the file is saved in the
new format, and `edit` says so. `rekey` also upgrades.

Upgrading protects only the new copy. Older copies (Git history, forks,
anywhere the file was published) stay in the old format and still open with
the old key. If that key was a passphrase or otherwise weak and the file was
ever public, rotate the secrets inside it as well; see
[Rotating the Key](#rotating-the-key). dotenvcrypt prints this reminder when
it upgrades a file whose key looks weak.

### Rotating the Key

`rekey` decrypts with the current key and re-encrypts with a new one. The
plaintext stays in memory and is never written to disk, and the file is
replaced in one step, so it is never left half written.

```bash
# 1. Generate a new key and store it where you keep the current one
(umask 077 && dotenvcrypt keygen > ~/new.key)   # outside the repo; or straight to 1Password

# 2. Re-encrypt. The current key is found as usual (--key, DOTENVCRYPT_KEY,
#    key files, prompt); the new key comes from a file, DOTENVCRYPT_NEW_KEY,
#    or a prompt that asks twice.
dotenvcrypt rekey --new-key-file ~/new.key .env.enc
# or: DOTENVCRYPT_NEW_KEY="$(op read op://Private/dotenvcrypt-new/password)" dotenvcrypt rekey .env.enc

# 3. Replace the old key wherever it is stored (key file, 1Password, CI),
#    then delete ~/new.key
```

The new key is never accepted as a plain command-line argument, where it would
show in the process list and your shell history. `rekey` refuses an empty new
key or one equal to the current key.

Rekeying to a key from `keygen` also gets you the fast derivation, so
`decrypt` at shell startup no longer runs scrypt.

Rotating protects future commits only. Every older `.env.enc` in your Git
history still opens with the old key, and in the old format if it predates
0.8.0. If the old key may be exposed, or was a guessable passphrase, rotate
the secrets inside the file too (new API keys, database passwords), not only
the key that encrypts them.

The byte layout is documented in [docs/format.md](https://github.com/namolnad/dotenvcrypt/blob/main/docs/format.md).

---

## Library Usage

You can also use dotenvcrypt as a Ruby library in your applications:

```ruby
require 'dotenvcrypt'

# Load encrypted .env file directly into ENV
Dotenvcrypt.load_env('.env.enc', key: 'your-secret-key')

# Now your environment variables are available
puts ENV['DATABASE_URL']
```

For more advanced library usage, see the [dotenvcrypt-core](https://github.com/namolnad/dotenvcrypt/tree/main/core) documentation.

---

## Security

- Uses AES-256 in GCM (Galois/Counter Mode) for authenticated encryption
- Derives the encryption key from your key with scrypt and a random per-file salt, or with HKDF-SHA256 for a random key from `keygen` (`dck1_...`)
- Generates a secure random initialization vector (IV) for each encryption
- Detects tampering with the ciphertext, the format version or the key derivation parameters
- Still reads files from before 0.8.0, whose keys were a single SHA-256 hash (see [Upgrading Encrypted Files](#upgrading-encrypted-files))

---

## License

MIT
