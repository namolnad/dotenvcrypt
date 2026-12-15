# dotenvcrypt-core

Pure Ruby library for encrypting and decrypting .env files using AES-256-GCM encryption.

## Installation

```bash
gem install dotenvcrypt-core
```

Or add to your Gemfile:

```ruby
gem 'dotenvcrypt-core'
```

## Usage

### Loading Encrypted ENV Files

The simplest way to use dotenvcrypt-core is to load an encrypted .env file directly into your environment:

```ruby
require 'dotenvcrypt-core'

# Load encrypted .env file into ENV
Dotenvcrypt.load_env('.env.enc', key: 'your-secret-key')

# Now you can access your environment variables
puts ENV['DATABASE_URL']
```

### Encrypting and Decrypting Manually

For more control, you can use the Encryptor class directly:

```ruby
require 'dotenvcrypt-core'

# Generate a random key once and store it somewhere safe. It looks like
# "dck1_" followed by 64 hex digits, and it is derived with HKDF-SHA256, which
# is fast. Any other key is derived with scrypt, which is slow on purpose.
# A hand-made "dck1_" key also gets HKDF and no slowing down, so it is only as
# strong as its randomness: use generate_key's output.
key = Dotenvcrypt::Core::Encryptor.generate_key

# Create an encryptor with your secret key
encryptor = Dotenvcrypt::Core::Encryptor.new(key)

# Encrypt data
plaintext = "SECRET_KEY=my-secret-value\nAPI_TOKEN=abc123"
encrypted = encryptor.encrypt(plaintext)
File.write('.env.enc', encrypted)

# Decrypt data
encrypted_data = File.read('.env.enc')
decrypted = encryptor.decrypt(encrypted_data)
puts decrypted
```

### Rotating Keys and Upgrading Files

Both return new ciphertext and leave writing it to you. The plaintext stays in
memory.

```ruby
encryptor = Dotenvcrypt::Core::Encryptor.new(old_key)

# Decrypt with old_key, encrypt under new_key in the current format.
# Raises EncryptionError if new_key is empty or equal to old_key.
rekeyed = encryptor.reencrypt(File.read('.env.enc'), new_key)

# Decrypt and encrypt again under the same key in the current format
# (a pre-0.8.0 file becomes v2). Encryptor.format_version tells you
# whether a file needs it.
upgraded = encryptor.upgrade(File.read('.env.enc'))

# Whether a key looks guessable: shorter than 32 characters or containing
# whitespace. A heuristic for warnings, not a strength measure.
Dotenvcrypt::Core::Encryptor.weak_key?(key)

# Whether encrypt uses HKDF for this key (exactly "dck1_" + 64 hex), and
# whether it has the "dck1_" prefix without that shape (it then uses scrypt).
Dotenvcrypt::Core::Encryptor.marked_key?(key)
Dotenvcrypt::Core::Encryptor.malformed_marked_key?(key)
```

Decrypting follows the key derivation named in the file, not the shape of the
key, so `rekey` between a keygen key and any other key works both ways.

`Encryptor.new(key, scrypt_params: { log2_n:, r:, p: })` sets the scrypt cost
written into new files (default `log2_n: 16, r: 8, p: 1`). Decrypting always
uses the cost stored in the file. Lower it only in tests; out-of-range values
raise `ArgumentError`.

### Error Handling

The library raises exceptions instead of printing to stdout or exiting:

```ruby
begin
  Dotenvcrypt.load_env('.env.enc', key: 'wrong-key')
rescue Dotenvcrypt::Core::DecryptionError => e
  puts "Failed to decrypt: #{e.message}"
rescue Dotenvcrypt::Core::InvalidFormatError => e
  puts "Invalid file format: #{e.message}"
end
```

Available exceptions:
- `Dotenvcrypt::Core::EncryptionError` - General encryption errors
- `Dotenvcrypt::Core::DecryptionError` - Decryption failed (wrong key, corrupted file, tampering)
- `Dotenvcrypt::Core::InvalidFormatError` - File is malformed (bad base64, truncated, or invalid header)
- `Dotenvcrypt::Core::UnsupportedVersionError` - File was written in a newer format than this version reads (a subclass of `InvalidFormatError`)

## Features

- **AES-256-GCM encryption** - Industry-standard authenticated encryption
- **scrypt key derivation** - Slows offline guessing of the key, with parameters stored in each file
- **Fast path for generated keys** - Keys from `Encryptor.generate_key` (`dck1_` + 64 hex) use HKDF-SHA256
- **Pure Ruby** - No external dependencies beyond Ruby's standard library
- **Exception-based error handling** - Integrate cleanly into your application
- **Dotenv-compatible** - Works with standard .env file format

## Security

- Uses AES-256 in GCM (Galois/Counter Mode) for authenticated encryption
- Derives the encryption key from your key with scrypt and a random per-file salt, or with HKDF-SHA256 for a random key from `keygen` (`dck1_...`)
- Generates a secure random initialization vector (IV) for each encryption
- Detects tampering with the ciphertext, the format version or the key derivation parameters
- Still reads files from before 0.8.0, whose keys were a single SHA-256 hash (`Encryptor#upgrade` or `dotenvcrypt upgrade` moves them to the current format)

The file format is documented in [docs/format.md](https://github.com/namolnad/dotenvcrypt/blob/main/docs/format.md).

## License

MIT
