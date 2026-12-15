# dotenvcrypt file format

An encrypted file is a single line of ASCII text. Readers should ignore
leading and trailing whitespace (a trailing newline is common after editing).

The version is decided by the start of the text:

| Starts with                  | Version                                            |
|------------------------------|----------------------------------------------------|
| `dotenvcrypt:v2:`            | v2 (current, written by every command that writes) |
| `dotenvcrypt:v<n>:`          | a future version: reject as unsupported            |
| `dotenvcrypt:` anything else | malformed                                          |
| anything else                | v1 (legacy, read only)                             |

The base64 alphabet has no `:`, so a v1 file can never be mistaken for a
marked one.

Base64 is standard RFC 4648 (`+` and `/`, `=` padding, no line breaks).

## v2

```
text    = "dotenvcrypt:v2:" || base64(payload)
payload = header || iv || tag || ciphertext

header  (20 bytes)
  offset 0   kdf      u8   1 = scrypt, 2 = HKDF-SHA256 (no other value is defined)
  offset 1   param1   u8   kdf 1: log2_n (scrypt N = 2^log2_n)    kdf 2: must be 0
  offset 2   param2   u8   kdf 1: r (block size)                  kdf 2: must be 0
  offset 3   param3   u8   kdf 1: p (parallelism)                 kdf 2: must be 0
  offset 4   salt     16 bytes, random per file

iv          12 bytes, random per encryption
tag         16 bytes, AES-GCM authentication tag
ciphertext  the rest (may be empty)
```

Decryption:

1. Derive the AES key by the header's `kdf`, never by the shape of the key string:
   - kdf 1: `key = scrypt(password = key string as UTF-8 bytes, salt, N = 2^log2_n, r, p, dkLen = 32)`
   - kdf 2: `key = HKDF-SHA256(IKM = key string as UTF-8 bytes, salt, info = ASCII("dotenvcrypt:v2:hkdf-sha256"), L = 32)`
     (RFC 5869). Reject the file if any of the three parameter bytes is not 0.
2. `aad = ASCII("dotenvcrypt:v2:") || header` (the 20 header bytes)
3. `plaintext = AES-256-GCM-Decrypt(key, iv, ciphertext, tag, aad)`

The associated data binds the version marker, the KDF id and every KDF
parameter to the ciphertext: changing any of them, including switching the
KDF id between 1 and 2, makes authentication fail, the same as a wrong key.

### Choosing the KDF when writing

dotenvcrypt writes kdf 2 only for a key that matches `^dck1_[0-9a-fA-F]{64}$`
exactly: the shape `dotenvcrypt keygen` prints, `dck1_` and 32 random bytes in
lowercase hex. The hex digits are matched case-insensitively, so uppercase hex
also selects kdf 2 (keygen prints lowercase), while the `dck1_` prefix itself
is case-sensitive (`DCK1_...` gets kdf 1), and the whole string must match with
nothing before or after it, not even a newline. Other implementations, such as
Switchyard, must choose the KDF with exactly the same rule, or the same key
would be written differently by each. Such a key already carries 256 random
bits, so slowing each guess down adds nothing, and HKDF keeps decrypting fast. HKDF does no work per
guess, so a hand-made `dck1_` key is only as strong as its randomness: the
prefix is a promise that the key came from keygen, and nothing checks it.

Every other key, including 64-hex keys from dotenvcrypt before `dck1_` and
any passphrase, is written with kdf 1 (scrypt). A key that starts with `dck1_`
but does not match the pattern also gets kdf 1, and the CLI warns that it is
not a valid keygen key.

Readers must bound the header's KDF parameters before deriving the key,
because they are read before anything is authenticated. dotenvcrypt rejects
`log2_n` outside 1..20, `r` outside 1..32, `p` outside 1..16, any
combination needing more than 1 GiB (`128 * r * N`), and any combination whose
work `p * r * N` exceeds 2^23 (16 times the default; `log2_n = 20, r = 8, p = 1`
is still allowed). The memory cap bounds allocation and the work cap bounds
time, so a crafted file can't stall every shell that decrypts it.

For kdf 1, writers currently use `log2_n = 16, r = 8, p = 1`. Readers must use
the values in the header, not assume these. These bounds apply to kdf 1 only;
kdf 2 has no parameters to bound.

## v1 (legacy)

```
text    = base64(iv || tag || ciphertext)    iv 12 bytes, tag 16 bytes
key     = SHA-256(key string)
```

AES-256-GCM with no associated data. dotenvcrypt still reads v1. It rewrites
a v1 file as v2 on `upgrade`, on `rekey`, and on an `edit` that changes the
contents; an `edit` with no changes leaves the file as it was. New
implementations only need v1 to read files that have not been migrated yet.

## Re-encrypting

Upgrading (same key) and rekeying (new key) are a decrypt followed by an
encrypt with a fresh salt and IV; nothing in the format links the new file to
the old one. dotenvcrypt keeps the plaintext in memory and replaces the file
with a rename of a temporary file in the same directory, so no reader sees a
partial file. Implementations doing the same should not write the plaintext
to disk.

## Implementing in Swift

- scrypt: `KDF.Scrypt.deriveKey(from:salt:outputByteCount:rounds:blockSize:parallelism:maxMemory:)`
  from swift-crypto's `CryptoExtras` library (also exported as `_CryptoExtras`; `rounds` is N, `blockSize` is r,
  `parallelism` is p). CryptoKit has no scrypt, so this is the one extra
  dependency, and it builds on BoringSSL, not on a hand-written primitive.
- HKDF (kdf 2): CryptoKit's `HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: keyStringUTF8),
  salt: salt, info: Data("dotenvcrypt:v2:hkdf-sha256".utf8), outputByteCount: 32)`. No extra
  dependency: a reader that only needs keygen keys does not need scrypt at all.
- AES-GCM: CryptoKit's `AES.GCM.open(AES.GCM.SealedBox(nonce:ciphertext:tag:), using:authenticating:)`
  with the `aad` above as `authenticating`.
- v1: `SHA256.hash(data:)` from CryptoKit for the key, and `AES.GCM.open`
  without `authenticating`.

`core/test/fixtures/v1.env.enc`, `core/test/fixtures/v2.env.enc` (kdf 1) and
`core/test/fixtures/v2-hkdf.env.enc` (kdf 2) are known-answer files for
checking another implementation. Their keys are `v1-fixture-throwaway-key`,
`v2-fixture-throwaway-key` and
`dck1_a12837dbdcdf8c53017ca93d7f640b3dfd2f5f9f1fa612c1c6cebca4d051cabd`, and all
three decrypt to:

```
DATABASE_URL=postgres://localhost/fixture
API_KEY=fixture-not-a-secret
```
