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
  offset 0   kdf      u8   1 = scrypt (no other value is defined)
  offset 1   log2_n   u8   scrypt N = 2^log2_n
  offset 2   r        u8   scrypt r (block size)
  offset 3   p        u8   scrypt p (parallelism)
  offset 4   salt     16 bytes, random per file

iv          12 bytes, random per encryption
tag         16 bytes, AES-GCM authentication tag
ciphertext  the rest (may be empty)
```

Decryption:

1. `key = scrypt(password = key string as UTF-8 bytes, salt, N = 2^log2_n, r, p, dkLen = 32)`
2. `aad = ASCII("dotenvcrypt:v2:") || header` (the 20 header bytes)
3. `plaintext = AES-256-GCM-Decrypt(key, iv, ciphertext, tag, aad)`

The associated data binds the version marker and every KDF parameter to the
ciphertext: changing any of them makes authentication fail, the same as a
wrong key.

Readers must bound the header's KDF parameters before deriving the key,
because they are read before anything is authenticated. dotenvcrypt rejects
`log2_n` outside 1..20, `r` outside 1..32, `p` outside 1..16, any
combination needing more than 1 GiB (`128 * r * N`), and any combination whose
work `p * r * N` exceeds 2^23 (16 times the default; `log2_n = 20, r = 8, p = 1`
is still allowed). The memory cap bounds allocation and the work cap bounds
time, so a crafted file can't stall every shell that decrypts it.

Writers currently use `log2_n = 16, r = 8, p = 1`. Readers must use the
values in the header, not assume these.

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
- AES-GCM: CryptoKit's `AES.GCM.open(AES.GCM.SealedBox(nonce:ciphertext:tag:), using:authenticating:)`
  with the `aad` above as `authenticating`.
- v1: `SHA256.hash(data:)` from CryptoKit for the key, and `AES.GCM.open`
  without `authenticating`.

`core/test/fixtures/v1.env.enc` and `core/test/fixtures/v2.env.enc` are
known-answer files for checking another implementation. Their keys are
`v1-fixture-throwaway-key` and `v2-fixture-throwaway-key`, and both decrypt to:

```
DATABASE_URL=postgres://localhost/fixture
API_KEY=fixture-not-a-secret
```
