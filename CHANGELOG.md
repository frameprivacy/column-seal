# Changelog

All notable changes to this project are documented here. The envelope format is unchanged (`0x01`): every
ciphertext written by an earlier version still decrypts.

## 0.2.1 - 2026-12-02

### Fixed

- `rotate` verifies the auth tag and AAD even when the envelope already uses the active key. A wrong context or a
  tampered ciphertext used to be copied through as a successful no-op. A valid current envelope is still returned
  unchanged, byte for byte.
- `domainHostname` rejects inputs that collapsed to the wrong host, or to a value that changed if you normalized it
  again. A backslash is rejected (`example.com\evil.com` used to become `example.com`, because the URL parser treats
  `\` as `/`). A percent-encoded authority is rejected unless one decode leaves a plain hostname
  (`%68%74%74%70://evil.com` used to become `http`; `example%2ecom` still becomes `example.com`; a second round of
  encoding such as `example%252ecom` is rejected). Dot-only names and empty labels (`..`, `.example.com`,
  `sub..example.com`) are rejected (`..` used to return `.`). Every trailing dot is removed, so `example.com.` and
  `example.com..` both return `example.com`, and the result is stable if you run the function again. Ordinary hosts
  and `http(s)` URLs are unchanged.
- Lone surrogates now throw in `sha256`, `normalizeIdentifier`, `canonicalPhone`, `domainHostname`, `lookupKey`, and
  `maskIdentifier`. `sha256` used to hash them as U+FFFD, so different strings collided, and the other helpers used to
  keep or strip the surrogate. Well-formed strings hash and normalize as before.
- An unknown identifier kind throws a `TypeError` from `normalizeIdentifier`, `lookupKey`, and `maskIdentifier`.
  `normalizeIdentifier` and `maskIdentifier` used to return `undefined`.
- Raw key material must be a `Uint8Array` of exactly 32 bytes. A `Uint16Array` or a plain array whose length was 32
  used to be accepted and silently truncated to 32 bytes. A 32-byte subarray view still loads, and base64 keys are
  unchanged.
- Envelopes and decrypted plaintext are copied out of Node's shared `Buffer` pool, and the temporary copies are wiped.
  Key bytes were already handled this way. The envelope bytes are unchanged, and a `Uint8Array` you pass to `encrypt`
  is not wiped.

### Changed

- Development dependencies are updated. The published package still has no runtime dependencies.

## 0.2.0 - 2026-11-02

First release on npm as `@frame-labs/column-seal`.

### Fixed

- `aad()` now throws for an empty table or column, a table containing `.` or `:`, or a column containing `:`. Those
  inputs could produce the same context string for different locations (#3). Output for valid names is unchanged.
- Keyrings are now read-only at runtime: `keys.set`, `keys.delete` and `keys.clear` throw, matching the
  `ReadonlyMap` type (#4).
- `createSeal` validates both keyrings (including hand-built ones) and keeps a private copy of the keys, so a bad
  keyring fails at construction and later changes to the input keyring have no effect (#4).
- Key bytes are copied into dedicated allocations instead of Node's shared `Buffer` pool, and the temporary decoded
  from a base64 string is wiped (#5).
- `createKeyring` rejects object keys that are not canonical decimal integers (`"01"`, `"1.0"`, `" 1"`, `"1e3"`), which
  used to alias another version and silently drop a key (#7).
- `lookupHash` and `lookupHashes` throw for an empty domain or a domain containing NUL, which could make two different
  (domain, value) pairs hash the same (#8). Hashes for valid domains are unchanged.
- Strings with lone surrogates now throw a `TypeError` in `encrypt`, `aad`, AAD contexts and `lookupHash`. They used
  to be silently replaced with U+FFFD, so the value changed on decrypt and different strings could bind or hash the
  same (#9).
- `decrypt` decodes strictly and throws when the plaintext is not valid UTF-8 (for example bytes written with
  `encrypt(bytes)`), instead of returning replacement characters. `decryptBytes` is unchanged (#9).
- `encryptJson` throws `TypeError("encryptJson: value is not JSON-serializable")` for `undefined`, functions and
  symbols, instead of an unrelated internal `ERR_INVALID_ARG_TYPE` from `node:crypto` (#10).
- `canonicalPhone` (and `normalizeIdentifier("phone", ...)`) throws `"not a phone number"` for input with no digits.
  `""`, `"abc"` and `"n/a"` all used to become `"+1"` (and `"+"` stayed `"+"`), so unrelated invalid input shared one
  lookup hash (#12). Numbers with digits canonicalize exactly as before.
- `domainHostname` rejects schemes other than http(s) (`ftp://example.com` used to return `"ftp"`), drops one trailing
  dot so `example.com.` matches `example.com`, and turns URL parse failures into `Error("not a domain")` without the
  raw input that Node's `ERR_INVALID_URL` carried (#13).
- `maskIdentifier` no longer reveals short phone values: phones not in `+1` + 10-digit form show only the last 2 digits
  (`"+•••-••58"`), or none below 7 digits. Text hints are cut by code point, so an emoji is never split into a lone
  surrogate. Output for `+1` numbers and ASCII text is unchanged (#14).

### Changed

- Key strings are decoded strictly: they must be exactly 32 bytes as canonical padded base64 (44 characters ending in
  `=`, as `randomBytes(32).toString("base64")` produces), with surrounding whitespace ignored. Previously invalid
  characters were skipped, trailing data was ignored and base64url was accepted, so a 43-character passphrase or a
  mangled value could load as a key (#6). Keys generated as the README shows are unaffected. To migrate a base64url
  key, re-encode the same bytes: `Buffer.from(key, "base64url").toString("base64")`.
- `randomToken(bytes)` requires an integer from 16 (128 bits) to 1024 and throws a `RangeError` otherwise.
  `randomToken(0)` used to return an empty string. The default (32) is unchanged (#11).
- **Behaviour change:** `normalizeIdentifier` applies Unicode NFC before the kind-specific rules, so the same text typed with precomposed or
  combining accents (common on macOS, and for French names) dedupes (#15). ASCII and already-NFC input normalize
  exactly as before. Migration: a lookup hash stored from decomposed (NFD) input under an earlier version will no
  longer match. If that matters for your data, decrypt those rows, re-run `normalizeIdentifier` and rewrite the hash
  (for example in the same background job you use for key rotation). Until then, pass `{ nfc: false }` to
  `normalizeIdentifier` to keep the old, un-normalized behaviour and stay hash-compatible with existing rows.
