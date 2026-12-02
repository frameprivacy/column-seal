import { createCipheriv, createDecipheriv, createHmac, randomBytes } from "node:crypto";
import { snapshotKeyring, type Keyring } from "./keyring.js";
import { utf8 } from "./text.js";

/** Format byte at offset 0 of every envelope. */
export const FORMAT_VERSION = 0x01;
const IV_LEN = 12;
const TAG_LEN = 16;
const HEADER = 3;
const strictUtf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/**
 * Copies `chunks` into one buffer outside Node's shared pool, then wipes the inputs.
 * `Buffer.concat` of a small value is served from that pool, which would leave plaintext or ciphertext next to
 * unrelated allocations. `Buffer.alloc` is a dedicated zero-filled block.
 */
function concatUnpooled(chunks: readonly Buffer[]): Buffer {
  const joined = Buffer.concat(chunks);
  try {
    const out = Buffer.alloc(joined.byteLength);
    out.set(joined);
    return out;
  } finally {
    joined.fill(0);
    for (const chunk of chunks) {
      if (chunk !== joined) chunk.fill(0);
    }
  }
}

/** A dedicated copy of `src`. Does not wipe `src` (it may be the caller's envelope). */
function copyOut(src: Uint8Array): Buffer {
  const out = Buffer.alloc(src.byteLength);
  out.set(src);
  return out;
}
/** Smallest possible envelope: header + IV + tag, with an empty ciphertext. */
export const MIN_ENVELOPE_BYTES = HEADER + IV_LEN + TAG_LEN;

/** Options for {@link createSeal}. */
export interface SealOptions {
  /** Keys for AES-256-GCM encryption. */
  readonly encryption: Keyring;
  /** Separate keys for HMAC lookup hashes. Required only if you call the lookup methods. */
  readonly hmac?: Keyring;
}

/** An encryptor bound to a keyring. Create one at boot and share it. */
export interface Seal {
  /** Version new writes use; store it next to the ciphertext (e.g. an indexed `enc_key_version` column). */
  readonly activeKeyVersion: number;
  /** Version new lookup hashes use, or `undefined` without an HMAC keyring. */
  readonly activeHmacVersion: number | undefined;
  /** Encrypts a string (UTF-8) or bytes into a self-describing envelope. Strings with lone surrogates throw. */
  encrypt(plaintext: string | Uint8Array, aad: string): Buffer;
  /**
   * Decrypts an envelope to a UTF-8 string. Throws if the key is unknown, the AAD differs, the data was altered, or the
   * plaintext is not valid UTF-8 (use {@link Seal.decryptBytes} for binary data).
   */
  decrypt(envelope: Uint8Array, aad: string): string;
  /** Decrypts an envelope to raw bytes. */
  decryptBytes(envelope: Uint8Array, aad: string): Buffer;
  /** `JSON.stringify` then {@link Seal.encrypt}. Throws a `TypeError` for values JSON cannot represent (`undefined`). */
  encryptJson(value: unknown, aad: string): Buffer;
  /** {@link Seal.decrypt} then `JSON.parse`. Returns `unknown`: validate the shape at the call site. */
  decryptJson(envelope: Uint8Array, aad: string): unknown;
  /** True when the envelope was written with a key other than the active one and should be re-encrypted. */
  needsRotation(envelope: Uint8Array): boolean;
  /**
   * Re-encrypts with the active key. Returns a copy of the same bytes when the envelope already uses the active key.
   * The auth tag and AAD are verified either way, so a wrong context or a tampered ciphertext throws instead of being
   * copied through.
   */
  rotate(envelope: Uint8Array, aad: string): Buffer;
  /**
   * Keyed HMAC-SHA256 for equality search and dedupe on encrypted values ("blind index").
   * `domain` separates uses, so the same value hashes differently in different contexts. Normalize `value` first.
   *
   * @throws If `domain` is empty or contains a NUL character.
   */
  lookupHash(domain: string, value: string, version?: number): Buffer;
  /**
   * The lookup hash under every loaded HMAC key, active first. Query with `= ANY(...)` while an HMAC rotation is in
   * progress so rows hashed under the old key are still found.
   */
  lookupHashes(domain: string, value: string): Buffer[];
}

/**
 * Builds the associated-data string `"<table>.<column>:<owner>"`.
 *
 * Binding a ciphertext to where it lives means a value copied into another row, column, or user's record fails to
 * decrypt instead of silently leaking.
 *
 * `table` and `column` must be non-empty; `table` may not contain `.` or `:` and `column` may not contain `:`. That
 * keeps the string unambiguous: it maps back to exactly one (table, column, owner). `owner` may contain anything.
 *
 * @throws If `table` or `column` is empty or contains a separator.
 */
export const aad = (table: string, column: string, owner: string): string => {
  for (const part of [table, column, owner]) utf8(part, "aad");
  if (!table || /[.:]/.test(table)) throw new Error("aad: table must be non-empty and contain no '.' or ':'");
  if (!column || column.includes(":")) throw new Error("aad: column must be non-empty and contain no ':'");
  return `${table}.${column}:${owner}`;
};

/**
 * Reads the key version from an envelope header without decrypting it.
 *
 * @throws If the input is too short or does not start with the format byte.
 */
export function keyVersionOf(envelope: Uint8Array): number {
  if (envelope.length < MIN_ENVELOPE_BYTES || envelope[0] !== FORMAT_VERSION) {
    throw new Error("not a column-seal envelope");
  }
  return ((envelope[1] ?? 0) << 8) | (envelope[2] ?? 0);
}

/**
 * Creates a {@link Seal}. Both keyrings are validated and copied, so a hand-built or later-modified keyring cannot
 * change the keys a running `Seal` uses.
 *
 * Envelope layout (works well in a `bytea`/`BLOB` column):
 *
 * | bytes  | field                            |
 * | ------ | -------------------------------- |
 * | 0      | format version (`0x01`)          |
 * | 1..2   | key version, uint16 big-endian   |
 * | 3..14  | 96-bit random IV                 |
 * | 15..30 | 128-bit GCM auth tag             |
 * | 31..   | ciphertext                       |
 *
 * @example
 * const seal = createSeal({ encryption: createKeyring({ keys: { 1: key }, active: 1 }) });
 * const blob = seal.encrypt("+15555550123", aad("contacts", "phone", userId));
 */
export function createSeal(options: SealOptions): Seal {
  // Validate and copy both keyrings now: a bad keyring fails here, and later changes to the inputs have no effect.
  const encryption = snapshotKeyring(options.encryption, "encryption keyring");
  const hmac = options.hmac === undefined ? undefined : snapshotKeyring(options.hmac, "hmac keyring");

  const keyFor = (ring: Keyring, version: number, what: string): Buffer => {
    const key = ring.keys.get(version);
    if (!key) throw new Error(`${what} key version ${String(version)} is not loaded`);
    return key;
  };
  const macRing = (): Keyring => {
    if (!hmac) throw new Error("no hmac keyring configured");
    return hmac;
  };

  const encrypt = (plaintext: string | Uint8Array, context: string): Buffer => {
    const key = keyFor(encryption, encryption.active, "encryption");
    const iv = randomBytes(IV_LEN);
    const cipher = createCipheriv("aes-256-gcm", key, iv);
    const aadBytes = utf8(context, "aad");
    // Only the copy we made from a string is wiped. Caller-owned bytes are left alone.
    const encoded = typeof plaintext === "string" ? utf8(plaintext, "plaintext") : undefined;
    const data = encoded ?? plaintext;
    try {
      cipher.setAAD(aadBytes);
      const body = concatUnpooled([cipher.update(data), cipher.final()]);
      const header = Buffer.alloc(HEADER);
      header.writeUInt8(FORMAT_VERSION, 0);
      header.writeUInt16BE(encryption.active, 1);
      return concatUnpooled([header, iv, cipher.getAuthTag(), body]);
    } finally {
      aadBytes.fill(0);
      encoded?.fill(0);
    }
  };

  const decryptBytes = (envelope: Uint8Array, context: string): Buffer => {
    const key = keyFor(encryption, keyVersionOf(envelope), "encryption");
    const iv = envelope.subarray(HEADER, HEADER + IV_LEN);
    const tag = envelope.subarray(HEADER + IV_LEN, MIN_ENVELOPE_BYTES);
    const decipher = createDecipheriv("aes-256-gcm", key, iv, { authTagLength: TAG_LEN });
    const aadBytes = utf8(context, "aad");
    try {
      decipher.setAAD(aadBytes);
      decipher.setAuthTag(tag);
      return concatUnpooled([decipher.update(envelope.subarray(MIN_ENVELOPE_BYTES)), decipher.final()]);
    } finally {
      aadBytes.fill(0);
    }
  };

  // Fatal decoding: bytes that are not valid UTF-8 throw instead of turning into U+FFFD.
  const decrypt = (envelope: Uint8Array, context: string): string => {
    const bytes = decryptBytes(envelope, context);
    try {
      return strictUtf8.decode(bytes);
    } catch (error) {
      if (error instanceof TypeError && (error as { code?: unknown }).code === "ERR_ENCODING_INVALID_ENCODED_DATA") {
        throw new TypeError("decrypt: plaintext is not valid UTF-8; use decryptBytes", { cause: error });
      }
      throw error;
    } finally {
      bytes.fill(0);
    }
  };

  const lookupHash = (domain: string, value: string, version?: number): Buffer => {
    // The NUL separator only keeps (domain, value) pairs apart if the domain itself has no NUL.
    if (!domain || domain.includes("\u0000")) throw new Error("lookup domain must be non-empty and contain no NUL");
    const ring = macRing();
    const key = keyFor(ring, version ?? ring.active, "hmac");
    const bytes = utf8(`${domain}\u0000${value}`, "lookup domain or value");
    try {
      return createHmac("sha256", key).update(bytes).digest();
    } finally {
      bytes.fill(0);
    }
  };

  const needsRotation = (envelope: Uint8Array): boolean => keyVersionOf(envelope) !== encryption.active;

  return Object.freeze({
    activeKeyVersion: encryption.active,
    activeHmacVersion: hmac?.active,
    encrypt,
    decrypt,
    decryptBytes,
    encryptJson: (value: unknown, context: string) => {
      // JSON.stringify returns undefined (not a string) for undefined, functions and symbols.
      const json = JSON.stringify(value) as string | undefined;
      if (json === undefined) throw new TypeError("encryptJson: value is not JSON-serializable");
      return encrypt(json, context);
    },
    decryptJson: (envelope: Uint8Array, context: string): unknown => JSON.parse(decrypt(envelope, context)),
    needsRotation,
    // Authenticate before the no-op copy. Otherwise a current-looking header with the wrong AAD, or a flipped
    // ciphertext byte, is written back as if rotation had checked it.
    rotate: (envelope: Uint8Array, context: string) => {
      const plain = decryptBytes(envelope, context);
      try {
        return needsRotation(envelope) ? encrypt(plain, context) : copyOut(envelope);
      } finally {
        plain.fill(0);
      }
    },
    lookupHash,
    lookupHashes: (domain: string, value: string) => {
      const ring = macRing();
      const versions = [ring.active, ...[...ring.keys.keys()].filter((v) => v !== ring.active)];
      return versions.map((v) => lookupHash(domain, value, v));
    },
  });
}
