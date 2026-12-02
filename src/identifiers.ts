import { assertWellFormed } from "./text.js";

/** Identifier kinds with built-in normalization and masking rules. */
export type IdentifierKind = "email" | "phone" | "username" | "domain" | "name" | "address" | "birthdate";

function unexpectedKind(kind: never): never {
  throw new TypeError(`unknown identifier kind: ${String(kind)}`);
}

/** Overrides for the two rules most apps want to customize. */
export interface NormalizeOptions {
  /** Phone canonicalizer. Default: {@link canonicalPhone} (NANP-style `+1` assumption for 10-digit input). */
  readonly phone?: (raw: string) => string;
  /** Domain canonicalizer. Default: {@link domainHostname}. */
  readonly domain?: (raw: string) => string;
  /**
   * Apply Unicode NFC before the kind-specific rules. Default: `true`. Set `false` only to stay hash-compatible with
   * lookup hashes written by code that never normalized (column-seal 0.1.0, or the code it was extracted from) until
   * those rows are re-hashed. ASCII and already-NFC input gives the same result either way.
   */
  readonly nfc?: boolean;
}

/**
 * A small, dependency-free phone canonicalizer: keeps digits, keeps an explicit `+` country code, and assumes `+1` for
 * 10-digit (or `1`-prefixed 11-digit) numbers. Swap in libphonenumber via {@link NormalizeOptions.phone} if you need
 * real international parsing.
 *
 * @throws If the input contains no digits.
 */
export function canonicalPhone(raw: string): string {
  assertWellFormed(raw, "phone");
  const trimmed = raw.trim();
  const digits = trimmed.replace(/\D/g, "");
  // Without this, "", "abc" and "+" all became the same value and so the same lookup hash.
  if (!digits) throw new Error("not a phone number");
  if (trimmed.startsWith("+")) return `+${digits}`;
  if (digits.length === 10) return `+1${digits}`;
  if (digits.length === 11 && digits.startsWith("1")) return `+${digits}`;
  if (digits.length > 11) return `+${digits}`;
  return `+1${digits}`;
}

/** True for ASCII C0 controls and DEL. Those are not part of a hostname, and `\s` does not match all of them. */
function hasAsciiControl(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return true;
  }
  return false;
}

/**
 * Lower-cased hostname for a domain typed as `example.com`, `https://Example.com/path`, etc. Trailing dots are
 * dropped, so `example.com.`, `example.com..` and `example.com` match. The result is stable:
 * `domainHostname(domainHostname(raw))` equals `domainHostname(raw)` for every input that succeeds.
 *
 * @throws `Error("not a domain")` if the input is empty, contains whitespace or `@` (an email address is not a domain,
 * and `http://user@host` must not silently become `host`), uses a scheme other than http(s), contains a backslash,
 * percent-encodes something other than a plain hostname, has an empty DNS label, or is not a valid host.
 * The error never includes the input.
 */
export function domainHostname(raw: string): string {
  assertWellFormed(raw, "domain");
  const lowered = raw.trim().toLowerCase();
  // "example.com\evil.com" used to parse as host "example.com": the URL parser treats "\" as "/".
  if (lowered.includes("\\") || hasAsciiControl(lowered)) throw new Error("not a domain");
  const scheme = /^([a-z][a-z0-9+.-]*):\/\//.exec(lowered)?.[1];
  // "ftp://example.com" used to parse as host "ftp".
  if (scheme !== undefined && scheme !== "http" && scheme !== "https") throw new Error("not a domain");
  const bare = lowered.replace(/^https?:\/\//, "");
  if (!bare || bare.includes("@") || /\s/.test(bare)) throw new Error("not a domain");
  const authority = bare.split(/[/?#]/, 1)[0] ?? "";
  if (!authority) throw new Error("not a domain");
  if (authority.includes("%")) {
    // "%68%74%74%70://evil.com" used to return "http". Encoding is accepted only when it still decodes to a
    // hostname, so "example%2ecom" stays "example.com" and a hidden ":", "\", or second round of encoding does not.
    let decoded: string;
    try {
      decoded = decodeURIComponent(authority);
    } catch {
      throw new Error("not a domain");
    }
    if (/[:\\/@?#\s%]/.test(decoded) || hasAsciiControl(decoded)) throw new Error("not a domain");
  }
  let host: string;
  try {
    host = new URL(`http://${bare}`).hostname;
  } catch {
    // Node's ERR_INVALID_URL carries the raw input; do not let it reach logs.
    throw new Error("not a domain");
  }
  // Drop every trailing dot, not just one. "example.com.." used to become "example.com.", which is not the
  // canonical host and changed again if you passed the result back in. ".." used to return ".".
  while (host.endsWith(".")) host = host.slice(0, -1);
  if (!host || host.startsWith(".") || host.includes("..")) throw new Error("not a domain");
  return host;
}

/**
 * Canonical form to use before hashing, so `" Alex.Morgan@Mail.com"` and `"alex.morgan@mail.com"` dedupe.
 *
 * Every kind is first put in Unicode NFC (unless `options.nfc` is `false`), so the same visible text typed with
 * precomposed or combining accents dedupes.
 *
 * - `email`: trimmed, lower-cased
 * - `phone`: {@link canonicalPhone} (or your override)
 * - `username`: leading `@` dropped, lower-cased
 * - `domain`: {@link domainHostname} (or your override)
 * - `name`, `address`: whitespace collapsed (case kept for display; {@link lookupKey} folds case)
 * - `birthdate`: trimmed only (validate the format yourself)
 *
 * @throws If `raw` contains a lone surrogate, or `kind` is not one of {@link IdentifierKind}.
 */
export function normalizeIdentifier(kind: IdentifierKind, raw: string, options: NormalizeOptions = {}): string {
  assertWellFormed(raw, "identifier");
  // NFC first, so a precomposed "é" and "e" + combining accent produce the same canonical form (and hash).
  const v = (options.nfc === false ? raw : raw.normalize("NFC")).trim();
  switch (kind) {
    case "email":
      return v.toLowerCase();
    case "phone":
      return (options.phone ?? canonicalPhone)(v);
    case "username":
      return v.replace(/^@/, "").toLowerCase();
    case "domain":
      return (options.domain ?? domainHostname)(v);
    case "name":
    case "address":
      return v.replace(/\s+/g, " ");
    case "birthdate":
      return v;
    default:
      return unexpectedKind(kind);
  }
}

/**
 * The string to feed into a lookup hash for an already-normalized identifier. Free-text kinds (`name`, `address`) are
 * compared case-insensitively; everything else is used as is.
 *
 * @example
 * seal.lookupHash(`identifier:${kind}`, lookupKey(kind, normalizeIdentifier(kind, input)));
 */
export function lookupKey(kind: IdentifierKind, normalized: string): string {
  assertWellFormed(normalized, "identifier");
  switch (kind) {
    case "name":
    case "address":
      return normalized.toLowerCase();
    case "email":
    case "phone":
    case "username":
    case "domain":
    case "birthdate":
      return normalized;
    default:
      return unexpectedKind(kind);
  }
}

/** The first `count` characters, counted in code points so emoji and other astral characters are never split. */
const head = (value: string, count: number): string => Array.from(value).slice(0, count).join("");

/** Fewer digits than this and a phone hint shows none of them. */
const MIN_PHONE_DIGITS_SHOWN = 7;

/**
 * A display hint that reveals just enough to recognize the value without decrypting it,
 * e.g. `"a•••@work.co"` or `"+1 (604) •••-••12"`. Pass the normalized value.
 *
 * Phones in `+1` + 10-digit form keep the NANP layout; other phones show only the last 2 digits (`"+•••-••58"`), and
 * none at all when there are fewer than 7 digits.
 */
export function maskIdentifier(kind: IdentifierKind, normalized: string): string {
  assertWellFormed(normalized, "identifier");
  switch (kind) {
    case "email": {
      const at = normalized.lastIndexOf("@");
      if (at < 0) return `${head(normalized, 1)}•••`;
      return `${head(normalized, 1)}•••@${normalized.slice(at + 1)}`;
    }
    case "phone": {
      if (/^\+1\d{10}$/.test(normalized)) {
        return `${normalized.slice(0, 2)} (${normalized.slice(2, 5)}) •••-••${normalized.slice(-2)}`;
      }
      const plus = normalized.startsWith("+") ? "+" : "";
      const digits = normalized.replace(/\D/g, "");
      return digits.length < MIN_PHONE_DIGITS_SHOWN ? `${plus}•••` : `${plus}•••-••${digits.slice(-2)}`;
    }
    case "username":
      return `${head(normalized, 2)}•••`;
    case "domain":
      return normalized;
    case "name":
      return normalized
        .split(" ")
        .map((w) => `${head(w, 1)}•`)
        .join(" ");
    case "address":
      return `${head(normalized, 3)}•••`;
    case "birthdate":
      return `${normalized.slice(0, 4)}-••-••`;
    default:
      return unexpectedKind(kind);
  }
}
