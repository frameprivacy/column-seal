/**
 * Refuses strings with lone surrogates. `Buffer.from` and `TextEncoder` would silently replace them with U+FFFD, so
 * different strings would encrypt, bind or hash as the same bytes.
 */
export function assertWellFormed(value: string, what: string): void {
  if (!(value as string & { isWellFormed(): boolean }).isWellFormed()) {
    throw new TypeError(`${what} is not well-formed Unicode (lone surrogate)`);
  }
}

/** UTF-8 bytes of a well-formed string. */
export function utf8(value: string, what: string): Buffer {
  assertWellFormed(value, what);
  return Buffer.from(value, "utf8");
}
