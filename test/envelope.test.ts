import { createHmac, randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  aad,
  createKeyring,
  createSeal,
  keyVersionOf,
  MIN_ENVELOPE_BYTES,
  parseKeyring,
  type Keyring,
} from "../src/index.js";

const key = () => randomBytes(32);
const k1 = key();
const k2 = key();
const ctx = aad("contacts", "email", "user-1");

describe("aad", () => {
  it("binds table, column and owner", () => {
    expect(aad("t", "c", "o")).toBe("t.c:o");
    expect(aad("contacts", "email.v2", "org:1:user")).toBe("contacts.email.v2:org:1:user");
  });

  it("rejects names that would make the context ambiguous (#3)", () => {
    // these pairs used to collide: "a.b.c:o" and "t.c:1:x"
    expect(() => aad("a.b", "c", "o")).toThrow(/table/);
    expect(() => aad("t", "c:1", "x")).toThrow(/column/);
    expect(() => aad("t:x", "c", "o")).toThrow(/table/);
    expect(() => aad("", "c", "o")).toThrow(/table/);
    expect(() => aad("t", "", "o")).toThrow(/column/);
    expect(aad("a", "b.c", "o")).toBe("a.b.c:o");
    expect(aad("t", "c", "1:x")).toBe("t.c:1:x");
  });
});

describe("encrypt / decrypt", () => {
  const seal = createSeal({ encryption: createKeyring({ keys: { 1: k1 }, active: 1 }) });

  it("round-trips strings, including empty and non-ASCII", () => {
    for (const s of ["", "hello", "ünïcødé ✓ 🔐", "x".repeat(10_000)]) {
      expect(seal.decrypt(seal.encrypt(s, ctx), ctx)).toBe(s);
    }
  });

  it("refuses strings that are not well-formed Unicode instead of altering them (#9)", () => {
    // used to decrypt as "\uFFFD", and "\uD800" / "\uDBFF" encoded to the same bytes
    expect(() => seal.encrypt("\uD83D", ctx)).toThrow(/plaintext is not well-formed/);
    expect(() => seal.encrypt("x", "ctx\uDC00")).toThrow(/aad is not well-formed/);
    expect(() => seal.decrypt(seal.encrypt("x", ctx), "ctx\uD800")).toThrow(/aad is not well-formed/);
    expect(() => aad("t", "c", "user\uD800")).toThrow(/aad is not well-formed/);
    expect(seal.decrypt(seal.encrypt("\uFEFFbom 🔐", ctx), ctx)).toBe("\uFEFFbom 🔐");
  });

  it("decrypt refuses non-UTF-8 plaintext; decryptBytes still returns it (#9)", () => {
    const blob = seal.encrypt(Buffer.from([0xff, 0xfe, 0x00]), ctx);
    expect(() => seal.decrypt(blob, ctx)).toThrow(/not valid UTF-8; use decryptBytes/);
    expect(seal.decryptBytes(blob, ctx).equals(Buffer.from([0xff, 0xfe, 0x00]))).toBe(true);
    expect(() => seal.decrypt(blob, "other")).toThrow(/authenticate/);
  });

  it("round-trips bytes and JSON", () => {
    const bytes = randomBytes(64);
    expect(seal.decryptBytes(seal.encrypt(bytes, ctx), ctx).equals(bytes)).toBe(true);
    const value = { a: 1, b: ["x", null], c: { d: true } };
    expect(seal.decryptJson(seal.encryptJson(value, ctx), ctx)).toEqual(value);
  });

  it("encryptJson explains values JSON cannot represent (#10)", () => {
    for (const value of [undefined, () => 1, Symbol("s")]) {
      expect(() => seal.encryptJson(value, ctx)).toThrow("encryptJson: value is not JSON-serializable");
    }
    expect(seal.decryptJson(seal.encryptJson(null, ctx), ctx)).toBeNull();
    expect(seal.decryptJson(seal.encryptJson([undefined], ctx), ctx)).toEqual([null]);
  });

  it("uses a fresh IV for every call", () => {
    expect(seal.encrypt("same", ctx).equals(seal.encrypt("same", ctx))).toBe(false);
  });

  it("writes the documented header", () => {
    const blob = seal.encrypt("abc", ctx);
    expect(blob[0]).toBe(0x01);
    expect(blob.readUInt16BE(1)).toBe(1);
    expect(blob.length).toBe(MIN_ENVELOPE_BYTES + 3);
  });

  it("returns ciphertext and plaintext outside Node's shared Buffer pool", () => {
    const secret = Buffer.from("secret-value");
    const blob = seal.encrypt(secret, ctx);
    expect(secret.toString()).toBe("secret-value");
    expect(blob.byteOffset).toBe(0);
    expect(blob.buffer.byteLength).toBe(blob.length);
    const plain = seal.decryptBytes(blob, ctx);
    expect(plain.byteOffset).toBe(0);
    expect(plain.buffer.byteLength).toBe(plain.length);
    expect(plain.toString()).toBe("secret-value");
  });

  it("decrypts a ciphertext written with the 0.2.0 layout", () => {
    const vector = createSeal({ encryption: createKeyring({ keys: { 1: Buffer.alloc(32, 7) }, active: 1 }) });
    const envelope = Buffer.from(
      "010001010101010101010101010101b0e3eb133effd0cdce9663f6affeed5c1785e8f7f5c78d63a1b8b90f13581d",
      "hex",
    );
    expect(keyVersionOf(envelope)).toBe(1);
    expect(vector.decrypt(envelope, "contacts.email:user-1")).toBe("ada@example.com");
  });

  it("rejects a different AAD (value moved to another row, column or owner)", () => {
    const blob = seal.encrypt("secret", ctx);
    expect(() => seal.decrypt(blob, aad("contacts", "email", "user-2"))).toThrow();
    expect(() => seal.decrypt(blob, aad("contacts", "phone", "user-1"))).toThrow();
  });

  it("rejects tampering with the ciphertext, tag, IV or header", () => {
    const blob = seal.encrypt("secret", ctx);
    for (const offset of [blob.length - 1, 20, 5]) {
      const bad = Buffer.from(blob);
      bad[offset] = (bad[offset] ?? 0) ^ 0xff;
      expect(() => seal.decrypt(bad, ctx)).toThrow();
    }
    const wrongVersion = Buffer.from(blob);
    wrongVersion.writeUInt16BE(9, 1);
    expect(() => seal.decrypt(wrongVersion, ctx)).toThrow(/key version 9 is not loaded/);
  });

  it("rejects input that is not an envelope", () => {
    expect(() => seal.decrypt(Buffer.alloc(5), ctx)).toThrow(/not a column-seal envelope/);
    const badFormat = seal.encrypt("x", ctx);
    badFormat[0] = 0x02;
    expect(() => keyVersionOf(badFormat)).toThrow(/not a column-seal envelope/);
  });

  it("accepts plain Uint8Array envelopes (e.g. from a driver that does not return Buffer)", () => {
    const blob = new Uint8Array(seal.encrypt("plain", ctx));
    expect(seal.decrypt(blob, ctx)).toBe("plain");
  });

  it("encrypts a Uint8Array view without reading bytes outside it or wiping it", () => {
    const raw = Buffer.from("----hello----");
    const view = raw.subarray(4, 9);
    expect(seal.decrypt(seal.encrypt(view, ctx), ctx)).toBe("hello");
    expect(raw.toString()).toBe("----hello----");
  });
});

describe("key rotation", () => {
  const before = createSeal({ encryption: createKeyring({ keys: { 1: k1 }, active: 1 }) });
  const after = createSeal({ encryption: createKeyring({ keys: { 1: k1, 2: k2 }, active: 2 }) });
  const retired = createSeal({ encryption: createKeyring({ keys: { 2: k2 }, active: 2 }) });

  it("reads old ciphertexts after the active key changes", () => {
    const old = before.encrypt("v1 data", ctx);
    expect(keyVersionOf(old)).toBe(1);
    expect(after.decrypt(old, ctx)).toBe("v1 data");
    expect(keyVersionOf(after.encrypt("new", ctx))).toBe(2);
  });

  it("flags and re-encrypts rows still on an old key", () => {
    const old = before.encrypt("rotate me", ctx);
    expect(after.needsRotation(old)).toBe(true);
    const rotated = after.rotate(old, ctx);
    expect(after.needsRotation(rotated)).toBe(false);
    expect(keyVersionOf(rotated)).toBe(2);
    expect(retired.decrypt(rotated, ctx)).toBe("rotate me");
  });

  it("returns a copy, unchanged, when no rotation is needed", () => {
    const current = after.encrypt("fine", ctx);
    const out = after.rotate(current, ctx);
    expect(out.equals(current)).toBe(true);
    expect(out).not.toBe(current);
    expect(out.byteOffset).toBe(0);
    expect(out.buffer.byteLength).toBe(out.length);
  });

  it("checks the tag and AAD when the envelope is already on the active key", () => {
    const current = after.encrypt("fine", ctx);
    expect(() => after.rotate(current, "other")).toThrow();
    const tampered = Buffer.from(current);
    tampered[tampered.length - 1] = (tampered[tampered.length - 1] ?? 0) ^ 0xff;
    expect(() => after.rotate(tampered, ctx)).toThrow();
    expect(after.decrypt(current, ctx)).toBe("fine");
  });

  it("refuses to rotate with the wrong AAD", () => {
    expect(() => after.rotate(before.encrypt("x", ctx), "other")).toThrow();
  });

  it("fails clearly once an old key has been removed", () => {
    expect(() => retired.decrypt(before.encrypt("gone", ctx), ctx)).toThrow(/key version 1 is not loaded/);
  });

  it("exposes active versions", () => {
    expect(after.activeKeyVersion).toBe(2);
    expect(after.activeHmacVersion).toBeUndefined();
  });
});

describe("lookup hashes (blind index)", () => {
  const h1 = Buffer.alloc(32, 1);
  const h2 = Buffer.alloc(32, 2);
  const enc = createKeyring({ keys: { 1: k1 }, active: 1 });
  const seal = createSeal({ encryption: enc, hmac: createKeyring({ keys: { 1: h1 }, active: 1 }) });
  const rotating = createSeal({ encryption: enc, hmac: createKeyring({ keys: { 1: h1, 2: h2 }, active: 2 }) });

  it("is deterministic and matches HMAC-SHA256(domain NUL value)", () => {
    const a = seal.lookupHash("identifier:email", "a@example.com");
    expect(a.equals(seal.lookupHash("identifier:email", "a@example.com"))).toBe(true);
    const expected = createHmac("sha256", h1).update("identifier:email\u0000a@example.com").digest();
    expect(a.equals(expected)).toBe(true);
    expect(a.length).toBe(32);
  });

  it("separates domains and values", () => {
    const a = seal.lookupHash("identifier:email", "a@example.com");
    expect(a.equals(seal.lookupHash("newsletter", "a@example.com"))).toBe(false);
    expect(a.equals(seal.lookupHash("identifier:email", "b@example.com"))).toBe(false);
    // the NUL separator keeps ("ab", "c") and ("a", "bc") apart
    expect(seal.lookupHash("ab", "c").equals(seal.lookupHash("a", "bc"))).toBe(false);
  });

  it("rejects domains that would break the NUL separation (#8)", () => {
    // used to collide: "a\0b" + NUL + "c" and "a" + NUL + "b\0c" are the same bytes
    expect(() => seal.lookupHash("a\u0000b", "c")).toThrow(/no NUL/);
    expect(() => seal.lookupHash("", "c")).toThrow(/non-empty/);
    expect(() => seal.lookupHashes("x\u0000", "c")).toThrow(/no NUL/);
    expect(seal.lookupHash("a", "b\u0000c")).toHaveLength(32);
  });

  it("refuses lookup values that are not well-formed Unicode (#9)", () => {
    expect(() => seal.lookupHash("d", "\uD800")).toThrow(/not well-formed/);
    expect(() => seal.lookupHash("d\uDBFF", "v")).toThrow(/not well-formed/);
  });

  it("depends on the key", () => {
    expect(seal.lookupHash("d", "v").equals(rotating.lookupHash("d", "v"))).toBe(false);
    expect(seal.lookupHash("d", "v").equals(rotating.lookupHash("d", "v", 1))).toBe(true);
  });

  it("returns every version, active first, for lookups during an HMAC rotation", () => {
    const all = rotating.lookupHashes("d", "v");
    expect(all).toHaveLength(2);
    expect(all[0]?.equals(rotating.lookupHash("d", "v", 2))).toBe(true);
    expect(all[1]?.equals(seal.lookupHash("d", "v"))).toBe(true);
    expect(rotating.activeHmacVersion).toBe(2);
  });

  it("throws without an HMAC keyring or for an unknown version", () => {
    const noMac = createSeal({ encryption: enc });
    expect(() => noMac.lookupHash("d", "v")).toThrow(/no hmac keyring/);
    expect(() => noMac.lookupHashes("d", "v")).toThrow(/no hmac keyring/);
    expect(() => seal.lookupHash("d", "v", 7)).toThrow(/hmac key version 7/);
  });
});

describe("keyrings", () => {
  it("accepts base64 strings, bytes and Maps", () => {
    const ring = createKeyring({ keys: new Map([[3, k1.toString("base64")]]), active: 3 });
    expect(ring.keys.get(3)?.equals(k1)).toBe(true);
    expect(
      createKeyring({ keys: { 1: new Uint8Array(k2) }, active: 1 })
        .keys.get(1)
        ?.equals(k2),
    ).toBe(true);
  });

  it("copies key bytes so later mutation of the input has no effect", () => {
    const input = Buffer.from(k1);
    const ring = createKeyring({ keys: { 1: input }, active: 1 });
    input.fill(0);
    expect(ring.keys.get(1)?.equals(k1)).toBe(true);
  });

  it("keeps each key in its own allocation, outside Node's shared Buffer pool (#5)", () => {
    const fromString = createKeyring({ keys: { 1: k1.toString("base64") }, active: 1 }).keys.get(1);
    const fromBytes = createKeyring({ keys: { 1: new Uint8Array(k2) }, active: 1 }).keys.get(1);
    for (const key of [fromString, fromBytes]) {
      expect(key?.byteOffset).toBe(0);
      expect(key?.buffer.byteLength).toBe(32);
    }
    expect(fromString?.equals(k1)).toBe(true);
    expect(fromBytes?.equals(k2)).toBe(true);
    const seal = createSeal({ encryption: createKeyring({ keys: { 1: k1 }, active: 1 }) });
    expect(seal.decrypt(seal.encrypt("ok", ctx), ctx)).toBe("ok");
  });

  it("decodes key strings strictly (#6)", () => {
    const b64 = k1.toString("base64");
    expect(
      createKeyring({ keys: { 1: ` ${b64}\n` }, active: 1 })
        .keys.get(1)
        ?.equals(k1),
    ).toBe(true);
    const bad = [
      "correct-horse-battery-staple-is-a-passphrase".slice(0, 43), // decoded to 32 bytes before
      `${b64}garbage`,
      `${b64.slice(0, 20)} !! ${b64.slice(20)}`,
      `${b64.slice(0, 43)}!`,
      k1.toString("hex"),
      k1.toString("base64url"), // never documented, and a 43-character passphrase looks just like it
      `${"A".repeat(42)}B=`, // non-canonical: decodes to the same bytes as "AAA...A="
      randomBytes(16).toString("base64"),
    ];
    for (const value of bad) {
      let message = "";
      try {
        createKeyring({ keys: { 1: value }, active: 1, name: "K" });
      } catch (e) {
        message = String(e);
      }
      expect(message).toContain("K: key 1 must be 32 bytes of padded base64");
      expect(message).not.toContain(value.trim());
    }
    expect(() => parseKeyring(`1:${b64}junk`, "1", "APP_ENC_KEYS")).toThrow(/APP_ENC_KEYS: key 1 must be 32 bytes/);
  });

  it("rejects non-canonical or duplicate object keys instead of silently overwriting (#7)", () => {
    for (const v of ["01", "1.0", " 1", "1e3", "-1", "0x1"]) {
      const keys: Record<string, Buffer> = { [v]: k1 };
      expect(() => createKeyring({ keys, active: 1 })).toThrow(/integer from 1 to 65535/);
    }
    const aliased: Record<string, Buffer> = { 1: k1, "01": k2 };
    expect(() => createKeyring({ keys: aliased, active: 1 })).toThrow(/integer from 1 to 65535/);
    expect(createKeyring({ keys: { "7": k1, 1000: k2 }, active: 7 }).keys.size).toBe(2);
  });

  it("rejects key material that is not a 32-byte Uint8Array, and keeps subarray views intact", () => {
    // length 32, but 64 bytes wide: Buffer#set used to keep one truncated byte per element
    expect(() => createKeyring({ keys: { 1: new Uint16Array(32) as unknown as Uint8Array }, active: 1 })).toThrow(
      "keyring: key 1 must be bytes",
    );
    expect(() =>
      createKeyring({
        keys: { 1: Array.from({ length: 32 }, () => 256) as unknown as Uint8Array },
        active: 1,
      }),
    ).toThrow("keyring: key 1 must be bytes");
    const raw = new Uint8Array(80);
    raw.set(k1, 16);
    const view = raw.subarray(16, 48);
    expect(view.byteLength).toBe(32);
    expect(view.byteOffset).not.toBe(0);
    const loaded = createKeyring({ keys: { 1: view }, active: 1 }).keys.get(1);
    expect(loaded?.equals(k1)).toBe(true);
    expect(loaded?.byteOffset).toBe(0);
    expect(loaded?.buffer.byteLength).toBe(32);
    expect(Buffer.compare(raw.subarray(16, 48), k1)).toBe(0);
  });

  it("validates sizes, versions and the active key", () => {
    expect(() => createKeyring({ keys: { 1: randomBytes(16) }, active: 1, name: "APP_KEYS" })).toThrow(
      "APP_KEYS: key 1 must be 32 bytes",
    );
    expect(() => createKeyring({ keys: { 0: k1 }, active: 0 })).toThrow(/integer from 1 to 65535/);
    expect(() => createKeyring({ keys: { 65536: k1 }, active: 65536 })).toThrow(/integer from 1 to 65535/);
    expect(() => createKeyring({ keys: { 1: k1 }, active: 2 })).toThrow(/active key 2 is not in the keyring/);
    expect(() => createKeyring({ keys: {}, active: 1 })).toThrow(/at least one key/);
  });

  it("is read-only at runtime, matching its ReadonlyMap type (#4)", () => {
    const ring = createKeyring({ keys: { 1: k1 }, active: 1 });
    const map = ring.keys as Map<number, Buffer>;
    expect(map).toBeInstanceOf(Map);
    expect(() => map.set(1, k2)).toThrow(/read-only/);
    expect(() => map.delete(1)).toThrow(/read-only/);
    expect(() => {
      map.clear();
    }).toThrow(/read-only/);
    expect(ring.keys.get(1)?.equals(k1)).toBe(true);
    expect(Object.isFrozen(ring)).toBe(true);
  });

  it("createSeal copies keys, so later changes to the input do not affect it (#4)", () => {
    const ring = createKeyring({ keys: { 1: k1 }, active: 1 });
    const seal = createSeal({ encryption: ring, hmac: ring });
    const blob = seal.encrypt("kept", ctx);
    const hash = seal.lookupHash("d", "v");
    ring.keys.get(1)?.fill(0);
    expect(seal.decrypt(blob, ctx)).toBe("kept");
    expect(seal.lookupHash("d", "v").equals(hash)).toBe(true);
    ring.keys.get(1)?.set(k1);
  });

  it("createSeal validates hand-built keyrings up front (#4)", () => {
    const hand = (active: number, keys: Map<number, unknown>) => ({ active, keys }) as unknown as Keyring;
    expect(() => createSeal({ encryption: hand(70000, new Map([[70000, k1]])) })).toThrow(
      /encryption keyring: key version must be an integer/,
    );
    expect(() => createSeal({ encryption: hand(1, new Map([[1, randomBytes(16)]])) })).toThrow(
      "encryption keyring: key 1 must be 32 bytes",
    );
    expect(() => createSeal({ encryption: hand(2, new Map([[1, k1]])) })).toThrow(/active key 2 is not in the keyring/);
    expect(() => createSeal({ encryption: hand(1, new Map()) })).toThrow(/at least one key/);
    expect(() => createSeal({ encryption: hand(1, new Map([[1, "not bytes"]])) })).toThrow(/key 1 must be bytes/);
    expect(() => createSeal({ encryption: { active: 1, keys: {} } as unknown as Keyring })).toThrow(/not a keyring/);
    expect(() => createSeal({ encryption: null as unknown as Keyring })).toThrow(/not a keyring/);
    const ok = createSeal({
      encryption: createKeyring({ keys: { 1: k1 }, active: 1 }),
      hmac: hand(1, new Map([[1, k2]])),
    });
    expect(ok.activeHmacVersion).toBe(1);
  });

  it("parses the env-var form", () => {
    const ring = parseKeyring(` 1:${k1.toString("base64")}, 2:${k2.toString("base64")}`, "2", "APP_ENC_KEYS");
    expect(ring.active).toBe(2);
    expect([...ring.keys.keys()]).toEqual([1, 2]);
  });

  it("rejects malformed env values without echoing key material", () => {
    const b64 = k1.toString("base64");
    expect(() => parseKeyring(undefined, "1", "APP_ENC_KEYS")).toThrow("APP_ENC_KEYS is not configured");
    expect(() => parseKeyring(`1:${b64}`, undefined)).toThrow(/not configured/);
    for (const bad of [`x:${b64}`, `1`, `1:${b64}:extra`, `1.5:${b64}`]) {
      try {
        parseKeyring(bad, "1", "K");
        expect.unreachable();
      } catch (e) {
        expect(String(e)).not.toContain(b64);
      }
    }
    expect(() => parseKeyring(`1:${b64},1:${b64}`, "1", "K")).toThrow(/duplicate key version 1/);
    expect(() => parseKeyring(`1:${b64}`, "one", "K")).toThrow(/active version must be a number/);
  });
});
