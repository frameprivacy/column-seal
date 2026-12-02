import { describe, expect, it } from "vitest";
import {
  canonicalPhone,
  domainHostname,
  lookupKey,
  maskIdentifier,
  normalizeIdentifier,
  randomToken,
  safeEqual,
  sha256,
  type IdentifierKind,
} from "../src/index.js";

describe("normalizeIdentifier", () => {
  it("dedupes emails regardless of case and whitespace", () => {
    expect(normalizeIdentifier("email", "  Alex.Morgan@Mail.com ")).toBe("alex.morgan@mail.com");
  });

  it("canonicalizes phones", () => {
    expect(normalizeIdentifier("phone", "(604) 555-0123")).toBe("+16045550123");
    expect(canonicalPhone("1-604-555-0123")).toBe("+16045550123");
    expect(canonicalPhone("+44 20 7946 0958")).toBe("+442079460958");
    expect(canonicalPhone("0044207946095812")).toBe("+0044207946095812");
  });

  it("refuses input with no digits instead of mapping it to a shared value (#12)", () => {
    // "", "abc" and "n/a" all used to become "+1", and "+" stayed "+"
    for (const bad of ["", "   ", "abc", "n/a", "+", "+ ( ) -"]) {
      expect(() => canonicalPhone(bad)).toThrow("not a phone number");
    }
    expect(() => normalizeIdentifier("phone", "none")).toThrow("not a phone number");
    expect(canonicalPhone("+1 604 555 0123")).toBe("+16045550123");
    expect(canonicalPhone("555-0123")).toBe("+15550123"); // short numbers keep the simple +1 rule
  });

  it("strips @ from usernames", () => {
    expect(normalizeIdentifier("username", "@Octo_Cat")).toBe("octo_cat");
  });

  it("extracts hostnames and refuses emails as domains", () => {
    expect(normalizeIdentifier("domain", "HTTPS://Example.COM/path?q=1")).toBe("example.com");
    expect(domainHostname("sub.example.org")).toBe("sub.example.org");
    expect(() => domainHostname("http://user@example.com")).toThrow("not a domain");
    expect(() => domainHostname("   ")).toThrow("not a domain");
    expect(() => domainHostname("exa mple.com")).toThrow("not a domain");
  });

  it("rejects hosts that collapse to the wrong name or fail to stay canonical", () => {
    expect(domainHostname("example.com.")).toBe("example.com");
    expect(domainHostname("example.com..")).toBe("example.com");
    expect(domainHostname("https://Example.com./x")).toBe("example.com");
    expect(domainHostname(domainHostname("example.com..."))).toBe("example.com");
    expect(domainHostname("example%2ecom")).toBe("example.com");
    expect(domainHostname("https://example.com/a%20b?x=1")).toBe("example.com");
    expect(domainHostname("münchen.de")).toBe("xn--mnchen-3ya.de");
    // "example.com\evil.com" used to return "example.com"; ".." used to return "."
    for (const bad of [
      "..",
      "...",
      ".",
      "sub..example.com",
      ".example.com",
      "example.com\\evil.com",
      "http://good.com\\.evil.com",
      "%68%74%74%70://evil.com",
      "example.com%5cevil.com",
      "example%252ecom",
      "example%",
      "http://?x",
      "ex\u0000ample.com",
    ]) {
      expect(() => domainHostname(bad), bad).toThrow("not a domain");
    }
  });

  it("handles other schemes, trailing dots and unparsable hosts (#13)", () => {
    expect(() => domainHostname("ftp://example.com")).toThrow("not a domain"); // used to return "ftp"
    expect(() => domainHostname("git+ssh://example.com")).toThrow("not a domain");
    expect(domainHostname("example.com.")).toBe("example.com");
    expect(domainHostname("https://Example.com./x")).toBe("example.com");
    expect(domainHostname("example.com:8080/a")).toBe("example.com");
    for (const bad of ["mailto:foo", "javascript:alert(1)", "http://", ".", "exa%mple.com"]) {
      let error: unknown;
      try {
        domainHostname(bad);
      } catch (e) {
        error = e;
      }
      expect(String(error)).toBe("Error: not a domain");
      expect((error as { input?: unknown }).input).toBeUndefined();
    }
  });

  it("collapses whitespace in free text but keeps case for display", () => {
    expect(normalizeIdentifier("name", "  Ada   Lovelace ")).toBe("Ada Lovelace");
    expect(normalizeIdentifier("address", "1 Main\tSt")).toBe("1 Main St");
    expect(normalizeIdentifier("birthdate", " 1990-01-02 ")).toBe("1990-01-02");
  });

  it("applies Unicode NFC so precomposed and combining accents dedupe (#15)", () => {
    const composed = "Jos\u00e9 Côté";
    const decomposed = composed.normalize("NFD");
    expect(decomposed).not.toBe(composed);
    expect(normalizeIdentifier("name", decomposed)).toBe(composed);
    expect(lookupKey("name", normalizeIdentifier("name", decomposed))).toBe(lookupKey("name", composed));
    expect(normalizeIdentifier("email", "Jose\u0301@Example.com")).toBe("jos\u00e9@example.com");
    expect(normalizeIdentifier("username", "@Rene\u0301")).toBe("ren\u00e9");
    expect(normalizeIdentifier("address", "1 Rue Ame\u0301lie")).toBe("1 Rue Am\u00e9lie");
    expect(normalizeIdentifier("email", "ada@example.com")).toBe("ada@example.com");
  });

  it("keeps the pre-NFC behaviour with nfc: false, for hash compatibility (#15)", () => {
    const decomposed = "Jose\u0301 Co\u0302te\u0301";
    expect(normalizeIdentifier("name", decomposed, { nfc: false })).toBe(decomposed);
    expect(normalizeIdentifier("email", " Jose\u0301@Example.com ", { nfc: false })).toBe("jose\u0301@example.com");
    expect(normalizeIdentifier("name", " Ada  Lovelace ", { nfc: false })).toBe("Ada Lovelace");
    expect(normalizeIdentifier("name", decomposed, { nfc: true })).toBe(decomposed.normalize("NFC"));
  });

  it("refuses lone surrogates and unknown kinds instead of altering the value", () => {
    expect(() => canonicalPhone("\uD8006045550123")).toThrow(/phone is not well-formed/);
    expect(() => domainHostname("ex\uD800ample.com")).toThrow(/domain is not well-formed/);
    expect(() => normalizeIdentifier("email", "\uD800@x.com")).toThrow(/identifier is not well-formed/);
    expect(() => normalizeIdentifier("name", "Ada\uD800")).toThrow(/identifier is not well-formed/);
    expect(() => maskIdentifier("name", "\uD800")).toThrow(/identifier is not well-formed/);
    expect(() => lookupKey("name", "Ada\uD800")).toThrow(/identifier is not well-formed/);
    const kind = "nope" as IdentifierKind;
    expect(() => normalizeIdentifier(kind, "Ada")).toThrow("unknown identifier kind: nope");
    expect(() => maskIdentifier(kind, "Ada")).toThrow("unknown identifier kind: nope");
    expect(() => lookupKey(kind, "Ada")).toThrow("unknown identifier kind: nope");
    expect(normalizeIdentifier("email", "Ada@Example.com")).toBe("ada@example.com");
  });

  it("allows overriding the phone and domain rules", () => {
    const opts = { phone: (s: string) => `tel:${s}`, domain: (s: string) => s.toUpperCase() };
    expect(normalizeIdentifier("phone", " 123 ", opts)).toBe("tel:123");
    expect(normalizeIdentifier("domain", "a.b", opts)).toBe("A.B");
  });
});

describe("lookupKey", () => {
  it("folds case only for free-text kinds", () => {
    expect(lookupKey("name", "Ada Lovelace")).toBe("ada lovelace");
    expect(lookupKey("address", "1 Main St")).toBe("1 main st");
    expect(lookupKey("username", "Mixed")).toBe("Mixed");
    expect(lookupKey("email", "A@B.c")).toBe("A@B.c");
    expect(lookupKey("phone", "+16045550123")).toBe("+16045550123");
    expect(lookupKey("domain", "example.com")).toBe("example.com");
    expect(lookupKey("birthdate", "1990-01-02")).toBe("1990-01-02");
  });
});

describe("maskIdentifier", () => {
  it.each([
    ["email", "alex@work.co", "a•••@work.co"],
    ["email", "no-at-sign", "n•••"],
    ["phone", "+16045550112", "+1 (604) •••-••12"],
    ["username", "octocat", "oc•••"],
    ["domain", "example.com", "example.com"],
    ["name", "Ada Lovelace", "A• L•"],
    ["address", "1 Main St", "1 M•••"],
    ["birthdate", "1990-01-02", "1990-••-••"],
  ] as const)("%s %s → %s", (kind, value, masked) => {
    expect(maskIdentifier(kind, value)).toBe(masked);
  });

  it.each([
    // short or non-NANP phones used to show every digit or a wrong country code (#14)
    ["phone", "+44123", "+•••"],
    ["phone", "+442079460958", "+•••-••58"],
    ["phone", "+1555", "+•••"],
    ["phone", "tel:0207946095", "•••-••95"],
    // code points, not UTF-16 units: no lone surrogates in hints (#14)
    ["name", "😀mma Lovelace", "😀• L•"],
    ["email", "🔐x@work.co", "🔐•••@work.co"],
    ["username", "😀😀cat", "😀😀•••"],
    ["address", "🏠🏠🏠 Main", "🏠🏠🏠•••"],
  ] as const)("%s %s → %s", (kind, value, masked) => {
    const hint = maskIdentifier(kind, value);
    expect(hint).toBe(masked);
    expect((hint as string & { isWellFormed(): boolean }).isWellFormed()).toBe(true);
  });
});

describe("tokens", () => {
  it("makes URL-safe random tokens of the requested entropy", () => {
    const t = randomToken();
    expect(t).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(randomToken(16)).toHaveLength(22);
    expect(randomToken()).not.toBe(t);
  });

  it("refuses token sizes that would be empty or guessable (#11)", () => {
    for (const bad of [0, 4, 15, 1.5, -1, Number.NaN, 1025]) {
      expect(() => randomToken(bad)).toThrow(/bytes must be an integer from 16 to 1024/);
    }
    expect(randomToken(1024)).toHaveLength(1366);
  });

  it("hashes with SHA-256", () => {
    expect(sha256("abc").toString("hex")).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    const bytes = Buffer.from("xxabcyy");
    expect(sha256(bytes.subarray(2, 5)).equals(sha256(Buffer.from("abc")))).toBe(true);
    // lone surrogates used to hash as U+FFFD, so "\uD800" and "\uDBFF" collided
    expect(() => sha256("\uD800")).toThrow(/value is not well-formed/);
    expect(() => sha256("\uDBFF")).toThrow(/value is not well-formed/);
    expect(sha256("\uFFFD").equals(sha256("abc"))).toBe(false);
  });

  it("compares in constant time and tolerates different lengths", () => {
    expect(safeEqual(Buffer.from("abc"), Buffer.from("abc"))).toBe(true);
    expect(safeEqual(Buffer.from("abc"), Buffer.from("abd"))).toBe(false);
    expect(safeEqual(Buffer.from("abc"), Buffer.from("ab"))).toBe(false);
  });
});
