import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { Encryptor } from "./crypto.js";

const key = () => randomBytes(32);

describe("Encryptor", () => {
  it("round-trips a message", () => {
    const enc = new Encryptor(key());
    const payload = enc.encrypt("SSN 123-45-6789 ✓", "record-1");
    expect(enc.decrypt(payload, "record-1")).toBe("SSN 123-45-6789 ✓");
  });

  it("never stores the plaintext and uses a fresh IV each time", () => {
    const enc = new Encryptor(key());
    const a = enc.encrypt("secret", "id");
    const b = enc.encrypt("secret", "id");
    expect(JSON.stringify(a)).not.toContain("secret");
    expect(a.iv).not.toBe(b.iv);
    expect(a.ciphertext).not.toBe(b.ciphertext);
    expect(Buffer.from(a.iv, "base64")).toHaveLength(12);
    expect(a.alg).toBe("aes-256-gcm");
  });

  it("rejects a tampered ciphertext", () => {
    const enc = new Encryptor(key());
    const payload = enc.encrypt("hello world", "id");
    const bytes = Buffer.from(payload.ciphertext, "base64");
    bytes[0] = (bytes[0] ?? 0) ^ 0xff;
    expect(() => enc.decrypt({ ...payload, ciphertext: bytes.toString("base64") }, "id")).toThrow();
  });

  it("rejects a tampered auth tag", () => {
    const enc = new Encryptor(key());
    const payload = enc.encrypt("hello", "id");
    const tag = Buffer.from(payload.tag, "base64");
    tag[0] = (tag[0] ?? 0) ^ 0x01;
    expect(() => enc.decrypt({ ...payload, tag: tag.toString("base64") }, "id")).toThrow();
  });

  it("binds the ciphertext to its record id (AAD)", () => {
    const enc = new Encryptor(key());
    const payload = enc.encrypt("hello", "record-1");
    expect(() => enc.decrypt(payload, "record-2")).toThrow();
  });

  it("cannot be decrypted with another key", () => {
    const payload = new Encryptor(key()).encrypt("hello", "id");
    expect(() => new Encryptor(key()).decrypt(payload, "id")).toThrow();
  });

  it("copies the key so later changes to the buffer have no effect", () => {
    const raw = key();
    const enc = new Encryptor(raw);
    const payload = enc.encrypt("hello", "id");
    raw.fill(0);
    expect(enc.decrypt(payload, "id")).toBe("hello");
  });

  it.each([0, 16, 31, 33, 64])("rejects a %i-byte key", (size) => {
    expect(() => new Encryptor(Buffer.alloc(size))).toThrow(/32 bytes/);
  });

  describe("fromBase64", () => {
    it("accepts a base64 key with surrounding whitespace", () => {
      const raw = key();
      const enc = Encryptor.fromBase64(`  ${raw.toString("base64")}\n`);
      expect(new Encryptor(raw).decrypt(enc.encrypt("x", "id"), "id")).toBe("x");
    });

    it.each(["not base64!", "", "short"])("rejects %j", (value) => {
      expect(() => Encryptor.fromBase64(value)).toThrow();
    });
  });
});
