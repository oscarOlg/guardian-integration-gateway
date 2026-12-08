import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";

/**
 * AES-256-GCM envelope for the audit log. GCM is authenticated: a modified
 * ciphertext, IV or tag fails to decrypt instead of returning garbage.
 * The record id is bound as additional authenticated data (AAD), so an
 * encrypted message cannot be copied into another audit record.
 */

const ALGORITHM = "aes-256-gcm";
const KEY_BYTES = 32;
const IV_BYTES = 12; // the size GCM is designed for

export interface EncryptedPayload {
  alg: typeof ALGORITHM;
  iv: string; // base64
  tag: string; // base64
  ciphertext: string; // base64
}

export class Encryptor {
  readonly #key: Buffer;

  constructor(key: Buffer) {
    if (key.length !== KEY_BYTES) {
      throw new Error(`Encryption key must be exactly ${KEY_BYTES} bytes`);
    }
    // Copy so the caller cannot mutate the key afterwards.
    this.#key = Buffer.from(key);
  }

  /** Parses a base64 key (as produced by `pnpm keygen`). */
  static fromBase64(value: string): Encryptor {
    const trimmed = value.trim();
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(trimmed)) {
      throw new Error("Encryption key must be base64");
    }
    return new Encryptor(Buffer.from(trimmed, "base64"));
  }

  encrypt(plaintext: string, aad: string): EncryptedPayload {
    const iv = randomBytes(IV_BYTES); // never reused: fresh per message
    const cipher = createCipheriv(ALGORITHM, this.#key, iv);
    cipher.setAAD(Buffer.from(aad, "utf8"));
    const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
    return {
      alg: ALGORITHM,
      iv: iv.toString("base64"),
      tag: cipher.getAuthTag().toString("base64"),
      ciphertext: ciphertext.toString("base64"),
    };
  }

  decrypt(payload: EncryptedPayload, aad: string): string {
    const decipher = createDecipheriv(ALGORITHM, this.#key, Buffer.from(payload.iv, "base64"), {
      authTagLength: 16,
    });
    decipher.setAAD(Buffer.from(aad, "utf8"));
    decipher.setAuthTag(Buffer.from(payload.tag, "base64"));
    return Buffer.concat([
      decipher.update(Buffer.from(payload.ciphertext, "base64")),
      decipher.final(),
    ]).toString("utf8");
  }
}
