import { beforeAll, describe, expect, test } from "vitest";
import { readFileSync } from "node:fs";
import { base58 } from "@scure/base";

import {
  getSealerId,
  hybridSeal,
  hybridSealerPublicKey,
  hybridSealForGroup,
  hybridUnseal,
  hybridUnsealForGroup,
  initialize,
} from "../index";

// The vectors cojson-core freezes, see crates/cojson-core/FORMAT-V2.md.
const vectors = JSON.parse(
  readFileSync(
    new URL("../../cojson-core/data/hybrid-seal-vectors.json", import.meta.url),
    "utf8",
  ),
);

const hex = (value: string) => new Uint8Array(Buffer.from(value, "hex"));
const sealerSecret = (bytes: string) =>
  `sealerSecret_z${base58.encode(hex(bytes))}`;
const encoder = new TextEncoder();
const sealerId = (bytes: string) =>
  getSealerId(encoder.encode(sealerSecret(bytes)));
const decoder = new TextDecoder();

beforeAll(async () => {
  await initialize();
});

describe("hybrid seal", () => {
  const seed = hex(vectors.recipientHybridSecretSeed);
  const nonce = encoder.encode(vectors.nonceMaterial);
  const sender = vectors.member.senderX25519Secret;
  const recipient = vectors.member.recipientX25519Secret;

  test("derives the frozen public key", () => {
    expect(Buffer.from(hybridSealerPublicKey(seed)).toString("hex")).toBe(
      vectors.recipientHybridPublicKey,
    );
  });

  test("opens the frozen seals", () => {
    expect(
      decoder.decode(
        hybridUnseal(
          hex(vectors.member.sealed),
          sealerSecret(recipient),
          seed,
          sealerId(sender),
          nonce,
        ),
      ),
    ).toBe(vectors.message);
    expect(
      decoder.decode(
        hybridUnsealForGroup(hex(vectors.group.sealed), seed, nonce),
      ),
    ).toBe(vectors.message);
  });

  test("seals and opens, and refuses a different sender", () => {
    const publicKey = hybridSealerPublicKey(seed);
    const sealed = hybridSeal(
      encoder.encode("group key"),
      sealerSecret(sender),
      sealerId(recipient),
      publicKey,
      nonce,
    );
    expect(
      decoder.decode(
        hybridUnseal(sealed, sealerSecret(recipient), seed, sealerId(sender), nonce),
      ),
    ).toBe("group key");
    expect(() =>
      hybridUnseal(
        sealed,
        sealerSecret(recipient),
        seed,
        sealerId("09".repeat(32)),
        nonce,
      ),
    ).toThrow();

    const forGroup = hybridSealForGroup(encoder.encode("group key"), publicKey, nonce);
    expect(decoder.decode(hybridUnsealForGroup(forGroup, seed, nonce))).toBe(
      "group key",
    );
  });
});
