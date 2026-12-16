import { beforeAll, describe, expect, test } from "vitest";
import { readFileSync } from "node:fs";
import { base58 } from "@scure/base";

import {
  getSealerId,
  suiteSeal,
  suiteSealerPublicKey,
  suiteSealForGroup,
  suiteUnseal,
  suiteUnsealForGroup,
  initialize,
} from "../index";

// The vectors cojson-core freezes, see crates/cojson-core/FORMAT-V2.md.
const vectors = JSON.parse(
  readFileSync(
    new URL("../../cojson-core/data/suite-1-seal-vectors.json", import.meta.url),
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

describe("suite seal", () => {
  const seed = hex(vectors.recipientSuiteSecretSeed);
  const nonce = encoder.encode(vectors.nonceMaterial);
  const sender = vectors.member.senderX25519Secret;
  const recipient = vectors.member.recipientX25519Secret;

  test("derives the frozen public key", () => {
    expect(Buffer.from(suiteSealerPublicKey(vectors.suite, seed)).toString("hex")).toBe(
      vectors.recipientSuitePublicKey,
    );
  });

  test("opens the frozen seals", () => {
    expect(
      decoder.decode(
        suiteUnseal(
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
        suiteUnsealForGroup(hex(vectors.group.sealed), seed, nonce),
      ),
    ).toBe(vectors.message);
  });

  test("seals and opens, and refuses a different sender", () => {
    const publicKey = suiteSealerPublicKey(vectors.suite, seed);
    const sealed = suiteSeal(
      vectors.suite,
      encoder.encode("group key"),
      sealerSecret(sender),
      sealerId(recipient),
      publicKey,
      nonce,
    );
    expect(
      decoder.decode(
        suiteUnseal(sealed, sealerSecret(recipient), seed, sealerId(sender), nonce),
      ),
    ).toBe("group key");
    expect(() =>
      suiteUnseal(
        sealed,
        sealerSecret(recipient),
        seed,
        sealerId("09".repeat(32)),
        nonce,
      ),
    ).toThrow();

    const forGroup = suiteSealForGroup(
      vectors.suite,
      encoder.encode("group key"),
      publicKey,
      nonce,
    );
    expect(decoder.decode(suiteUnsealForGroup(forGroup, seed, nonce))).toBe(
      "group key",
    );
  });

  test("names a suite it doesn't know", () => {
    const publicKey = suiteSealerPublicKey(vectors.suite, seed);
    const message = encoder.encode("group key");
    const unknown = /suite/i;

    expect(() => suiteSealerPublicKey(2, seed)).toThrow(unknown);
    expect(() => suiteSealForGroup(2, message, publicKey, nonce)).toThrow(unknown);
    expect(() =>
      suiteSeal(
        2,
        message,
        sealerSecret(sender),
        sealerId(recipient),
        publicKey,
        nonce,
      ),
    ).toThrow(unknown);
    expect(() =>
      suiteUnsealForGroup(new Uint8Array([2, 0, 0]), seed, nonce),
    ).toThrow(unknown);
  });
});
