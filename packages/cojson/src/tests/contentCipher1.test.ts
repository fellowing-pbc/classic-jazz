import { readFileSync } from "node:fs";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { blake3 } from "@noble/hashes/blake3.js";
import { base58, base64url } from "@scure/base";
import { beforeEach, describe, expect, test, vi } from "vitest";
import type { RawCoMap } from "../coValues/coMap.js";
import type { Encrypted, KeyID, KeySecret } from "../crypto/crypto.js";
import { RNCrypto } from "../crypto/RNCrypto.js";
import { WasmCrypto } from "../crypto/WasmCrypto.js";
import { stableStringify } from "../jsonStringify.js";
import {
  loadCoValueOrFail,
  setCurrentTestCryptoProvider,
  setupTestNode,
} from "./testUtils.js";

// React Native's module needs a device. The wasm one stands in for it, so these
// tests cover what RNCrypto does around the calls.
vi.mock("cojson-core-rn", async () => {
  const wasm = await import("cojson-core-wasm");
  await wasm.initialize();
  const { base64url } = await import("@scure/base");
  const takesBuffers =
    (call: (a: Uint8Array, key: string, b: Uint8Array) => Uint8Array) =>
    (a: ArrayBuffer, key: string, b: ArrayBuffer) =>
      new Uint8Array(call(new Uint8Array(a), key, new Uint8Array(b))).buffer;
  const unused = () => {
    throw new Error("not part of these tests");
  };
  return {
    blake3HashOnce: unused,
    blake3HashOnceWithContext: unused,
    verify: unused,
    encrypt: takesBuffers(wasm.encrypt),
    decrypt: takesBuffers(wasm.decrypt),
    decryptCipher1: takesBuffers(wasm.decryptCipher1),
    newEd25519SigningKey: unused,
    newX25519PrivateKey: unused,
    getSealerId: unused,
    getSignerId: unused,
    shortHash: unused,
    sign: unused,
    suiteSeal: unused,
    suiteSealForGroup: unused,
    suiteSealerPublicKey: unused,
    suiteUnseal: unused,
    suiteUnsealForGroup: unused,
    seal: unused,
    sealForGroup: unused,
    unseal: unused,
    unsealForGroup: unused,
    Blake3Hasher: class {},
    SessionMap: class {},
    bytesToBase64url: (bytes: ArrayBuffer) =>
      base64url.encode(new Uint8Array(bytes)),
    base64urlToBytes: (text: string) => base64url.decode(text).buffer,
    bytesToBase64: (bytes: ArrayBuffer) =>
      Buffer.from(bytes).toString("base64"),
  };
});

type EncryptedKeySecret = Encrypted<
  KeySecret,
  { encryptedID: KeyID; encryptingID: KeyID }
>;

const vectors = JSON.parse(
  readFileSync(
    new URL(
      "../../../../crates/cojson-core/data/content-cipher-1-vectors.json",
      import.meta.url,
    ),
    "utf8",
  ),
);
const encoder = new TextEncoder();

/** The format, written here from FORMAT-V2.md with another implementation. */
function encryptCipher1(
  plaintext: string,
  keySecret: string,
  nonceInput: string,
  additionalData: string,
) {
  const key = base58.decode(keySecret.substring("keySecret_z".length));
  const nonce = blake3(encoder.encode(nonceInput)).slice(0, 24);
  return `encrypted_1_U${base64url.encode(
    xchacha20poly1305(key, nonce, encoder.encode(additionalData)).encrypt(
      encoder.encode(plaintext),
    ),
  )}`;
}

test("the frozen vectors come out the same from another implementation", () => {
  const { changes, meta } = vectors.transaction;
  for (const vector of [changes, meta, vectors.keySecret]) {
    expect(
      encryptCipher1(
        vector.plaintext,
        vectors.key.secret,
        vector.nonceInput,
        vector.additionalData,
      ),
    ).toBe(vector.encrypted);
  }
});

const backends = [
  ["WasmCrypto", WasmCrypto.create()],
  ["RNCrypto", RNCrypto.create()],
] as const;

describe.each(backends)(
  "a key encrypted with another key, on %s",
  (_, created) => {
    const frozen = {
      encryptedID: vectors.keySecret.encryptedID as KeyID,
      encryptingID: vectors.keySecret.encryptingID as KeyID,
      encrypted: vectors.keySecret.encrypted as EncryptedKeySecret,
    };

    test("opens the frozen vector", async () => {
      const crypto = await created;
      expect(crypto.decryptKeySecret(frozen, vectors.key.secret)).toBe(
        JSON.parse(vectors.keySecret.plaintext),
      );
    });

    test("is refused when changed, moved, or under an unknown cipher", async () => {
      const crypto = await created;
      const last = frozen.encrypted.at(-1) === "A" ? "B" : "A";
      const refused = [
        {
          ...frozen,
          encrypted: (frozen.encrypted.slice(0, -1) +
            last) as EncryptedKeySecret,
        },
        { ...frozen, encryptedID: "key_zOther" as KeyID },
        {
          ...frozen,
          encrypted: frozen.encrypted.replace(
            "encrypted_1_U",
            "encrypted_2_U",
          ) as EncryptedKeySecret,
        },
      ];
      for (const value of refused) {
        expect(
          crypto.decryptKeySecret(value, vectors.key.secret),
        ).toBeUndefined();
      }
    });

    test("is still written with cipher 0, and opens", async () => {
      const crypto = await created;
      const toEncrypt = crypto.newRandomKeySecret();
      const encrypting = crypto.newRandomKeySecret();
      const written = crypto.encryptKeySecret({ toEncrypt, encrypting });
      expect(written.encrypted).toMatch(/^encrypted_U/);
      expect(crypto.decryptKeySecret(written, encrypting.secret)).toBe(
        toEncrypt.secret,
      );
    });
  },
);

describe.each([["WasmCrypto", WasmCrypto.create()]] as const)(
  "a build that writes cipher 1, read on %s",
  (_, created) => {
    beforeEach(async () => {
      setCurrentTestCryptoProvider((await created) as WasmCrypto);
      setupTestNode({ isSyncServer: true });
    });

    /**
     * Adds the first transaction of another of the writer's sessions, encrypted
     * for the place `encryptedFor` in it.
     */
    function addCipher1Transaction(
      map: RawCoMap,
      change: { key: string; value: string },
      { encryptedFor = 0 } = {},
    ) {
      const { node } = map.core;
      const sessionID = node.crypto.newRandomSessionID(
        node.getCurrentAccountOrAgentID(),
      );
      const { id: keyUsed, secret } = map.core.getCurrentReadKey();
      const material = stableStringify({
        in: map.id,
        tx: { sessionID, txIndex: encryptedFor },
      });
      const transaction = {
        encryptedChanges: encryptCipher1(
          JSON.stringify([{ op: "set", ...change }]),
          secret!,
          material,
          material + keyUsed,
        ),
        keyUsed,
        madeAt: Date.now(),
        meta: encryptCipher1(
          '{"from":"cipher 1"}',
          secret!,
          `${material}/meta`,
          `${material}${keyUsed}/meta`,
        ),
        privacy: "private",
      } as any;
      const hash = blake3(encoder.encode(JSON.stringify(transaction)));
      const signature = node.crypto.sign(
        node.crypto.getAgentSignerSecret(node.agentSecret),
        `hash_z${base58.encode(hash)}`,
      );
      return {
        sessionID,
        result: map.core.tryAddTransactions(
          sessionID,
          [transaction],
          signature,
        ),
      };
    }

    test("is read beside cipher 0, and answered in cipher 0", async () => {
      const client = setupTestNode({ connected: true });
      const map = client.node.createGroup().createMap<RawCoMap>();
      map.set("old", "in cipher 0", "private");

      const { sessionID, result } = addCipher1Transaction(map, {
        key: "new",
        value: "in cipher 1",
      });
      expect(result).toBeUndefined();
      map.set("next", "in cipher 0 again", "private");

      expect(map.toJSON()).toEqual({
        old: "in cipher 0",
        new: "in cipher 1",
        next: "in cipher 0 again",
      });
      expect(
        map.core.verified.decryptTransactionMeta(
          sessionID,
          0,
          map.core.getCurrentReadKey().secret!,
        ),
      ).toEqual({ from: "cipher 1" });
      for (const tx of map.core.verified.getSession(
        client.node.currentSessionID,
      )!.transactions) {
        expect(tx).toMatchObject({
          encryptedChanges: expect.stringMatching(/^encrypted_U/),
        });
      }
    });

    test("can change a group's key, and its history still opens", async () => {
      const client = setupTestNode({ connected: true });
      const group = client.node.createGroup();
      const map = group.createMap<RawCoMap>();
      map.set("before", "the key change", "private");
      const before = group.getCurrentReadKeyId();

      vi.spyOn(client.node.crypto, "encrypt").mockImplementation(
        (value, keySecret, material) =>
          encryptCipher1(
            stableStringify(value),
            keySecret,
            stableStringify(material),
            stableStringify(material),
          ) as any,
      );
      group.rotateReadKey();
      vi.restoreAllMocks();
      await group.core.waitForSync();
      await map.core.waitForSync();

      expect(
        group.get(`${before!}_for_${group.getCurrentReadKeyId()!}`),
      ).toMatch(/^encrypted_1_U/);
      const otherDevice = client.spawnNewSession();
      const sameMap = await loadCoValueOrFail(otherDevice.node, map.id);
      expect(sameMap.get("before")).toBe("the key change");
    });

    test("can't have its content moved to another place", async () => {
      const client = setupTestNode({ connected: true });
      const map = client.node.createGroup().createMap<RawCoMap>();
      map.set("old", "in cipher 0", "private");

      const { result } = addCipher1Transaction(
        map,
        { key: "new", value: "in cipher 1" },
        { encryptedFor: 1 },
      );

      expect(String(result?.error)).toContain(
        "was changed, moved, or made with",
      );
      expect(map.toJSON()).toEqual({ old: "in cipher 0" });
    });
  },
);
