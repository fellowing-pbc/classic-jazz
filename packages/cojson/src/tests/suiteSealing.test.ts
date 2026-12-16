import { base58 } from "@scure/base";
import { LocalNode as LocalNodeBeforeSuites } from "cojson-before-hybrid";
import { WasmCrypto as WasmCryptoBeforeSuites } from "cojson-before-hybrid/crypto/WasmCrypto";
import { beforeEach, describe, expect, test } from "vitest";
import type { RawAccountID } from "../coValues/account.js";
import type { RawCoMap } from "../coValues/coMap.js";
import {
  type InviteSecret,
  type RawGroup,
  secretSeedFromInviteSecret,
} from "../coValues/group.js";
import type {
  AgentSecret,
  KeyID,
  KeySecret,
  SuiteSealed,
  SuiteSealedForGroup,
} from "../crypto/crypto.js";
import { SEALING_SUITES } from "../crypto/sealingSuites.js";
import { NapiCrypto } from "../crypto/NapiCrypto.js";
import { WasmCrypto } from "../crypto/WasmCrypto.js";
import { LocalNode } from "../localNode.js";
import {
  getSyncServerConnectedPeer,
  loadCoValueOrFail,
  setupTestNode,
  waitFor,
} from "./testUtils.js";

const classic = await WasmCrypto.create();
const xWing = await WasmCrypto.create();
xWing.sealingSuite = SEALING_SUITES.xWing;
const beforeSuites = await WasmCryptoBeforeSuites.create();

type Build = "beforeSuites" | "classic" | "xWing";

type TestAccount = {
  accountID: RawAccountID;
  accountSecret: AgentSecret;
  node: LocalNode;
};

beforeEach(() => {
  setupTestNode({ isSyncServer: true });
});

function peer(name: string) {
  return getSyncServerConnectedPeer({ peerId: `${name}-${Math.random()}` })
    .peer;
}

// The build before numbered suites is the published package, typed apart from
// this one. It speaks the same sync protocol, so its nodes are used as these.
async function newAccount(build: Build, name: string): Promise<TestAccount> {
  const created =
    build === "beforeSuites"
      ? await LocalNodeBeforeSuites.withNewlyCreatedAccount({
          peers: [peer(name) as never],
          crypto: beforeSuites,
          creationProps: { name },
        })
      : await LocalNode.withNewlyCreatedAccount({
          peers: [peer(name)],
          crypto: build === "xWing" ? xWing : classic,
          creationProps: { name },
        });
  const node = created.node as unknown as LocalNode;
  await node.syncManager.waitForAllCoValuesSync();
  return {
    accountID: created.accountID as RawAccountID,
    accountSecret: created.accountSecret as AgentSecret,
    node,
  };
}

async function openAccount(
  build: Build,
  account: Pick<TestAccount, "accountID" | "accountSecret">,
): Promise<LocalNode> {
  const options = {
    peers: [peer("device")],
    accountID: account.accountID,
    accountSecret: account.accountSecret,
    sessionID: undefined,
  };
  const node =
    build === "beforeSuites"
      ? ((await LocalNodeBeforeSuites.withLoadedAccount({
          ...options,
          crypto: beforeSuites,
        } as never)) as unknown as LocalNode)
      : await LocalNode.withLoadedAccount({
          ...options,
          crypto: build === "xWing" ? xWing : classic,
        });
  await node.syncManager.waitForAllCoValuesSync();
  return node;
}

function names(group: RawGroup) {
  return group.keys() as string[];
}

function isSuiteRecord(name: string) {
  return /^sealer_[0-9]|^groupSealer_|^sealerFor_|_sealedFor_[0-9]/.test(name);
}

function copiesOf(group: RawGroup, keyID: string) {
  return names(group).filter(
    (name) =>
      name.startsWith(`${keyID}_for_co_`) ||
      name.startsWith(`${keyID}_for_sealer_`) ||
      name.startsWith(`${keyID}_sealedFor_1_`),
  );
}

async function groupWithMembers(
  admin: TestAccount,
  members: TestAccount[],
  role: "reader" | "writer" | "admin" = "writer",
) {
  const group = admin.node.createGroup();
  for (const member of members) {
    group.addMember(
      await loadCoValueOrFail(admin.node, member.accountID),
      role,
    );
  }
  const map = group.createMap<RawCoMap>();
  map.set("before", "written before the move", "private");
  await admin.node.syncManager.waitForAllCoValuesSync();
  return { group, map };
}

async function read(node: LocalNode, mapID: RawCoMap["id"], key: string) {
  const map = await loadCoValueOrFail<RawCoMap>(node, mapID);
  return map.get(key);
}

describe("an account", () => {
  test.each(["classic", "xWing"] as const)(
    "publishes its suite key when it is created (%s)",
    async (build) => {
      const alice = await newAccount(build, "Alice");
      const account = alice.node.expectCurrentAccount("alice");
      expect(account.get("sealer_1")).toBe(
        classic.getSuiteSealerID(1, alice.accountSecret),
      );
    },
  );

  test("made before numbered suites publishes its key the first time a new build opens it, and keeps its groups and history", async () => {
    const alice = await newAccount("beforeSuites", "Alice");
    const oldAccount = alice.node.expectCurrentAccount("alice");
    expect(oldAccount.get("sealer_1")).toBeUndefined();
    const { group, map } = await groupWithMembers(alice, []);
    const ownData = oldAccount.createMap<RawCoMap>();
    ownData.set("mine", "account data", "private");
    await alice.node.syncManager.waitForAllCoValuesSync();

    const updated = await openAccount("classic", alice);
    const account = updated.expectCurrentAccount("alice");

    expect(account.id).toBe(alice.accountID);
    expect(account.currentAgentID()).toBe(oldAccount.currentAgentID());
    expect(account.get("sealer_1")).toBe(
      classic.getSuiteSealerID(1, alice.accountSecret),
    );
    expect(account.get("profile")).toBe(oldAccount.get("profile"));
    expect((await loadCoValueOrFail(updated, group.id)).myRole()).toBe("admin");
    expect(await read(updated, map.id, "before")).toBe(
      "written before the move",
    );
    expect(await read(updated, ownData.id, "mine")).toBe("account data");
  });

  test("created in suite 1 keeps its key when it is opened again", async () => {
    const alice = await newAccount("xWing", "Alice");
    const account = alice.node.expectCurrentAccount("alice");
    const readKey = account.get("readKey")!;
    expect(copiesOf(account, readKey)).toEqual([
      `${readKey}_sealedFor_1_${account.currentAgentID()}`,
    ]);

    const reopened = await openAccount("xWing", alice);
    expect(reopened.expectCurrentAccount("alice").get("readKey")).toBe(readKey);
  });

  test("changes its own key once in suite 1, and every device with its secret reads all of its data", async () => {
    const alice = await newAccount("classic", "Alice");
    const ownData = alice.node
      .expectCurrentAccount("alice")
      .createMap<RawCoMap>();
    ownData.set("mine", "before", "private");
    const keyBefore = alice.node.expectCurrentAccount("alice").get("readKey")!;
    await alice.node.syncManager.waitForAllCoValuesSync();

    const updated = await openAccount("xWing", alice);
    const account = updated.expectCurrentAccount("alice");
    const keyAfter = account.get("readKey")!;
    expect(keyAfter).not.toBe(keyBefore);
    expect(copiesOf(account, keyAfter)).toEqual([
      `${keyAfter}_sealedFor_1_${account.currentAgentID()}`,
    ]);
    expect(account.isSealedTo(1)).toBe(true);

    const ownDataAfter = await loadCoValueOrFail<RawCoMap>(updated, ownData.id);
    ownDataAfter.set("mine", "after", "private");
    await updated.syncManager.waitForAllCoValuesSync();

    const secondDevice = await openAccount("xWing", alice);
    expect(secondDevice.expectCurrentAccount("alice").get("readKey")).toBe(
      keyAfter,
    );
    expect(await read(secondDevice, ownData.id, "mine")).toBe("after");
    const history = (
      await loadCoValueOrFail<RawCoMap>(secondDevice, ownData.id)
    ).core.getValidSortedTransactions();
    expect(history.length).toBe(2);
  });
});

describe("classic mode", () => {
  test("writes only today's seals, so a build from before reads and writes everything", async () => {
    const admin = await newAccount("classic", "Admin");
    const oldMember = await newAccount("beforeSuites", "Old member");
    const { group, map } = await groupWithMembers(admin, [oldMember]);

    expect(names(group).filter(isSuiteRecord)).toEqual([]);
    expect(await read(oldMember.node, map.id, "before")).toBe(
      "written before the move",
    );

    const mapForOld = await loadCoValueOrFail<RawCoMap>(oldMember.node, map.id);
    mapForOld.set("fromOld", "hello", "private");
    await oldMember.node.syncManager.waitForAllCoValuesSync();
    await waitFor(() => expect(map.get("fromOld")).toBe("hello"));

    const accountForOld = await loadCoValueOrFail(
      oldMember.node,
      admin.accountID,
    );
    expect(accountForOld.get("profile")).toBeDefined();
  });

  test("ensureSealedTo does nothing", async () => {
    const admin = await newAccount("classic", "Admin");
    const { group } = await groupWithMembers(admin, []);
    const keyBefore = group.get("readKey");
    expect(group.ensureSealedTo(1)).toBe(false);
    expect(group.get("readKey")).toBe(keyBefore);
  });
});

describe("suite 1", () => {
  test("seals each member's copy of the group key to their suite key", async () => {
    const admin = await newAccount("xWing", "Admin");
    const bob = await newAccount("xWing", "Bob");
    const { group, map } = await groupWithMembers(admin, [bob]);
    const readKey = group.get("readKey")!;

    expect(copiesOf(group, readKey).sort()).toEqual(
      [
        `${readKey}_sealedFor_1_${admin.accountID}`,
        `${readKey}_sealedFor_1_${bob.accountID}`,
      ].sort(),
    );
    expect(group.isSealedTo(1)).toBe(true);
    expect(await read(bob.node, map.id, "before")).toBe(
      "written before the move",
    );
  });

  test.each(["writer", "writeOnly"] as const)(
    "seals to the suite key of a %s whose account the admin's node hasn't loaded",
    async (role) => {
      const admin = await newAccount("xWing", "Admin");
      const member = await newAccount("xWing", "Member");
      const group = admin.node.createGroup();
      expect(admin.node.getCoValue(member.accountID).isAvailable()).toBe(false);

      group.addMember(member.node.expectCurrentAccount("member"), role);

      const keyID =
        role === "writer"
          ? group.get("readKey")!
          : group.get(`writeKeyFor_${member.accountID}`)!;
      expect(names(group)).toContain(
        `${keyID}_sealedFor_1_${member.accountID}`,
      );
      expect(names(group)).not.toContain(`${keyID}_for_${member.accountID}`);
      expect(group.isSealedTo(1)).toBe(true);

      await admin.node.syncManager.waitForAllCoValuesSync();
      const groupForMember = await loadCoValueOrFail(member.node, group.id);
      expect(groupForMember.getCurrentReadKey().secret).toBeDefined();
    },
  );

  test("seals a non-member's key to the group's suite key, as for a join request", async () => {
    const admin = await newAccount("xWing", "Admin");
    const asker = await newAccount("xWing", "Asker");
    const memberGroup = admin.node.createGroup();
    await admin.node.syncManager.waitForAllCoValuesSync();

    const memberGroupForAsker = await loadCoValueOrFail(
      asker.node,
      memberGroup.id,
    );
    const requestGroup = asker.node.createGroup();
    requestGroup.extend(memberGroupForAsker, "reader");
    const request = requestGroup.createMap<RawCoMap>();
    request.set("message", "may I join?", "private");
    await asker.node.syncManager.waitForAllCoValuesSync();

    expect(
      names(requestGroup).some((name) =>
        name.includes("_sealedFor_1_suiteSealer_z"),
      ),
    ).toBe(true);
    expect(
      names(requestGroup).some((name) => name.includes("_sealedFor_sealer_z")),
    ).toBe(false);
    expect(await read(admin.node, request.id, "message")).toBe("may I join?");
  });

  test("seals a non-member's key the classic way to a group an updated admin hasn't opened", async () => {
    const admin = await newAccount("classic", "Admin");
    const asker = await newAccount("xWing", "Asker");
    const memberGroup = admin.node.createGroup();
    await admin.node.syncManager.waitForAllCoValuesSync();

    const requestGroup = asker.node.createGroup();
    requestGroup.extend(
      await loadCoValueOrFail(asker.node, memberGroup.id),
      "reader",
    );
    const request = requestGroup.createMap<RawCoMap>();
    request.set("message", "may I join?", "private");
    await asker.node.syncManager.waitForAllCoValuesSync();

    expect(
      names(requestGroup).some((name) => name.includes("_sealedFor_sealer_z")),
    ).toBe(true);
    expect(await read(admin.node, request.id, "message")).toBe("may I join?");
  });

  test("gives a member without a suite key the current key the classic way, but no new key", async () => {
    const admin = await newAccount("xWing", "Admin");
    const oldMember = await newAccount("beforeSuites", "Old member");
    const { group } = await groupWithMembers(admin, [oldMember]);
    const firstKey = group.get("readKey")!;
    expect(names(group)).toContain(`${firstKey}_for_${oldMember.accountID}`);

    group.rotateReadKey();
    const secondKey = group.get("readKey")!;
    expect(copiesOf(group, secondKey)).toEqual([
      `${secondKey}_sealedFor_1_${admin.accountID}`,
    ]);
  });

  test("only an admin sets a group's suite sealer or reveals a key", async () => {
    const admin = await newAccount("xWing", "Admin");
    const writer = await newAccount("xWing", "Writer");
    const { group } = await groupWithMembers(admin, [writer]);
    const readKey = group.get("readKey")!;
    const sealerBefore = group.get("groupSealer_1");

    const groupForWriter = await loadCoValueOrFail(writer.node, group.id);
    groupForWriter.set(
      "groupSealer_1",
      `${readKey}@${xWing.getSuiteSealerID(1, writer.accountSecret)}`,
      "trusting",
    );
    groupForWriter.set(
      `${readKey}_sealedFor_1_${admin.accountID}`,
      groupForWriter.get(`${readKey}_sealedFor_1_${writer.accountID}`)!,
      "trusting",
    );

    expect(groupForWriter.get("groupSealer_1")).toBe(sealerBefore);
    expect(
      groupForWriter.get(`${readKey}_sealedFor_1_${admin.accountID}`),
    ).toBe(group.get(`${readKey}_sealedFor_1_${admin.accountID}`));
  });
});

describe("invites", () => {
  function inviteAgentID(invite: InviteSecret) {
    return xWing.getAgentID(
      xWing.agentSecretFromSecretSeed(secretSeedFromInviteSecret(invite)),
    );
  }

  test.each(["classic", "xWing"] as const)(
    "an invite still joins after a key change in %s",
    async (build) => {
      const admin = await newAccount(build, "Admin");
      const joiner = await newAccount(build, "Joiner");
      const group = admin.node.createGroup();
      const invite = group.createInvite("writer");
      group.rotateReadKey();
      await admin.node.syncManager.waitForAllCoValuesSync();

      await joiner.node.acceptInvite(group.id, invite);

      const groupForJoiner = await loadCoValueOrFail(joiner.node, group.id);
      expect(groupForJoiner.myRole()).toBe("writer");
      expect(groupForJoiner.getCurrentReadKey().secret).toBeDefined();
    },
  );

  test("hold their keys under their own suite key, never the classic way", async () => {
    const admin = await newAccount("xWing", "Admin");
    const group = admin.node.createGroup();
    const invite = group.createInvite("writer");
    const inviteID = inviteAgentID(invite);
    const firstKey = group.get("readKey")!;
    group.rotateReadKey();
    const secondKey = group.get("readKey")!;

    expect(group.get(`sealerFor_1_${inviteID}`)).toBe(
      xWing.getSuiteSealerID(
        1,
        xWing.agentSecretFromSecretSeed(secretSeedFromInviteSecret(invite)),
      ),
    );
    for (const keyID of [firstKey, secondKey]) {
      expect(names(group)).toContain(`${keyID}_sealedFor_1_${inviteID}`);
      expect(names(group)).not.toContain(`${keyID}_for_${inviteID}`);
    }
  });

  test("accepting one seals the new member's copy to their suite key", async () => {
    const admin = await newAccount("xWing", "Admin");
    const joiner = await newAccount("xWing", "Joiner");
    const group = admin.node.createGroup();
    const invite = group.createInvite("writer");
    await admin.node.syncManager.waitForAllCoValuesSync();

    await joiner.node.acceptInvite(group.id, invite);

    const groupForJoiner = await loadCoValueOrFail(joiner.node, group.id);
    const readKey = groupForJoiner.get("readKey")!;
    expect(groupForJoiner.myRole()).toBe("writer");
    expect(names(groupForJoiner)).toContain(
      `${readKey}_sealedFor_1_${joiner.accountID}`,
    );
    expect(names(groupForJoiner)).not.toContain(
      `${readKey}_for_${joiner.accountID}`,
    );
  });

  test("one made in classic mode gets no copy of a key changed in suite 1, and no longer joins", async () => {
    const admin = await newAccount("classic", "Admin");
    const group = admin.node.createGroup();
    const invite = group.createInvite("writer");
    const inviteID = inviteAgentID(invite);
    await admin.node.syncManager.waitForAllCoValuesSync();

    const adminUpdated = await openAccount("xWing", admin);
    const groupForAdmin = await loadCoValueOrFail(adminUpdated, group.id);
    groupForAdmin.rotateReadKey();
    const newKey = groupForAdmin.get("readKey")!;

    expect(groupForAdmin.get(`sealerFor_1_${inviteID}`)).toBeUndefined();
    expect(names(groupForAdmin)).not.toContain(`${newKey}_for_${inviteID}`);
    expect(names(groupForAdmin)).not.toContain(
      `${newKey}_sealedFor_1_${inviteID}`,
    );
    await adminUpdated.syncManager.waitForAllCoValuesSync();
    const joiner = await newAccount("xWing", "Joiner");
    await expect(joiner.node.acceptInvite(group.id, invite)).rejects.toThrow(
      "Can't add member without read key secret",
    );
  });

  test("only an admin or manager publishes an invite's suite key", async () => {
    const admin = await newAccount("xWing", "Admin");
    const writer = await newAccount("xWing", "Writer");
    const { group } = await groupWithMembers(admin, [writer]);
    const inviteID = inviteAgentID(group.createInvite("reader"));
    await admin.node.syncManager.waitForAllCoValuesSync();
    const published = group.get(`sealerFor_1_${inviteID}`);

    const groupForWriter = await loadCoValueOrFail(writer.node, group.id);
    groupForWriter.set(
      `sealerFor_1_${inviteID}`,
      xWing.getSuiteSealerID(1, writer.accountSecret),
      "trusting",
    );

    expect(published).toBeDefined();
    expect(groupForWriter.get(`sealerFor_1_${inviteID}`)).toBe(published);
  });
});

async function groupMadeBeforeTheMove() {
  const admin = await newAccount("classic", "Admin");
  const bob = await newAccount("classic", "Bob");
  const carol = await newAccount("beforeSuites", "Carol");
  const { group, map } = await groupWithMembers(admin, [bob, carol]);
  expect(group.isSealedTo(1)).toBe(false);

  const adminUpdated = await openAccount("xWing", admin);
  const groupForAdmin = await loadCoValueOrFail(adminUpdated, group.id);
  return { admin, adminUpdated, bob, carol, group: groupForAdmin, map };
}

// As when someone asks to join: their own group is shared with the group.
async function groupSharedWith(owner: TestAccount, parent: RawGroup) {
  const own = owner.node.createGroup();
  own.extend(await loadCoValueOrFail(owner.node, parent.id), "reader");
  const map = own.createMap<RawCoMap>();
  map.set("before", "before the move", "private");
  await owner.node.syncManager.waitForAllCoValuesSync();
  return { own, map };
}

async function writeAfter(node: LocalNode, mapID: RawCoMap["id"]) {
  const map = await loadCoValueOrFail<RawCoMap>(node, mapID);
  map.set("after", "after the move", "private");
  await node.syncManager.waitForAllCoValuesSync();
}

describe("moving a group", () => {
  test("an admin's call changes the key once, and a member without a suite key doesn't hold it back", async () => {
    const { adminUpdated, admin, bob, carol, group, map } =
      await groupMadeBeforeTheMove();
    const keyBefore = group.get("readKey")!;

    expect(group.ensureSealedTo(1)).toBe(true);
    const keyAfter = group.get("readKey")!;
    expect(keyAfter).not.toBe(keyBefore);
    expect(copiesOf(group, keyAfter).sort()).toEqual(
      [
        `${keyAfter}_sealedFor_1_${admin.accountID}`,
        `${keyAfter}_sealedFor_1_${bob.accountID}`,
      ].sort(),
    );
    expect(names(group)).not.toContain(`${keyAfter}_for_${carol.accountID}`);
    expect(group.isSealedTo(1)).toBe(true);

    expect(group.ensureSealedTo(1)).toBe(true);
    expect(group.get("readKey")).toBe(keyAfter);

    const mapForAdmin = await loadCoValueOrFail<RawCoMap>(adminUpdated, map.id);
    mapForAdmin.set("after", "written after the move", "private");
    await adminUpdated.syncManager.waitForAllCoValuesSync();

    const bobUpdated = await openAccount("xWing", bob);
    await waitFor(async () =>
      expect(await read(bobUpdated, map.id, "after")).toBe(
        "written after the move",
      ),
    );
    expect(await read(bobUpdated, map.id, "before")).toBe(
      "written before the move",
    );
  });

  test("a member who updates late gets the key on the admin's next call, without another key change, and reads and posts", async () => {
    const { adminUpdated, carol, group, map } = await groupMadeBeforeTheMove();
    expect(group.ensureSealedTo(1)).toBe(true);
    const movedKey = group.get("readKey")!;
    const mapForAdmin = await loadCoValueOrFail<RawCoMap>(adminUpdated, map.id);
    mapForAdmin.set("after", "written after the move", "private");
    await adminUpdated.syncManager.waitForAllCoValuesSync();

    const carolUpdated = await openAccount("xWing", carol);
    await waitFor(() =>
      expect(group.suiteSealerOf(1, carol.accountID)).toBeTruthy(),
    );

    expect(group.ensureSealedTo(1)).toBe(true);
    expect(group.get("readKey")).toBe(movedKey);
    expect(names(group)).toContain(
      `${movedKey}_sealedFor_1_${carol.accountID}`,
    );
    await adminUpdated.syncManager.waitForAllCoValuesSync();

    await waitFor(async () =>
      expect(await read(carolUpdated, map.id, "after")).toBe(
        "written after the move",
      ),
    );
    expect(await read(carolUpdated, map.id, "before")).toBe(
      "written before the move",
    );

    const mapForCarol = await loadCoValueOrFail<RawCoMap>(carolUpdated, map.id);
    mapForCarol.set("fromCarol", "hello", "private");
    await carolUpdated.syncManager.waitForAllCoValuesSync();
    await waitFor(() => expect(mapForAdmin.get("fromCarol")).toBe("hello"));
  });

  test("waits for its parent, then holds its key under the parent's moved key", async () => {
    const admin = await newAccount("classic", "Admin");
    const reader = await newAccount("classic", "Reader");
    const parent = admin.node.createGroup();
    parent.addMember(
      await loadCoValueOrFail(admin.node, reader.accountID),
      "reader",
    );
    const child = admin.node.createGroup();
    child.extend(parent);
    const map = child.createMap<RawCoMap>();
    map.set("before", "written before the move", "private");
    await admin.node.syncManager.waitForAllCoValuesSync();

    const adminUpdated = await openAccount("xWing", admin);
    const childForAdmin = await loadCoValueOrFail(adminUpdated, child.id);
    const parentForAdmin = await loadCoValueOrFail(adminUpdated, parent.id);

    expect(childForAdmin.ensureSealedTo(1)).toBe(false);
    expect(parentForAdmin.ensureSealedTo(1)).toBe(true);
    expect(childForAdmin.ensureSealedTo(1)).toBe(true);

    const childKey = childForAdmin.get("readKey")!;
    const parentKey = parentForAdmin.get("readKey")!;
    expect(names(childForAdmin)).toContain(`${childKey}_for_${parentKey}`);
    expect(childForAdmin.isSealedTo(1)).toBe(true);

    const mapForAdmin = await loadCoValueOrFail<RawCoMap>(adminUpdated, map.id);
    mapForAdmin.set("after", "written after the move", "private");
    await adminUpdated.syncManager.waitForAllCoValuesSync();

    const readerUpdated = await openAccount("xWing", reader);
    await waitFor(async () =>
      expect(await read(readerUpdated, map.id, "after")).toBe(
        "written after the move",
      ),
    );
  });

  test.each([
    { owner: "isn't in its parent", build: "classic" },
    { owner: "is in its parent without the new key", build: "beforeSuites" },
  ] as const)(
    "whose owner $owner gives the parent its new key",
    async ({ build }) => {
      const admin = await newAccount("classic", "Admin");
      const owner = await newAccount(build, "Owner");
      const parent = admin.node.createGroup();
      if (build === "beforeSuites") {
        parent.addMember(
          await loadCoValueOrFail(admin.node, owner.accountID),
          "reader",
        );
      }
      await admin.node.syncManager.waitForAllCoValuesSync();
      const { own, map } = await groupSharedWith(owner, parent);

      const adminUpdated = await openAccount("xWing", admin);
      const parentForAdmin = await loadCoValueOrFail(adminUpdated, parent.id);
      expect(parentForAdmin.ensureSealedTo(1)).toBe(true);
      await adminUpdated.syncManager.waitForAllCoValuesSync();

      const ownerUpdated = await openAccount("xWing", owner);
      const parentForOwner = await loadCoValueOrFail(ownerUpdated, parent.id);
      expect(parentForOwner.getCurrentReadKey().secret).toBeUndefined();
      const ownAgain = await loadCoValueOrFail(ownerUpdated, own.id);
      expect(ownAgain.ensureSealedTo(1)).toBe(true);
      const readKey = ownAgain.get("readKey");
      expect(readKey).not.toBe(own.get("readKey"));
      expect(ownAgain.ensureSealedTo(1)).toBe(true);
      expect(ownAgain.get("readKey")).toBe(readKey);

      await writeAfter(ownerUpdated, map.id);
      const reader = await openAccount("xWing", admin);
      expect(await read(reader, map.id, "before")).toBe("before the move");
      expect(await read(reader, map.id, "after")).toBe("after the move");
    },
  );

  test("gives its key to a parent that an earlier key change missed, without another key change", async () => {
    const admin = await newAccount("classic", "Admin");
    const owner = await newAccount("classic", "Owner");
    const parent = admin.node.createGroup();
    await admin.node.syncManager.waitForAllCoValuesSync();
    const { own, map } = await groupSharedWith(owner, parent);

    const ownerUpdated = await openAccount("xWing", owner);
    const ownAgain = await loadCoValueOrFail(ownerUpdated, own.id);
    ownAgain.rotateReadKey();
    const readKey = ownAgain.get("readKey");
    await writeAfter(ownerUpdated, map.id);

    const adminUpdated = await openAccount("xWing", admin);
    const parentForAdmin = await loadCoValueOrFail(adminUpdated, parent.id);
    expect(parentForAdmin.ensureSealedTo(1)).toBe(true);
    await adminUpdated.syncManager.waitForAllCoValuesSync();
    expect(await read(adminUpdated, map.id, "after")).toBeUndefined();

    const parentForOwner = await loadCoValueOrFail(ownerUpdated, parent.id);
    await waitFor(() => expect(parentForOwner.isSealedTo(1)).toBe(true));
    expect(ownAgain.isSealedTo(1)).toBe(false);
    expect(ownAgain.ensureSealedTo(1)).toBe(true);
    expect(ownAgain.get("readKey")).toBe(readKey);
    await ownerUpdated.syncManager.waitForAllCoValuesSync();

    const reader = await openAccount("xWing", admin);
    expect(await read(reader, map.id, "after")).toBe("after the move");
  });

  test("two admins moving it at once end on one key that every member reads", async () => {
    const admin = await newAccount("classic", "Admin");
    const otherAdmin = await newAccount("classic", "Other admin");
    const bob = await newAccount("classic", "Bob");
    const { group, map } = await groupWithMembers(admin, [otherAdmin], "admin");
    group.addMember(
      await loadCoValueOrFail(admin.node, bob.accountID),
      "writer",
    );
    await admin.node.syncManager.waitForAllCoValuesSync();

    const [first, second, bobUpdated] = await Promise.all([
      openAccount("xWing", admin),
      openAccount("xWing", otherAdmin),
      openAccount("xWing", bob),
    ]);
    const groupForFirst = await loadCoValueOrFail(first, group.id);
    const groupForSecond = await loadCoValueOrFail(second, group.id);
    expect(groupForFirst.ensureSealedTo(1)).toBe(true);
    expect(groupForSecond.ensureSealedTo(1)).toBe(true);
    await first.syncManager.waitForAllCoValuesSync();
    await second.syncManager.waitForAllCoValuesSync();

    await waitFor(() =>
      expect(groupForFirst.get("readKey")).toBe(groupForSecond.get("readKey")),
    );
    expect(groupForFirst.ensureSealedTo(1)).toBe(true);
    expect(groupForSecond.ensureSealedTo(1)).toBe(true);

    const mapForSecond = await loadCoValueOrFail<RawCoMap>(second, map.id);
    mapForSecond.set("after", "written after the move", "private");
    await second.syncManager.waitForAllCoValuesSync();
    await waitFor(async () =>
      expect(await read(bobUpdated, map.id, "after")).toBe(
        "written after the move",
      ),
    );
  });

  test("a group everyone can read counts as moved, and its key doesn't change", async () => {
    const admin = await newAccount("xWing", "Admin");
    const group = admin.node.createGroup();
    group.addMember("everyone", "reader");
    const keyBefore = group.get("readKey");
    expect(group.ensureSealedTo(1)).toBe(true);
    expect(group.get("readKey")).toBe(keyBefore);
  });
});

describe("removing a member from a moved group", () => {
  test("a removed member can't open the next key", async () => {
    const { adminUpdated, bob, group, map } = await groupMadeBeforeTheMove();
    expect(group.ensureSealedTo(1)).toBe(true);
    const bobUpdated = await openAccount("xWing", bob);
    await waitFor(async () =>
      expect(await read(bobUpdated, map.id, "before")).toBe(
        "written before the move",
      ),
    );

    group.removeMember(await loadCoValueOrFail(adminUpdated, bob.accountID));
    const keyAfterRemoval = group.get("readKey")!;
    expect(
      names(group).some((name) =>
        name.startsWith(`${keyAfterRemoval}_sealedFor_1_${bob.accountID}`),
      ),
    ).toBe(false);

    const mapForAdmin = await loadCoValueOrFail<RawCoMap>(adminUpdated, map.id);
    mapForAdmin.set("secret", "after removal", "private");
    await adminUpdated.syncManager.waitForAllCoValuesSync();

    const bobAgain = await openAccount("xWing", bob);
    const groupForBob = await loadCoValueOrFail(bobAgain, group.id);
    await waitFor(() =>
      expect(groupForBob.get("readKey")).toBe(keyAfterRemoval),
    );
    expect(groupForBob.getReadKey(keyAfterRemoval)).toBeUndefined();
    expect(await read(bobAgain, map.id, "secret")).toBeUndefined();
  });

  test("a member who leaves still holding a suite copy makes an admin change the key", async () => {
    const admin = await newAccount("xWing", "Admin");
    const bob = await newAccount("xWing", "Bob");
    const { group } = await groupWithMembers(admin, [bob]);
    const keyBefore = group.get("readKey")!;

    const groupForBob = await loadCoValueOrFail(bob.node, group.id);
    groupForBob.removeMember(bob.node.expectCurrentAccount("bob"));
    await bob.node.syncManager.waitForAllCoValuesSync();

    await waitFor(() => expect(group.get("readKey")).not.toBe(keyBefore));
    expect(names(group)).not.toContain(
      `${group.get("readKey")}_sealedFor_1_${bob.accountID}`,
    );
  });
});

// What a later build might write: suite 7 stands for any suite this one lacks.
function addUnknownSuiteRecords(
  group: RawGroup,
  keyID: KeyID,
  members: RawAccountID[],
) {
  group.set(`groupSealer_7`, `${keyID}@suiteSealer_UUnknown`, "trusting");
  group.set(
    `sealerFor_7_sealer_zUnknown/signer_zUnknown`,
    "suiteSealer_UUnknown",
    "trusting",
  );
  group.set(
    `${keyID}_sealedFor_7_suiteSealer_zUnknown`,
    "suiteSealedForGroup_UBwAA" as SuiteSealedForGroup<KeySecret>,
    "trusting",
  );
  for (const member of members) {
    group.set(
      `${keyID}_sealedFor_7_${member}`,
      "suiteSealed_UBwAA" as SuiteSealed<KeySecret>,
      "trusting",
    );
  }
}

describe("records of a suite this build doesn't know", () => {
  test.each(["classic", "xWing"] as const)(
    "beside the ones it does, change nothing: the group opens, members read and post, and one can join (%s)",
    async (build) => {
      const admin = await newAccount(build, "Admin");
      const bob = await newAccount(build, "Bob");
      const { group, map } = await groupWithMembers(admin, [bob]);
      const readKey = group.get("readKey")!;
      admin.node
        .expectCurrentAccount("admin")
        .set("sealer_7", "suiteSealer_UUnknown", "trusting");
      addUnknownSuiteRecords(group, readKey, [admin.accountID, bob.accountID]);
      await admin.node.syncManager.waitForAllCoValuesSync();

      const adminAgain = await openAccount(build, admin);
      const bobAgain = await openAccount(build, bob);
      const groupForAdmin = await loadCoValueOrFail(adminAgain, group.id);
      expect(groupForAdmin.get("groupSealer_7")).toBeDefined();
      expect(groupForAdmin.isSealedTo(1)).toBe(build === "xWing");
      expect(groupForAdmin.ensureSealedTo(1)).toBe(build === "xWing");
      expect(groupForAdmin.get("readKey")).toBe(readKey);

      expect(await read(bobAgain, map.id, "before")).toBe(
        "written before the move",
      );
      await writeAfter(bobAgain, map.id);

      const carol = await newAccount(build, "Carol");
      await carol.node.acceptInvite(
        group.id,
        groupForAdmin.createInvite("writer"),
      );
      await waitFor(async () =>
        expect(await read(carol.node, map.id, "after")).toBe("after the move"),
      );
    },
  );

  test("holding the only copies of the current key, leave what was readable readable and the key alone", async () => {
    const admin = await newAccount("xWing", "Admin");
    const { group, map } = await groupWithMembers(admin, []);
    const oldKey = group.getCurrentReadKey();
    const newKey = xWing.newRandomKeySecret();
    addUnknownSuiteRecords(group, newKey.id, [admin.accountID]);
    group.set(
      `${oldKey.id}_for_${newKey.id}`,
      xWing.encryptKeySecret({
        encrypting: newKey,
        toEncrypt: { id: oldKey.id, secret: oldKey.secret! },
      }).encrypted,
      "trusting",
    );
    group.set("readKey", newKey.id, "trusting");
    await admin.node.syncManager.waitForAllCoValuesSync();

    const adminAgain = await openAccount("xWing", admin);
    const groupForAdmin = await loadCoValueOrFail(adminAgain, group.id);
    expect(groupForAdmin.myRole()).toBe("admin");
    expect(await read(adminAgain, map.id, "before")).toBe(
      "written before the move",
    );
    expect(groupForAdmin.isSealedTo(1)).toBe(false);
    expect(groupForAdmin.ensureSealedTo(1)).toBe(false);
    expect(groupForAdmin.get("readKey")).toBe(newKey.id);
    const mapForAdmin = await loadCoValueOrFail<RawCoMap>(adminAgain, map.id);
    expect(() => mapForAdmin.set("after", "hello", "private")).toThrow(
      "Can't make transaction without read key secret",
    );
  });

  test("count when a member leaves holding one, so an admin changes the key", async () => {
    const admin = await newAccount("xWing", "Admin");
    const bob = await newAccount("beforeSuites", "Bob");
    const { group } = await groupWithMembers(admin, [bob]);
    group.rotateReadKey();
    const readKey = group.get("readKey")!;
    expect(copiesOf(group, readKey)).toEqual([
      `${readKey}_sealedFor_1_${admin.accountID}`,
    ]);
    addUnknownSuiteRecords(group, readKey, [bob.accountID]);
    await admin.node.syncManager.waitForAllCoValuesSync();

    const groupForBob = await loadCoValueOrFail(bob.node, group.id);
    groupForBob.removeMember(bob.node.expectCurrentAccount("bob"));
    await bob.node.syncManager.waitForAllCoValuesSync();

    await waitFor(() => expect(group.get("readKey")).not.toBe(readKey));
  });

  test("take an admin to write, like those of any suite", async () => {
    const admin = await newAccount("xWing", "Admin");
    const writer = await newAccount("xWing", "Writer");
    const { group } = await groupWithMembers(admin, [writer]);

    const groupForWriter = await loadCoValueOrFail(writer.node, group.id);
    addUnknownSuiteRecords(groupForWriter, group.get("readKey")!, [
      admin.accountID,
    ]);

    expect(
      names(groupForWriter).filter((name) => /_7(_|$)/.test(name)),
    ).toEqual([]);
  });
});

describe("a build from before, after its group moved", () => {
  test("keeps old content, misses new content, and can't write", async () => {
    const { adminUpdated, carol, group, map } = await groupMadeBeforeTheMove();
    expect(group.ensureSealedTo(1)).toBe(true);
    const mapForAdmin = await loadCoValueOrFail<RawCoMap>(adminUpdated, map.id);
    mapForAdmin.set("after", "written after the move", "private");
    await adminUpdated.syncManager.waitForAllCoValuesSync();

    const groupForCarol = await loadCoValueOrFail(carol.node, group.id);
    await waitFor(() =>
      expect(groupForCarol.get("readKey")).toBe(group.get("readKey")),
    );
    const mapForCarol = await loadCoValueOrFail<RawCoMap>(carol.node, map.id);
    expect(mapForCarol.get("before")).toBe("written before the move");
    expect(mapForCarol.get("after")).toBeUndefined();
    expect(names(groupForCarol).some(isSuiteRecord)).toBe(false);
    expect(() => mapForCarol.set("fromOld", "hello", "private")).toThrow(
      "Can't make transaction without read key secret",
    );
  });
});

describe("key derivation never changes", () => {
  const agentSecret: AgentSecret = `sealerSecret_z${base58.encode(
    new Uint8Array(32).fill(1),
  )}/signerSecret_z${base58.encode(new Uint8Array(32).fill(2))}`;
  const readKeySecret: KeySecret = `keySecret_z${base58.encode(
    new Uint8Array(32).fill(3),
  )}`;

  const backends = [
    ["WasmCrypto", WasmCrypto.create()],
    ["NapiCrypto", NapiCrypto.create()],
  ] as const;

  test.each(backends)("on %s", async (_, created) => {
    const crypto = await created;
    expect(
      Buffer.from(crypto.suiteSecretSeed(1, agentSecret)).toString("hex"),
    ).toBe("64938543269e631a437046f41b32f0cb7d3fede60b80239744417c93c9fe2457");
    expect(
      crypto.suiteSealerShortID(crypto.getSuiteSealerID(1, agentSecret)),
    ).toBe("suiteSealer_z4Gv7c7nbQzpgUHWMwGKuUd");
    const group = crypto.groupSuiteSealerFromReadKey(1, readKeySecret);
    expect(Buffer.from(group.seed).toString("hex")).toBe(
      "8b40e3bf76c1628477b84cbe5dab7f12edd0ae4cd61f6f1fac7312d4a2fae77e",
    );
    expect(crypto.suiteSealerShortID(group.publicKey)).toBe(
      "suiteSealer_zRfzVUaCVqTTG9tsUyWXWmJ",
    );
  });
});
