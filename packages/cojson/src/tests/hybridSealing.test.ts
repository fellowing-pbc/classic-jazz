import { base58 } from "@scure/base";
import { LocalNode as LocalNodeBeforeHybrid } from "cojson-before-hybrid";
import { WasmCrypto as WasmCryptoBeforeHybrid } from "cojson-before-hybrid/crypto/WasmCrypto";
import { beforeEach, describe, expect, test } from "vitest";
import type { RawAccountID } from "../coValues/account.js";
import type { RawCoMap } from "../coValues/coMap.js";
import {
  type InviteSecret,
  type RawGroup,
  secretSeedFromInviteSecret,
} from "../coValues/group.js";
import type { AgentSecret, KeySecret } from "../crypto/crypto.js";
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
const hybrid = await WasmCrypto.create();
hybrid.sealingMode = "hybrid";
const beforeHybrid = await WasmCryptoBeforeHybrid.create();

type Build = "beforeHybrid" | "classic" | "hybrid";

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

// The build before hybrid sealing is the published package, typed apart from
// this one. It speaks the same sync protocol, so its nodes are used as these.
async function newAccount(build: Build, name: string): Promise<TestAccount> {
  const created =
    build === "beforeHybrid"
      ? await LocalNodeBeforeHybrid.withNewlyCreatedAccount({
          peers: [peer(name) as never],
          crypto: beforeHybrid,
          creationProps: { name },
        })
      : await LocalNode.withNewlyCreatedAccount({
          peers: [peer(name)],
          crypto: build === "hybrid" ? hybrid : classic,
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
    build === "beforeHybrid"
      ? ((await LocalNodeBeforeHybrid.withLoadedAccount({
          ...options,
          crypto: beforeHybrid,
        } as never)) as unknown as LocalNode)
      : await LocalNode.withLoadedAccount({
          ...options,
          crypto: build === "hybrid" ? hybrid : classic,
        });
  await node.syncManager.waitForAllCoValuesSync();
  return node;
}

function names(group: RawGroup) {
  return group.keys() as string[];
}

function copiesOf(group: RawGroup, keyID: string) {
  return names(group).filter(
    (name) =>
      name.startsWith(`${keyID}_for_co_`) ||
      name.startsWith(`${keyID}_for_sealer_`) ||
      name.startsWith(`${keyID}_hybridFor_`),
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
  test.each(["classic", "hybrid"] as const)(
    "publishes its hybrid key when it is created (%s mode)",
    async (build) => {
      const alice = await newAccount(build, "Alice");
      const account = alice.node.expectCurrentAccount("alice");
      expect(account.get("hybridSealer")).toBe(
        classic.getHybridSealerID(alice.accountSecret),
      );
    },
  );

  test("made before hybrid sealing publishes its key the first time a new build opens it, and keeps its groups and history", async () => {
    const alice = await newAccount("beforeHybrid", "Alice");
    const oldAccount = alice.node.expectCurrentAccount("alice");
    expect(oldAccount.get("hybridSealer")).toBeUndefined();
    const { group, map } = await groupWithMembers(alice, []);
    const ownData = oldAccount.createMap<RawCoMap>();
    ownData.set("mine", "account data", "private");
    await alice.node.syncManager.waitForAllCoValuesSync();

    const updated = await openAccount("classic", alice);
    const account = updated.expectCurrentAccount("alice");

    expect(account.id).toBe(alice.accountID);
    expect(account.currentAgentID()).toBe(oldAccount.currentAgentID());
    expect(account.get("hybridSealer")).toBe(
      classic.getHybridSealerID(alice.accountSecret),
    );
    expect(account.get("profile")).toBe(oldAccount.get("profile"));
    expect((await loadCoValueOrFail(updated, group.id)).myRole()).toBe("admin");
    expect(await read(updated, map.id, "before")).toBe(
      "written before the move",
    );
    expect(await read(updated, ownData.id, "mine")).toBe("account data");
  });

  test("created in hybrid mode keeps its key when it is opened again", async () => {
    const alice = await newAccount("hybrid", "Alice");
    const account = alice.node.expectCurrentAccount("alice");
    const readKey = account.get("readKey")!;
    expect(copiesOf(account, readKey)).toEqual([
      `${readKey}_hybridFor_${account.currentAgentID()}`,
    ]);

    const reopened = await openAccount("hybrid", alice);
    expect(reopened.expectCurrentAccount("alice").get("readKey")).toBe(readKey);
  });

  test("changes its own key once in hybrid mode, and every device with its secret reads all of its data", async () => {
    const alice = await newAccount("classic", "Alice");
    const ownData = alice.node
      .expectCurrentAccount("alice")
      .createMap<RawCoMap>();
    ownData.set("mine", "before", "private");
    const keyBefore = alice.node.expectCurrentAccount("alice").get("readKey")!;
    await alice.node.syncManager.waitForAllCoValuesSync();

    const updated = await openAccount("hybrid", alice);
    const account = updated.expectCurrentAccount("alice");
    const keyAfter = account.get("readKey")!;
    expect(keyAfter).not.toBe(keyBefore);
    expect(copiesOf(account, keyAfter)).toEqual([
      `${keyAfter}_hybridFor_${account.currentAgentID()}`,
    ]);
    expect(account.isHybridSealed()).toBe(true);

    const ownDataAfter = await loadCoValueOrFail<RawCoMap>(updated, ownData.id);
    ownDataAfter.set("mine", "after", "private");
    await updated.syncManager.waitForAllCoValuesSync();

    const secondDevice = await openAccount("hybrid", alice);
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
    const oldMember = await newAccount("beforeHybrid", "Old member");
    const { group, map } = await groupWithMembers(admin, [oldMember]);

    expect(names(group).filter((name) => name.includes("ybrid"))).toEqual([]);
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

  test("ensureHybridSealing does nothing", async () => {
    const admin = await newAccount("classic", "Admin");
    const { group } = await groupWithMembers(admin, []);
    const keyBefore = group.get("readKey");
    expect(group.ensureHybridSealing()).toBe(false);
    expect(group.get("readKey")).toBe(keyBefore);
  });
});

describe("hybrid mode", () => {
  test("seals each member's copy of the group key to their hybrid key", async () => {
    const admin = await newAccount("hybrid", "Admin");
    const bob = await newAccount("hybrid", "Bob");
    const { group, map } = await groupWithMembers(admin, [bob]);
    const readKey = group.get("readKey")!;

    expect(copiesOf(group, readKey).sort()).toEqual(
      [
        `${readKey}_hybridFor_${admin.accountID}`,
        `${readKey}_hybridFor_${bob.accountID}`,
      ].sort(),
    );
    expect(group.isHybridSealed()).toBe(true);
    expect(await read(bob.node, map.id, "before")).toBe(
      "written before the move",
    );
  });

  test.each(["writer", "writeOnly"] as const)(
    "seals to the hybrid key of a %s whose account the admin's node hasn't loaded",
    async (role) => {
      const admin = await newAccount("hybrid", "Admin");
      const member = await newAccount("hybrid", "Member");
      const group = admin.node.createGroup();
      expect(admin.node.getCoValue(member.accountID).isAvailable()).toBe(false);

      group.addMember(member.node.expectCurrentAccount("member"), role);

      const keyID =
        role === "writer"
          ? group.get("readKey")!
          : group.get(`writeKeyFor_${member.accountID}`)!;
      expect(names(group)).toContain(`${keyID}_hybridFor_${member.accountID}`);
      expect(names(group)).not.toContain(`${keyID}_for_${member.accountID}`);
      expect(group.isHybridSealed()).toBe(true);

      await admin.node.syncManager.waitForAllCoValuesSync();
      const groupForMember = await loadCoValueOrFail(member.node, group.id);
      expect(groupForMember.getCurrentReadKey().secret).toBeDefined();
    },
  );

  test("seals a non-member's key to the group's hybrid key, as for a join request", async () => {
    const admin = await newAccount("hybrid", "Admin");
    const asker = await newAccount("hybrid", "Asker");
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
        name.includes("_hybridSealedFor_hybridSealer_z"),
      ),
    ).toBe(true);
    expect(
      names(requestGroup).some((name) => name.includes("_sealedFor_")),
    ).toBe(false);
    expect(await read(admin.node, request.id, "message")).toBe("may I join?");
  });

  test("seals a non-member's key the classic way to a group an updated admin hasn't opened", async () => {
    const admin = await newAccount("classic", "Admin");
    const asker = await newAccount("hybrid", "Asker");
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
      names(requestGroup).some((name) => name.includes("_sealedFor_")),
    ).toBe(true);
    expect(await read(admin.node, request.id, "message")).toBe("may I join?");
  });

  test("gives a member without a hybrid key the current key the classic way, but no new key", async () => {
    const admin = await newAccount("hybrid", "Admin");
    const oldMember = await newAccount("beforeHybrid", "Old member");
    const { group } = await groupWithMembers(admin, [oldMember]);
    const firstKey = group.get("readKey")!;
    expect(names(group)).toContain(`${firstKey}_for_${oldMember.accountID}`);

    group.rotateReadKey();
    const secondKey = group.get("readKey")!;
    expect(copiesOf(group, secondKey)).toEqual([
      `${secondKey}_hybridFor_${admin.accountID}`,
    ]);
  });

  test("only an admin sets a group's hybrid sealer or reveals a key", async () => {
    const admin = await newAccount("hybrid", "Admin");
    const writer = await newAccount("hybrid", "Writer");
    const { group } = await groupWithMembers(admin, [writer]);
    const readKey = group.get("readKey")!;
    const sealerBefore = group.get("groupHybridSealer");

    const groupForWriter = await loadCoValueOrFail(writer.node, group.id);
    groupForWriter.set(
      "groupHybridSealer",
      `${readKey}@${hybrid.getHybridSealerID(writer.accountSecret)}`,
      "trusting",
    );
    groupForWriter.set(
      `${readKey}_hybridFor_${admin.accountID}`,
      groupForWriter.get(`${readKey}_hybridFor_${writer.accountID}`)!,
      "trusting",
    );

    expect(groupForWriter.get("groupHybridSealer")).toBe(sealerBefore);
    expect(groupForWriter.get(`${readKey}_hybridFor_${admin.accountID}`)).toBe(
      group.get(`${readKey}_hybridFor_${admin.accountID}`),
    );
  });
});

describe("invites", () => {
  function inviteAgentID(invite: InviteSecret) {
    return hybrid.getAgentID(
      hybrid.agentSecretFromSecretSeed(secretSeedFromInviteSecret(invite)),
    );
  }

  test.each(["classic", "hybrid"] as const)(
    "an invite still joins after a key change in %s mode",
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

  test("hold their keys under their own hybrid key, never the classic way", async () => {
    const admin = await newAccount("hybrid", "Admin");
    const group = admin.node.createGroup();
    const invite = group.createInvite("writer");
    const inviteID = inviteAgentID(invite);
    const firstKey = group.get("readKey")!;
    group.rotateReadKey();
    const secondKey = group.get("readKey")!;

    expect(group.get(`hybridSealerFor_${inviteID}`)).toBe(
      hybrid.getHybridSealerID(
        hybrid.agentSecretFromSecretSeed(secretSeedFromInviteSecret(invite)),
      ),
    );
    for (const keyID of [firstKey, secondKey]) {
      expect(names(group)).toContain(`${keyID}_hybridFor_${inviteID}`);
      expect(names(group)).not.toContain(`${keyID}_for_${inviteID}`);
    }
  });

  test("accepting one seals the new member's copy to their hybrid key", async () => {
    const admin = await newAccount("hybrid", "Admin");
    const joiner = await newAccount("hybrid", "Joiner");
    const group = admin.node.createGroup();
    const invite = group.createInvite("writer");
    await admin.node.syncManager.waitForAllCoValuesSync();

    await joiner.node.acceptInvite(group.id, invite);

    const groupForJoiner = await loadCoValueOrFail(joiner.node, group.id);
    const readKey = groupForJoiner.get("readKey")!;
    expect(groupForJoiner.myRole()).toBe("writer");
    expect(names(groupForJoiner)).toContain(
      `${readKey}_hybridFor_${joiner.accountID}`,
    );
    expect(names(groupForJoiner)).not.toContain(
      `${readKey}_for_${joiner.accountID}`,
    );
  });

  test("one made in classic mode gets no copy of a key changed in hybrid mode, and no longer joins", async () => {
    const admin = await newAccount("classic", "Admin");
    const group = admin.node.createGroup();
    const invite = group.createInvite("writer");
    const inviteID = inviteAgentID(invite);
    await admin.node.syncManager.waitForAllCoValuesSync();

    const adminUpdated = await openAccount("hybrid", admin);
    const groupForAdmin = await loadCoValueOrFail(adminUpdated, group.id);
    groupForAdmin.rotateReadKey();
    const newKey = groupForAdmin.get("readKey")!;

    expect(groupForAdmin.get(`hybridSealerFor_${inviteID}`)).toBeUndefined();
    expect(names(groupForAdmin)).not.toContain(`${newKey}_for_${inviteID}`);
    expect(names(groupForAdmin)).not.toContain(
      `${newKey}_hybridFor_${inviteID}`,
    );
    await adminUpdated.syncManager.waitForAllCoValuesSync();
    const joiner = await newAccount("hybrid", "Joiner");
    await expect(joiner.node.acceptInvite(group.id, invite)).rejects.toThrow(
      "Can't add member without read key secret",
    );
  });

  test("only an admin or manager publishes an invite's hybrid key", async () => {
    const admin = await newAccount("hybrid", "Admin");
    const writer = await newAccount("hybrid", "Writer");
    const { group } = await groupWithMembers(admin, [writer]);
    const inviteID = inviteAgentID(group.createInvite("reader"));
    await admin.node.syncManager.waitForAllCoValuesSync();
    const published = group.get(`hybridSealerFor_${inviteID}`);

    const groupForWriter = await loadCoValueOrFail(writer.node, group.id);
    groupForWriter.set(
      `hybridSealerFor_${inviteID}`,
      hybrid.getHybridSealerID(writer.accountSecret),
      "trusting",
    );

    expect(published).toBeDefined();
    expect(groupForWriter.get(`hybridSealerFor_${inviteID}`)).toBe(published);
  });
});

async function groupMadeBeforeTheMove() {
  const admin = await newAccount("classic", "Admin");
  const bob = await newAccount("classic", "Bob");
  const carol = await newAccount("beforeHybrid", "Carol");
  const { group, map } = await groupWithMembers(admin, [bob, carol]);
  expect(group.isHybridSealed()).toBe(false);

  const adminUpdated = await openAccount("hybrid", admin);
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
  test("an admin's call changes the key once, and a member without a hybrid key doesn't hold it back", async () => {
    const { adminUpdated, admin, bob, carol, group, map } =
      await groupMadeBeforeTheMove();
    const keyBefore = group.get("readKey")!;

    expect(group.ensureHybridSealing()).toBe(true);
    const keyAfter = group.get("readKey")!;
    expect(keyAfter).not.toBe(keyBefore);
    expect(copiesOf(group, keyAfter).sort()).toEqual(
      [
        `${keyAfter}_hybridFor_${admin.accountID}`,
        `${keyAfter}_hybridFor_${bob.accountID}`,
      ].sort(),
    );
    expect(names(group)).not.toContain(`${keyAfter}_for_${carol.accountID}`);
    expect(group.isHybridSealed()).toBe(true);

    expect(group.ensureHybridSealing()).toBe(true);
    expect(group.get("readKey")).toBe(keyAfter);

    const mapForAdmin = await loadCoValueOrFail<RawCoMap>(adminUpdated, map.id);
    mapForAdmin.set("after", "written after the move", "private");
    await adminUpdated.syncManager.waitForAllCoValuesSync();

    const bobUpdated = await openAccount("hybrid", bob);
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
    expect(group.ensureHybridSealing()).toBe(true);
    const movedKey = group.get("readKey")!;
    const mapForAdmin = await loadCoValueOrFail<RawCoMap>(adminUpdated, map.id);
    mapForAdmin.set("after", "written after the move", "private");
    await adminUpdated.syncManager.waitForAllCoValuesSync();

    const carolUpdated = await openAccount("hybrid", carol);
    await waitFor(() =>
      expect(group.hybridSealerOf(carol.accountID)).toBeTruthy(),
    );

    expect(group.ensureHybridSealing()).toBe(true);
    expect(group.get("readKey")).toBe(movedKey);
    expect(names(group)).toContain(`${movedKey}_hybridFor_${carol.accountID}`);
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

    const adminUpdated = await openAccount("hybrid", admin);
    const childForAdmin = await loadCoValueOrFail(adminUpdated, child.id);
    const parentForAdmin = await loadCoValueOrFail(adminUpdated, parent.id);

    expect(childForAdmin.ensureHybridSealing()).toBe(false);
    expect(parentForAdmin.ensureHybridSealing()).toBe(true);
    expect(childForAdmin.ensureHybridSealing()).toBe(true);

    const childKey = childForAdmin.get("readKey")!;
    const parentKey = parentForAdmin.get("readKey")!;
    expect(names(childForAdmin)).toContain(`${childKey}_for_${parentKey}`);
    expect(childForAdmin.isHybridSealed()).toBe(true);

    const mapForAdmin = await loadCoValueOrFail<RawCoMap>(adminUpdated, map.id);
    mapForAdmin.set("after", "written after the move", "private");
    await adminUpdated.syncManager.waitForAllCoValuesSync();

    const readerUpdated = await openAccount("hybrid", reader);
    await waitFor(async () =>
      expect(await read(readerUpdated, map.id, "after")).toBe(
        "written after the move",
      ),
    );
  });

  test.each([
    { owner: "isn't in its parent", build: "classic" },
    { owner: "is in its parent without the new key", build: "beforeHybrid" },
  ] as const)(
    "whose owner $owner gives the parent its new key",
    async ({ build }) => {
      const admin = await newAccount("classic", "Admin");
      const owner = await newAccount(build, "Owner");
      const parent = admin.node.createGroup();
      if (build === "beforeHybrid") {
        parent.addMember(
          await loadCoValueOrFail(admin.node, owner.accountID),
          "reader",
        );
      }
      await admin.node.syncManager.waitForAllCoValuesSync();
      const { own, map } = await groupSharedWith(owner, parent);

      const adminUpdated = await openAccount("hybrid", admin);
      const parentForAdmin = await loadCoValueOrFail(adminUpdated, parent.id);
      expect(parentForAdmin.ensureHybridSealing()).toBe(true);
      await adminUpdated.syncManager.waitForAllCoValuesSync();

      const ownerUpdated = await openAccount("hybrid", owner);
      const parentForOwner = await loadCoValueOrFail(ownerUpdated, parent.id);
      expect(parentForOwner.getCurrentReadKey().secret).toBeUndefined();
      const ownAgain = await loadCoValueOrFail(ownerUpdated, own.id);
      expect(ownAgain.ensureHybridSealing()).toBe(true);
      const readKey = ownAgain.get("readKey");
      expect(readKey).not.toBe(own.get("readKey"));
      expect(ownAgain.ensureHybridSealing()).toBe(true);
      expect(ownAgain.get("readKey")).toBe(readKey);

      await writeAfter(ownerUpdated, map.id);
      const reader = await openAccount("hybrid", admin);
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

    const ownerUpdated = await openAccount("hybrid", owner);
    const ownAgain = await loadCoValueOrFail(ownerUpdated, own.id);
    ownAgain.rotateReadKey();
    const readKey = ownAgain.get("readKey");
    await writeAfter(ownerUpdated, map.id);

    const adminUpdated = await openAccount("hybrid", admin);
    const parentForAdmin = await loadCoValueOrFail(adminUpdated, parent.id);
    expect(parentForAdmin.ensureHybridSealing()).toBe(true);
    await adminUpdated.syncManager.waitForAllCoValuesSync();
    expect(await read(adminUpdated, map.id, "after")).toBeUndefined();

    const parentForOwner = await loadCoValueOrFail(ownerUpdated, parent.id);
    await waitFor(() => expect(parentForOwner.isHybridSealed()).toBe(true));
    expect(ownAgain.isHybridSealed()).toBe(false);
    expect(ownAgain.ensureHybridSealing()).toBe(true);
    expect(ownAgain.get("readKey")).toBe(readKey);
    await ownerUpdated.syncManager.waitForAllCoValuesSync();

    const reader = await openAccount("hybrid", admin);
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
      openAccount("hybrid", admin),
      openAccount("hybrid", otherAdmin),
      openAccount("hybrid", bob),
    ]);
    const groupForFirst = await loadCoValueOrFail(first, group.id);
    const groupForSecond = await loadCoValueOrFail(second, group.id);
    expect(groupForFirst.ensureHybridSealing()).toBe(true);
    expect(groupForSecond.ensureHybridSealing()).toBe(true);
    await first.syncManager.waitForAllCoValuesSync();
    await second.syncManager.waitForAllCoValuesSync();

    await waitFor(() =>
      expect(groupForFirst.get("readKey")).toBe(groupForSecond.get("readKey")),
    );
    expect(groupForFirst.ensureHybridSealing()).toBe(true);
    expect(groupForSecond.ensureHybridSealing()).toBe(true);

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
    const admin = await newAccount("hybrid", "Admin");
    const group = admin.node.createGroup();
    group.addMember("everyone", "reader");
    const keyBefore = group.get("readKey");
    expect(group.ensureHybridSealing()).toBe(true);
    expect(group.get("readKey")).toBe(keyBefore);
  });
});

describe("removing a member from a moved group", () => {
  test("a removed member can't open the next key", async () => {
    const { adminUpdated, bob, group, map } = await groupMadeBeforeTheMove();
    expect(group.ensureHybridSealing()).toBe(true);
    const bobUpdated = await openAccount("hybrid", bob);
    await waitFor(async () =>
      expect(await read(bobUpdated, map.id, "before")).toBe(
        "written before the move",
      ),
    );

    group.removeMember(await loadCoValueOrFail(adminUpdated, bob.accountID));
    const keyAfterRemoval = group.get("readKey")!;
    expect(
      names(group).some((name) =>
        name.startsWith(`${keyAfterRemoval}_hybridFor_${bob.accountID}`),
      ),
    ).toBe(false);

    const mapForAdmin = await loadCoValueOrFail<RawCoMap>(adminUpdated, map.id);
    mapForAdmin.set("secret", "after removal", "private");
    await adminUpdated.syncManager.waitForAllCoValuesSync();

    const bobAgain = await openAccount("hybrid", bob);
    const groupForBob = await loadCoValueOrFail(bobAgain, group.id);
    await waitFor(() =>
      expect(groupForBob.get("readKey")).toBe(keyAfterRemoval),
    );
    expect(groupForBob.getReadKey(keyAfterRemoval)).toBeUndefined();
    expect(await read(bobAgain, map.id, "secret")).toBeUndefined();
  });

  test("a member who leaves still holding a hybrid copy makes an admin change the key", async () => {
    const admin = await newAccount("hybrid", "Admin");
    const bob = await newAccount("hybrid", "Bob");
    const { group } = await groupWithMembers(admin, [bob]);
    const keyBefore = group.get("readKey")!;

    const groupForBob = await loadCoValueOrFail(bob.node, group.id);
    groupForBob.removeMember(bob.node.expectCurrentAccount("bob"));
    await bob.node.syncManager.waitForAllCoValuesSync();

    await waitFor(() => expect(group.get("readKey")).not.toBe(keyBefore));
    expect(names(group)).not.toContain(
      `${group.get("readKey")}_hybridFor_${bob.accountID}`,
    );
  });
});

describe("a build from before, after its group moved", () => {
  test("keeps old content, misses new content, and can't write", async () => {
    const { adminUpdated, carol, group, map } = await groupMadeBeforeTheMove();
    expect(group.ensureHybridSealing()).toBe(true);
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
    expect(names(groupForCarol).some((name) => name.includes("ybrid"))).toBe(
      false,
    );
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
      Buffer.from(crypto.hybridSecretSeed(agentSecret)).toString("hex"),
    ).toBe("64938543269e631a437046f41b32f0cb7d3fede60b80239744417c93c9fe2457");
    expect(
      crypto.hybridSealerShortID(crypto.getHybridSealerID(agentSecret)),
    ).toBe("hybridSealer_z4Gv7c7nbQzpgUHWMwGKuUd");
    const group = crypto.groupHybridSealerFromReadKey(readKeySecret);
    expect(Buffer.from(group.seed).toString("hex")).toBe(
      "8b40e3bf76c1628477b84cbe5dab7f12edd0ae4cd61f6f1fac7312d4a2fae77e",
    );
    expect(crypto.hybridSealerShortID(group.publicKey)).toBe(
      "hybridSealer_zRfzVUaCVqTTG9tsUyWXWmJ",
    );
  });
});
