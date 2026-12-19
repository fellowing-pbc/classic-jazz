import { AuthSecretStorage, Group, assertLoaded, co, z } from "jazz-tools";
import { afterEach, describe, expect, test } from "vitest";
import { startSyncServer } from "./syncServer.js";
import { createAccountContext } from "./testUtils.js";

const TestMap = co.map({ value: z.string() });

const CustomAccount = co
  .account({
    profile: co.map({ name: z.string() }),
    root: TestMap,
  })
  .withMigration((account) => {
    if (!account.root) {
      account.$jazz.set("root", { value: "initial" });
    }
  });

describe("Sync", () => {
  afterEach(async () => {
    await new AuthSecretStorage().clear();
  });

  test("syncs data between accounts through sync server", async () => {
    const syncServer = await startSyncServer();

    const { account: account1, contextManager } = await createAccountContext({
      sync: {
        peer: syncServer.url,
      },
      AccountSchema: CustomAccount,
    });

    const group = Group.create(account1);
    const map = TestMap.create({ value: "test data" }, group);
    group.addMember("everyone", "reader");

    await map.$jazz.waitForSync();
    contextManager.done();

    // Clearing the credentials storage so the next auth will be a new account
    await contextManager.getAuthSecretStorage().clear();

    const { account: account2 } = await createAccountContext({
      sync: {
        peer: syncServer.url,
      },
      AccountSchema: CustomAccount,
    });
    // Load map in second account
    const loadedMap = await TestMap.load(map.$jazz.id, {
      loadAs: account2,
    });

    assertLoaded(loadedMap);
    expect(loadedMap.value).toBe("test data");
  });

  test("loads the previous account through the sync server", async () => {
    const syncServer = await startSyncServer();

    const { account: account1, contextManager } = await createAccountContext({
      sync: {
        peer: syncServer.url,
      },
      AccountSchema: CustomAccount,
    });

    const group = Group.create(account1);
    const map = TestMap.create({ value: "test data" }, group);
    group.addMember("everyone", "reader");

    await map.$jazz.waitForSync();
    contextManager.done();

    const { account: account2 } = await createAccountContext({
      sync: {
        peer: syncServer.url,
      },
      AccountSchema: CustomAccount,
    });

    expect(account1.$jazz.id).toBe(account2.$jazz.id);
  });

  test("syncs data between accounts through storage only", async () => {
    await startSyncServer();

    const { context, contextManager } = await createAccountContext({
      sync: {
        when: "never",
      },
      databaseName: "jazz-storage",
      AccountSchema: CustomAccount,
    });

    const group = Group.create(context.me);
    const map = TestMap.create({ value: "test data" }, group);
    group.addMember("everyone", "reader");

    await map.$jazz.waitForSync();

    // Clearing the credentials storage so the next auth will be a new account
    await contextManager.getAuthSecretStorage().clear();

    const { account: account2 } = await createAccountContext({
      sync: {
        when: "never",
      },
      databaseName: "jazz-storage",
      AccountSchema: CustomAccount,
    });

    const loadedMap = await TestMap.load(map.$jazz.id, {
      loadAs: account2,
    });

    assertLoaded(loadedMap);
    expect(loadedMap.value).toBe("test data");
  });

  test("syncs data between accounts when the storage is shared but the sync server is not", async () => {
    const syncServer = await startSyncServer();

    const { context, contextManager } = await createAccountContext({
      sync: {
        peer: syncServer.url,
      },
      databaseName: "jazz-storage",
      AccountSchema: CustomAccount,
    });

    const group = Group.create(context.me);
    const map = TestMap.create({ value: "test data" }, group);
    group.addMember("everyone", "reader");

    await map.$jazz.waitForSync();

    // Clearing the credentials storage so the next auth will be a new account
    await contextManager.getAuthSecretStorage().clear();

    const newSyncServer = await startSyncServer();

    const { account: account2 } = await createAccountContext({
      sync: {
        peer: newSyncServer.url,
      },
      databaseName: "jazz-storage",
      AccountSchema: CustomAccount,
    });

    const loadedMap = await TestMap.load(map.$jazz.id, {
      loadAs: account2,
    });

    assertLoaded(loadedMap);
    expect(loadedMap.value).toBe("test data");
  });

  test("syncs data between accounts through storage when the connection is down", async () => {
    const syncServer = await startSyncServer();

    const { context, contextManager } = await createAccountContext({
      sync: {
        peer: syncServer.url,
      },
      databaseName: "jazz-storage",
      AccountSchema: CustomAccount,
    });

    const group = Group.create(context.me);
    const map = TestMap.create({ value: "test data" }, group);
    group.addMember("everyone", "reader");

    await map.$jazz.waitForSync();

    syncServer.setOnline(false);

    // Clearing the credentials storage so the next auth will be a new account
    await contextManager.getAuthSecretStorage().clear();

    const { account: account2 } = await createAccountContext({
      sync: {
        peer: syncServer.url,
      },
      databaseName: "jazz-storage",
      AccountSchema: CustomAccount,
    });

    const loadedMap = await TestMap.load(map.$jazz.id, {
      loadAs: account2,
    });

    assertLoaded(loadedMap);
    expect(loadedMap.value).toBe("test data");
  });

  test("manage to persist the account even when the node is closed immediately after creating the value", async () => {
    const syncServer = await startSyncServer();

    const { contextManager } = await createAccountContext({
      sync: {
        peer: syncServer.url,
      },
      AccountSchema: CustomAccount,
      databaseName: "jazz-storage",
    });

    contextManager.done();

    const { account } = await createAccountContext({
      sync: {
        when: "never",
      },
      AccountSchema: CustomAccount,
      databaseName: "jazz-storage",
    });

    expect(account).toBeDefined();
  });

  test("successfully loads a group with many account dependencies", async () => {
    const syncServer = await startSyncServer();

    // Create first account and group
    const { account: account1, contextManager: contextManager1 } =
      await createAccountContext({
        sync: {
          peer: syncServer.url,
        },
      });

    const group = Group.create(account1);
    await group.$jazz.waitForSync();
    contextManager1.getAuthSecretStorage().clear();
    contextManager1.done();

    async function extendGroup() {
      // Create second account and group
      const { account, contextManager } = await createAccountContext({
        sync: {
          peer: syncServer.url,
        },
      });

      const childGroup = Group.create(account);
      const groupToExtend = await Group.load(group.$jazz.id, {
        loadAs: account,
      });

      assertLoaded(groupToExtend);
      childGroup.addMember(groupToExtend);
      await childGroup.$jazz.waitForSync();
      contextManager.getAuthSecretStorage().clear();
      contextManager.done();
    }

    await extendGroup();
    await extendGroup();
    await extendGroup();

    // Create a new account to load all groups
    const { account: loadingAccount } = await createAccountContext({
      sync: {
        peer: syncServer.url,
      },
      AccountSchema: CustomAccount,
      databaseName: "jazz-storage",
    });

    await Group.load(group.$jazz.id, { loadAs: loadingAccount });

    const { account: loadingRetryAccount } = await createAccountContext({
      sync: {
        peer: syncServer.url,
      },
      AccountSchema: CustomAccount,
      databaseName: "jazz-storage",
    });

    const loadedGroup = await Group.load(group.$jazz.id, {
      loadAs: loadingRetryAccount,
    });

    expect(loadedGroup).toBeDefined();
  });
});
