import {
  AuthSecretStorage,
  FileStream,
  Group,
  assertLoaded,
  co,
  z,
} from "jazz-tools";
import { afterEach, describe, expect, test } from "vitest";
import { startSyncServer } from "./syncServer.js";
import { createAccountContext } from "./testUtils.js";

const TestMAP = co.map({
  value: z.string(),
});

const CustomAccount = co
  .account({
    root: TestMAP,
    profile: co.profile(),
  })
  .withMigration((me) => {
    if (me.root === undefined) {
      me.$jazz.set("root", { value: "initial" });
    }
  });

describe("Sync on unstable connection", () => {
  afterEach(async () => {
    await new AuthSecretStorage().clear();
  });

  test("uploads the data to the sync server even with unstable connection", async () => {
    const syncServer = await startSyncServer();
    const { contextManager } = await createAccountContext({
      sync: {
        peer: syncServer.url,
      },
      AccountSchema: CustomAccount,
    });

    const bytes1MB = 1e6;

    const group = Group.create();
    group.addMember("everyone", "reader");

    const promise = FileStream.createFromBlob(
      new Blob(["1".repeat(bytes1MB)], { type: "image/png" }),
      group,
    );

    syncServer.disconnectAllClients();

    const file = await promise;

    syncServer.disconnectAllClients();

    await file.$jazz.waitForSync();

    contextManager.done();
    await new AuthSecretStorage().clear();

    await createAccountContext({
      sync: {
        peer: syncServer.url,
      },
      AccountSchema: CustomAccount,
    });

    const promise2 = FileStream.loadAsBlob(file.$jazz.id);

    syncServer.disconnectAllClients();

    const fileOnSecondAccount = await promise2;

    expect(fileOnSecondAccount?.size).toBe(bytes1MB);
  });

  test("wait for online when creating data when offline and calling waitForSync", async () => {
    const syncServer = await startSyncServer();
    const { contextManager } = await createAccountContext({
      sync: {
        peer: syncServer.url,
      },
      AccountSchema: CustomAccount,
    });

    const group = Group.create();
    group.addMember("everyone", "reader");

    syncServer.setOnline(false);

    const map = TestMAP.create({ value: "initial" }, { owner: group });

    await new Promise((resolve) => setTimeout(resolve, 10));

    syncServer.setOnline(true);

    await map.$jazz.waitForSync();

    contextManager.done();

    await new AuthSecretStorage().clear();

    await createAccountContext({
      sync: {
        peer: syncServer.url,
      },
      AccountSchema: CustomAccount,
    });

    syncServer.setOnline(false);

    const promise = TestMAP.load(map.$jazz.id);

    await new Promise((resolve) => setTimeout(resolve, 10));
    syncServer.setOnline(true);

    const mapOnSecondAccount = await promise;

    assertLoaded(mapOnSecondAccount);

    expect(mapOnSecondAccount.value).toBe("initial");
  });

  test("load files from storage correctly when pointing to different sync servers", async () => {
    const syncServer = await startSyncServer();
    const { contextManager } = await createAccountContext({
      sync: {
        peer: syncServer.url,
      },
      databaseName: "shared-database",
      AccountSchema: CustomAccount,
    });

    const bytes10MB = 1e7;

    const group = Group.create();
    group.addMember("everyone", "reader");

    const file = await FileStream.createFromBlob(
      new Blob(["1".repeat(bytes10MB)], { type: "image/png" }),
      group,
    );

    const fileStream = await file.$jazz.waitForSync();

    expect(fileStream).toBeDefined();

    contextManager.done();

    const anotherSyncServer = await startSyncServer();

    await createAccountContext({
      sync: {
        peer: anotherSyncServer.url,
      },
      databaseName: "shared-database",
      AccountSchema: CustomAccount,
    });

    const fileOnSecondAccount = await FileStream.loadAsBlob(file.$jazz.id);

    expect(fileOnSecondAccount?.size).toBe(bytes10MB);
  });
});
