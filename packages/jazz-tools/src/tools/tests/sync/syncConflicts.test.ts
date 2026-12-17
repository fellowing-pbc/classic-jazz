import { AuthSecretStorage, assertLoaded, co, z } from "jazz-tools";
import { assert, afterEach, describe, expect, test, vi } from "vitest";
import { startSyncServer } from "./syncServer.js";
import { createAccountContext, databasePath } from "./testUtils.js";

const Issue = co.map({ estimate: z.number() });

describe("Sync", () => {
  afterEach(async () => {
    await new AuthSecretStorage().clear();
  });

  test("syncs conflicts on the same map through sync server", async () => {
    const filename = databasePath("sync-conflicts");
    let syncServer = await startSyncServer({ filename });

    const { context, contextManager } = await createAccountContext({
      sync: {
        peer: syncServer.url,
      },
      databaseName: "browser1",
    });

    const issue = Issue.create({ estimate: 1 }, context.me);

    await issue.$jazz.waitForSync();

    // Clearing the credentials storage so the next auth will be a new account
    const credentials = await contextManager.getAuthSecretStorage().get();

    assert(credentials);

    const { account: account2 } = await createAccountContext(
      {
        sync: {
          peer: syncServer.url,
        },
        databaseName: "browser2",
      },
      {
        credentials,
      },
    );

    const loadedIssue = await Issue.load(issue.$jazz.id, {
      loadAs: account2,
    });

    assertLoaded(loadedIssue);

    await syncServer.close();

    loadedIssue.$jazz.set("estimate", 2);
    await new Promise((resolve) => setTimeout(resolve, 10));
    issue.$jazz.set("estimate", 3);

    await new Promise((resolve) => setTimeout(resolve, 10));

    syncServer = await startSyncServer({ port: syncServer.port, filename });

    await vi.waitFor(() => {
      expect(issue.estimate).toBe(3);
      expect(loadedIssue.estimate).toBe(3);
    });
  });
});
