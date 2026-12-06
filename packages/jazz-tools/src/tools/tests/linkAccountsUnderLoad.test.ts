import { afterAll, beforeAll, beforeEach, describe, test } from "vitest";
import { cojsonInternals } from "cojson";
import {
  createJazzTestAccount,
  linkAccounts,
  setupJazzTestSync,
} from "../testing";

const { setIncomingMessagesTimeBudget } = cojsonInternals;
// The budget testSetup.ts gives every jazz-tools test
const testSetupTimeBudget = 10_000;

describe("linkAccounts under load", () => {
  // A budget below zero makes the sync queue yield after every message,
  // the way a starved CPU makes it overrun its budget.
  beforeAll(() => setIncomingMessagesTimeBudget(-1));
  afterAll(() => setIncomingMessagesTimeBudget(testSetupTimeBudget));

  beforeEach(async () => {
    await setupJazzTestSync();
  });

  test("returns once both accounts have synced", {
    timeout: 5_000,
  }, async () => {
    const alice = await createJazzTestAccount({ isCurrentActiveAccount: true });
    const bob = await createJazzTestAccount();

    await linkAccounts(alice, bob);
  });
});
