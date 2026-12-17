// @vitest-environment happy-dom

import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { AuthSecretStorage, co, z } from "jazz-tools";
import { afterEach, describe, expect, test } from "vitest";
import { createAccountContext } from "../../tools/tests/sync/testUtils.js";
import { JazzContext, useAccount, useCoState, useLogOut } from "../index.js";

// Define a simple account schema for testing
const TestMap = co.map({ count: co.map({ value: z.number() }) });

const TestAccount = co
  .account({
    profile: co.map({ name: z.string() }),
    root: TestMap,
  })
  .withMigration((account) => {
    if (!account.root) {
      account.$jazz.set("root", { count: { value: 0 } });
    }
  });

// React component that uses Jazz hooks for testing logout behavior
function TestLogoutComponent({ onLogout }: { onLogout?: () => void }) {
  const me = useAccount(TestAccount, {
    resolve: {
      profile: true,
    },
  });
  const logOut = useLogOut();

  const root = useCoState(
    TestAccount.shape.root,
    me.$isLoaded ? me.root.$jazz.id : undefined,
    {
      resolve: {
        count: true,
      },
    },
  );

  const handleLogout = () => {
    logOut();
    onLogout?.();
  };

  if (me.$isLoaded && root.$isLoaded) {
    return (
      <div>
        <p data-testid="user-name">Welcome, {me.profile.name}</p>
        <p data-testid="root-value">{root.count.value}</p>
        <button
          data-testid="increment-button"
          onClick={() => {
            root.count.$jazz.set("value", root.count.value + 1);
          }}
        >
          Increment
        </button>
        <button data-testid="logout-button" onClick={handleLogout}>
          Logout
        </button>
      </div>
    );
  }

  return (
    <div>
      <p data-testid="not-authenticated">Not authenticated</p>
    </div>
  );
}

async function renderApp(databaseName?: string) {
  let logoutCallbackCalled = false;

  const { contextManager } = await createAccountContext({
    sync: { when: "never" },
    databaseName,
    AccountSchema: TestAccount,
    defaultProfileName: "Anonymous user",
  });

  render(
    <JazzContext.Provider value={contextManager}>
      <TestLogoutComponent
        onLogout={() => {
          logoutCallbackCalled = true;
        }}
      />
    </JazzContext.Provider>,
  );

  return { wasLogoutCallbackCalled: () => logoutCallbackCalled };
}

const textOf = (testId: string) => screen.getByTestId(testId).textContent;

describe("Jazz logout behavior in React apps", () => {
  afterEach(async () => {
    cleanup();
    await new AuthSecretStorage().clear();
  });

  test("should update the profile state on logout", async () => {
    // Create an authenticated account context
    const { contextManager } = await createAccountContext({
      defaultProfileName: "John Doe",
      sync: { when: "never" },
      databaseName: "logout",
      AccountSchema: TestAccount,
    });
    contextManager.done();

    const { wasLogoutCallbackCalled } = await renderApp("logout");

    await waitFor(() => {
      expect(textOf("user-name")).toBe("Welcome, John Doe");
    });

    fireEvent.click(screen.getByTestId("logout-button"));

    expect(wasLogoutCallbackCalled()).toBe(true);

    await waitFor(() => {
      expect(textOf("user-name")).toBe("Welcome, Anonymous user");
    });
  });

  test("should reset nested co-state on logout", async () => {
    const { wasLogoutCallbackCalled } = await renderApp();

    await waitFor(() => {
      expect(textOf("root-value")).toBe("0");
    });

    const incrementButton = screen.getByTestId("increment-button");
    fireEvent.click(incrementButton);

    expect(textOf("root-value")).toBe("1");

    fireEvent.click(incrementButton);

    expect(textOf("root-value")).toBe("2");

    fireEvent.click(screen.getByTestId("logout-button"));

    expect(wasLogoutCallbackCalled()).toBe(true);

    await waitFor(() => {
      expect(textOf("root-value")).toBe("0");
    });
  });
});
