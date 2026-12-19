import { randomUUID } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { LocalNode, Peer } from "cojson";
import { WebSocketPeerWithReconnection } from "cojson-transport-ws";
import { WasmCrypto } from "cojson/crypto/WasmCrypto";
import {
  Account,
  type AccountClass,
  type AnyAccountSchema,
  type CoValueFromRaw,
  InMemoryKVStore,
  type InstanceOfSchema,
  JazzContextManager,
  type JazzContextManagerAuthProps,
  MockSessionProvider,
  type SyncConfig,
  createJazzContext,
} from "jazz-tools";
import { onTestFinished } from "vitest";
import { createAsyncStorage } from "../testStorage.js";

type AccountSchemaType =
  | (AccountClass<Account> & CoValueFromRaw<Account>)
  | AnyAccountSchema;

type TestContextProps<S extends AccountSchemaType> = {
  sync: SyncConfig;
  /** Contexts that share a name share their stored data. */
  databaseName?: string;
  AccountSchema?: S;
  defaultProfileName?: string;
  onLogOut?: () => void;
};

// Every context manager in a test file reads the same credentials, as every
// launch of an app does.
const kvStore = new InMemoryKVStore();

/** A signed-in app: a real connection to a sync server, and SQLite storage. */
export class TestContextManager<
  S extends AccountSchemaType,
> extends JazzContextManager<InstanceOfSchema<S>, TestContextProps<S>> {
  getKvStore() {
    return kvStore;
  }

  async getNewContext(
    props: TestContextProps<S>,
    authProps?: JazzContextManagerAuthProps,
  ) {
    const peers: Peer[] = [];
    let node: LocalNode | undefined;

    const connection =
      props.sync.when === "never"
        ? undefined
        : new WebSocketPeerWithReconnection({
            peer: props.sync.peer,
            reconnectionTimeout: undefined,
            addPeer: (peer) => {
              if (node) {
                node.syncManager.addPeer(peer);
              } else {
                peers.push(peer);
              }
            },
            removePeer: (peer) => {
              if (peers.includes(peer)) peers.splice(peers.indexOf(peer), 1);
            },
          });
    connection?.enable();

    const context = await createJazzContext<S>({
      credentials: authProps?.credentials,
      newAccountProps: authProps?.newAccountProps,
      peers,
      syncWhen: props.sync.when,
      crypto: await WasmCrypto.create(),
      defaultProfileName: props.defaultProfileName,
      AccountSchema: props.AccountSchema,
      sessionProvider: new MockSessionProvider(),
      authSecretStorage: this.authSecretStorage,
      storage: await createAsyncStorage({
        filename: databasePath(props.databaseName),
      }),
    });
    node = context.node;

    return {
      me: context.account,
      node: context.node,
      done: () => {
        connection?.disable();
        context.done();
      },
      logOut: context.logOut,
      addConnectionListener: (listener: (connected: boolean) => void) => {
        connection?.subscribe(listener);
        return () => connection?.unsubscribe(listener);
      },
      connected: () => connection?.connected ?? false,
    };
  }
}

const runId = randomUUID();

/** The same name always gives the same file, and never another run's. */
export function databasePath(name: string = randomUUID()) {
  return join(tmpdir(), `test-${runId}-${name}.db`);
}

export async function createAccountContext<S extends AccountSchemaType>(
  props: TestContextProps<S>,
  authProps?: JazzContextManagerAuthProps,
) {
  const contextManager = new TestContextManager<S>();

  await contextManager.createContext(props, authProps);

  const context = contextManager.getCurrentValue();

  if (!context || !("me" in context)) {
    throw new Error("Account not found");
  }

  onTestFinished(() => contextManager.done());

  return { context, account: context.me, contextManager };
}
