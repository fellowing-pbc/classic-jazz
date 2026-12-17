import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { LocalNode } from "cojson";
import { createWebSocketPeer } from "cojson-transport-ws";
import { WasmCrypto } from "cojson/crypto/WasmCrypto";
import { onTestFinished } from "vitest";
import { type WebSocket, WebSocketServer } from "ws";
import { createAsyncStorage } from "../testStorage.js";

/**
 * A sync server on a real port, so tests can cut its connections, take it
 * offline, and bring it back. A server started with an earlier one's
 * `filename` has its data. It closes when the test ends.
 */
export async function startSyncServer({
  port = 0,
  filename,
}: {
  port?: number;
  filename?: string;
} = {}) {
  const crypto = await WasmCrypto.create();
  const agentSecret = crypto.newRandomAgentSecret();
  const node = new LocalNode(
    agentSecret,
    crypto.newRandomSessionID(crypto.getAgentID(agentSecret)),
    crypto,
  );
  node.setStorage(await createAsyncStorage({ filename }));

  const connections = new Set<WebSocket>();
  let online = true;

  const server = createServer();
  const sockets = new WebSocketServer({ server });

  sockets.on("connection", (socket) => {
    if (!online) {
      socket.close();
      return;
    }

    connections.add(socket);

    // The first ping tells the client it's connected.
    const ping = () =>
      socket.send(
        JSON.stringify({ type: "ping", time: Date.now(), dc: "unknown" }),
      );
    const pinging = setInterval(ping, 100);
    ping();

    socket.on("close", () => {
      clearInterval(pinging);
      connections.delete(socket);
    });

    node.syncManager.addPeer(
      createWebSocketPeer({
        id: crypto.uniquenessForHeader(),
        role: "client",
        websocket: socket,
        expectPings: false,
        batchingByDefault: false,
        deletePeerStateOnClose: true,
      }),
    );
  });

  await new Promise<void>((resolve) => {
    server.listen(port, "127.0.0.1", resolve);
  });

  function disconnectAllClients() {
    for (const socket of connections) {
      socket.close();
    }
  }

  let closed = false;

  async function close() {
    if (closed) return;
    closed = true;

    await node.gracefulShutdown();
    disconnectAllClients();
    sockets.close();
    server.close();
  }

  onTestFinished(close);

  const boundPort = (server.address() as AddressInfo).port;

  return {
    url: `ws://127.0.0.1:${boundPort}` as const,
    port: boundPort,
    disconnectAllClients,
    setOnline(active: boolean) {
      online = active;
      if (!online) disconnectAllClients();
    },
    close,
  };
}
