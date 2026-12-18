// node_connect.js — Cloudflare-sockets-compatible TLS connect() shim built on
// node:tls. ffvpn.js expects { readable, writable, opened, close() } with Web
// Streams readers/writers, so the rest of the network layer stays unchanged.

import tls from "node:tls";

export function connect({ hostname, port }) {
  let closed = false;
  let settled = false;
  let controller = null;
  let controllerClosed = false;
  let resolveOpened;
  let rejectOpened;
  const opened = new Promise((res, rej) => {
    resolveOpened = res;
    rejectOpened = rej;
  });
  opened.catch(() => {});

  const socket = tls.connect({ host: hostname, port, servername: hostname });
  socket.setNoDelay(true);

  function failController(err) {
    if (controller && !controllerClosed) {
      controllerClosed = true;
      try {
        controller.error(err);
      } catch {}
    }
  }

  function closeController() {
    if (controller && !controllerClosed) {
      controllerClosed = true;
      try {
        controller.close();
      } catch {}
    }
  }

  socket.on("secureConnect", () => {
    if (closed) {
      try { socket.destroy(); } catch {}
      return;
    }
    settled = true;
    resolveOpened({ remoteAddress: socket.remoteAddress || "" });
  });

  socket.on("data", (chunk) => {
    if (closed || !controller || controllerClosed) return;
    const bytes = new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength);
    try {
      controller.enqueue(bytes);
    } catch {
      return;
    }
    // Apply backpressure: stop reading from the socket while the consumer
    // (WebSocket sender) has not drained the previous chunk yet.
    if (controller.desiredSize !== null && controller.desiredSize <= 0) {
      socket.pause();
    }
  });

  socket.on("end", () => {
    closeController();
  });

  socket.on("error", (err) => {
    if (!settled) {
      settled = true;
      rejectOpened(err);
    }
    if (!closed) failController(err);
  });

  socket.on("close", () => {
    if (!settled) {
      settled = true;
      rejectOpened(new Error("TLS socket closed before connect"));
    }
    closeController();
  });

  const readable = new ReadableStream({
    start(ctrl) {
      controller = ctrl;
    },
    pull() {
      if (!closed && !socket.destroyed) socket.resume();
    },
    cancel() {
      close();
    },
  });

  const writable = new WritableStream({
    write(chunk) {
      return new Promise((resolve, reject) => {
        if (closed || socket.destroyed) {
          reject(new Error("socket closed"));
          return;
        }
        const bytes = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
        socket.write(bytes, (err) => {
          if (err) reject(err);
          else resolve();
        });
      });
    },
    close() {
      close();
    },
    abort() {
      close();
    },
  });

  function close() {
    if (closed) return;
    closed = true;
    closeController();
    try {
      socket.destroy();
    } catch {}
  }

  return { readable, writable, opened, close };
}
