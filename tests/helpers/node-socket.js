// Test-only adapter exposing a Workers-style socket on top of node:net.
import net from 'node:net';
import { Readable, Writable } from 'node:stream';

export function nodeConnect({ hostname, port }) {
  const s = net.connect({ host: hostname, port });
  const opened = new Promise((resolve, reject) => {
    s.once('connect', () => resolve({ remoteAddress: s.remoteAddress }));
    s.once('error', (err) => reject(err));
  });
  opened.catch(() => {}); // a rejection is surfaced to whoever awaits it; avoid an unhandled-rejection when nobody does
  return {
    opened,
    readable: Readable.toWeb(s),
    writable: Writable.toWeb(s),
    close: async () => { s.destroy(); },
  };
}
