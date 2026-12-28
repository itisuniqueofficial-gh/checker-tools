// Test-only adapter exposing a Workers-style socket on top of node:net.
import net from 'node:net';
import { Readable, Writable } from 'node:stream';

export function nodeConnect({ hostname, port }) {
  const s = net.connect({ host: hostname, port });
  return {
    readable: Readable.toWeb(s),
    writable: Writable.toWeb(s),
    close: async () => { s.destroy(); },
  };
}
