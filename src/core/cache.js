// Small in-memory TTL cache and in-flight request de-duplication.
// In Workers the cache lives per isolate, so it is an optimisation only.

export class TTLCache {
  constructor({ max = 200 } = {}) {
    this.max = max;
    this.map = new Map();
  }

  get(key) {
    const hit = this.map.get(key);
    if (!hit) return undefined;
    if (hit.expires <= Date.now()) {
      this.map.delete(key);
      return undefined;
    }
    return hit.value;
  }

  set(key, value, ttlMs) {
    if (this.map.size >= this.max) this.map.delete(this.map.keys().next().value);
    this.map.set(key, { value, expires: Date.now() + ttlMs });
  }

  clear() {
    this.map.clear();
  }
}

/** Share one promise between identical concurrent calls. */
export class Deduper {
  constructor() {
    this.inflight = new Map();
  }

  run(key, factory) {
    const existing = this.inflight.get(key);
    if (existing) return existing;
    const p = Promise.resolve().then(factory).finally(() => this.inflight.delete(key));
    this.inflight.set(key, p);
    return p;
  }
}
