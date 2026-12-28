// Per-request context shared by every server-side checker: subrequest budget, budget-aware fetch, DNS resolver and defaults.
import { AppError } from '../core/error-handler.js';
import { resolveAddresses } from '../services/dns-service.js';

/**
 * Cloudflare limits the number of subrequests (fetch calls and similar) one invocation may make: 50 on the Free plan, 1000 on
 * Paid. The budget defaults to 45 so a check can never hit the platform limit mid-way and fail unpredictably; tools that can
 * do more work (broken-link scan, sitemap URL probing) read `budget.remaining` and stop cleanly, reporting what was skipped.
 */
export class Budget {
  constructor(limit) {
    this.limit = limit;
    this.used = 0;
    this.reserved = 0;
  }

  /** Units neither spent nor reserved by a running worker. */
  get remaining() {
    return Math.max(0, this.limit - this.used - this.reserved);
  }

  /**
   * Set aside `n` units for one piece of work before starting it, so concurrent workers cannot all pass a "remaining" check and
   * then overspend together. Returns false when the units are not available. Spending (take) draws from the limit as before.
   */
  reserve(n) {
    if (this.used + this.reserved + n > this.limit) return false;
    this.reserved += n;
    return true;
  }

  release(n) {
    this.reserved = Math.max(0, this.reserved - n);
  }

  take(n = 1) {
    if (this.used + n > this.limit) throw new AppError('SUBREQUEST_BUDGET', 'This check needs more upstream requests than a single call may use.', 429, { limit: this.limit });
    this.used += n;
  }
}

/** fetch that spends one unit of budget per call. `cacheable` lets the DNS service keep its short-lived answer cache. */
export function budgetedFetch(budget, baseFetch = fetch) {
  const f = (input, init) => {
    budget.take();
    return baseFetch(input, init);
  };
  f.cacheable = true;
  return f;
}

/** Hostnames the service itself answers on; tools must never request them (self-request / loop protection). */
export const SELF_HOSTS = ['checker.itisuniqueofficial.com', 'checker-tools.pages.dev'];

export function createContext({ request, env = {}, signal, values, now = Date.now, baseFetch = fetch, connect }) {
  const budget = new Budget(Number(env.SUBREQUEST_BUDGET) > 0 ? Number(env.SUBREQUEST_BUDGET) : 45);
  const fetchFn = budgetedFetch(budget, baseFetch);
  const resolver = (host) => resolveAddresses(host, { fetchFn });
  const selfHost = [...SELF_HOSTS, new URL(request.url).hostname];
  return {
    values,
    env,
    signal,
    cf: request.cf || null,
    budget,
    /** Raw TCP connect (cloudflare:sockets); undefined where the runtime has none. Used only by the TLS and port probes. */
    connect,
    fetchFn,
    resolver,
    /** Options every network helper needs; spread into requestChain / dns / provider calls. */
    net: { fetchFn, resolver, signal, selfHost },
    now,
  };
}
