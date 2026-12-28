// Last-modified dates from git history, only when the history is complete.
// A shallow clone (Cloudflare Pages) would give every file the same date, which would be misleading, so no date is emitted then.
import { execFileSync } from 'node:child_process';

const git = (...args) => execFileSync('git', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();

export function canUseGitDates() {
  try {
    return git('rev-parse', '--is-shallow-repository') === 'false';
  } catch {
    return false;
  }
}

/** ISO date (YYYY-MM-DD) of the newest commit touching any path, or null. */
export function lastModified(paths) {
  try {
    const out = git('log', '-1', '--format=%cs', '--', ...paths);
    return out || null;
  } catch {
    return null;
  }
}
