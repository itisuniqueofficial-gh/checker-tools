// Module worker: evaluates the user's regular expression away from the page so that a catastrophic pattern
// can be stopped by terminating this worker. All logic lives in src/engines/regex-run.js.
import { runRegex } from '../engines/regex-run.js';

self.onmessage = (event) => {
  try { self.postMessage({ ok: true, result: runRegex(event.data) }); } catch (e) { self.postMessage({ ok: false, error: String(e?.message || e) }); }
};
// The page starts its time limit only after this message, so script download time is not counted as matching time.
self.postMessage({ ready: true });
