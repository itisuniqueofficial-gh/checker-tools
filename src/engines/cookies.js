// Set-Cookie parsing and security evaluation.
import { finding } from '../core/report.js';

export function parseSetCookie(line) {
  const parts = line.split(';');
  const first = parts.shift();
  const eq = first.indexOf('=');
  const name = (eq === -1 ? '' : first.slice(0, eq)).trim();
  const value = eq === -1 ? first.trim() : first.slice(eq + 1).trim();
  const c = { name, valueLength: value.length, secure: false, httpOnly: false, sameSite: null, domain: null, path: null, maxAge: null, maxAgeInvalid: false, expires: null, partitioned: false, raw: line.length };
  for (const p of parts) {
    const [k, ...rest] = p.split('=');
    const key = k.trim().toLowerCase();
    const v = rest.join('=').trim();
    if (key === 'secure') c.secure = true;
    else if (key === 'httponly') c.httpOnly = true;
    else if (key === 'samesite') c.sameSite = v.toLowerCase();
    else if (key === 'domain') c.domain = v.replace(/^\./, '').toLowerCase();
    else if (key === 'path') c.path = v;
    else if (key === 'max-age') { if (/^-?\d+$/.test(v)) c.maxAge = Number(v); else c.maxAgeInvalid = true; } // never let NaN reach a report
    else if (key === 'expires') c.expires = v;
    else if (key === 'partitioned') c.partitioned = true;
  }
  return c;
}

// "sid" and "user" only count as whole words (connect.sid, user_id), so names like "inside" or "username_pref" are not session cookies.
const SESSION_NAME = /sess|auth|token|login|jwt|csrf|xsrf|remember|(^|[^a-z0-9])(sid|user|userid|uid)([^a-z0-9]|$)|[a-z]sid$/i;

/** Findings for one cookie. The cookie VALUE is never included in any output. */
export function analyzeCookie(c, { https, now = Date.now() }) {
  const out = [];
  // Cookie name prefixes are matched case-insensitively (RFC 6265bis section 4.1.3).
  const lname = c.name.toLowerCase();
  const hostPrefix = lname.startsWith('__host-');
  const securePrefix = lname.startsWith('__secure-');
  const sensitive = SESSION_NAME.test(c.name);
  const label = c.name || '(unnamed)';
  if (!c.secure && https) out.push(finding(sensitive ? 'high' : 'medium', `${label}: no Secure flag`, { evidence: 'Set-Cookie without Secure on an HTTPS site.', remediation: 'Add Secure so the cookie is never sent over plain HTTP.' }));
  if (!c.httpOnly && sensitive) out.push(finding('medium', `${label}: no HttpOnly flag`, { evidence: 'The cookie name suggests a session or token and JavaScript can read it.', remediation: 'Add HttpOnly so an XSS bug cannot steal the cookie.' }));
  if (!c.sameSite) out.push(finding(sensitive ? 'medium' : 'low', `${label}: no SameSite attribute`, { evidence: 'Browsers default to Lax, but the default is not guaranteed for every client.', remediation: 'Set SameSite=Lax (or Strict) explicitly; use None only with Secure for genuine cross-site use.' }));
  else if (c.sameSite === 'none' && !c.secure) out.push(finding('high', `${label}: SameSite=None without Secure`, { evidence: 'Browsers reject this cookie.', remediation: 'SameSite=None requires the Secure attribute.' }));
  else if (c.sameSite === 'none') out.push(finding('info', `${label}: SameSite=None`, { evidence: 'Sent on cross-site requests.', remediation: 'Make sure cross-site use is intended; otherwise use Lax.' }));
  else if (!['lax', 'strict'].includes(c.sameSite)) out.push(finding('low', `${label}: invalid SameSite value`, { evidence: `SameSite=${c.sameSite}`, remediation: 'Use Lax, Strict or None.' }));
  if (hostPrefix && !(c.secure && c.path === '/' && !c.domain)) out.push(finding('high', `${label}: __Host- prefix rules violated`, { evidence: 'Needs Secure, Path=/ and no Domain.', remediation: 'Fix the attributes or the browser rejects the cookie.' }));
  if (securePrefix && !c.secure) out.push(finding('high', `${label}: __Secure- prefix without Secure`, { evidence: 'Missing Secure.', remediation: 'Add Secure.' }));
  if (sensitive && !hostPrefix && !securePrefix) out.push(finding('info', `${label}: consider a __Host- prefix`, { evidence: 'Session cookies can use the __Host- prefix.', remediation: 'Rename to __Host-<name> with Secure; Path=/ and no Domain.' }));
  if (c.domain && sensitive) out.push(finding('low', `${label}: Domain attribute widens scope`, { evidence: `Domain=${c.domain} sends the cookie to all subdomains.`, remediation: 'Omit Domain to restrict the cookie to the exact host.' }));
  if (c.maxAge !== null && c.maxAge > 400 * 86400) out.push(finding('low', `${label}: lifetime over 400 days`, { evidence: `Max-Age=${c.maxAge}`, remediation: 'Browsers cap cookie lifetime at 400 days.' }));
  if (c.maxAgeInvalid) out.push(finding('low', `${label}: invalid Max-Age`, { evidence: 'Max-Age is not a whole number of seconds, so browsers ignore it.', remediation: 'Use Max-Age=<seconds>.' }));
  if (c.maxAge === null && c.expires) {
    const t = Date.parse(c.expires);
    // An unparseable Expires is not flagged: legacy date spellings differ between browsers, so a verdict would be a guess.
    if (!Number.isNaN(t) && t - now > 400 * 86400000) out.push(finding('low', `${label}: lifetime over 400 days`, { evidence: `Expires=${c.expires}`, remediation: 'Browsers cap cookie lifetime at 400 days.' }));
  }
  return out;
}
