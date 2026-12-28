import { codeSection, finding, kvSection, makeReport, tableSection, cell } from '../core/report.js';
import { decodeJwt, verifyJwt, VERIFIABLE } from '../engines/jwt.js';
import { formatInZone, relativeTime } from '../engines/time.js';

const CLAIMS = { iss: 'Issuer', sub: 'Subject', aud: 'Audience', exp: 'Expiration time', nbf: 'Not valid before', iat: 'Issued at', jti: 'JWT ID', azp: 'Authorized party', nonce: 'Nonce', auth_time: 'Authentication time', scope: 'Scopes', scp: 'Scopes', email: 'Email', name: 'Name' };
const DATE_CLAIMS = ['exp', 'nbf', 'iat', 'auth_time'];
const show = (v) => (typeof v === 'string' ? v : JSON.stringify(v));

export default async function run({ token, key = '' }, { now = Date.now() } = {}) {
  const d = decodeJwt(token);
  if (!d.ok) {
    return makeReport({ status: 'fail', headline: `Not a valid JWT: ${d.error}`, findings: [finding('high', d.error, { remediation: 'Paste the whole token (three parts separated by dots). "Bearer " prefixes are removed automatically.' })] });
  }
  const findings = [];
  const sections = [];
  const alg = d.header.alg;
  if (d.encrypted) {
    findings.push(finding('info', 'This is an encrypted token (JWE, five parts)', { evidence: 'Only the header is readable. The payload is encrypted for its recipient and cannot be decoded without the private key.' }));
    sections.push(codeSection('Header', JSON.stringify(d.header, null, 2)));
    return makeReport({ status: 'info', headline: 'Encrypted JWT (JWE): only the header can be shown.', findings, sections });
  }

  // Signature handling: never claim verification without a key.
  let verification;
  // Line breaks at the end are removed because pasting a secret or PEM usually adds one. A shared secret that really ends
  // in a newline therefore cannot be verified here (the key field says so).
  const secret = key.replace(/[\r\n]+$/, '');
  if (secret.trim()) verification = await verifyJwt(d, secret);
  const signatureRows = [['Algorithm (alg)', show(alg ?? '(missing)')], ['Signature length', `${d.signature.length} bytes`]];
  if (verification) {
    const label = { valid: 'VERIFIED: signature is valid', invalid: 'INVALID: signature does not match', unsupported: 'NOT verified (unsupported)', error: 'NOT verified (key problem)' }[verification.status];
    signatureRows.push(['Verification', cell(label, verification.status === 'valid' ? 'ok' : verification.status === 'invalid' ? 'err' : 'warn')], ['Detail', verification.message]);
    if (verification.status === 'invalid') findings.push(finding('high', 'The signature is invalid', { evidence: verification.message, remediation: 'The token was altered, signed with a different key, or the wrong key/secret was entered. Do not trust its claims.' }));
    else if (verification.status === 'error') findings.push(finding('medium', 'The signature could not be checked', { evidence: verification.message }));
  } else {
    signatureRows.push(['Verification', cell('NOT verified', 'warn')], ['Detail', `The signature was not checked. Anyone can create a token with any contents, so decoded claims are not trustworthy until the signature is verified${VERIFIABLE.includes(alg) ? '. Paste the secret (HS*) or public key (RS*, PS*, ES*) above to verify it here' : ''}.`]);
    findings.push(finding('info', 'Signature NOT verified', { evidence: 'No key was supplied. The header and payload below are decoded, not authenticated.', remediation: 'Verify the signature on your server with a trusted key before acting on any claim.' }));
  }

  if (alg === undefined) findings.push(finding('medium', 'The header has no "alg" parameter', { remediation: 'RFC 7515 requires alg in every JWS header.' }));
  else if (String(alg).toLowerCase() === 'none') findings.push(finding('high', 'Algorithm "none": the token is unsigned', { evidence: `alg is ${JSON.stringify(alg)}`, remediation: 'Servers must reject unsigned tokens. Accepting alg "none" lets anyone forge any identity.' }));
  else if (/^HS/.test(alg)) findings.push(finding('low', `${alg} is a shared-secret algorithm`, { evidence: 'Anyone who holds the secret can both verify and create tokens. A short or guessable secret can be brute-forced offline from a single token.', remediation: 'Use a random secret of at least 32 bytes, or an asymmetric algorithm (RS256, ES256) if other parties only need to verify.' }));
  else if (!VERIFIABLE.includes(alg)) findings.push(finding('low', `Algorithm ${show(alg)} cannot be verified by this tool`));
  if (d.header.crit) findings.push(finding('info', 'The header lists critical extensions (crit)', { evidence: show(d.header.crit), remediation: 'A recipient must reject the token if it does not understand every listed extension.' }));
  if (d.header.jku || d.header.x5u || d.header.jwk) findings.push(finding('medium', 'The header points to a key (jku, x5u or jwk)', { evidence: 'These parameters are attacker-controlled in an untrusted token.', remediation: 'Servers must not fetch or trust keys named by the token itself; use a pinned key set.' }));

  const claimRows = [];
  const nowS = now / 1000;
  if (d.payload && typeof d.payload === 'object' && !Array.isArray(d.payload)) {
    for (const [k, v] of Object.entries(d.payload)) {
      const meaning = CLAIMS[k] ?? '';
      let value = show(v);
      if (DATE_CLAIMS.includes(k)) {
        if (typeof v !== 'number' || !Number.isFinite(v) || Math.abs(v * 1000) > 8.64e15) {
          findings.push(finding('medium', `Claim "${k}" is not a valid NumericDate`, { evidence: `${k}: ${value}`, remediation: 'RFC 7519 defines NumericDate as seconds since 1970-01-01 UTC (a JSON number).' }));
        } else {
          value = `${v} (${formatInZone(v * 1000, 'UTC')}, ${relativeTime(v * 1000, now)})`;
        }
      }
      claimRows.push({ claim: k, value, meaning });
    }
    const { exp, nbf, iat } = d.payload;
    if (typeof exp === 'number') {
      if (exp <= nowS) findings.push(finding('medium', 'The token has expired', { evidence: `exp is ${formatInZone(exp * 1000, 'UTC')}, ${relativeTime(exp * 1000, now)}.`, remediation: 'Request a new token. Expired tokens must be rejected.' }));
    } else if (exp === undefined) findings.push(finding('low', 'No expiration (exp) claim', { remediation: 'Tokens without exp stay valid forever if leaked. Add a short expiry.' }));
    if (typeof nbf === 'number' && nbf > nowS) findings.push(finding('medium', 'The token is not valid yet', { evidence: `nbf is ${formatInZone(nbf * 1000, 'UTC')}, ${relativeTime(nbf * 1000, now)}.` }));
    if (typeof iat === 'number' && iat > nowS + 60) findings.push(finding('low', 'The token was issued in the future', { evidence: `iat is ${relativeTime(iat * 1000, now)}. Check for clock skew between issuer and this device.` }));
    if (typeof exp === 'number' && typeof nbf === 'number' && exp < nbf) findings.push(finding('medium', 'exp is earlier than nbf', { evidence: 'The token can never be valid.' }));
  } else if (!d.payloadIsJson) {
    findings.push(finding('info', 'The payload is not JSON', { evidence: 'JWS allows any content type; the raw text is shown below.' }));
  } else {
    findings.push(finding('low', 'The payload is JSON but not an object', { evidence: 'JWT claims sets are JSON objects (RFC 7519).' }));
  }
  findings.push(finding('info', 'Do not paste real production tokens into websites you do not trust', { evidence: 'This page decodes and verifies tokens in your browser only: nothing is uploaded, stored or added to the URL.', remediation: 'A leaked access token works like a password until it expires. Prefer expired or test tokens when sharing examples.' }));

  const status = findings.some((f) => f.severity === 'high') ? 'fail' : findings.some((f) => f.severity === 'medium') ? 'warn' : verification?.status === 'valid' ? 'pass' : 'info';
  const sig = verification ? { valid: 'signature verified', invalid: 'signature INVALID', unsupported: 'signature NOT verified', error: 'signature NOT verified' }[verification.status] : 'signature NOT verified';
  sections.push(codeSection('Header', d.headerText ? JSON.stringify(d.header, null, 2) : ''));
  sections.push(codeSection('Payload', d.payloadIsJson ? JSON.stringify(d.payload, null, 2) : d.payloadText));
  if (claimRows.length) sections.push(tableSection('Claims', [{ key: 'claim', label: 'Claim', mono: true }, { key: 'value', label: 'Value', mono: true }, { key: 'meaning', label: 'Meaning' }], claimRows));
  sections.push(kvSection('Signature', signatureRows));
  return makeReport({ status, headline: `Decoded a ${show(alg ?? 'unknown')} token: ${sig}${findings.some((f) => f.title === 'The token has expired') ? ', expired' : ''}.`, findings, sections });
}
