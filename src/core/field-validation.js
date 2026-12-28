// Validation and normalisation of tool form values, shared by the browser (fast feedback) and the server (authoritative).
// A field is { name, kind, required, type, options, min, max, maxLength }. `kind` selects the rule.
import { ipVersion, normalizeDomain, normalizeHostname, validateHttpUrl } from './validators.js';

const ASN_RE = /^(?:AS)?(\d{1,10})$/i;
export const parseAsn = (v) => { const m = ASN_RE.exec(String(v).trim()); return m && Number(m[1]) <= 4294967295 ? Number(m[1]) : null; };

const TRUE = new Set(['1', 'true', 'on', 'yes']);

/**
 * Validate one field. Returns { ok: true, value } or { ok: false, error }.
 * Optional empty values return { ok: true, value: undefined }.
 */
export function validateField(field, raw) {
  const label = field.label || field.name;
  const text = raw === undefined || raw === null ? '' : String(raw);
  const trimmed = field.type === 'textarea' ? text : text.trim();
  if (field.type === 'checkbox') {
    // An absent parameter takes the field's default (API callers that omit it get what the form shows); an explicit empty
    // or "false" value is off.
    const on = raw === undefined || raw === null ? Boolean(field.default) : TRUE.has(trimmed.toLowerCase());
    if (field.required && !on) return { ok: false, error: `${label} must be confirmed.` };
    return { ok: true, value: on };
  }
  if (!trimmed) return field.required ? { ok: false, error: `${label} is required.` } : { ok: true, value: undefined };
  const max = field.maxLength ?? (field.type === 'textarea' ? 100000 : 2048);
  if (trimmed.length > max) return { ok: false, error: `${label} is longer than ${max} characters.` };
  switch (field.kind) {
    case 'url': { const v = validateHttpUrl(trimmed); return v.ok ? { ok: true, value: v.url.toString() } : { ok: false, error: v.error }; }
    case 'urlOrDomain': {
      if (/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) { const v = validateHttpUrl(trimmed); return v.ok ? { ok: true, value: v.url.toString() } : { ok: false, error: v.error }; }
      const d = normalizeHostname(trimmed);
      if (!d.ok) return { ok: false, error: d.error };
      const v = validateHttpUrl(`https://${d.value}/`);
      return v.ok ? { ok: true, value: v.url.toString() } : { ok: false, error: v.error };
    }
    case 'domain': { const v = normalizeDomain(trimmed); return v.ok ? { ok: true, value: v.value } : { ok: false, error: v.error }; }
    case 'hostname': { const v = normalizeHostname(trimmed, { allowIp: true }); return v.ok ? { ok: true, value: v.value } : { ok: false, error: v.error }; }
    case 'ip': {
      const ip = trimmed.replace(/^\[|\]$/g, '').toLowerCase();
      return ipVersion(ip) ? { ok: true, value: ip } : { ok: false, error: 'Enter a valid IPv4 or IPv6 address.' };
    }
    case 'ipOrDomain': {
      const ip = trimmed.replace(/^\[|\]$/g, '').toLowerCase();
      if (ipVersion(ip)) return { ok: true, value: ip };
      const d = normalizeDomain(trimmed);
      return d.ok ? { ok: true, value: d.value } : { ok: false, error: 'Enter an IP address or a domain name.' };
    }
    case 'asnOrIp': {
      const asn = parseAsn(trimmed);
      if (asn !== null) return { ok: true, value: `AS${asn}` };
      const ip = trimmed.replace(/^\[|\]$/g, '').toLowerCase();
      return ipVersion(ip) ? { ok: true, value: ip } : { ok: false, error: 'Enter an AS number (for example AS15169) or an IP address.' };
    }
    default:
  }
  if (field.type === 'number') {
    const n = Number(trimmed);
    if (!Number.isInteger(n)) return { ok: false, error: `${label} must be a whole number.` };
    if (field.min !== undefined && n < field.min) return { ok: false, error: `${label} must be at least ${field.min}.` };
    if (field.max !== undefined && n > field.max) return { ok: false, error: `${label} must be at most ${field.max}.` };
    return { ok: true, value: n };
  }
  if (field.type === 'select') {
    const options = (field.options || []).map((o) => (typeof o === 'object' ? String(o.value) : String(o)));
    return options.includes(trimmed) ? { ok: true, value: trimmed } : { ok: false, error: `${label} must be one of: ${options.join(', ')}.` };
  }
  if (field.pattern && !new RegExp(field.pattern).test(trimmed)) return { ok: false, error: field.patternMessage || `${label} has an invalid format.` };
  return { ok: true, value: trimmed };
}

/**
 * Validate every field of a tool against a getter. Unknown parameters are ignored, never passed on.
 * @returns {{ok:true, values:object}|{ok:false, error:string, field:string}}
 */
export function validateFields(fields, get) {
  const values = {};
  for (const f of fields) {
    const r = validateField(f, get(f.name));
    if (!r.ok) return { ok: false, error: r.error, field: f.name };
    if (r.value !== undefined) values[f.name] = r.value;
    else if (f.default !== undefined) values[f.name] = f.default;
  }
  return { ok: true, values };
}
