// hreflang value validation against the codes Google documents: an ISO 639-1 language, optionally an ISO 15924 script and an
// ISO 3166-1 alpha-2 region, or x-default. Code lists come from the runtime's ICU data (Intl.DisplayNames), not a copied table.

const SHAPE = /^([a-z]{2,3})(?:-([a-z]{4}))?(?:-([a-z]{2}|\d{3}))?$/i;
// Codes ISO 3166 reserves for user assignment or that are not countries; ICU still names some of them.
const NOT_A_COUNTRY = /^(AA|Q[M-Z]|X[A-Z]|ZZ|EU|EZ|UN)$/;
const DEPRECATED_LANG = { iw: 'he', in: 'id', ji: 'yi', jw: 'jv', mo: 'ro', sh: 'sr' };

let names = null;
function displayNames() {
  if (names !== null) return names;
  try {
    names = {
      language: new Intl.DisplayNames(['en'], { type: 'language', fallback: 'none' }),
      region: new Intl.DisplayNames(['en'], { type: 'region', fallback: 'none' }),
      script: new Intl.DisplayNames(['en'], { type: 'script', fallback: 'none' }),
    };
  } catch {
    names = false;
  }
  return names;
}

/**
 * @returns {{ok: boolean, severity?: 'high'|'medium'|'low', problem?: string, language?: string, region?: string}}
 * `ok: false` with severity high means search engines ignore the annotation; medium/low are codes that work inconsistently.
 */
export function checkHreflang(value) {
  const v = String(value ?? '').trim();
  if (v.toLowerCase() === 'x-default') return { ok: true, language: 'x-default' };
  const m = SHAPE.exec(v);
  if (!m) return { ok: false, severity: 'high', problem: 'not in the form language[-Script][-REGION]' };
  const [, lang, script, region] = m;
  const dn = displayNames();
  if (lang.length === 3) return { ok: false, severity: 'medium', problem: `${lang} is a three-letter code; Google documents ISO 639-1 (two-letter) language codes only` };
  if (dn && !dn.language.of(lang.toLowerCase())) return { ok: false, severity: 'high', problem: `${lang} is not an ISO 639-1 language code` };
  if (DEPRECATED_LANG[lang.toLowerCase()]) return { ok: false, severity: 'low', problem: `${lang} is a deprecated code; use ${DEPRECATED_LANG[lang.toLowerCase()]}` };
  if (script && dn) {
    const s = script[0].toUpperCase() + script.slice(1).toLowerCase();
    // ICU names scripts in context; an unknown script returns the input or undefined depending on the version.
    const named = dn.script.of(s);
    if (!named || named === s) return { ok: false, severity: 'high', problem: `${script} is not an ISO 15924 script code` };
  }
  if (region) {
    if (/^\d{3}$/.test(region)) return { ok: false, severity: 'medium', problem: `${region} is a UN M.49 area code; Google documents ISO 3166-1 alpha-2 regions only` };
    const r = region.toUpperCase();
    if (r === 'UK') return { ok: false, severity: 'high', problem: 'UK is not an ISO 3166-1 code; the United Kingdom is GB' };
    if (NOT_A_COUNTRY.test(r) || (dn && !dn.region.of(r))) return { ok: false, severity: 'high', problem: `${region} is not an ISO 3166-1 alpha-2 country code` };
  }
  return { ok: true, language: lang.toLowerCase(), region: region?.toUpperCase() };
}

/** Whether the runtime could check codes against ICU data (otherwise only the shape is checked). */
export const hasCodeData = () => Boolean(displayNames());
