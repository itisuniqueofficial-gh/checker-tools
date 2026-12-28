// HTML character references: the HTML 4 named set (252 names, plus &apos;) and the numeric forms.
// Shared by the SEO HTML parser (decode) and the HTML Entities tool (encode and decode). Pure functions, no DOM.
// The HTML5 list has about 2,200 names; the rest are not recognised and are left unchanged by decoding.

const LATIN1 = 'nbsp iexcl cent pound curren yen brvbar sect uml copy ordf laquo not shy reg macr deg plusmn sup2 sup3 acute micro para middot cedil sup1 ordm raquo frac14 frac12 frac34 iquest Agrave Aacute Acirc Atilde Auml Aring AElig Ccedil Egrave Eacute Ecirc Euml Igrave Iacute Icirc Iuml ETH Ntilde Ograve Oacute Ocirc Otilde Ouml times Oslash Ugrave Uacute Ucirc Uuml Yacute THORN szlig agrave aacute acirc atilde auml aring aelig ccedil egrave eacute ecirc euml igrave iacute icirc iuml eth ntilde ograve oacute ocirc otilde ouml divide oslash ugrave uacute ucirc uuml yacute thorn yuml'.split(' ');
const GREEK_UPPER = 'Alpha Beta Gamma Delta Epsilon Zeta Eta Theta Iota Kappa Lambda Mu Nu Xi Omicron Pi Rho'.split(' '); // U+0391..U+03A1
const GREEK_UPPER2 = 'Sigma Tau Upsilon Phi Chi Psi Omega'.split(' '); // U+03A3..U+03A9 (U+03A2 is unassigned)
const GREEK_LOWER = 'alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu nu xi omicron pi rho sigmaf sigma tau upsilon phi chi psi omega'.split(' '); // U+03B1..U+03C9

const OTHER = {
  quot: 34, amp: 38, apos: 39, lt: 60, gt: 62, OElig: 338, oelig: 339, Scaron: 352, scaron: 353, Yuml: 376, fnof: 402, circ: 710, tilde: 732,
  thetasym: 977, upsih: 978, piv: 982, ensp: 8194, emsp: 8195, thinsp: 8201, zwnj: 8204, zwj: 8205, lrm: 8206, rlm: 8207,
  ndash: 8211, mdash: 8212, lsquo: 8216, rsquo: 8217, sbquo: 8218, ldquo: 8220, rdquo: 8221, bdquo: 8222, dagger: 8224, Dagger: 8225,
  bull: 8226, hellip: 8230, permil: 8240, prime: 8242, Prime: 8243, lsaquo: 8249, rsaquo: 8250, oline: 8254, frasl: 8260, euro: 8364,
  image: 8465, weierp: 8472, real: 8476, trade: 8482, alefsym: 8501, larr: 8592, uarr: 8593, rarr: 8594, darr: 8595, harr: 8596, crarr: 8629,
  lArr: 8656, uArr: 8657, rArr: 8658, dArr: 8659, hArr: 8660, forall: 8704, part: 8706, exist: 8707, empty: 8709, nabla: 8711, isin: 8712,
  notin: 8713, ni: 8715, prod: 8719, sum: 8721, minus: 8722, lowast: 8727, radic: 8730, prop: 8733, infin: 8734, ang: 8736, and: 8743, or: 8744,
  cap: 8745, cup: 8746, int: 8747, there4: 8756, sim: 8764, cong: 8773, asymp: 8776, ne: 8800, equiv: 8801, le: 8804, ge: 8805, sub: 8834,
  sup: 8835, nsub: 8836, sube: 8838, supe: 8839, oplus: 8853, otimes: 8855, perp: 8869, sdot: 8901, lceil: 8968, rceil: 8969, lfloor: 8970,
  rfloor: 8971, lang: 0x27e8, rang: 0x27e9, loz: 9674, spades: 9824, clubs: 9827, hearts: 9829, diams: 9830,
};

/** name -> code point */
export const ENTITY_CODEPOINTS = { ...OTHER };
LATIN1.forEach((n, i) => { ENTITY_CODEPOINTS[n] = 160 + i; });
GREEK_UPPER.forEach((n, i) => { ENTITY_CODEPOINTS[n] = 913 + i; });
GREEK_UPPER2.forEach((n, i) => { ENTITY_CODEPOINTS[n] = 931 + i; });
GREEK_LOWER.forEach((n, i) => { ENTITY_CODEPOINTS[n] = 945 + i; });

/** name -> character */
export const NAMED = Object.fromEntries(Object.entries(ENTITY_CODEPOINTS).map(([n, c]) => [n, String.fromCodePoint(c)]));

/** character -> preferred name (the first name defined for it). */
export const NAME_BY_CHAR = (() => {
  const m = new Map();
  for (const [n, ch] of Object.entries(NAMED)) if (!m.has(ch)) m.set(ch, n);
  return m;
})();

// Numeric references 128..159 mean the Windows-1252 characters in browsers (HTML spec "numeric character reference end state").
const WIN1252 = [0x20ac, 0, 0x201a, 0x192, 0x201e, 0x2026, 0x2020, 0x2021, 0x2c6, 0x2030, 0x160, 0x2039, 0x152, 0, 0x17d, 0, 0, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014, 0x2dc, 0x2122, 0x161, 0x203a, 0x153, 0, 0x17e, 0x178];
// Legacy upper-case spellings that HTML5 also accepts.
const UPPER_ALIASES = new Set(['AMP', 'LT', 'GT', 'QUOT', 'COPY', 'REG']);

/** Code point for a numeric reference value, or null when it is not a usable character. */
export function numericCodePoint(code) {
  if (!Number.isFinite(code) || code <= 0 || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) return null;
  if (code >= 128 && code <= 159 && WIN1252[code - 128]) return WIN1252[code - 128];
  return code;
}

const REF_RE = /&(#[xX][0-9a-fA-F]+|#\d+|[A-Za-z][A-Za-z0-9]*);/g;

/**
 * Decode character references that end with ";". Unknown names and invalid numbers are left unchanged.
 * @param {string} s
 * @param {(ref:{entity:string, char:string|null, codePoint:number|null, index:number, kind:'named'|'numeric', valid:boolean}) => void} [onRef] called for every reference found
 */
export function decodeHtmlEntities(s, onRef) {
  if (!s || !s.includes('&')) return s || '';
  return s.replace(REF_RE, (m, e, index) => {
    const kind = e[0] === '#' ? 'numeric' : 'named';
    let char;
    if (kind === 'numeric') {
      const cp = numericCodePoint(e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10));
      char = cp === null ? null : String.fromCodePoint(cp);
    } else {
      char = NAMED[e] ?? (UPPER_ALIASES.has(e) ? NAMED[e.toLowerCase()] : null) ?? null;
    }
    onRef?.({ entity: m, char, codePoint: char === null ? null : char.codePointAt(0), index, kind, valid: char !== null });
    return char ?? m;
  });
}

const isLoneSurrogate = (ch) => ch.length === 1 && ch.charCodeAt(0) >= 0xd800 && ch.charCodeAt(0) <= 0xdfff;

/** Number of unpaired surrogate code units in `s`. */
export function countLoneSurrogates(s) {
  let n = 0;
  for (const ch of s) if (isLoneSurrogate(ch)) n++;
  return n;
}

/**
 * Encode text as character references.
 * scope 'markup': only & < > " ' ; 'non-ascii': markup characters plus everything above U+007F;
 * 'all': everything except ASCII letters, digits, space and line breaks.
 * Named references are used where one exists, otherwise decimal or hex numeric references.
 */
export function encodeHtmlEntities(s, { scope = 'markup', numeric = 'decimal' } = {}) {
  let out = '';
  for (const raw of s) {
    // A half of a surrogate pair (a cut-off emoji) is not a character. Writing &#55357; would be an invalid reference, so
    // it becomes U+FFFD, as TextEncoder and HTML parsers treat it; countLoneSurrogates lets callers tell the user.
    const ch = isLoneSurrogate(raw) ? '\uFFFD' : raw;
    const cp = ch.codePointAt(0);
    const markup = ch === '&' || ch === '<' || ch === '>' || ch === '"' || ch === "'";
    const plain = /^[A-Za-z0-9 \n\r\t]$/.test(ch);
    const wanted = scope === 'all' ? !plain : scope === 'non-ascii' ? markup || cp > 0x7f : markup;
    if (!wanted) { out += ch; continue; }
    // &apos; is not defined in HTML 4 and old parsers ignore it, so the numeric form is the portable one.
    const name = ch === "'" ? null : NAME_BY_CHAR.get(ch);
    out += name ? `&${name};` : numeric === 'hex' ? `&#x${cp.toString(16).toUpperCase()};` : `&#${cp};`;
  }
  return out;
}
