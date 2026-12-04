/**
 * What a risky call's arguments actually say.
 *
 * The ranker used to print one fixed sentence per sink ("copy size may come from
 * input") whether or not the call had anything to do with input. That sentence
 * was a possibility, not evidence, and reviewing the leads on real projects
 * showed most of them were benign. This reads the argument text instead, follows
 * one or two local assignments in the same function, and says what it can see.
 */

/** Which argument of a format-string call holds the format. */
const FORMAT_ARG: ReadonlyMap<string, number> = new Map([
  ['printf', 0],
  ['fprintf', 1],
  ['snprintf', 2],
  ['syslog', 1],
]);

/** Split call arguments at top-level commas, keeping quoted text and nesting intact. */
export function splitArgs(args: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let cur = '';
  let quote: string | null = null;
  for (let i = 0; i < args.length; i += 1) {
    const ch = args[i] ?? '';
    if (quote !== null) {
      cur += ch;
      if (ch === '\\') {
        cur += args[i + 1] ?? '';
        i += 1;
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') depth += 1;
    if (ch === ')' || ch === ']' || ch === '}') depth -= 1;
    if (ch === ',' && depth === 0) {
      out.push(cur.trim());
      cur = '';
      continue;
    }
    cur += ch;
  }
  if (cur.trim() !== '') out.push(cur.trim());
  return out;
}

/**
 * True when the format argument is a string literal, as in printf("done"). Such
 * a call cannot be a format-string bug on its own, so it is not a CWE-134 lead.
 */
export function formatIsLiteral(sink: string, args: string): boolean {
  const index = FORMAT_ARG.get(sink);
  if (index === undefined) return false;
  const arg = splitArgs(args)[index];
  return arg !== undefined && /^(?:u8|u|U|L)?"/.test(arg);
}

/** The parameter names of a C function, in order. `void` and unnamed parameters are dropped. */
export function parameterNames(params: readonly string[]): string[] {
  const out: string[] = [];
  for (const raw of params) {
    const text = raw.replace(/\s+/g, ' ').trim();
    if (text === '' || text === 'void') continue;
    const pointer = /\(\s*\*\s*([A-Za-z_]\w*)\s*\)/.exec(text);
    if (pointer !== null && pointer[1] !== undefined) {
      out.push(pointer[1]);
      continue;
    }
    const match = /([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*$/.exec(text);
    if (match !== null && match[1] !== undefined && match[1] !== 'void') out.push(match[1]);
  }
  return out;
}

/** Where a size argument comes from, as far as the call text shows. */
export type SizeSource =
  'constant' | 'destination-size' | 'source-length' | 'parameter' | 'untraced';

export interface SizeReading {
  readonly source: SizeSource;
  /** The sentence the report prints for this call. */
  readonly why: string;
  /** Multiplier on the sink's base weight. */
  readonly weight: number;
}

interface SizeSpec {
  readonly index: number;
  readonly destIndex?: number;
  readonly srcIndex?: number;
  readonly what: 'copy' | 'allocation';
}

const SIZE_ARG: ReadonlyMap<string, SizeSpec> = new Map([
  ['memcpy', { index: 2, destIndex: 0, srcIndex: 1, what: 'copy' }],
  ['memmove', { index: 2, destIndex: 0, srcIndex: 1, what: 'copy' }],
  ['strncpy', { index: 2, destIndex: 0, srcIndex: 1, what: 'copy' }],
  ['strncat', { index: 2, destIndex: 0, srcIndex: 0, what: 'copy' }],
  ['alloca', { index: 0, what: 'allocation' }],
  ['malloc', { index: 0, what: 'allocation' }],
  ['calloc', { index: 0, what: 'allocation' }],
  ['realloc', { index: 1, what: 'allocation' }],
]);

const CONSTANT_RE = /^(?:0[xX][0-9a-fA-F]+|\d+)[uUlL]*$/;
const SIZEOF_TYPE =
  /sizeof\s*\(?\s*(?:struct\s+\w+|union\s+\w+|enum\s+\w+|unsigned\b[^()]*|signed\b[^()]*|long\b|short\b|int\b|char\b|float\b|double\b|size_t\b|void\b|\w+_t\b)\s*\)?/g;
const CAST = /\(\s*(?:size_t|int|unsigned|long|char|short)\s*\)/g;
const IDENTIFIER_RE = /^[A-Za-z_]\w*$/;

/**
 * True only when the whole expression is arithmetic over numbers and sizeof of a
 * type. `sizeof(char) * (chars + 1)` is not a constant: `chars` is a value.
 */
function isConstant(text: string): boolean {
  if (CONSTANT_RE.test(text)) return true;
  if (!text.includes('sizeof')) return false;
  const rest = text
    .replace(SIZEOF_TYPE, '1')
    .replace(CAST, '')
    .replace(/[0-9uUlLxXa-fA-F+*/%()\-\s]/g, '');
  return rest === '';
}

function escape(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** `sizeof(x)` or `strlen(x)` for one argument expression. */
function tiedTo(size: string, arg: string | undefined, call: 'sizeof' | 'length'): boolean {
  if (arg === undefined) return false;
  const name = escape(arg.replace(/^&/, '').trim());
  if (name === '') return false;
  if (call === 'sizeof') {
    return new RegExp(`sizeof\\s*\\(?\\s*${name}\\s*\\)?`).test(size);
  }
  return new RegExp(`(?:strlen|strnlen|wcslen)\\s*\\(\\s*${name}\\s*(?:,|\\))`).test(size);
}

/** The last plain assignment to `name` in the function body, if there is one. */
function localDefinition(body: string, name: string): string | null {
  const re = new RegExp(`(?<![=!<>+\\-*/%&|^])\\b${escape(name)}\\s*=\\s*([^;=\\n]+);`, 'g');
  let last: string | null = null;
  for (const match of body.matchAll(re)) {
    last = match[1] === undefined ? null : match[1].replace(/\s+/g, ' ').trim();
  }
  return last;
}

const HOPS = 2;

function classify(
  text: string,
  display: string,
  dest: string | undefined,
  src: string | undefined,
  params: readonly string[],
  body: string,
  hops: number,
  noun: string,
): SizeReading {
  if (isConstant(text)) {
    return {
      source: 'constant',
      why: `${noun} is a constant (${display}), not input`,
      weight: 0.25,
    };
  }
  if (tiedTo(text, dest, 'sizeof')) {
    return {
      source: 'destination-size',
      why: `${noun} is the destination's own size (${display}), so the copy cannot overrun it`,
      weight: 0.25,
    };
  }
  if (tiedTo(text, src, 'length') || tiedTo(text, src, 'sizeof')) {
    return {
      source: 'source-length',
      why: `${noun} is the source buffer's own length (${display}), so only a smaller destination would overflow`,
      weight: 0.5,
    };
  }
  for (const name of parameterNames(params)) {
    if (new RegExp(`\\b${escape(name)}\\b`).test(text)) {
      return {
        source: 'parameter',
        why: `${noun} uses parameter ${name} (${display})`,
        weight: 1,
      };
    }
  }
  if (hops > 0 && IDENTIFIER_RE.test(text) && body !== '') {
    const defined = localDefinition(body, text);
    if (defined !== null) {
      return classify(defined, `${text} = ${defined}`, dest, src, params, body, hops - 1, noun);
    }
  }
  return {
    source: 'untraced',
    why: `${noun} is computed locally (${display}); the audit did not trace where it comes from`,
    weight: 1,
  };
}

/**
 * Read a size argument and say what it is. A constant or the destination's own
 * sizeof cannot overrun anything; the source buffer's own length can only
 * overrun a destination that is smaller; a parameter is the case worth ranking;
 * anything else is reported as untraced rather than as input. A bare local name
 * is followed through up to two assignments in the same function.
 */
export function readSize(
  sink: string,
  args: string,
  rawParams: readonly string[],
  body = '',
): SizeReading | null {
  const spec = SIZE_ARG.get(sink);
  if (spec === undefined) return null;
  const list = splitArgs(args);
  const raw = list[spec.index];
  const noun = spec.what === 'copy' ? 'copy size' : 'allocation size';
  if (raw === undefined) {
    return { source: 'untraced', why: `${noun} is not visible in the call`, weight: 1 };
  }
  const size = raw.replace(/\s+/g, ' ').trim();
  const dest = spec.destIndex === undefined ? undefined : list[spec.destIndex];
  const src = spec.srcIndex === undefined ? undefined : list[spec.srcIndex];
  return classify(size, size, dest, src, rawParams, body, HOPS, noun);
}
