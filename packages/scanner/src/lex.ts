/**
 * Replaces comments, string/char literal contents and preprocessor lines with
 * spaces. Newlines and string quotes are kept, so offsets and line numbers of
 * the cleaned text match the original source exactly.
 */
export function blankNonCode(src: string): string {
  const out = src.split('');
  const n = src.length;
  let i = 0;
  let lineStart = true;
  const blank = (from: number, to: number): void => {
    for (let k = from; k < to; k++) if (out[k] !== '\n') out[k] = ' ';
  };
  while (i < n) {
    const c = src[i] as string;
    const d = src[i + 1];
    if (c === '/' && d === '/') {
      let j = i;
      while (j < n && src[j] !== '\n') j++;
      blank(i, j);
      i = j;
    } else if (c === '/' && d === '*') {
      let j = src.indexOf('*/', i + 2);
      j = j === -1 ? n : j + 2;
      blank(i, j);
      i = j;
    } else if (c === '"' || c === "'") {
      let j = i + 1;
      while (j < n && src[j] !== c && src[j] !== '\n') {
        if (src[j] === '\\') j++;
        j++;
      }
      blank(i + 1, Math.min(j, n));
      i = Math.min(j + 1, n);
      lineStart = false;
    } else if (c === '#' && lineStart) {
      let j = i;
      while (j < n) {
        if (src[j] === '\n') {
          // A CRLF line ends with \r\n, so the continuation check has to look
          // past the \r; otherwise a Windows checkout blanks only the #define
          // line and leaves the macro body as code.
          const prev = src[j - 1] === '\r' ? src[j - 2] : src[j - 1];
          if (prev !== '\\') break;
        }
        j++;
      }
      blank(i, j);
      i = j;
    } else {
      if (c === '\n') lineStart = true;
      else if (c !== ' ' && c !== '\t' && c !== '\r') lineStart = false;
      i++;
    }
  }
  return out.join('');
}

export function lineOf(lineStarts: readonly number[], offset: number): number {
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if ((lineStarts[mid] as number) <= offset) lo = mid;
    else hi = mid - 1;
  }
  return lo + 1;
}

export function computeLineStarts(src: string): number[] {
  const starts = [0];
  for (let i = 0; i < src.length; i++) if (src[i] === '\n') starts.push(i + 1);
  return starts;
}
