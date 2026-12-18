import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';

const NOTEBOOK = new URL('../../../scripts/forge_score_colab.ipynb', import.meta.url);
const SCRIPT = new URL('../../../scripts/forge_score_functions.py', import.meta.url);

interface Cell {
  readonly cell_type: string;
  readonly source: readonly string[];
}

interface Notebook {
  readonly nbformat: number;
  readonly cells: readonly Cell[];
}

function notebook(): Notebook {
  return JSON.parse(readFileSync(NOTEBOOK, 'utf8')) as Notebook;
}

function text(cell: Cell): string {
  return Array.isArray(cell.source) ? cell.source.join('') : '';
}

/** Flags the scorer script accepts. */
function scriptFlags(): Set<string> {
  const source = readFileSync(SCRIPT, 'utf8');
  const flags = new Set<string>();
  for (const match of source.matchAll(/add_argument\(\s*"(--[a-z-]+)"/g)) {
    if (match[1] !== undefined) flags.add(match[1]);
  }
  return flags;
}

describe('Colab scoring notebook', () => {
  it('is a readable nbformat 4 notebook', () => {
    const data = notebook();
    expect(data.nbformat).toBe(4);
    expect(data.cells.length).toBeGreaterThan(5);
    expect(data.cells.some((cell) => cell.cell_type === 'code')).toBe(true);
  });

  it('only passes flags the scorer script accepts', () => {
    const known = scriptFlags();
    expect(known.size).toBeGreaterThan(5);
    const used = new Set<string>();
    for (const cell of notebook().cells) {
      if (cell.cell_type !== 'code') continue;
      for (const line of text(cell).split('\n')) {
        if (!line.includes('forge_score_functions.py')) continue;
        for (const match of line.matchAll(/--[a-z-]+/g)) used.add(match[0]);
      }
    }
    expect([...used].filter((flag) => !known.has(flag))).toEqual([]);
    expect(used.has('--adapter')).toBe(true);
    expect(used.has('--map')).toBe(true);
  });

  it('names a mode that needs no evidence file', () => {
    const lines = notebook()
      .cells.filter((cell) => cell.cell_type === 'code')
      .flatMap((cell) => text(cell).split('\n'))
      .filter((line) => line.includes('forge_score_functions.py'));
    expect(lines.length).toBeGreaterThan(0);
    for (const line of lines) {
      if (line.includes('--evidence')) continue;
      // The scorer defaults to --mode both (arm C), which exits with
      // "--mode both needs --evidence" when no evidence file is passed.
      expect(line).toContain('--mode code');
    }
  });

  it('tells the reader how to import the file into an audit', () => {
    const prose = notebook()
      .cells.filter((cell) => cell.cell_type === 'markdown')
      .map(text)
      .join('\n');
    expect(prose).toContain('--forge-scores');
    expect(prose).toContain('dashboard --audit');
  });
});
