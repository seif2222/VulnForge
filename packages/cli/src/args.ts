import { ECOSYSTEMS, SEVERITIES, type Ecosystem, type Severity } from '@vulnforge/core';

export interface AnalyzeFlags {
  readonly command: 'analyze';
  readonly path: string;
  readonly out: string;
  readonly format: 'table' | 'json';
  readonly offline: boolean;
  readonly cacheDir: string | null;
  readonly ignoreIds: readonly string[];
  readonly ignoreFile: string | null;
  readonly ecosystem: Ecosystem | null;
  readonly failOn: Severity | null;
  readonly failOnUnresolved: boolean;
  readonly allowIncomplete: boolean;
  readonly quiet: boolean;
  readonly noColor: boolean;
  /** Opt-in Forge steps. Never on by default. */
  readonly explain: boolean;
  readonly suggest: boolean;
}

export interface SourceFlags {
  readonly path: string;
  readonly out: string;
  readonly threshold: number;
}

export interface MapFlags {
  readonly path: string;
  readonly out: string;
  readonly top: number;
  readonly includeTests: boolean;
  readonly functionName: string | null;
  readonly semgrep: boolean;
  readonly codeql: boolean;
  readonly sarif: readonly string[];
  readonly forge: boolean;
  readonly forgeTop: number;
  readonly forgeContext: boolean;
}

export interface VerifyFlags {
  readonly path: string;
  readonly harness: string;
  readonly inputs: readonly string[];
  readonly stdin: boolean;
  readonly wsl: boolean;
  readonly compiler: string | null;
  readonly out: string;
  /** Rebuild with gcov and report how much of each file the inputs executed. */
  readonly coverage: boolean;
}

export interface FuzzFlags {
  readonly path: string;
  readonly functionName: string | null;
  readonly leads: number;
  readonly iterations: number;
  readonly seed: number;
  readonly wsl: boolean;
  readonly compiler: string | null;
  readonly out: string;
  /** A harness you wrote: its main() reads the input file in argv[1]. */
  readonly harness: string | null;
  /** Rebuild with gcov and report how much of the project the campaign reached. */
  readonly coverage: boolean;
  /** Folder of seed inputs for --harness. */
  readonly seeds: string | null;
  /** Project files or folders (trailing / for folders) to leave out of the build. */
  readonly exclude: readonly string[];
}

export interface AuditFlags {
  readonly path: string;
  readonly out: string;
  readonly top: number;
  readonly includeTests: boolean;
  readonly semgrep: boolean;
  readonly codeql: boolean;
  readonly sarif: readonly string[];
  readonly forge: boolean;
  /** A scores file written by a batch run, attached without a model endpoint. */
  readonly forgeScores: string | null;
  readonly fuzz: number;
  readonly iterations: number;
  readonly seed: number;
  readonly wsl: boolean;
  readonly compiler: string | null;
  /** Ask osv.dev whether each finding is already recorded. Off with --no-osv. */
  readonly osv: boolean;
  /** Extra package names to ask osv.dev about, beyond the folder and remote names. */
  readonly osvNames: readonly string[];
  /** No network: the osv.dev check is skipped and every finding stays unclassified. */
  readonly offline: boolean;
}

export type ParsedArgs =
  | { readonly kind: 'audit'; readonly flags: AuditFlags }
  | { readonly kind: 'fuzz'; readonly flags: FuzzFlags }
  | { readonly kind: 'verify'; readonly flags: VerifyFlags }
  | { readonly kind: 'map'; readonly flags: MapFlags }
  | { readonly kind: 'source'; readonly flags: SourceFlags }
  | { readonly kind: 'analyze'; readonly flags: AnalyzeFlags }
  | { readonly kind: 'dashboard'; readonly flags: DashboardFlags }
  | { readonly kind: 'ui'; readonly flags: UiFlags }
  | { readonly kind: 'help' }
  | { readonly kind: 'version' }
  | { readonly kind: 'bare' }
  | { readonly kind: 'usage-error'; readonly message: string };

export interface DashboardFlags {
  readonly command: 'dashboard';
  /** Optional report file served at startup; validated once when the server boots. */
  readonly reportPath: string | null;
  /** Optional audit report (`vulnforge.audit/2`) the dashboard renders at startup. */
  readonly auditPath: string | null;
  /** Forge scores file the dashboard's own audits import; no model, no GPU. */
  readonly forgeScores: string | null;
  readonly port: number | null;
  readonly quiet: boolean;
}

export interface UiFlags {
  readonly command: 'ui';
  /** Optional report file opened in the TUI at startup; validated once on load. */
  readonly reportPath: string | null;
}

const VALUE_FLAGS = [
  '--out',
  '--format',
  '--cache-dir',
  '--ignore',
  '--ignore-file',
  '--ecosystem',
  '--fail-on',
] as const;

const BOOLEAN_FLAGS = [
  '--offline',
  '--explain',
  '--suggest',
  '--fail-on-unresolved',
  '--allow-incomplete',
  '--quiet',
  '--no-color',
] as const;

function usageError(message: string): ParsedArgs {
  return { kind: 'usage-error', message };
}

/** Parses argv (already stripped of node + script). Never throws. */
export function parseArgs(argv: readonly string[]): ParsedArgs {
  const [first, ...rest] = argv;

  if (first === undefined) {
    return { kind: 'bare' };
  }
  if (first === 'help' || first === '--help' || first === '-h') {
    return { kind: 'help' };
  }
  if (first === '--version' || first === '-v' || first === 'version') {
    return { kind: 'version' };
  }
  if (first === 'audit') {
    const flags = {
      path: '.',
      out: 'vulnforge-audit',
      top: 10,
      includeTests: false,
      semgrep: false,
      codeql: false,
      sarif: [] as string[],
      forge: false,
      forgeScores: null as string | null,
      fuzz: 0,
      iterations: 200,
      seed: 1,
      wsl: false,
      compiler: null as string | null,
      osv: true,
      osvNames: [] as string[],
      offline: false,
    };
    let hasPath = false;
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i] as string;
      if (
        [
          '--out',
          '--top',
          '--sarif',
          '--fuzz',
          '--iterations',
          '--seed',
          '--compiler',
          '--osv-package',
          '--forge-scores',
        ].includes(arg)
      ) {
        const value = rest[++i];
        if (value === undefined || value.trim() === '' || value.startsWith('--'))
          return usageError(`${arg} needs a value`);
        if (arg === '--out') flags.out = value;
        else if (arg === '--sarif') flags.sarif.push(value);
        else if (arg === '--compiler') flags.compiler = value;
        else if (arg === '--osv-package') flags.osvNames.push(value);
        else if (arg === '--forge-scores') flags.forgeScores = value;
        else {
          const n = Number.parseInt(value, 10);
          if (!Number.isInteger(n) || n < 0 || (arg !== '--seed' && arg !== '--fuzz' && n < 1))
            return usageError(`${arg} needs a whole number`);
          if (arg === '--top') flags.top = n;
          else if (arg === '--fuzz') flags.fuzz = n;
          else if (arg === '--iterations') flags.iterations = Math.min(n, 5000);
          else flags.seed = n;
        }
      } else if (arg === '--include-tests') flags.includeTests = true;
      else if (arg === '--semgrep') flags.semgrep = true;
      else if (arg === '--codeql') flags.codeql = true;
      else if (arg === '--forge') flags.forge = true;
      else if (arg === '--wsl') flags.wsl = true;
      else if (arg === '--no-osv') flags.osv = false;
      else if (arg === '--offline') flags.offline = true;
      else if (arg.startsWith('-')) return usageError(`unknown audit flag: ${arg}`);
      else if (hasPath) return usageError('audit takes one project path');
      else {
        flags.path = arg;
        hasPath = true;
      }
    }
    if (flags.forge && flags.forgeScores !== null) {
      return usageError('--forge and --forge-scores cannot be combined');
    }
    return { kind: 'audit', flags };
  }
  if (first === 'fuzz') {
    let path = '.';
    let hasPath = false;
    let functionName: string | null = null;
    let leads = 5;
    let iterations = 200;
    let seed = 1;
    let wsl = false;
    let compiler: string | null = null;
    let harness: string | null = null;
    let seeds: string | null = null;
    const exclude: string[] = [];
    let out = 'fuzz-report.json';
    let coverage = false;
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i] as string;
      if (
        [
          '--function',
          '--leads',
          '--iterations',
          '--seed',
          '--compiler',
          '--out',
          '--harness',
          '--seeds',
          '--exclude',
        ].includes(arg)
      ) {
        const value = rest[++i];
        if (value === undefined || value.trim() === '' || value.startsWith('--'))
          return usageError(`${arg} needs a value`);
        if (arg === '--function') functionName = value;
        else if (arg === '--compiler') compiler = value;
        else if (arg === '--out') out = value;
        else if (arg === '--harness') harness = value;
        else if (arg === '--seeds') seeds = value;
        else if (arg === '--exclude') exclude.push(value.replace(/\\/g, '/'));
        else {
          const n = Number.parseInt(value, 10);
          if (!Number.isInteger(n) || n < 0 || (arg !== '--seed' && n < 1))
            return usageError(`${arg} needs a positive whole number`);
          if (arg === '--leads') leads = n;
          else if (arg === '--iterations') iterations = Math.min(n, 5000);
          else seed = n;
        }
      } else if (arg === '--wsl') wsl = true;
      else if (arg === '--coverage') coverage = true;
      else if (arg.startsWith('-')) return usageError(`unknown fuzz flag: ${arg}`);
      else if (hasPath) return usageError('fuzz takes one project path');
      else {
        path = arg;
        hasPath = true;
      }
    }
    if (harness !== null && functionName !== null)
      return usageError('fuzz takes either --harness or --function, not both');
    return {
      kind: 'fuzz',
      flags: {
        path,
        functionName,
        leads,
        iterations,
        coverage,
        seed,
        wsl,
        compiler,
        out,
        harness,
        seeds,
        exclude,
      },
    };
  }
  if (first === 'verify') {
    let path = '.';
    let hasPath = false;
    let harness: string | null = null;
    const inputs: string[] = [];
    let stdin = false;
    let wsl = false;
    let compiler: string | null = null;
    let out = 'verify-report.json';
    let coverage = false;
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i] as string;
      if (['--harness', '--input', '--compiler', '--out'].includes(arg)) {
        const value = rest[++i];
        if (value === undefined || value.trim() === '' || value.startsWith('--'))
          return usageError(`${arg} needs a value`);
        if (arg === '--harness') harness = value;
        else if (arg === '--input') inputs.push(value);
        else if (arg === '--compiler') compiler = value;
        else out = value;
      } else if (arg === '--stdin') stdin = true;
      else if (arg === '--wsl') wsl = true;
      else if (arg === '--coverage') coverage = true;
      else if (arg.startsWith('-')) return usageError(`unknown verify flag: ${arg}`);
      else if (hasPath) return usageError('verify takes one project path');
      else {
        path = arg;
        hasPath = true;
      }
    }
    if (harness === null)
      return usageError(
        'verify needs --harness <file.c> (a main() that feeds the input to the code under test)',
      );
    if (inputs.length === 0) return usageError('verify needs at least one --input <file>');
    return {
      kind: 'verify',
      flags: { path, harness, inputs, stdin, wsl, compiler, out, coverage },
    };
  }
  if (first === 'map') {
    let path = '.';
    let hasPath = false;
    let out = 'project-map.json';
    let top = 15;
    let includeTests = false;
    let functionName: string | null = null;
    let semgrep = false;
    let codeql = false;
    const sarif: string[] = [];
    let forge = false;
    let forgeTop = 20;
    let forgeContext = false;
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i] as string;
      if (
        arg === '--out' ||
        arg === '--top' ||
        arg === '--function' ||
        arg === '--sarif' ||
        arg === '--forge-top'
      ) {
        const value = rest[++i];
        if (value === undefined || value.trim() === '' || value.startsWith('--'))
          return usageError(`${arg} needs a value`);
        if (arg === '--out') out = value;
        else if (arg === '--function') functionName = value;
        else if (arg === '--sarif') sarif.push(value);
        else if (arg === '--forge-top') {
          forgeTop = Number.parseInt(value, 10);
          if (!Number.isInteger(forgeTop) || forgeTop < 1)
            return usageError('--forge-top needs a positive number');
        } else {
          top = Number.parseInt(value, 10);
          if (!Number.isInteger(top) || top < 1) return usageError('--top needs a positive number');
        }
      } else if (arg === '--include-tests') includeTests = true;
      else if (arg === '--semgrep') semgrep = true;
      else if (arg === '--forge') forge = true;
      else if (arg === '--forge-context') forgeContext = true;
      else if (arg === '--codeql') codeql = true;
      else if (arg.startsWith('-')) return usageError(`unknown map flag: ${arg}`);
      else if (hasPath) return usageError('map takes one project path');
      else {
        path = arg;
        hasPath = true;
      }
    }
    return {
      kind: 'map',
      flags: {
        path,
        out,
        top,
        includeTests,
        functionName,
        semgrep,
        codeql,
        sarif,
        forge,
        forgeTop,
        forgeContext,
      },
    };
  }
  if (first === 'source') {
    let path = '.';
    let hasPath = false;
    let out = 'forge-source-report.json';
    let threshold = 0;
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i] as string;
      if (arg === '--out' || arg === '--threshold') {
        const value = rest[++i];
        if (value === undefined || value.trim() === '' || value.startsWith('--'))
          return usageError(`${arg} needs a value`);
        if (arg === '--out') out = value;
        else {
          threshold = Number(value);
          if (!Number.isFinite(threshold))
            return usageError('--threshold needs a finite logit margin');
        }
      } else if (arg.startsWith('-')) return usageError(`unknown source flag: ${arg}`);
      else if (hasPath) return usageError('source takes one project path');
      else {
        path = arg;
        hasPath = true;
      }
    }
    return { kind: 'source', flags: { path, out, threshold } };
  }
  if (first === 'ui') {
    let reportPath: string | null = null;
    for (const arg of rest) {
      if (arg.startsWith('-')) {
        return usageError(`unknown ui flag: ${arg}`);
      }
      if (reportPath !== null) {
        return usageError('ui takes at most one report file');
      }
      reportPath = arg;
    }
    return { kind: 'ui', flags: { command: 'ui', reportPath } };
  }
  if (first === 'dashboard') {
    let reportPath: string | null = null;
    let auditPath: string | null = null;
    let forgeScores: string | null = null;
    let port: number | null = null;
    let quiet = false;
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (arg === '--quiet') {
        quiet = true;
      } else if (arg === '--audit') {
        const value = rest[++i];
        if (value === undefined || value.startsWith('-')) {
          return usageError('--audit needs a path to an audit JSON file');
        }
        if (auditPath !== null) {
          return usageError('--audit takes one file');
        }
        auditPath = value;
      } else if (arg === '--forge-scores') {
        const value = rest[++i];
        if (value === undefined || value.startsWith('-')) {
          return usageError('--forge-scores needs a path to a scores JSON file');
        }
        if (forgeScores !== null) {
          return usageError('--forge-scores takes one file');
        }
        forgeScores = value;
      } else if (arg === '--port') {
        const value = rest[++i];
        const parsed = value === undefined ? Number.NaN : Number.parseInt(value, 10);
        if (!Number.isInteger(parsed) || parsed < 0 || parsed > 65535) {
          return usageError('--port needs a port number (0-65535; 0 picks a free port)');
        }
        port = parsed;
      } else if (arg !== undefined && arg.startsWith('-')) {
        return usageError(`unknown dashboard flag: ${arg}`);
      } else if (arg !== undefined && reportPath === null) {
        reportPath = arg;
      } else {
        return usageError('dashboard takes at most one report file');
      }
    }
    return {
      kind: 'dashboard',
      flags: { command: 'dashboard', reportPath, auditPath, forgeScores, port, quiet },
    };
  }
  if (first !== 'analyze' && first !== 'scan') {
    return usageError(`unknown command: ${first}`);
  }

  const ignoreIds: string[] = [];
  let path: string | null = null;
  let out = 'report.json';
  let format: 'table' | 'json' = 'table';
  let offline = false;
  let cacheDir: string | null = null;
  let ignoreFile: string | null = null;
  let ecosystem: Ecosystem | null = null;
  let failOn: Severity | null = null;
  let failOnUnresolved = false;
  let allowIncomplete = false;
  let quiet = false;
  let noColor = false;
  let explain = false;
  let suggest = false;

  // Support both `--flag value` and `--flag=value`.
  const expanded: string[] = [];
  for (const arg of rest) {
    const eq = arg.indexOf('=');
    if (arg.startsWith('--') && eq > 2) {
      expanded.push(arg.slice(0, eq), arg.slice(eq + 1));
    } else {
      expanded.push(arg);
    }
  }

  for (let i = 0; i < expanded.length; i += 1) {
    const arg = expanded[i] as string;

    if (arg === '--help' || arg === '-h') {
      return { kind: 'help' };
    }

    if ((VALUE_FLAGS as readonly string[]).includes(arg)) {
      const value = expanded[i + 1];
      if (value === undefined || value.startsWith('--')) {
        return usageError(`flag ${arg} needs a value`);
      }
      i += 1;
      switch (arg) {
        case '--out':
          out = value;
          break;
        case '--format':
          if (value !== 'table' && value !== 'json') {
            return usageError(`--format must be table or json, got: ${value}`);
          }
          format = value;
          break;
        case '--cache-dir':
          cacheDir = value;
          break;
        case '--ignore':
          ignoreIds.push(value);
          break;
        case '--ignore-file':
          ignoreFile = value;
          break;
        case '--ecosystem':
          if (!(ECOSYSTEMS as readonly string[]).includes(value)) {
            return usageError(`--ecosystem must be ${ECOSYSTEMS.join(' or ')}, got: ${value}`);
          }
          ecosystem = value as Ecosystem;
          break;
        case '--fail-on':
          if (!(SEVERITIES as readonly string[]).includes(value)) {
            return usageError(`--fail-on must be one of ${SEVERITIES.join(', ')}, got: ${value}`);
          }
          failOn = value as Severity;
          break;
      }
      continue;
    }

    if ((BOOLEAN_FLAGS as readonly string[]).includes(arg)) {
      switch (arg) {
        case '--offline':
          offline = true;
          break;
        case '--fail-on-unresolved':
          failOnUnresolved = true;
          break;
        case '--allow-incomplete':
          allowIncomplete = true;
          break;
        case '--quiet':
          quiet = true;
          break;
        case '--no-color':
          noColor = true;
          break;
        case '--explain':
          explain = true;
          break;
        case '--suggest':
          suggest = true;
          break;
      }
      continue;
    }

    if (arg.startsWith('-')) {
      return usageError(`unknown flag: ${arg}`);
    }

    if (path !== null) {
      return usageError(`unexpected extra argument: ${arg}`);
    }
    path = arg;
  }

  return {
    kind: 'analyze',
    flags: {
      command: 'analyze',
      path: path ?? '.',
      out,
      format,
      offline,
      cacheDir,
      ignoreIds,
      ignoreFile,
      ecosystem,
      failOn,
      failOnUnresolved,
      allowIncomplete,
      quiet,
      noColor,
      explain,
      suggest,
    },
  };
}
