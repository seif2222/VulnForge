export interface SinkRule {
  readonly name: string;
  readonly cwe: string;
  readonly weight: number;
  readonly why: string;
}

/** Calls that deserve a closer look. A hit is a lead, never a confirmed finding. */
export const SINKS: readonly SinkRule[] = [
  { name: 'gets', cwe: 'CWE-242', weight: 10, why: 'reads unbounded input' },
  { name: 'strcpy', cwe: 'CWE-120', weight: 7, why: 'copy without a length limit' },
  { name: 'stpcpy', cwe: 'CWE-120', weight: 7, why: 'copy without a length limit' },
  { name: 'strcat', cwe: 'CWE-120', weight: 7, why: 'append without a length limit' },
  { name: 'sprintf', cwe: 'CWE-120', weight: 6, why: 'formatted write without a length limit' },
  { name: 'vsprintf', cwe: 'CWE-120', weight: 6, why: 'formatted write without a length limit' },
  { name: 'scanf', cwe: 'CWE-120', weight: 5, why: 'unbounded %s style read' },
  { name: 'sscanf', cwe: 'CWE-120', weight: 4, why: 'unbounded %s style read' },
  { name: 'fscanf', cwe: 'CWE-120', weight: 4, why: 'unbounded %s style read' },
  { name: 'memcpy', cwe: 'CWE-787', weight: 4, why: 'copy size may come from input' },
  { name: 'memmove', cwe: 'CWE-787', weight: 4, why: 'copy size may come from input' },
  { name: 'strncpy', cwe: 'CWE-170', weight: 3, why: 'may leave the buffer without a terminator' },
  { name: 'strncat', cwe: 'CWE-193', weight: 3, why: 'easy to get the size off by one' },
  { name: 'alloca', cwe: 'CWE-770', weight: 5, why: 'stack allocation sized by input' },
  { name: 'malloc', cwe: 'CWE-190', weight: 2, why: 'size arithmetic can overflow' },
  { name: 'calloc', cwe: 'CWE-190', weight: 2, why: 'size arithmetic can overflow' },
  {
    name: 'realloc',
    cwe: 'CWE-190',
    weight: 3,
    why: 'size arithmetic can overflow, old pointer handling',
  },
  {
    name: 'free',
    cwe: 'CWE-416',
    weight: 2,
    why: 'use after free or double free if the pointer is reused',
  },
  { name: 'system', cwe: 'CWE-78', weight: 9, why: 'runs a shell command' },
  { name: 'popen', cwe: 'CWE-78', weight: 9, why: 'runs a shell command' },
  { name: 'execl', cwe: 'CWE-78', weight: 6, why: 'starts a process' },
  { name: 'execv', cwe: 'CWE-78', weight: 6, why: 'starts a process' },
  { name: 'execvp', cwe: 'CWE-78', weight: 6, why: 'starts a process' },
  { name: 'atoi', cwe: 'CWE-190', weight: 2, why: 'no error checking on conversion' },
  { name: 'atol', cwe: 'CWE-190', weight: 2, why: 'no error checking on conversion' },
  { name: 'strtol', cwe: 'CWE-190', weight: 1, why: 'result used without range check' },
  { name: 'printf', cwe: 'CWE-134', weight: 1, why: 'format string may be attacker controlled' },
  { name: 'fprintf', cwe: 'CWE-134', weight: 1, why: 'format string may be attacker controlled' },
  { name: 'snprintf', cwe: 'CWE-134', weight: 1, why: 'format string may be attacker controlled' },
  { name: 'syslog', cwe: 'CWE-134', weight: 3, why: 'format string may be attacker controlled' },
];

/** Calls that bring outside data in. */
export const INPUT_SOURCES: ReadonlySet<string> = new Set([
  'fgets',
  'fread',
  'read',
  'recv',
  'recvfrom',
  'getenv',
  'scanf',
  'fscanf',
  'sscanf',
  'getline',
  'getc',
  'fgetc',
  'getchar',
  'gets',
  'fopen',
  'open',
  'readline',
  'mmap',
]);

export const SINK_BY_NAME: ReadonlyMap<string, SinkRule> = new Map(SINKS.map((s) => [s.name, s]));
