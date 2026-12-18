export { extractFunctions, type FunctionDef, type CallSite } from './extract.js';
export { blankNonCode } from './lex.js';
export {
  buildProjectIndex,
  projectProblem,
  SOURCE_EXTENSIONS,
  type FunctionNode,
  type IndexOptions,
  type ProjectIndex,
  type ProjectMap,
  type SinkHit,
} from './project-map.js';
export {
  detectProject,
  DEPENDENCY_MANIFESTS,
  type ProjectDetection,
  type ProjectKind,
} from './detect.js';
export { buildFunctionContext, type ContextOptions, type FunctionContext } from './context.js';
export { rankLeads, attachFindings, type Lead } from './rank.js';
export { SINKS, INPUT_SOURCES, type SinkRule } from './sinks.js';
export {
  parseSemgrepJson,
  parseSarif,
  runSemgrep,
  runCodeql,
  BUNDLED_SEMGREP_RULES,
  defaultExec,
  type ExternalFinding,
  type Exec,
  type ToolRun,
  type RunOptions,
} from './external.js';
export {
  verifyWithSanitizers,
  parseSanitizerReport,
  toWslPath,
  type Frame,
  type InputResult,
  type SanitizerReport,
  type VerifyOptions,
  type VerifyResult,
} from './verify.js';
export {
  scoreLeadsWithForge,
  assertLoopbackEndpoint,
  applyForgeScores,
  parseForgeScoreFile,
  ForgeScoreFileError,
  FORGE_CONTRACT,
  type AppliedForgeScores,
  type ForgeScore,
  type ForgeScoreEntry,
  type ForgeScoreFile,
  type ForgeScoreOptions,
  type ForgeScoreResult,
  type ScoredLead,
} from './forge-score.js';
export { generateHarness, type ArgKind, type HarnessPlan, type HarnessResult } from './harness.js';
export {
  fuzzFunction,
  fuzzCustomHarness,
  readSeedDir,
  type CustomHarnessOptions,
  reachableDangerousCall,
  DANGEROUS_CALLS,
  mutate,
  mulberry32,
  defaultSeeds,
  type FuzzCrash,
  type FuzzOptions,
  type FuzzResult,
} from './fuzz.js';
export {
  runAudit,
  renderAuditMarkdown,
  topLeadOf,
  type AuditFinding,
  type AuditFindingInput,
  type AuditOptions,
  type AuditOsv,
  type AuditOsvAdvisory,
  type AuditOsvCheck,
  type AuditOsvMatch,
  type AuditOsvStatus,
  type AuditReport,
  type AuditTopLead,
  type FindingStatus,
} from './audit.js';
export { scoreSnippet, type HeuristicScore } from './heuristic-score.js';
export { snippetEvidence } from './snippet-evidence.js';
export {
  leadSeverity,
  severityTitle,
  LEAD_SEVERITY_BANDS,
  LEAD_SEVERITIES,
  LEAD_SEVERITY_NOTE,
  type LeadSeverity,
} from './lead-severity.js';
export {
  auditPython,
  findPythonLeads,
  parsePythonFunctions,
  pythonFiles,
  type PyAudit,
  type PyFunction,
  type PyLead,
  type PyRuleId,
} from './python.js';
