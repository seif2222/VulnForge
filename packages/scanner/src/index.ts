export { extractFunctions, type FunctionDef, type CallSite } from './extract.js';
export { blankNonCode } from './lex.js';
export {
  buildProjectIndex,
  SOURCE_EXTENSIONS,
  type FunctionNode,
  type IndexOptions,
  type ProjectIndex,
  type ProjectMap,
  type SinkHit,
} from './project-map.js';
export { buildFunctionContext, type ContextOptions, type FunctionContext } from './context.js';
export { rankLeads, type Lead } from './rank.js';
export { SINKS, INPUT_SOURCES, type SinkRule } from './sinks.js';
