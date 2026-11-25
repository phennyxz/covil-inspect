import ts from 'typescript';

export interface Location { path: string; line: number; column: number }
export interface Finding { kind: 'capability-reference' | 'text-indicator'; value: string; location: Location; declared?: boolean }
export interface LocalAnalysis { status: 'completed' | 'partial'; findings: Finding[]; coverage: { examined: number; skipped: number }; limitations: string[] }

const MAX_FILE = 1024 * 1024;
const MAX_TOTAL = 8 * 1024 * 1024;
const MAX_FINDINGS = 1024;
const TEXT_EXTENSIONS = /\.(?:txt|md|html?|css|js|mjs|cjs|jsx|ts|tsx|json)$/i;
const CODE_EXTENSIONS = /\.(?:js|mjs|cjs|jsx|ts|tsx)$/i;

// Indicators are contextual clues, never ratings or proof of subject matter.
export const TEXT_DICTIONARY_VERSION = '1.0.0';
const dictionary: ReadonlyArray<readonly [string, RegExp]> = [
  ['violence', /(?<![\p{L}\p{N}_])(?:violência|violencia|violence)(?![\p{L}\p{N}_])/giu],
  ['discrimination', /(?<![\p{L}\p{N}_])(?:racismo|racism|discriminação|discriminacao|discrimination)(?![\p{L}\p{N}_])/giu],
  ['sexuality', /(?<![\p{L}\p{N}_])(?:sexualidade|sexuality)(?![\p{L}\p{N}_])/giu],
  ['drugs', /(?<![\p{L}\p{N}_])(?:drogas|drugs)(?![\p{L}\p{N}_])/giu],
  ['gambling', /(?<![\p{L}\p{N}_])(?:apostas|gambling)(?![\p{L}\p{N}_])/giu],
  ['horror', /(?<![\p{L}\p{N}_])(?:terror|horror)(?![\p{L}\p{N}_])/giu],
];

function location(path: string, text: string, offset: number): Location {
  const before = text.slice(0, offset);
  const lastNewline = before.lastIndexOf('\n');
  return { path, line: before.split('\n').length, column: offset - lastNewline };
}

function analyze(files: ReadonlyMap<string, Buffer>, code: boolean, declared: ReadonlySet<string>): LocalAnalysis {
  const findings: Finding[] = [], limitations = new Set<string>();
  let examined = 0, skipped = 0, total = 0;
  for (const [path, bytes] of files) {
    if (!(code ? CODE_EXTENSIONS : TEXT_EXTENSIONS).test(path)) continue;
    if (bytes.length > MAX_FILE || bytes.length > MAX_TOTAL - total) { skipped++; limitations.add('text_budget_exceeded'); continue; }
    let text: string;
    try { text = new TextDecoder('utf-8', { fatal: true }).decode(bytes); }
    catch { skipped++; limitations.add('invalid_utf8'); continue; }
    total += bytes.length; examined++;
    if (code) {
      const scriptKind = /\.tsx$/i.test(path) ? ts.ScriptKind.TSX : /\.ts$/i.test(path) ? ts.ScriptKind.TS : /\.jsx$/i.test(path) ? ts.ScriptKind.JSX : ts.ScriptKind.JS;
      try {
        const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true, scriptKind);
        const stack: ts.Node[] = [source];
        let nodes = 0;
        while (stack.length) {
          if (++nodes > 200_000) { limitations.add('ast_node_limit'); break; }
          const node = stack.pop()!;
          if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && ts.isIdentifier(node.expression.expression) && node.expression.expression.text === 'covil' && ['has', 'request'].includes(node.expression.name.text)) {
            const arg = node.arguments[0];
            if (arg && ts.isStringLiteral(arg) && arg.text.length <= 128 && /^[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)+$/.test(arg.text)) {
              if (findings.length < MAX_FINDINGS) findings.push({ kind: 'capability-reference', value: arg.text, declared: declared.has(arg.text), location: location(path, text, arg.getStart(source)) });
              else limitations.add('finding_limit');
            } else limitations.add('dynamic_or_invalid_capability_reference');
          }
          ts.forEachChild(node, child => { stack.push(child); });
        }
      } catch { skipped++; limitations.add('parser_failure'); }
    } else {
      for (const [category, pattern] of dictionary) {
        pattern.lastIndex = 0;
        for (const match of text.matchAll(pattern)) {
          if (findings.length < MAX_FINDINGS) findings.push({ kind: 'text-indicator', value: category, location: location(path, text, match.index) });
          else { limitations.add('finding_limit'); break; }
        }
      }
    }
  }
  if (code) limitations.add('static_analysis_cannot_resolve_aliases_dynamic_code_or_inline_scripts');
  else limitations.add('text_indicators_require_context_and_do_not_determine_rating');
  return { status: skipped || limitations.has('finding_limit') || limitations.has('dynamic_or_invalid_capability_reference') || limitations.has('ast_node_limit') ? 'partial' : 'completed', findings, coverage: { examined, skipped }, limitations: [...limitations] };
}

/** Literal SDK calls are observations, not proof of a runtime violation. */
export function analyzeCapabilities(files: ReadonlyMap<string, Buffer>, declared: ReadonlySet<string>): LocalAnalysis { return analyze(files, true, declared); }
export function analyzeText(files: ReadonlyMap<string, Buffer>): LocalAnalysis { return analyze(files, false, new Set()); }
