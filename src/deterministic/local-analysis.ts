import ts from 'typescript';
import { parse, type DefaultTreeAdapterMap } from 'parse5';
import { createHash } from 'node:crypto';

export interface Location { path: string; line: number; column: number }
export interface Finding { kind: 'capability-reference' | 'text-indicator'; value: string; location: Location; declared?: boolean }
export interface LocalAnalysis { status: 'completed' | 'partial'; findings: Finding[]; coverage: { examined: number; skipped: number }; limitations: string[] }

const MAX_FILE = 1024 * 1024;
const MAX_TOTAL = 8 * 1024 * 1024;
const MAX_FINDINGS = 1024;
const TEXT_EXTENSIONS = /\.(?:txt|md|html?|css|js|mjs|cjs|jsx|ts|tsx|json)$/i;
const CODE_EXTENSIONS = /\.(?:js|mjs|cjs|jsx|ts|tsx|html?)$/i;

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
export const TEXT_RULES_SHA256 = createHash('sha256').update(JSON.stringify(dictionary.map(([name, pattern]) => [name, pattern.source, pattern.flags]))).digest('hex');
export const AST_RULES_SHA256 = createHash('sha256').update('covil-direct-call-and-literal-bracket-v2').digest('hex');
export const LOCAL_CONFIG_SHA256 = createHash('sha256').update(JSON.stringify([MAX_FILE, MAX_TOTAL, MAX_FINDINGS, 200_000, 1024])).digest('hex');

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
        const segments: Array<{ text: string; offset: number }> = [];
        if (/\.html?$/i.test(path)) {
          const document = parse(text, { sourceCodeLocationInfo: true });
          const htmlNodes: DefaultTreeAdapterMap['node'][] = [document];
          while (htmlNodes.length) {
            const node = htmlNodes.pop()!;
            if ('tagName' in node && node.tagName === 'script') {
              const type = node.attrs.find(attr => attr.name === 'type')?.value.toLowerCase().trim();
              if (!node.attrs.some(attr => attr.name === 'src') && (!type || ['module', 'text/javascript', 'application/javascript'].includes(type))) {
                const start = node.sourceCodeLocation?.startTag?.endOffset, end = node.sourceCodeLocation?.endTag?.startOffset;
                if (start === undefined || end === undefined || segments.length >= 1024) limitations.add('inline_script_incomplete');
                else segments.push({ text: text.slice(start, end), offset: start });
              }
            }
            if ('childNodes' in node) htmlNodes.push(...node.childNodes);
          }
        } else segments.push({ text, offset: 0 });
        let nodes = 0;
        for (const segment of segments) {
          const source = ts.createSourceFile(path, segment.text, ts.ScriptTarget.Latest, true, scriptKind);
          const stack: ts.Node[] = [source];
          while (stack.length) {
            if (++nodes > 200_000) { limitations.add('ast_node_limit'); break; }
            const node = stack.pop()!;
            if (ts.isCallExpression(node)) {
              const expression = node.expression;
              const object = ts.isPropertyAccessExpression(expression) || ts.isElementAccessExpression(expression) ? expression.expression : undefined;
              const method = ts.isPropertyAccessExpression(expression) ? expression.name.text : ts.isElementAccessExpression(expression) && ts.isStringLiteral(expression.argumentExpression) ? expression.argumentExpression.text : undefined;
              if (object && ts.isIdentifier(object) && object.text === 'covil' && (method === 'has' || method === 'request')) {
                const arg = node.arguments[0];
                if (arg && ts.isStringLiteral(arg) && arg.text.length <= 128 && /^[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)+$/.test(arg.text)) {
                  if (findings.length < MAX_FINDINGS) findings.push({ kind: 'capability-reference', value: arg.text, declared: declared.has(arg.text), location: location(path, text, segment.offset + arg.getStart(source)) });
                  else limitations.add('finding_limit');
                } else limitations.add('dynamic_or_invalid_capability_reference');
              }
            }
            ts.forEachChild(node, child => { stack.push(child); });
          }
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
  if (code) limitations.add('static_analysis_cannot_resolve_aliases_or_dynamic_code');
  else limitations.add('text_indicators_require_context_and_do_not_determine_rating');
  return { status: skipped || limitations.has('finding_limit') || limitations.has('dynamic_or_invalid_capability_reference') || limitations.has('ast_node_limit') || limitations.has('inline_script_incomplete') ? 'partial' : 'completed', findings, coverage: { examined, skipped }, limitations: [...limitations] };
}

/** Literal SDK calls are observations, not proof of a runtime violation. */
export function analyzeCapabilities(files: ReadonlyMap<string, Buffer>, declared: ReadonlySet<string>): LocalAnalysis { return analyze(files, true, declared); }
export function analyzeText(files: ReadonlyMap<string, Buffer>): LocalAnalysis { return analyze(files, false, new Set()); }
