/**
 * Google documents a smaller JSON Schema subset for function parameters than
 * the institutional validator uses. This projection affects only the schema
 * sent to Vertex; local validation remains authoritative.
 */
const RESPONSE_SCHEMA_KEYS = new Set([
  'type', 'format', 'description', 'enum', 'items', 'minimum', 'maximum', 'anyOf',
  'properties', 'required', 'minItems', 'maxItems', 'nullable', 'propertyOrdering',
]);

const FUNCTION_SCHEMA_KEYS = new Set([
  'type', 'nullable', 'required', 'format', 'description', 'properties', 'items', 'enum', 'anyOf', '$ref', '$defs',
]);

function projectSchema(value: unknown, allowed: Set<string>): unknown {
  if (Array.isArray(value)) return value.map(item => projectSchema(item, allowed));
  if (!value || typeof value !== 'object') return value;
  const source = value as Record<string, unknown>;
  const result: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(source)) {
    if (!allowed.has(key)) continue;
    if (key === 'properties' && item && typeof item === 'object' && !Array.isArray(item)) {
      result[key] = Object.fromEntries(Object.entries(item).map(([name, child]) => [name, projectSchema(child, allowed)]));
    } else if (key === 'required' || key === 'enum' || key === 'propertyOrdering') {
      result[key] = item;
    } else {
      result[key] = projectSchema(item, allowed);
    }
  }
  return result;
}

/** Provider-only structured-output schema. The original schema is still used by Ajv. */
export function projectVertexResponseSchema(schema: Record<string, unknown>): Record<string, unknown> {
  return projectSchema(schema, RESPONSE_SCHEMA_KEYS) as Record<string, unknown>;
}

export interface VertexResponseProjectionOptions {
  /** Drop only unusually large array ceilings first; all other structure is retained. */
  removeLargeArrayMaxima?: boolean;
  removeAllArrayMaxima?: boolean;
  removeArrayMinima?: boolean;
  removeNumericBounds?: boolean;
  removeEnums?: boolean;
}

/**
 * Diagnostic/provider projection only. The institutional Ajv schema remains
 * authoritative and must validate every generated response without repair.
 */
export function projectVertexResponseSchemaVariant(
  schema: Record<string, unknown>, options: VertexResponseProjectionOptions,
): Record<string, unknown> {
  const visit = (value: unknown): unknown => {
    if (Array.isArray(value)) return value.map(visit);
    if (!value || typeof value !== 'object') return value;
    const source = value as Record<string, unknown>;
    const result: Record<string, unknown> = {};
    for (const [key, child] of Object.entries(source)) {
      if (key === 'maxItems' && (options.removeAllArrayMaxima ||
        (options.removeLargeArrayMaxima && typeof child === 'number' && child >= 30))) continue;
      if (key === 'minItems' && options.removeArrayMinima) continue;
      if ((key === 'minimum' || key === 'maximum') && options.removeNumericBounds) continue;
      if (key === 'enum' && options.removeEnums) continue;
      result[key] = visit(child);
    }
    return result;
  };
  return visit(projectVertexResponseSchema(schema)) as Record<string, unknown>;
}

/** Provider-only function-parameter schema; strict argument checks stay in the orchestrator. */
export function projectVertexFunctionSchema(schema: Record<string, unknown>): Record<string, unknown> {
  return projectSchema(schema, FUNCTION_SCHEMA_KEYS) as Record<string, unknown>;
}
