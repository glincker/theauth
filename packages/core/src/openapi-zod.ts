import type { ZodTypeAny } from "zod";

/** JSON Schema subset the generated OpenAPI document uses (OpenAPI 3.1, so `type` may be a list). */
export interface JsonSchema {
	$ref?: string;
	type?: string | string[];
	properties?: Record<string, JsonSchema>;
	required?: string[];
	items?: JsonSchema;
	enum?: Array<string | number | boolean>;
	const?: string | number | boolean;
	description?: string;
	format?: string;
	minimum?: number;
	minLength?: number;
	minItems?: number;
	additionalProperties?: JsonSchema | boolean;
	oneOf?: JsonSchema[];
	anyOf?: JsonSchema[];
	discriminator?: { propertyName: string };
}

interface ZodDef {
	type: string;
	[key: string]: unknown;
}

interface ZodCheck {
	check?: string;
	format?: string;
	value?: number;
	minimum?: number;
}

function defOf(schema: ZodTypeAny): ZodDef {
	return schema._zod.def as unknown as ZodDef;
}

function checksOf(def: ZodDef): ZodCheck[] {
	const checks = (def.checks as Array<{ _zod: { def: ZodCheck } }> | undefined) ?? [];
	return checks.map((c) => c._zod.def);
}

function minLengthOf(def: ZodDef): number | undefined {
	return checksOf(def).find((c) => c.check === "min_length")?.minimum;
}

/** Names registered components so a schema instance becomes a `$ref`. */
export type SchemaRegistry = ReadonlyMap<ZodTypeAny, string>;

function withNull(schema: JsonSchema): JsonSchema {
	if (schema.$ref) return { anyOf: [schema, { type: "null" }] };
	if (typeof schema.type === "string") return { ...schema, type: [schema.type, "null"] };
	return { anyOf: [schema, { type: "null" }] };
}

function describe(schema: JsonSchema, description: string | undefined): JsonSchema {
	return description && !schema.$ref ? { ...schema, description } : schema;
}

function numberSchema(def: ZodDef): JsonSchema {
	const checks = checksOf(def);
	// `z.int()` carries the format on the schema itself, `.int()` adds it as a check.
	const int = [def as ZodCheck, ...checks].some((c) => c.format?.includes("int"));
	const out: JsonSchema = { type: int ? "integer" : "number" };
	for (const check of checks) {
		if (check.check === "greater_than" && typeof check.value === "number") {
			out.minimum = check.value;
		}
	}
	return out;
}

function stringSchema(def: ZodDef): JsonSchema {
	const out: JsonSchema = { type: "string" };
	const min = minLengthOf(def);
	if (min !== undefined) out.minLength = min;
	return out;
}

/**
 * Convert the Zod subset the route table uses into JSON Schema. Throws on an unsupported
 * type, so a new schema shape fails the generator instead of producing a wrong document.
 * Optional properties are left out of `required`. Pass `skipRef` for the top-level schema of
 * a component so it expands instead of referencing itself.
 */
export function zodToJsonSchema(
	schema: ZodTypeAny,
	registry: SchemaRegistry,
	skipRef = false,
): JsonSchema {
	const named = registry.get(schema);
	if (named && !skipRef) return { $ref: `#/components/schemas/${named}` };
	const def = defOf(schema);
	const description = schema.description;
	const recurse = (inner: ZodTypeAny): JsonSchema => zodToJsonSchema(inner, registry);
	switch (def.type) {
		case "string":
			return describe(stringSchema(def), description);
		case "number":
			return describe(numberSchema(def), description);
		case "boolean":
			return describe({ type: "boolean" }, description);
		case "date":
			return describe({ type: "string", format: "date-time" }, description);
		case "unknown":
		case "any":
		case "custom":
			return describe({}, description);
		case "literal":
			return { const: (def.values as Array<string | number | boolean>)[0] };
		case "enum":
			return describe(
				{ type: "string", enum: Object.values(def.entries as Record<string, string>) },
				description,
			);
		case "nullable":
			return withNull(recurse(def.innerType as ZodTypeAny));
		case "optional":
		case "default":
		case "prefault":
			return recurse(def.innerType as ZodTypeAny);
		case "pipe": {
			// `.transform()` documents its input; `z.preprocess()` documents its target.
			const input = def.in as ZodTypeAny;
			return recurse(defOf(input).type === "transform" ? (def.out as ZodTypeAny) : input);
		}
		case "array": {
			const out: JsonSchema = { type: "array", items: recurse(def.element as ZodTypeAny) };
			const min = minLengthOf(def);
			if (min !== undefined) out.minItems = min;
			return describe(out, description);
		}
		case "record":
			return describe(
				{ type: "object", additionalProperties: recurse(def.valueType as ZodTypeAny) },
				description,
			);
		case "union": {
			const out: JsonSchema = { oneOf: (def.options as ZodTypeAny[]).map(recurse) };
			if (typeof def.discriminator === "string") {
				out.discriminator = { propertyName: def.discriminator };
			}
			return out;
		}
		case "object": {
			const shape = def.shape as Record<string, ZodTypeAny>;
			const properties: Record<string, JsonSchema> = {};
			const required: string[] = [];
			for (const [key, value] of Object.entries(shape)) {
				properties[key] = recurse(value);
				if (!value.safeParse(undefined).success) required.push(key);
			}
			const out: JsonSchema = { type: "object", properties };
			if (required.length > 0) out.required = required;
			return describe(out, description);
		}
		default:
			throw new Error(`openapi: unsupported zod type ${def.type}`);
	}
}
