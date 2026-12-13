import type { Element } from "hast";

export const BlockPolicy = {
  indicator: "indicator",
  textOnly: "text-only",
  remove: "remove",
} as const;

export type BlockPolicyType = (typeof BlockPolicy)[keyof typeof BlockPolicy];

/** @deprecated Use BlockPolicyType instead */
export type LinkBlockPolicy = BlockPolicyType;
/** @deprecated Use BlockPolicyType instead */
export type ImageBlockPolicy = BlockPolicyType;

export interface HardenOptions {
  defaultOrigin?: string;
  allowedLinkPrefixes?: string[];
  allowedImagePrefixes?: string[];
  allowDataImages?: boolean;
  allowBlob?: boolean;
  allowedProtocols?: string[];
  blockedImageClass?: string;
  blockedLinkClass?: string;
  linkBlockPolicy?: BlockPolicyType;
  imageBlockPolicy?: BlockPolicyType;
}

export interface HardenConfig {
  defaultOrigin: string;
  allowedLinkPrefixes: string[];
  allowedImagePrefixes: string[];
  allowDataImages: boolean;
  allowBlob: boolean;
  allowedProtocols: string[];
  blockedImageClass: string;
  blockedLinkClass: string;
  linkBlockPolicy: BlockPolicyType;
  imageBlockPolicy: BlockPolicyType;
}

export interface ParentContainer {
  children: unknown[];
}

export type VisitAction = "continue" | "skip" | "remove";

export interface SvgBreakoutState {
  broken: boolean;
}

export const MDX_EXPRESSION_TYPES = new Set([
  "mdxFlowExpression",
  "mdxTextExpression",
  "mdxjsEsm",
]);

export const MDX_JSX_ELEMENT_TYPES = new Set([
  "mdxJsxFlowElement",
  "mdxJsxTextElement",
]);

export interface MdxJsxAttributeLike {
  type?: string;
  name?: string;
  value?: unknown;
}

export interface MdxJsxElementLike {
  type: string;
  name?: string | null;
  attributes?: MdxJsxAttributeLike[];
  children?: unknown[];
}

// All Unicode Control (Cc) & Format (Cf) codepoints plus Mongolian vowel separator and LS/PS
export const CONTROL_CHAR_RE = /[\p{Cc}\p{Cf}\u180e\u2028\u2029]/u;

export const VALID_ATTR_NAME_RE = /^[a-zA-Z_:][a-zA-Z0-9_.:-]*$/;

export const FORBIDDEN_PROTO_ATTRS_LOWER = new Set([
  "__proto__",
  "constructor",
  "prototype",
  "hasownproperty",
  "tostring",
  "valueof",
  "tolocalestring",
  "__definegetter__",
  "__definesetter__",
  "__lookupgetter__",
  "__lookupsetter__",
  "isprototypeof",
  "propertyisenumerable",
]);

export function asciiToLowerCase(s: string): string {
  // Maps only ASCII A-Z (0x41..0x5A) -> a-z (0x61..0x7A), strictly preserving UTF-16 length
  // so index-paired scans never desync on characters like U+0130 ("İ" -> "i\u0307").
  let out = "";
  let chunkStart = 0;
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code >= 65 && code <= 90) {
      if (i > chunkStart) out += s.slice(chunkStart, i);
      out += String.fromCharCode(code + 32);
      chunkStart = i + 1;
    }
  }
  if (chunkStart === 0) return s;
  if (chunkStart < s.length) out += s.slice(chunkStart);
  return out;
}

export function isAsciiWs(ch: string): boolean {
  return ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\f";
}

export function safeGet(obj: unknown, key: string): unknown {
  if (!obj || typeof obj !== "object") return undefined;
  try {
    return (obj as Record<string, unknown>)[key];
  } catch {
    return undefined;
  }
}

export function setPlainProperty(
  obj: object,
  key: string,
  value: unknown,
): boolean {
  try {
    if (Object.isFrozen(obj)) return false;
    const desc = Object.getOwnPropertyDescriptor(obj, key);
    if (desc) {
      if ("value" in desc && !desc.get && !desc.set && desc.writable) {
        if (Object.is(desc.value, value)) return true;
        (obj as Record<string, unknown>)[key] = value;
        return true;
      }
      if (!desc.configurable) return false;
    }
    Object.defineProperty(obj, key, {
      value,
      writable: true,
      enumerable: true,
      configurable: true,
    });
    return true;
  } catch {
    return false;
  }
}

const ARRAY_INDEX_KEY_RE = /^(?:0|[1-9]\d*)$/;

export function getArrayIterationPlan(arr: unknown[]): {
  len: number;
  indices: number[] | null;
} {
  let rawLen: unknown;
  try {
    rawLen = arr.length;
  } catch {
    return { len: 0, indices: null };
  }
  if (typeof rawLen !== "number" || !Number.isFinite(rawLen) || rawLen <= 0) {
    return { len: 0, indices: null };
  }
  const len = rawLen;
  if (len <= 1024) {
    return { len, indices: null };
  }
  let keys: string[];
  try {
    keys = Object.keys(arr);
  } catch {
    return { len: 0, indices: [] };
  }
  if (keys.length === len) {
    return { len, indices: null };
  }
  const indices: number[] = [];
  for (let i = 0; i < keys.length; i++) {
    const k = keys[i];
    if (ARRAY_INDEX_KEY_RE.test(k)) {
      const num = Number(k);
      if (num >= 0 && num < len) {
        indices.push(num);
      }
    }
  }
  indices.sort((a, b) => a - b);
  return { len, indices };
}

export function safeIsArray(value: unknown): value is unknown[] {
  try {
    return Array.isArray(value);
  } catch {
    return false;
  }
}

export function snapshotStringArrayOption(opt: unknown): string[] {
  if (!safeIsArray(opt)) return [];
  const { len, indices } = getArrayIterationPlan(opt);
  const out: string[] = [];
  const count = indices !== null ? indices.length : len;
  for (let i = 0; i < count; i++) {
    const arrIdx = indices !== null ? indices[i] : i;
    try {
      const val = opt[arrIdx];
      if (typeof val === "string") {
        out.push(val);
      }
    } catch {
      // Omit throwing element getter
    }
  }
  return out;
}

export function snapshotChildrenArray(rawChildren: unknown): unknown[] | null {
  if (!safeIsArray(rawChildren)) return null;
  const { len, indices } = getArrayIterationPlan(rawChildren);
  const out: unknown[] = [];
  if (indices !== null) {
    for (let i = 0; i < indices.length; i++) {
      try {
        const item = rawChildren[indices[i]];
        if (item != null) {
          out.push(item);
        }
      } catch {
        // Omit throwing element getter
      }
    }
    return out;
  }
  for (let i = 0; i < len; i++) {
    try {
      const item = rawChildren[i];
      if (item != null) {
        out.push(item);
      }
    } catch {
      // Omit throwing element getter
    }
  }
  return out;
}

export function safeStringifyValue(value: unknown, fallback = ""): string {
  try {
    return String(value);
  } catch {
    return fallback;
  }
}

export function getSafeChildren(node: Element): Element["children"] {
  const snap = snapshotChildrenArray(safeGet(node, "children"));
  return (snap ?? []) as Element["children"];
}

export function sanitizePropertyValue(value: unknown): unknown {
  if (
    typeof value === "string" ||
    typeof value === "number" ||
    typeof value === "boolean"
  ) {
    return value;
  }
  if (safeIsArray(value)) {
    const { len, indices } = getArrayIterationPlan(value);
    const out: (string | number)[] = [];
    if (indices !== null) {
      for (let i = 0; i < indices.length; i++) {
        try {
          const item = value[indices[i]];
          if (typeof item === "string" || typeof item === "number") {
            out.push(item);
          }
        } catch {
          // Ignore throwing array element getter
        }
      }
    } else {
      for (let i = 0; i < len; i++) {
        try {
          const item = value[i];
          if (typeof item === "string" || typeof item === "number") {
            out.push(item);
          }
        } catch {
          // Ignore throwing array element getter
        }
      }
    }
    return len > 0 && out.length === 0 ? undefined : out;
  }
  return undefined;
}

export function snapshotProperties(rawProps: unknown): Record<string, unknown> {
  const snap: Record<string, unknown> = {};
  if (!rawProps || typeof rawProps !== "object") {
    return snap;
  }
  let keys: string[];
  try {
    keys = Object.keys(rawProps as Record<string, unknown>);
  } catch {
    // Throwing Proxy ownKeys trap
    return snap;
  }
  for (const key of keys) {
    if (
      CONTROL_CHAR_RE.test(key) ||
      !VALID_ATTR_NAME_RE.test(key) ||
      FORBIDDEN_PROTO_ATTRS_LOWER.has(asciiToLowerCase(key))
    ) {
      continue;
    }
    let rawVal: unknown;
    try {
      rawVal = (rawProps as Record<string, unknown>)[key];
    } catch {
      // Throwing getter or Proxy get trap: omit property fail-closed
      continue;
    }
    const safeVal = sanitizePropertyValue(rawVal);
    if (safeVal !== undefined) {
      snap[key] = safeVal;
    }
  }
  return snap;
}

export interface CanonicalAttrResult {
  present: boolean;
  value: unknown;
  conflicted: boolean;
}

export function canonicalizeAttribute(
  props: Record<string, unknown>,
  canonicalName: string,
  aliases: readonly string[] = [],
): CanonicalAttrResult {
  const targets = new Set([
    asciiToLowerCase(canonicalName),
    ...aliases.map((a) => asciiToLowerCase(a)),
  ]);
  const matchedKeys: string[] = [];
  for (const key of Object.keys(props)) {
    if (targets.has(asciiToLowerCase(key))) {
      matchedKeys.push(key);
    }
  }
  if (matchedKeys.length === 0) {
    return { present: false, value: undefined, conflicted: false };
  }
  if (matchedKeys.length > 1) {
    if (!Object.isFrozen(props)) {
      for (const key of matchedKeys) {
        delete props[key];
      }
    }
    return { present: true, value: undefined, conflicted: true };
  }
  const existingKey = matchedKeys[0];
  const value = props[existingKey];
  if (existingKey !== canonicalName && !Object.isFrozen(props)) {
    const entries = Object.entries(props);
    for (const [k] of entries) {
      delete props[k];
    }
    for (const [k, v] of entries) {
      props[k === existingKey ? canonicalName : k] = v;
    }
  }
  return { present: true, value, conflicted: false };
}

export function deleteAttributeCaseInsensitive(
  props: Record<string, unknown>,
  names: readonly string[],
): void {
  if (Object.isFrozen(props)) return;
  const targets = new Set(names.map((n) => asciiToLowerCase(n)));
  for (const key of Object.keys(props)) {
    if (targets.has(asciiToLowerCase(key))) {
      delete props[key];
    }
  }
}

export function setSafeLinkTargetAndRel(props: Record<string, unknown>): void {
  if (Object.isFrozen(props)) return;
  for (const key of Object.keys(props)) {
    const lower = asciiToLowerCase(key);
    if (
      (lower === "target" && key !== "target") ||
      (lower === "rel" && key !== "rel")
    ) {
      delete props[key];
    }
  }
  props.target = "_blank";
  props.rel = "noopener noreferrer";
}
