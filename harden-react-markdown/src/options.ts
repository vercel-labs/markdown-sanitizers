export const CANONICAL_ARRAY_INDEX_RE = /^(?:0|[1-9]\d*)$/;

export function toWellFormedStringFallback(str: string): string {
  const len = str.length;
  let out = "";
  let lastSlice = 0;
  for (let i = 0; i < len; i++) {
    const code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 < len) {
        const next = str.charCodeAt(i + 1);
        if (next >= 0xdc00 && next <= 0xdfff) {
          i++;
          continue;
        }
      }
      out += str.slice(lastSlice, i) + "\ufffd";
      lastSlice = i + 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      out += str.slice(lastSlice, i) + "\ufffd";
      lastSlice = i + 1;
    }
  }
  return lastSlice === 0 ? str : out + str.slice(lastSlice);
}

export function toWellFormedString(str: string): string {
  if (typeof (str as unknown as { toWellFormed?: () => string }).toWellFormed === "function") {
    return (str as unknown as { toWellFormed: () => string }).toWellFormed();
  }
  return toWellFormedStringFallback(str);
}

export function safeGetProp(obj: any, prop: string): unknown {
  try {
    return obj[prop];
  } catch {
    return undefined;
  }
}

export function safeIsArray(value: unknown): value is unknown[] {
  try {
    return Array.isArray(value);
  } catch {
    return false;
  }
}

export function safeIsFrozen(value: unknown): boolean {
  try {
    return Object.isFrozen(value);
  } catch {
    return true;
  }
}

export function isUsableObjectOrFn(value: unknown): boolean {
  if (
    value == null ||
    (typeof value !== "object" && typeof value !== "function")
  ) {
    return false;
  }
  try {
    Object.getPrototypeOf(value);
    return true;
  } catch {
    return false;
  }
}

export function safeSerializeEntry(value: unknown): string {
  if (typeof value === "string") {
    return `s:${JSON.stringify(value)}`;
  }
  if (value === null) {
    return "null";
  }
  if (value === undefined) {
    return "undef";
  }
  const t = typeof value;
  if (t === "number" || t === "boolean" || t === "bigint") {
    return `${t}:${String(value)}`;
  }
  if (t === "symbol") {
    return `sym:${Symbol.prototype.toString.call(value)}`;
  }
  try {
    return `obj:${JSON.stringify(value)}`;
  } catch {
    try {
      return `obj:${Object.prototype.toString.call(value)}`;
    } catch {
      return "obj:[unserializable]";
    }
  }
}

export function snapshotKey(values?: unknown[]): string {
  if (!safeIsArray(values)) {
    return "__none__";
  }
  const parts: string[] = [];
  let len = 0;
  try {
    len = values.length;
  } catch {
    return "__unreadable__";
  }
  if (typeof len !== "number" || !Number.isFinite(len) || len < 0) {
    return "__unreadable__";
  }
  if (len > 1024) {
    return `ref:${getObjectStableId(values)}`;
  }
  for (let i = 0; i < len; i++) {
    let entry: unknown;
    try {
      entry = i in values ? values[i] : undefined;
    } catch {
      entry = "[unreadable]";
    }
    parts.push(safeSerializeEntry(entry));
  }
  return `[${parts.join(",")}]`;
}

export function cloneChildrenArray(children: unknown): any[] {
  if (!safeIsArray(children)) {
    return [];
  }
  let len: unknown;
  try {
    len = children.length;
  } catch {
    return [];
  }
  if (typeof len !== "number" || !Number.isFinite(len) || len <= 0) {
    return [];
  }

  const out: any[] = [];
  if (len > 1024) {
    let keys: string[];
    try {
      keys = Object.keys(children);
    } catch {
      return [];
    }
    const indices: number[] = [];
    for (let i = 0; i < keys.length; i++) {
      const key = keys[i];
      if (!CANONICAL_ARRAY_INDEX_RE.test(key)) {
        continue;
      }
      const idx = Number(key);
      if (idx < len) {
        indices.push(idx);
      }
    }
    indices.sort((a, b) => a - b);
    for (let i = 0; i < indices.length; i++) {
      try {
        const item = children[indices[i]];
        if (item != null) {
          out.push(item);
        }
      } catch {
        // skip throwing index access
      }
    }
    return out;
  }

  for (let i = 0; i < len; i++) {
    try {
      if (i in children) {
        const item = children[i];
        if (item != null) {
          out.push(item);
        }
      }
    } catch {
      // skip throwing has/get traps
    }
  }
  return out;
}

const objectStableIds = new WeakMap<object, number>();
let nextObjectStableId = 1;

export function getObjectStableId(value: object): number {
  let id = objectStableIds.get(value);
  if (id === undefined) {
    id = nextObjectStableId++;
    objectStableIds.set(value, id);
  }
  return id;
}

export function serializeStructuralValue(value: unknown, depth = 0): string {
  if (value === null) {
    return "null";
  }
  if (value === undefined) {
    return "undef";
  }
  const t = typeof value;
  if (t === "string") {
    return `s:${JSON.stringify(value)}`;
  }
  if (t === "number" || t === "boolean" || t === "bigint") {
    return `${t}:${String(value)}`;
  }
  if (t === "symbol") {
    return `sym:${Symbol.prototype.toString.call(value)}`;
  }
  if (t === "function") {
    return `fn:${getObjectStableId(value as object)}`;
  }
  if (depth >= 3) {
    return `ref:${getObjectStableId(value as object)}`;
  }
  if (safeIsArray(value)) {
    try {
      const len = value.length;
      if (typeof len !== "number" || !Number.isFinite(len) || len < 0 || len > 1024) {
        return `ref:${getObjectStableId(value)}`;
      }
      const parts: string[] = [];
      for (let i = 0; i < len; i++) {
        let present = false;
        try {
          present = i in value;
        } catch {
          return `ref:${getObjectStableId(value)}`;
        }
        parts.push(
          present
            ? serializeStructuralValue(safeGetProp(value, String(i)), depth + 1)
            : "hole",
        );
      }
      return `[${parts.join(",")}]`;
    } catch {
      return `ref:${getObjectStableId(value)}`;
    }
  }
  try {
    if (value instanceof RegExp) {
      return `re:${value.source}/${value.flags}`;
    }
    if (value instanceof Date) {
      return `date:${value.getTime()}`;
    }
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      return `ref:${getObjectStableId(value as object)}`;
    }
    const keys = Object.keys(value as object).sort();
    const parts: string[] = [];
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i];
      parts.push(
        `${JSON.stringify(k)}:${serializeStructuralValue(
          safeGetProp(value, k),
          depth + 1,
        )}`,
      );
    }
    return `{${parts.join(",")}}`;
  } catch {
    return `ref:${getObjectStableId(value as object)}`;
  }
}

export function snapshotStringArrayProp(value: unknown): string[] | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (!safeIsArray(value)) {
    return [];
  }
  let len = 0;
  try {
    len = value.length;
  } catch {
    return [];
  }
  if (typeof len !== "number" || !Number.isFinite(len) || len <= 0) {
    return [];
  }
  const out: string[] = [];
  if (len > 1024) {
    let keys: string[];
    try {
      keys = Object.keys(value);
    } catch {
      return [];
    }
    const indices: number[] = [];
    for (let k = 0; k < keys.length; k++) {
      const key = keys[k];
      if (CANONICAL_ARRAY_INDEX_RE.test(key)) {
        const idx = Number(key);
        if (idx < len) {
          indices.push(idx);
        }
      }
    }
    indices.sort((a, b) => a - b);
    for (let j = 0; j < indices.length; j++) {
      let item: unknown;
      try {
        item = value[indices[j]];
      } catch {
        continue;
      }
      if (typeof item === "string") {
        out.push(item);
      }
    }
    return out;
  }
  for (let i = 0; i < len; i++) {
    let item: unknown;
    try {
      item = value[i];
    } catch {
      continue;
    }
    if (typeof item === "string") {
      out.push(item);
    }
  }
  return out;
}

export function sanitizePluginList(plugins: unknown): any[] {
  const compacted = cloneChildrenArray(plugins);
  const out: any[] = [];
  for (let i = 0; i < compacted.length; i++) {
    const entry = compacted[i];
    if (typeof entry === "function") {
      if (isUsableObjectOrFn(entry)) {
        out.push(entry);
      }
      continue;
    }
    if (safeIsArray(entry)) {
      const tuple = cloneChildrenArray(entry);
      if (
        tuple.length > 0 &&
        typeof tuple[0] === "function" &&
        isUsableObjectOrFn(tuple[0])
      ) {
        const sanitizedTuple: any[] = [tuple[0]];
        for (let j = 1; j < tuple.length; j++) {
          const arg = tuple[j];
          if (
            arg != null &&
            (typeof arg === "object" || typeof arg === "function")
          ) {
            if (!isUsableObjectOrFn(arg)) {
              sanitizedTuple.push(undefined);
              continue;
            }
            if (!safeIsArray(arg)) {
              let proto: unknown = undefined;
              try {
                proto = Object.getPrototypeOf(arg);
              } catch {
                sanitizedTuple.push(undefined);
                continue;
              }
              if (proto === Object.prototype || proto === null) {
                sanitizedTuple.push(sanitizePlainRecord(arg));
                continue;
              }
            }
          }
          sanitizedTuple.push(arg);
        }
        out.push(sanitizedTuple);
      }
    }
  }
  return out;
}

export function sanitizePlainRecord(
  obj: unknown,
  nestedPlainKey?: string,
): Record<string, any> | undefined {
  if (!isUsableObjectOrFn(obj) || safeIsArray(obj)) {
    return undefined;
  }
  try {
    const keys = Object.keys(obj as object);
    const out: Record<string, any> = {};
    for (let i = 0; i < keys.length; i++) {
      const key = keys[i];
      let val: unknown;
      try {
        val = (obj as any)[key];
      } catch {
        continue;
      }
      if (nestedPlainKey && key === nestedPlainKey) {
        const sanitizedNested = sanitizePlainRecord(val);
        if (sanitizedNested !== undefined) {
          out[key] = sanitizedNested;
        }
        continue;
      }
      if (
        val != null &&
        (typeof val === "object" || typeof val === "function") &&
        !isUsableObjectOrFn(val)
      ) {
        continue;
      }
      out[key] = val;
    }
    return out;
  } catch {
    return undefined;
  }
}
