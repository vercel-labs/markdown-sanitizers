import { expect } from "vitest";
import { unified } from "unified";
import rehypeStringify from "rehype-stringify";
import type { Element, ElementContent, Root as HastRoot } from "hast";
import { harden, BlockPolicy, type BlockPolicyType } from "../index.js";


// ============================================================================
// Deterministic seeded PRNG (Mulberry32)
// ============================================================================

export const SEED = Number(process.env.FUZZ_SEED ?? 0x5eeda11d);

export function createRng(seed: number) {
  let state = seed >>> 0;
  return {
    next(): number {
      state = (state + 0x6d2b79f5) >>> 0;
      let t = Math.imul(state ^ (state >>> 15), 1 | state);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    },
    int(min: number, max: number): number {
      return min + Math.floor(this.next() * (max - min + 1));
    },
    chance(p: number): boolean {
      return this.next() < p;
    },
    pick<T>(arr: readonly T[]): T {
      return arr[Math.floor(this.next() * arr.length)];
    },
  };
}

// ============================================================================
// Shared constants & grammar building blocks
// ============================================================================

export const TRUSTED_ORIGIN = "https://app.example";
export const OTHER_TRUSTED_ORIGIN = "https://cdn.example";
export const UNTRUSTED_ORIGIN = "https://evil.example";

export const BLOCKED_PROTOCOLS = new Set([
  "javascript:",
  "data:",
  "file:",
  "vbscript:",
  "livescript:",
  "mocha:",
  "jscript:",
  "filesystem:",
  "jar:",
  "view-source:",
  "chrome:",
  "chrome-extension:",
  "about:",
  "ms-msdt:",
  "search-ms:",
  "smb:",
  "ftp:",
  "ftps:",
  "ws:",
  "wss:",
  "gopher:",
  "ldap:",
  "ldaps:",
  "dict:",
  "netdoc:",
]);

export const NON_HTTP_LINK_PROTOCOLS = new Set(["mailto:", "irc:", "ircs:", "xmpp:"]);

export const SAFE_DATA_IMAGE_RE =
  /^data:image\/(png|jpeg|jpg|gif|webp|avif|bmp|x-icon|vnd\.microsoft\.icon|svg\+xml)(?:;[a-z0-9-]+=[a-z0-9._+-]+)*(?:;base64)?,[\s\S]+$/i;

export const ENCODED_TRAVERSAL_RE = /(?:^|\/|%2f|%5c)(?:\.|%2e){2}(?:\/|%2f|%5c|$)/i;

export const ALL_URL_BEARING_TAGS = [
  "a",
  "img",
  "source",
  "video",
  "audio",
  "track",
  "area",
  "object",
  "embed",
  "iframe",
  "form",
  "button",
  "input",
  "base",
  "link",
  "meta",
  "image",
  "use",
  "feImage",
  "blockquote",
  "q",
  "ins",
  "del",
  "script",
  "style",
] as const;

export const NAVIGATIONAL_HREF_TAGS = new Set(["a", "area"]);

export const SVG_FRAGMENT_HREF_TAGS = new Set([
  "use",
  "feimage",
  "lineargradient",
  "radialgradient",
  "pattern",
  "textpath",
  "filter",
  "mpath",
]);

export function asciiToLowerCase(s: string): string {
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

export const STRIPPED_LEGACY_ATTRS_LOWER = new Set([
  "srcdoc",
  "xml:base",
  "xmlbase",
  "manifest",
  "dynsrc",
  "lowsrc",
  "classid",
  "profile",
  "referrerpolicy",
  "icon",
  "popovertarget",
  "popovertargetaction",
  "commandfor",
  "command",
  "interesttarget",
  "interestfor",
  "is",
  "ev:event",
  "evevent",
  "formtarget",
  "autofocus",
  "popover",
  "form",
  "shadowrootmode",
  "shadowrootclonable",
  "shadowrootdelegatesfocus",
  "shadowrootserializable",
  "shadowrootcustomelementregistry",
]);

export const DATA_IMAGE_ALLOWED_ATTRS_BY_TAG = new Map<string, Set<string>>([
  ["img", new Set(["src", "srcset"])],
  ["source", new Set(["src", "srcset"])],
  ["video", new Set(["poster"])],
  ["input", new Set(["src"])],
  ["image", new Set(["href", "xlinkhref", "xlink:href"])],
  ["feimage", new Set(["href", "xlinkhref", "xlink:href"])],
]);

export const SVG_PRESENTATION_ATTRS_LOWER = new Set([
  "fill",
  "stroke",
  "filter",
  "clippath",
  "clip-path",
  "mask",
  "maskimage",
  "mask-image",
  "shapeoutside",
  "shape-outside",
  "marker",
  "markerstart",
  "marker-start",
  "markermid",
  "marker-mid",
  "markerend",
  "marker-end",
  "cursor",
  "offsetpath",
  "offset-path",
]);

export const ALL_URL_ATTRS_LOWER = new Set([
  "href",
  "src",
  "srcset",
  "imagesrcset",
  "ping",
  "xlinkhref",
  "xlink:href",
  "poster",
  "action",
  "formaction",
  "data",
  "srcdoc",
  "cite",
  "longdesc",
  "background",
  "codebase",
]);

export const SMIL_ANIMATION_TAGS = new Set([
  "animate",
  "set",
  "animatemotion",
  "animatetransform",
  "animatecolor",
  "discard",
]);

export const SMIL_DANGEROUS_ATTR_TARGETS = new Set([
  ...ALL_URL_ATTRS_LOWER,
  ...SVG_PRESENTATION_ATTRS_LOWER,
  ...STRIPPED_LEGACY_ATTRS_LOWER,
  "archive",
  "style",
  "content",
  "from",
  "to",
  "values",
  "by",
]);

export function decodeCssForOracle(css: string): string {
  let current = css;
  for (let pass = 0; pass < 16; pass++) {
    let out = "";
    let i = 0;
    while (i < current.length) {
      const start = current.indexOf("/*", i);
      if (start === -1) {
        out += current.slice(i);
        break;
      }
      out += current.slice(i, start);
      const end = current.indexOf("*/", start + 2);
      if (end === -1) break;
      i = end + 2;
    }
    out = out.replace(/\\(?:\r\n|[\r\n\f])/g, "");
    out = out.replace(/\\([0-9a-fA-F]{1,6})(?:\r\n|[ \t\r\n\f])?|\\([^\r\n\f0-9a-fA-F])/g, (_m, hex?: string, ch?: string) => {
      if (hex) {
        const cp = parseInt(hex, 16);
        if (cp === 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
          return "\ufffd";
        }
        return String.fromCodePoint(cp);
      }
      return ch ?? "";
    });
    if (out === current) return out;
    current = out;
  }
  return current;
}

export function assertCssSafe(
  rawCss: string,
  config: HardenOptions,
  tagName: string,
  attrLower: string,
  context: string,
  allowFragmentOnly = false,
): void {
  expect(rawCss.includes("\\"), `${context}: stray backslash survived in ${tagName}[${attrLower}]: ${rawCss}`).toBe(false);

  // Quote-aware scan over rawCss (everything inside outer CSS strings is inert literal text)
  const lower = asciiToLowerCase(rawCss);
  const n = rawCss.length;
  const isIdent = (ch: string) => /[a-z0-9_-]/i.test(ch);
  const isWs = (ch: string) => ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\f";

  let outerQuote: string | null = null;
  let parenDepth = 0;
  const attrDepths: number[] = [];
  let i = 0;

  while (i < n) {
    const ch = rawCss[i];
    if (outerQuote !== null) {
      if (ch === outerQuote) outerQuote = null;
      i++;
      continue;
    }
    if (ch === '"' || ch === "'") {
      outerQuote = ch;
      i++;
      continue;
    }
    if (ch === "/" && i + 1 < n && rawCss[i + 1] === "*") {
      expect.fail(`${context}: stray CSS comment outside string in ${tagName}[${attrLower}]: ${rawCss}`);
    }
    if (ch === "(") {
      parenDepth++;
      i++;
      continue;
    }
    if (ch === ")") {
      if (parenDepth > 0) parenDepth--;
      while (attrDepths.length > 0 && attrDepths[attrDepths.length - 1] > parenDepth) {
        attrDepths.pop();
      }
      i++;
      continue;
    }
    if (ch === "@") {
      if (
        (lower.startsWith("@import", i) && (i + 7 >= n || !isIdent(lower[i + 7]))) ||
        (lower.startsWith("@namespace", i) && (i + 10 >= n || !isIdent(lower[i + 10])))
      ) {
        expect.fail(`${context}: @import/@namespace survived outside string in ${tagName}[${attrLower}]: ${rawCss}`);
      }
    }

    if (i === 0 || !isIdent(lower[i - 1])) {
      if (attrDepths.length > 0 && lower.startsWith("url", i) && (i + 3 >= n || !isIdent(lower[i + 3]))) {
        expect.fail(`${context}: attr(... url) survived in ${tagName}[${attrLower}]: ${rawCss}`);
      }
      if (lower.startsWith("expression", i)) {
        let j = i + 10;
        while (j < n && isWs(rawCss[j])) j++;
        expect(j < n && rawCss[j] === "(", `${context}: expression() survived in ${tagName}[${attrLower}]`).toBe(false);
      }
      if (lower.startsWith("behavior", i)) {
        let j = i + 8;
        while (j < n && isWs(rawCss[j])) j++;
        expect(j < n && rawCss[j] === ":", `${context}: behavior: survived in ${tagName}[${attrLower}]`).toBe(false);
      }
      if (lower.startsWith("-moz-binding", i)) {
        let j = i + 12;
        while (j < n && isWs(rawCss[j])) j++;
        expect(j < n && rawCss[j] === ":", `${context}: -moz-binding: survived in ${tagName}[${attrLower}]`).toBe(false);
      }
      if (lower.startsWith("attr", i)) {
        let j = i + 4;
        while (j < n && isWs(rawCss[j])) j++;
        expect(j < n && rawCss[j] === "(", `${context}: attr() survived in ${tagName}[${attrLower}]: ${rawCss}`).toBe(false);
      }

      if (
        lower.startsWith("url", i) ||
        lower.startsWith("src", i) ||
        (lower.startsWith("image", i) && (i + 5 >= n || !isIdent(lower[i + 5])))
      ) {
        const len = lower.startsWith("image", i) ? 5 : 3;
        let j = i + len;
        while (j < n && isWs(rawCss[j])) j++;
        if (j < n && rawCss[j] === "(") {
          let k = j + 1;
          let depth = 1;
          let q: string | null = null;
          while (k < n && depth > 0) {
            const c = rawCss[k];
            if (q) {
              if (c === q) q = null;
            } else if (c === '"' || c === "'") {
              q = c;
            } else if (c === "(") {
              depth++;
            } else if (c === ")") {
              depth--;
            }
            k++;
          }
          expect(depth, `${context}: unclosed CSS url/src/image in ${tagName}[${attrLower}]: ${rawCss}`).toBe(0);
          const rawInner = rawCss.slice(j + 1, k - 1).trim();
          const inner =
            (rawInner.startsWith('"') && rawInner.endsWith('"')) ||
            (rawInner.startsWith("'") && rawInner.endsWith("'"))
              ? rawInner.slice(1, -1).trim()
              : rawInner;
          if (!(allowFragmentOnly && /^#[a-zA-Z0-9._:-]+$/.test(inner))) {
            assertUrlAllowed(inner, {
              tagName,
              attrLower,
              config,
              isImageContext: true,
              httpOnly: false,
              allowDataImageHere: Boolean(config.allowDataImages),
              allowBlobHere: false,
              context,
            });
          }
          i = k;
          continue;
        }
      } else if (
        lower.startsWith("-webkit-image-set", i) ||
        lower.startsWith("image-set", i) ||
        lower.startsWith("-webkit-cross-fade", i) ||
        lower.startsWith("cross-fade", i) ||
        lower.startsWith("-webkit-filter", i) ||
        lower.startsWith("filter", i)
      ) {
        const len = lower.startsWith("-webkit-cross-fade", i)
          ? 18
          : lower.startsWith("-webkit-image-set", i)
            ? 17
            : lower.startsWith("-webkit-filter", i)
              ? 14
              : lower.startsWith("cross-fade", i)
                ? 10
                : lower.startsWith("image-set", i)
                  ? 9
                  : 6;
        let j = i + len;
        while (j < n && isWs(rawCss[j])) j++;
        if (j < n && rawCss[j] === "(") {
          let k = j + 1;
          let depth = 1;
          let q: string | null = null;
          while (k < n && depth > 0) {
            const c = rawCss[k];
            if (q) {
              if (c === q) q = null;
            } else if (c === '"' || c === "'") {
              q = c;
            } else if (c === "(") {
              depth++;
            } else if (c === ")") {
              depth--;
            }
            k++;
          }
          expect(depth, `${context}: unclosed image-set in ${tagName}[${attrLower}]: ${rawCss}`).toBe(0);
          const inner = rawCss
            .slice(j + 1, k - 1)
            .replace(/\btype\(\s*["']image\/[a-z0-9.+-]+["']\s*\)/gi, "");
          for (const s of inner.matchAll(/(['"])([^'"]*)\1/g)) {
            assertUrlAllowed(s[2], {
              tagName,
              attrLower,
              config,
              isImageContext: true,
              httpOnly: false,
              allowDataImageHere: Boolean(config.allowDataImages),
              allowBlobHere: false,
              context,
            });
          }
          i = k;
          continue;
        }
      }
    }
    i++;
  }

  expect(outerQuote, `${context}: unclosed CSS string literal in ${tagName}[${attrLower}]: ${rawCss}`).toBeNull();
  expect(attrDepths.length, `${context}: unclosed attr( in ${tagName}[${attrLower}]: ${rawCss}`).toBe(0);
}

export type HardenOptions = NonNullable<Parameters<typeof harden>[0]>;

export const BLOCK_POLICIES: readonly BlockPolicyType[] = [
  BlockPolicy.indicator,
  BlockPolicy.textOnly,
  BlockPolicy.remove,
];

// ============================================================================
// Universal security invariant oracle
// ============================================================================

export function normalizeAllowedProtocols(protocols: string[] = []): Set<string> {
  const out = new Set<string>();
  for (const p of protocols) {
    if (typeof p !== "string") continue;
    const trimmed = p.trim().toLowerCase();
    if (!trimmed) continue;
    if (trimmed === "*") {
      out.add("*");
    } else {
      out.add(trimmed.endsWith(":") ? trimmed : `${trimmed}:`);
    }
  }
  return out;
}

export function parseOracleUrl(
  url: string,
  defaultOrigin: string,
  allowDocumentRelative = true,
): URL | null {
  try {
    return new URL(url);
  } catch {
    const trimmedOrigin = defaultOrigin.trim();
    if (trimmedOrigin) {
      try {
        const base = new URL(trimmedOrigin);
        if (base.protocol === "http:" || base.protocol === "https:") {
          return new URL(url, trimmedOrigin);
        }
      } catch {
        return null;
      }
    }
    if (url.startsWith("/")) {
      try {
        return new URL(url, "http://example.com");
      } catch {
        return null;
      }
    }
    // Document-relative references (e.g. `docs/guide.md`, `./a.md`, `?q=1`) are
    // preserved without defaultOrigin; they must stay on the page's own origin
    // and hold no control/delimiter characters or lone surrogates.
    if (
      allowDocumentRelative &&
      !url.startsWith("#") &&
      !/^[^/?#]*:/.test(url) &&
      !/[\s"'`\\<>]/.test(url) &&
      !/[\u0000-\u001f\u007f-\u009f]/.test(url) &&
      url.isWellFormed()
    ) {
      try {
        const parsed = new URL(url, "http://example.com/dir/");
        return parsed.origin === "http://example.com" ? parsed : null;
      } catch {
        return null;
      }
    }
    return null;
  }
}

export function oraclePrefixMatches(
  parsedUrl: URL,
  prefixes: string[],
  defaultOrigin: string,
): boolean {
  if (prefixes.includes("*")) {
    return parsedUrl.protocol === "http:" || parsedUrl.protocol === "https:";
  }
  for (const prefix of prefixes) {
    if (typeof prefix !== "string") continue;
    const trimmed = prefix.trim();
    if (!trimmed || trimmed === "." || trimmed === "..") continue;
    const parsedPrefix = parseOracleUrl(trimmed, defaultOrigin, false);
    if (!parsedPrefix) continue;
    if (parsedPrefix.protocol !== "http:" && parsedPrefix.protocol !== "https:") continue;
    if (parsedPrefix.origin !== parsedUrl.origin) continue;
    if (
      (parsedUrl.username || parsedUrl.password) &&
      (parsedUrl.username !== parsedPrefix.username ||
        parsedUrl.password !== parsedPrefix.password)
    ) {
      continue;
    }
    if (parsedPrefix.pathname.endsWith("/")) {
      if (!parsedUrl.pathname.startsWith(parsedPrefix.pathname)) continue;
    } else if (
      parsedUrl.pathname !== parsedPrefix.pathname &&
      !parsedUrl.pathname.startsWith(parsedPrefix.pathname + "/")
    ) {
      continue;
    }
    if (parsedPrefix.search) {
      if (parsedUrl.pathname !== parsedPrefix.pathname) continue;
      if (
        parsedUrl.search !== parsedPrefix.search &&
        !parsedUrl.search.startsWith(parsedPrefix.search + "&")
      ) {
        continue;
      }
    }
    if (parsedPrefix.hash) {
      if (
        parsedUrl.pathname !== parsedPrefix.pathname ||
        parsedUrl.search !== parsedPrefix.search ||
        parsedUrl.hash !== parsedPrefix.hash
      ) {
        continue;
      }
    }
    return true;
  }
  return false;
}

export function extractSrcSetUrls(raw: string): string[] {
  const isAsciiWs = (ch: string) =>
    ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\f";
  const urls: string[] = [];
  let pos = 0;
  const n = raw.length;
  while (pos < n) {
    while (pos < n && (isAsciiWs(raw[pos]) || raw[pos] === ",")) pos++;
    if (pos >= n) break;
    const start = pos;
    while (pos < n && !isAsciiWs(raw[pos])) pos++;
    let url = raw.slice(start, pos);
    if (url.endsWith(",")) {
      url = url.replace(/,+$/, "");
      if (url) urls.push(url);
      continue;
    }
    if (url) urls.push(url);
    while (pos < n && isAsciiWs(raw[pos])) pos++;
    let inParens = false;
    while (pos < n) {
      const ch = raw[pos];
      if (!inParens) {
        if (ch === ",") {
          pos++;
          break;
        }
        if (ch === "(") inParens = true;
      } else if (ch === ")") {
        inParens = false;
      }
      pos++;
    }
  }
  return urls;
}

export function assertUrlAllowed(
  url: unknown,
  opts: {
    tagName: string;
    attrLower: string;
    config: HardenOptions;
    isImageContext: boolean;
    httpOnly: boolean;
    allowDataImageHere: boolean;
    allowBlobHere: boolean;
    context: string;
  },
): void {
  const {
    tagName,
    attrLower,
    config,
    isImageContext,
    httpOnly,
    allowDataImageHere,
    allowBlobHere,
    context,
  } = opts;

  expect(
    typeof url,
    `${context}: ${tagName}[${attrLower}] survived with non-string value`,
  ).toBe("string");
  const str = url as string;
  expect(
    str.trim().length,
    `${context}: ${tagName}[${attrLower}] survived with empty/whitespace URL`,
  ).toBeGreaterThan(0);

  // Never allow network-path prefix, lone surrogates, or Scroll-to-Text-Fragment directives in output
  expect(
    /^[\\/]{2}/.test(str),
    `${context}: ${tagName}[${attrLower}]=${JSON.stringify(str)} starts with network-path prefix`,
  ).toBe(false);
  expect(
    str.isWellFormed(),
    `${context}: ${tagName}[${attrLower}]=${JSON.stringify(str)} contains lone UTF-16 surrogate`,
  ).toBe(true);
  const hashIdx = str.indexOf("#");
  if (hashIdx !== -1) {
    expect(
      /(?::|%3a)(?:~|%7e)(?::|%3a)/i.test(str.slice(hashIdx)),
      `${context}: ${tagName}[${attrLower}]=${JSON.stringify(str)} contains STTF directive`,
    ).toBe(false);
  }
  expect(
    /(?:%0[0-9a-f]|%1[0-9a-f]|%7f|%c2%[89][0-9a-f]|%e2%80%(?:a[89a-e]|8[ef])|%ef%bb%bf)/i.test(str),
    `${context}: ${tagName}[${attrLower}]=${JSON.stringify(str)} contains percent-encoded control/bidi/BOM bytes`,
  ).toBe(false);

  // Hash-only allowed on non-image, non-httpOnly link attributes, or safe SVG #fragment on SVG resource tags
  if (str.startsWith("#")) {
    const isSafeSvgFrag =
      SVG_FRAGMENT_HREF_TAGS.has(tagName) &&
      (attrLower === "href" || attrLower === "xlinkhref" || attrLower === "xlink:href") &&
      /^#[a-zA-Z0-9._:-]+$/.test(str);
    expect(
      (!isImageContext && !httpOnly) || isSafeSvgFrag,
      `${context}: hash-only URL ${JSON.stringify(str)} survived on ${tagName}[${attrLower}]`,
    ).toBe(true);
    return;
  }

  const defaultOrigin = config.defaultOrigin ?? "";
  const parsed = parseOracleUrl(str, defaultOrigin);
  expect(
    parsed,
    `${context}: unparseable URL ${JSON.stringify(str)} survived on ${tagName}[${attrLower}]`,
  ).not.toBeNull();
  const parsedUrl = parsed!;

  // data: URLs
  if (parsedUrl.protocol === "data:") {
    expect(
      allowDataImageHere && Boolean(config.allowDataImages),
      `${context}: data: URL ${JSON.stringify(str)} survived on ${tagName}[${attrLower}] with allowDataImages=${config.allowDataImages}`,
    ).toBe(true);
    expect(
      SAFE_DATA_IMAGE_RE.test(str),
      `${context}: malformed or non-image data: URL ${JSON.stringify(str)} survived on ${tagName}[${attrLower}]`,
    ).toBe(true);
    return;
  }

  // blob: URLs
  if (parsedUrl.protocol === "blob:") {
    expect(
      allowBlobHere && !httpOnly && (config.allowBlob ?? true),
      `${context}: blob: URL ${JSON.stringify(str)} survived on ${tagName}[${attrLower}]`,
    ).toBe(true);
    expect(
      /[\u0000-\u001f\u007f]/.test(str),
      `${context}: blob: URL with control chars ${JSON.stringify(str)} survived`,
    ).toBe(false);
    const inner = parsedUrl.pathname;
    const validNullBlob =
      inner.startsWith("null/") &&
      !/\s/.test(str) &&
      /^null\/[^/\s#?]+$/i.test(inner) &&
      !inner.includes("..") &&
      !parsedUrl.search &&
      !parsedUrl.hash;
    let validHttpBlob = false;
    if (/^https?:\/\//i.test(inner)) {
      try {
        const innerUrl = new URL(inner);
        validHttpBlob =
          (innerUrl.protocol === "https:" || innerUrl.protocol === "http:") &&
          Boolean(innerUrl.hostname) &&
          innerUrl.pathname.length > 1;
      } catch {
        validHttpBlob = false;
      }
    }
    expect(
      validNullBlob || validHttpBlob,
      `${context}: invalid/nested blob: URL ${JSON.stringify(str)} survived on ${tagName}[${attrLower}]`,
    ).toBe(true);
    return;
  }

  // Blocked protocols must NEVER survive
  expect(
    BLOCKED_PROTOCOLS.has(parsedUrl.protocol),
    `${context}: blocked protocol ${parsedUrl.protocol} (${JSON.stringify(str)}) survived on ${tagName}[${attrLower}]`,
  ).toBe(false);

  // Non-http(s) protocols
  if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
    expect(
      !isImageContext && !httpOnly,
      `${context}: non-http(s) protocol ${parsedUrl.protocol} survived on ${tagName}[${attrLower}]`,
    ).toBe(true);
    const allowedProtos = normalizeAllowedProtocols(config.allowedProtocols);
    const isAllowed =
      NON_HTTP_LINK_PROTOCOLS.has(parsedUrl.protocol) ||
      allowedProtos.has(parsedUrl.protocol) ||
      allowedProtos.has("*");
    expect(
      isAllowed,
      `${context}: unconfigured protocol ${parsedUrl.protocol} survived on ${tagName}[${attrLower}]`,
    ).toBe(true);
    return;
  }

  // HTTP(S): no encoded dot-dot traversal (on both resolved pathname and raw path)
  expect(
    ENCODED_TRAVERSAL_RE.test(parsedUrl.pathname),
    `${context}: encoded traversal ${JSON.stringify(str)} survived on ${tagName}[${attrLower}]`,
  ).toBe(false);
  const rawPathEnd = Math.min(
    str.includes("?") ? str.indexOf("?") : str.length,
    hashIdx === -1 ? str.length : hashIdx,
  );
  expect(
    /(?:^|\/|%2f|%5c)(?:%2e(?:\.|%2e)|\.%2e)(?:\/|%2f|%5c|$)|(?:^|\/|%2f|%5c)\.\.(?:%2f|%5c)|(?:%2f|%5c)\.\.(?:\/|%2f|%5c|$)/i.test(
      str.slice(0, rawPathEnd),
    ),
    `${context}: raw percent-encoded dot-dot traversal ${JSON.stringify(str)} survived on ${tagName}[${attrLower}]`,
  ).toBe(false);

  // HTTP(S): must match allowed prefixes
  const prefixes = isImageContext
    ? (config.allowedImagePrefixes ?? [])
    : (config.allowedLinkPrefixes ?? []);
  expect(
    oraclePrefixMatches(parsedUrl, prefixes, defaultOrigin),
    `${context}: disallowed http(s) URL ${JSON.stringify(str)} survived on ${tagName}[${attrLower}] (prefixes=${JSON.stringify(prefixes)})`,
  ).toBe(true);
}

const htmlSerializer = unified().use(rehypeStringify).freeze();

export function assertTreeInvariants(
  tree: HastRoot | Element,
  config: HardenOptions,
  context: string,
  skipStringify = false,
): string {
  const visited = new WeakSet<object>();
  const stack: Array<{ node: unknown; inForeign: boolean }> = [
    { node: tree, inForeign: false },
  ];

  while (stack.length > 0) {
    const entry = stack.pop()!;
    const node = entry.node;
    if (!node || typeof node !== "object") continue;
    if (visited.has(node)) continue;
    visited.add(node);

    const n = node as {
      type?: string;
      tagName?: string;
      properties?: Record<string, unknown>;
      children?: unknown[];
      content?: unknown;
    };

    // No unparsed HAST raw, comment, or MDX expression/ESM nodes survive
    expect(n.type, `${context}: unparsed raw node survived`).not.toBe("raw");
    expect(n.type, `${context}: comment node survived`).not.toBe("comment");
    expect(n.type, `${context}: mdxFlowExpression survived`).not.toBe("mdxFlowExpression");
    expect(n.type, `${context}: mdxTextExpression survived`).not.toBe("mdxTextExpression");
    expect(n.type, `${context}: mdxjsEsm survived`).not.toBe("mdxjsEsm");

    let childForeign = entry.inForeign;

    if (n.type === "element") {
      const tagLower = (n.tagName ?? "").toLowerCase();

      // Invariant 1: No <base>, <script>, <applet>, <noscript>, <noembed>, <noframes>, <xmp>, or <plaintext> elements survive
      expect(tagLower, `${context}: <base> element survived`).not.toBe("base");
      expect(tagLower, `${context}: <script> element survived`).not.toBe("script");
      expect(tagLower, `${context}: <applet> element survived`).not.toBe("applet");
      expect(tagLower, `${context}: <param> element survived`).not.toBe("param");
      expect(tagLower, `${context}: <handler> element survived`).not.toBe("handler");
      expect(tagLower, `${context}: <listener> element survived`).not.toBe("listener");
      expect(tagLower, `${context}: <noscript> element survived`).not.toBe("noscript");
      expect(tagLower, `${context}: <noembed> element survived`).not.toBe("noembed");
      expect(tagLower, `${context}: <noframes> element survived`).not.toBe("noframes");
      expect(tagLower, `${context}: <xmp> element survived`).not.toBe("xmp");
      expect(tagLower, `${context}: <plaintext> element survived`).not.toBe("plaintext");

      // <iframe> must never retain RAWTEXT fallback children
      if (tagLower === "iframe" && Array.isArray(n.children)) {
        expect(n.children.length, `${context}: <iframe> retained children`).toBe(0);
      }

      // No <style> survives inside foreign content (<svg> / <math>)
      if (entry.inForeign) {
        expect(tagLower, `${context}: foreign-content <style> survived`).not.toBe("style");
      }
      if (tagLower === "svg" || tagLower === "math") {
        childForeign = true;
      }

      const props = n.properties ?? {};

      // SMIL invariant: no SMIL animation targeting URL/style/event/SVG-presentation attributes survives
      if (SMIL_ANIMATION_TAGS.has(tagLower)) {
        const attrNameKey = Object.keys(props).find(
          (k) => k.toLowerCase() === "attributename",
        );
        if (attrNameKey) {
          const rawVal = props[attrNameKey];
          expect(typeof rawVal, `${context}: non-string SMIL attributeName survived`).toBe("string");
          const targetAttr = (rawVal as string).trim().toLowerCase();
          expect(
            SMIL_DANGEROUS_ATTR_TARGETS.has(targetAttr) || targetAttr.startsWith("on"),
            `${context}: SMIL <${tagLower}> targeting ${targetAttr} survived`,
          ).toBe(false);
        }
      }

      const seenLowerKeys = new Set<string>();

      for (const [key, value] of Object.entries(props)) {
        const lower = asciiToLowerCase(key);

        // No inline on* event handler attributes survive
        expect(
          lower.length > 2 && lower.startsWith("on"),
          `${context}: event handler ${key} survived on <${tagLower}>`,
        ).toBe(false);

        // Invariant 4: No duplicate case-variant URL attributes
        if (ALL_URL_ATTRS_LOWER.has(lower)) {
          expect(
            seenLowerKeys.has(lower),
            `${context}: duplicate case-variant attribute ${key} on <${tagLower}>`,
          ).toBe(false);
          seenLowerKeys.add(lower);
        }

        // Invariant 2: No srcDoc or stripped legacy/XML base/network-sink attributes survive
        expect(
          STRIPPED_LEGACY_ATTRS_LOWER.has(lower),
          `${context}: stripped attribute ${lower} survived on <${tagLower}>`,
        ).toBe(false);

        if (value === undefined || value === null) continue;

        // archive (space/comma-separated image-http-only URLs)
        if (lower === "archive") {
          const raw = Array.isArray(value) ? value.join(" ") : String(value);
          const tokens = raw.split(/[\s,]+/).filter(Boolean);
          expect(tokens.length, `${context}: empty archive survived on <${tagLower}>`).toBeGreaterThan(0);
          for (const tok of tokens) {
            assertUrlAllowed(tok, {
              tagName: tagLower,
              attrLower: "archive",
              config,
              isImageContext: true,
              httpOnly: true,
              allowDataImageHere: false,
              allowBlobHere: false,
              context,
            });
          }
          continue;
        }

        // Invariant 3: dangerous <meta> elements (referrer, CSP, set-cookie, refresh)
        if (tagLower === "meta" && lower === "name") {
          const metaName = asciiToLowerCase(String(value).trim());
          expect(
            metaName,
            `${context}: <meta name=referrer> survived`,
          ).not.toBe("referrer");
          expect(
            metaName.startsWith("msapplication-"),
            `${context}: <meta name=${metaName}> survived`,
          ).toBe(false);
        }
        if (tagLower === "meta" && (lower === "httpequiv" || lower === "http-equiv")) {
          const equivStr = asciiToLowerCase(String(value).trim());
          expect(
            equivStr === "link",
            `${context}: <meta http-equiv=Link> survived`,
          ).toBe(false);
          expect(
            equivStr.includes("content-security-policy"),
            `${context}: <meta http-equiv=Content-Security-Policy> survived`,
          ).toBe(false);
          expect(
            equivStr.includes("set-cookie"),
            `${context}: <meta http-equiv=Set-Cookie> survived`,
          ).toBe(false);
          if (equivStr.includes("refresh")) {
            const contentKey = Object.keys(props).find(
              (k) => k.toLowerCase() === "content",
            );
            const contentVal = contentKey ? String(props[contentKey] ?? "") : "";
            const m = /^\s*(\d+(?:\.\d*)?)\s*(?:([;,])\s*(?:url\s*=\s*)?([\s\S]*))?$/i.exec(contentVal);
            expect(m, `${context}: malformed <meta refresh> survived: ${contentVal}`).not.toBeNull();
            if (m && m[2] && m[3]?.trim()) {
              let refreshUrl = m[3].trim();
              if (
                refreshUrl.length >= 2 &&
                refreshUrl.startsWith('"') &&
                refreshUrl.endsWith('"')
              ) {
                refreshUrl = refreshUrl.slice(1, -1);
              }
              assertUrlAllowed(refreshUrl, {
                tagName: tagLower,
                attrLower: "content",
                config,
                isImageContext: false,
                httpOnly: true,
                allowDataImageHere: false,
                allowBlobHere: false,
                context,
              });
            }
          }
        }

        // style attribute
        if (lower === "style") {
          expect(
            typeof value,
            `${context}: non-string style attribute survived on <${tagLower}>`,
          ).toBe("string");
          assertCssSafe(value as string, config, tagLower, "style", context, false);
        }

        // SVG presentation attributes
        if (SVG_PRESENTATION_ATTRS_LOWER.has(lower)) {
          expect(
            typeof value,
            `${context}: non-string SVG presentation attr ${lower} survived on <${tagLower}>`,
          ).toBe("string");
          assertCssSafe(value as string, config, tagLower, lower, context, true);
        }

        // srcset / srcSet / imageSrcSet
        if (lower === "srcset" || lower === "imagesrcset") {
          const raw = Array.isArray(value) ? value.join(", ") : String(value);
          const candidates = extractSrcSetUrls(raw);
          expect(
            candidates.length,
            `${context}: empty srcset attribute survived on <${tagLower}>`,
          ).toBeGreaterThan(0);
          const allowDataHere =
            DATA_IMAGE_ALLOWED_ATTRS_BY_TAG.get(tagLower)?.has("srcset") ?? false;
          for (const candidate of candidates) {
            assertUrlAllowed(candidate, {
              tagName: tagLower,
              attrLower: lower,
              config,
              isImageContext: true,
              httpOnly: false,
              allowDataImageHere: allowDataHere,
              allowBlobHere: tagLower === "img" || tagLower === "source",
              context,
            });
          }
          continue;
        }

        // ping / attributionsrc
        if (lower === "ping" || lower === "attributionsrc" || lower === "attribution-src") {
          const tokens = Array.isArray(value)
            ? value.flatMap((v) => String(v).split(/\s+/))
            : String(value).split(/\s+/);
          const nonEmpty = tokens.filter(Boolean);
          expect(
            nonEmpty.length,
            `${context}: empty ${lower} attribute survived on <${tagLower}>`,
          ).toBeGreaterThan(0);
          const isImageCtx =
            lower !== "ping" && !NAVIGATIONAL_HREF_TAGS.has(tagLower);
          for (const token of nonEmpty) {
            assertUrlAllowed(token, {
              tagName: tagLower,
              attrLower: lower,
              config,
              isImageContext: isImageCtx,
              httpOnly: true,
              allowDataImageHere: false,
              allowBlobHere: false,
              context,
            });
          }
          continue;
        }

        // Other URL-bearing attributes
        if (ALL_URL_ATTRS_LOWER.has(lower)) {
          const isHrefAttr =
            lower === "href" || lower === "xlinkhref" || lower === "xlink:href";
          const isLinkAttr =
            (isHrefAttr && NAVIGATIONAL_HREF_TAGS.has(tagLower)) ||
            lower === "action" ||
            lower === "formaction" ||
            lower === "cite" ||
            lower === "longdesc";

          const isImageContext = !isLinkAttr;

          const httpOnly =
            lower === "action" ||
            lower === "formaction" ||
            (isHrefAttr && !NAVIGATIONAL_HREF_TAGS.has(tagLower)) ||
            tagLower === "iframe" ||
            tagLower === "object" ||
            tagLower === "embed" ||
            tagLower === "link" ||
            tagLower === "use" ||
            tagLower === "mpath";

          const allowDataHere =
            DATA_IMAGE_ALLOWED_ATTRS_BY_TAG.get(tagLower)?.has(lower) ?? false;
          const allowBlobHere =
            (tagLower === "a" && (lower === "href" || lower === "xlinkhref" || lower === "xlink:href")) ||
            (tagLower === "img" && lower === "src") ||
            (tagLower === "source" && lower === "src") ||
            (tagLower === "video" && (lower === "src" || lower === "poster")) ||
            (tagLower === "audio" && lower === "src");

          assertUrlAllowed(value, {
            tagName: tagLower,
            attrLower: lower,
            config,
            isImageContext,
            httpOnly,
            allowDataImageHere: allowDataHere,
            allowBlobHere,
            context,
          });
        }
      }

      // Invariant 6: <a> with href gets target & rel
      if (tagLower === "a" && props.href !== undefined) {
        expect(props.target, `${context}: <a> missing target=_blank`).toBe("_blank");
        expect(props.rel, `${context}: <a> missing rel=noopener noreferrer`).toBe(
          "noopener noreferrer",
        );
      }

      // <style> text content
      if (tagLower === "style" && Array.isArray(n.children)) {
        const combinedCss = n.children
          .filter(
            (child): child is { type: "text"; value: string } =>
              Boolean(child) &&
              typeof child === "object" &&
              (child as { type?: string }).type === "text" &&
              typeof (child as { value?: unknown }).value === "string",
          )
          .map((c) => c.value)
          .join("");
        if (combinedCss) {
          expect(
            /<\s*\/|<!--/i.test(combinedCss),
            `${context}: RAWTEXT breakout sequence survived inside <style>: ${combinedCss}`,
          ).toBe(false);
          assertCssSafe(combinedCss, config, "style", "css-text", context, false);
        }
      }
    }

    if (n.content && typeof n.content === "object") {
      stack.push({ node: n.content, inForeign: childForeign });
    }

    if (Array.isArray(n.children)) {
      for (let i = n.children.length - 1; i >= 0; i--) {
        stack.push({ node: n.children[i], inForeign: childForeign });
      }
    }
  }

  if (skipStringify) return "";
  // Invariant 7: Serialization succeeds
  return htmlSerializer.stringify(tree as HastRoot);
}

export function runAndVerify(
  tree: HastRoot,
  config: HardenOptions,
  context: string,
  checkIdempotency = true,
): string {
  harden(config)(tree);
  const html1 = assertTreeInvariants(tree, config, context);

  if (checkIdempotency) {
    harden(config)(tree);
    const html2 = assertTreeInvariants(tree, config, `${context} [2nd pass]`);
    expect(html2, `${context}: harden() is not idempotent`).toBe(html1);
  }

  return html1;
}

export function makeEl(
  tagName: string,
  properties: Record<string, unknown>,
  children: ElementContent[] = [],
): Element {
  return {
    type: "element",
    tagName,
    properties: properties as Element["properties"],
    children,
  };
}

export function wrapInRoot(...children: ElementContent[]): HastRoot {
  return { type: "root", children };
}
