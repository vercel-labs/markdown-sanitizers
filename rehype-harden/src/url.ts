import {
  CONTROL_CHAR_RE,
  asciiToLowerCase,
  isAsciiWs,
  safeIsArray,
} from "./utils.js";

export function normalizeDefaultOrigin(defaultOrigin: unknown): string {
  if (typeof defaultOrigin !== "string") return "";
  const trimmed = defaultOrigin.trim();
  if (!trimmed) return "";
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return "";
    }
    // Reject credentials in defaultOrigin so userinfo can never leak into resolved URLs
    if (parsed.username || parsed.password) {
      return "";
    }
    // Strip any query string or fragment so sensitive params never leak into resolved URLs
    return parsed.origin + parsed.pathname;
  } catch {
    return "";
  }
}

export function normalizeAllowedProtocols(allowedProtocols: string[]): string[] {
  const out: string[] = [];
  for (const protocol of allowedProtocols) {
    if (typeof protocol !== "string") continue;
    const trimmed = asciiToLowerCase(protocol.trim());
    if (!trimmed) continue;
    if (trimmed === "*") {
      out.push("*");
    } else {
      out.push(trimmed.endsWith(":") ? trimmed : `${trimmed}:`);
    }
  }
  return out;
}

function parseUrl(url: unknown, defaultOrigin: string): URL | null {
  if (typeof url !== "string") return null;
  const trimmed = url.trim();
  if (!trimmed) return null;
  try {
    // Try to parse as absolute URL first
    return new URL(trimmed);
  } catch {
    // If that fails and we have a defaultOrigin, try with it
    if (defaultOrigin) {
      try {
        return new URL(trimmed, defaultOrigin);
      } catch {
        return null;
      }
    }
    // For path-relative URLs without defaultOrigin, use a dummy base to parse them
    // This allows wildcard "*" to work with relative URLs
    if (isPathRelativeUrl(trimmed)) {
      try {
        return new URL(trimmed, "http://example.com");
      } catch {
        return null;
      }
    }
    return null;
  }
}

const NETWORK_PATH_PREFIX_RE = /^\/[\t\r\n]*[\/\\]/;

function isPathRelativeUrl(url: unknown): boolean {
  if (typeof url !== "string") return false;
  if (NETWORK_PATH_PREFIX_RE.test(url)) return false;
  return url.startsWith("/") || url.startsWith("./") || url.startsWith("../");
}

/**
 * Whether `url` is a document-relative reference such as `docs/a.md`,
 * `./a.md`, `../a.md`, `a.md#h` or `?q=1` that is safe to emit as written:
 * it does not start with `/` or `#` (fragment-only URLs are handled on their
 * own), has no `:` in its first segment (so no scheme, as in RFC 3986), has
 * no whitespace, quote, backslash or angle bracket (which a sink such as a
 * meta refresh or the URL parser would read differently), and resolves to
 * the page's own origin whatever that page is.
 */
function isDocumentRelativeUrl(url: string): boolean {
  if (
    url.startsWith("/") ||
    url.startsWith("#") ||
    /[\s"'`\\<>]/.test(url) ||
    url.split(/[/?#]/, 1)[0].includes(":")
  ) {
    return false;
  }
  return ["http://a.invalid/x/", "http://b.invalid/x/"].every((base) => {
    try {
      return new URL(url, base).origin === new URL(base).origin;
    } catch {
      return false;
    }
  });
}

/**
 * Serializes a parsed URL as a path-relative reference (path + query + hash).
 *
 * After normalization (dot segments such as `/./`, `/a/../`, `/%2e/` are
 * resolved), a pathname can begin with an empty segment, e.g. `//host/x`.
 * Emitted on its own, such a string is a network-path reference and would be
 * resolved against a different host than the one that was validated. Like the
 * WHATWG URL serializer does for this case, prefix `/.` so that the output
 * still resolves to exactly the same path on the same origin.
 */
function toPathRelativeUrl(parsedUrl: URL): string {
  const path = parsedUrl.pathname + parsedUrl.search + parsedUrl.hash;
  if (parsedUrl.pathname.startsWith("//")) {
    return "/." + path;
  }
  return path;
}

export const safeProtocols = new Set([
  "https:",
  "http:",
  "irc:",
  "ircs:",
  "mailto:",
  "xmpp:",
]);

// Protocols that should NEVER be allowed for security reasons
export const blockedProtocols = new Set([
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
  "moz-extension:",
  "edge:",
  "ms-appx:",
  "ms-appx-web:",
  "intent:",
  "market:",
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

const SAFE_DATA_IMAGE_RE =
  /^data:image\/(png|jpeg|jpg|gif|webp|avif|bmp|x-icon|vnd\.microsoft\.icon|svg\+xml)((?:;[a-z0-9-]+=[a-z0-9._+-]+)*)(;base64)?,([\s\S]+)$/i;

const BASE64_PAYLOAD_RE = /^[A-Za-z0-9+/= \t\r\n\f]+$/;

const ENCODED_TRAVERSAL_RE = /(?:^|\/|%2f|%5c)(?:\.|%2e){2}(?:\/|%2f|%5c|$)/i;

// All Unicode Control (Cc) & Format (Cf) codepoints plus Mongolian vowel separator and LS/PS

const ENCODED_CONTROL_CHAR_RE = /%(?:0[0-9a-f]|1[0-9a-f]|7f)/i;

export function hasControlChars(candidate: string): boolean {
  if (CONTROL_CHAR_RE.test(candidate)) return true;
  if (ENCODED_CONTROL_CHAR_RE.test(candidate)) return true;
  const partiallyDecoded = candidate.replace(/(?:%[0-9a-f]{2})+/gi, (seq) => {
    try {
      return decodeURIComponent(seq);
    } catch {
      // Fallback: decode valid 1-4 byte UTF-8 percent sub-sequences even if preceded by an invalid byte
      let out = "";
      let idx = 0;
      while (idx < seq.length) {
        let matched = false;
        for (let bytes = 4; bytes >= 1; bytes--) {
          const sliceLen = bytes * 3;
          if (idx + sliceLen <= seq.length) {
            const sub = seq.slice(idx, idx + sliceLen);
            try {
              out += decodeURIComponent(sub);
              idx += sliceLen;
              matched = true;
              break;
            } catch {
              // try shorter sequence
            }
          }
        }
        if (!matched) {
          out += seq.slice(idx, idx + 3);
          idx += 3;
        }
      }
      return out;
    }
  });
  return CONTROL_CHAR_RE.test(partiallyDecoded);
}

export function validateDataImageUrl(rawUrl: string, parsedUrl: URL): string | null {
  if (CONTROL_CHAR_RE.test(rawUrl.replace(/[\t\r\n]/g, ""))) {
    return null;
  }
  const trimmed = rawUrl.trim();
  if (CONTROL_CHAR_RE.test(trimmed) || CONTROL_CHAR_RE.test(parsedUrl.href)) {
    return null;
  }
  const match = SAFE_DATA_IMAGE_RE.exec(parsedUrl.href);
  if (!match) {
    return null;
  }
  const isBase64 = Boolean(match[3]);
  const payload = match[4];
  if (isBase64 && (!payload.trim() || !BASE64_PAYLOAD_RE.test(payload))) {
    return null;
  }
  return parsedUrl.href;
}

export function validateBlobUrl(rawUrl: string, parsedUrl: URL): string | null {
  if (CONTROL_CHAR_RE.test(rawUrl.replace(/[\t\r\n]/g, ""))) {
    return null;
  }
  const trimmed = rawUrl.trim();
  if (
    !trimmed ||
    CONTROL_CHAR_RE.test(trimmed) ||
    CONTROL_CHAR_RE.test(parsedUrl.href)
  ) {
    return null;
  }
  const inner = parsedUrl.pathname;
  if (!inner) {
    return null;
  }
  if (asciiToLowerCase(inner).startsWith("null/")) {
    if (
      /\s/.test(trimmed) ||
      !/^null\/[^/\s#?]+$/i.test(inner) ||
      inner.includes("..") ||
      parsedUrl.search ||
      parsedUrl.hash
    ) {
      return null;
    }
    return `blob:null/${inner.slice("null/".length)}`;
  }
  if (!/^https?:\/\//i.test(inner)) {
    return null;
  }
  if (
    inner.includes("..") ||
    ENCODED_TRAVERSAL_RE.test(inner) ||
    inner.includes("\\")
  ) {
    return null;
  }
  try {
    const innerUrl = new URL(inner);
    if (innerUrl.protocol !== "https:" && innerUrl.protocol !== "http:") {
      return null;
    }
    if (!innerUrl.hostname || innerUrl.username || innerUrl.password) {
      return null;
    }
    if (innerUrl.pathname.length <= 1) {
      return null;
    }
    return `blob:${innerUrl.origin}${innerUrl.pathname}${parsedUrl.search}${parsedUrl.hash}`;
  } catch {
    return null;
  }
}

export function matchesAllowedPrefix(
  parsedUrl: URL,
  prefix: string,
  defaultOrigin: string,
): boolean {
  if (typeof prefix !== "string") return false;
  const trimmedPrefix = prefix.trim();
  if (!trimmedPrefix || trimmedPrefix === "." || trimmedPrefix === "..") {
    return false;
  }
  // Reject protocol-only prefixes ("https:", "https://", "http:", "http://") fail-closed
  // so "https:" never silently resolves against defaultOrigin (complete URL prefixes required)
  if (/^https?:(?:\/\/)?$/i.test(trimmedPrefix)) {
    return false;
  }
  const parsedPrefix = parseUrl(trimmedPrefix, defaultOrigin);
  if (!parsedPrefix) {
    return false;
  }
  if (parsedPrefix.protocol !== "https:" && parsedPrefix.protocol !== "http:") {
    return false;
  }
  if (parsedPrefix.origin !== parsedUrl.origin) {
    return false;
  }
  if (
    (parsedUrl.username || parsedUrl.password) &&
    (parsedUrl.username !== parsedPrefix.username ||
      parsedUrl.password !== parsedPrefix.password)
  ) {
    return false;
  }

  // Enforce path-segment boundary matching
  if (parsedPrefix.pathname.endsWith("/")) {
    if (!parsedUrl.pathname.startsWith(parsedPrefix.pathname)) {
      return false;
    }
  } else if (
    parsedUrl.pathname !== parsedPrefix.pathname &&
    !parsedUrl.pathname.startsWith(parsedPrefix.pathname + "/")
  ) {
    return false;
  }

  // Enforce query parameter boundary matching when prefix includes query string
  if (parsedPrefix.search) {
    if (parsedUrl.pathname !== parsedPrefix.pathname) {
      return false;
    }
    if (
      parsedUrl.search !== parsedPrefix.search &&
      !parsedUrl.search.startsWith(parsedPrefix.search + "&")
    ) {
      return false;
    }
  }

  // Enforce fragment equality when prefix includes a hash
  if (parsedPrefix.hash) {
    if (
      parsedUrl.pathname !== parsedPrefix.pathname ||
      parsedUrl.search !== parsedPrefix.search ||
      parsedUrl.hash !== parsedPrefix.hash
    ) {
      return false;
    }
  }

  return true;
}

export interface TransformUrlOptions {
  allowDataImages?: boolean;
  allowBlob?: boolean;
  isImage?: boolean;
  httpOnly?: boolean;
  allowedProtocols?: string[];
}

export function transformUrl(
  url: unknown,
  allowedPrefixes: string[],
  defaultOrigin: string,
  options: TransformUrlOptions = {},
): string | null {
  const {
    allowDataImages = false,
    allowBlob = true,
    isImage = false,
    httpOnly = false,
    allowedProtocols = [],
  } = options;

  if (typeof url !== "string") return null;
  if (CONTROL_CHAR_RE.test(url.replace(/[\t\r\n]/g, ""))) return null;
  const trimmed = url.trim();
  if (!trimmed) return null;

  // Allow hash-only (fragment-only) URLs - they navigate within the current page
  if (trimmed.startsWith("#") && !isImage && !httpOnly) {
    if (hasControlChars(trimmed)) {
      return null;
    }
    if (trimmed === "#") {
      return "#";
    }
    try {
      const testUrl = new URL(trimmed, "http://example.com");
      if (testUrl.pathname === "/" && testUrl.search === "" && testUrl.hash) {
        return testUrl.hash;
      }
    } catch {
      return null;
    }
    return null;
  }

  // Without a defaultOrigin there is no base to resolve a document-relative
  // URL against, so the wildcard keeps it as written (after the checks below)
  // and the browser resolves it against the current page.
  const keepAsWritten =
    !defaultOrigin &&
    allowedPrefixes.includes("*") &&
    isDocumentRelativeUrl(trimmed);

  const parsedUrl = keepAsWritten
    ? new URL(trimmed, "http://example.com")
    : parseUrl(url, defaultOrigin);
  if (!parsedUrl) return null;

  // Handle data: URLs - only allowed for validated image data URLs when enabled
  if (parsedUrl.protocol === "data:") {
    if (allowDataImages) {
      return validateDataImageUrl(url, parsedUrl);
    }
    return null;
  }

  // Handle blob: URLs - strictly validate inner origin/path and normalize
  if (parsedUrl.protocol === "blob:") {
    if (allowBlob && !httpOnly) {
      return validateBlobUrl(url, parsedUrl);
    }
    return null;
  }

  // Block dangerous protocols - these should NEVER be allowed
  if (blockedProtocols.has(parsedUrl.protocol)) {
    return null;
  }

  // Non-http(s) protocols are only allowed on non-image, non-httpOnly link attributes
  if (parsedUrl.protocol !== "https:" && parsedUrl.protocol !== "http:") {
    if (isImage || httpOnly) {
      return null;
    }
    if (hasControlChars(trimmed)) {
      return null;
    }
    const isProtocolAllowed =
      safeProtocols.has(parsedUrl.protocol) ||
      allowedProtocols.includes(parsedUrl.protocol) ||
      allowedProtocols.includes("*");
    if (!isProtocolAllowed) {
      return null;
    }
    return parsedUrl.href;
  }

  // Reject control/bidi/format chars (raw or percent-encoded) in http(s) URLs.
  // Checking raw non-TAB/LF/CR controls on `trimmed` catches leading/trailing C0 controls
  // (e.g. \u0000https://... or \u0000#...) before WHATWG URL strips them, while preserving
  // WHATWG-stripped raw ASCII tab/LF/CR inside path-relative URLs.
  if (
    CONTROL_CHAR_RE.test(trimmed.replace(/[\t\r\n]/g, "")) ||
    hasControlChars(parsedUrl.href)
  ) {
    return null;
  }

  // Reject percent-encoded path-separator dot-dot traversal
  if (ENCODED_TRAVERSAL_RE.test(parsedUrl.pathname)) {
    return null;
  }

  if (keepAsWritten) {
    return trimmed;
  }

  // If the input is path relative, we output a path relative URL as well,
  // however, we always run the same checks on an absolute URL and we
  // always reconstruct the output from the parsed URL to ensure that
  // the output is always a valid URL.
  const inputWasRelative = isPathRelativeUrl(trimmed);
  if (
    allowedPrefixes.some((prefix) =>
      matchesAllowedPrefix(parsedUrl, prefix, defaultOrigin),
    )
  ) {
    if (inputWasRelative) {
      return toPathRelativeUrl(parsedUrl);
    }
    return parsedUrl.href;
  }

  // Check for wildcard - allow all http/https URLs except credential-bearing authority confusion
  if (allowedPrefixes.includes("*")) {
    if (parsedUrl.username || parsedUrl.password) {
      return null;
    }
    if (inputWasRelative) {
      return toPathRelativeUrl(parsedUrl);
    }
    return parsedUrl.href;
  }

  return null;
}

export const SAFE_SVG_FRAGMENT_RE = /^#[a-zA-Z0-9._:-]+$/;

const SRCSET_DESCRIPTOR_RE = /^(?:\d+w|\d+(?:\.\d+)?x)$/i;

export function sanitizeSrcSet(
  value: unknown,
  allowedImagePrefixes: string[],
  defaultOrigin: string,
  allowDataImages: boolean,
  allowBlob: boolean,
): string | null {
  let raw: string;
  if (typeof value === "string") {
    raw = value;
  } else if (safeIsArray(value)) {
    const parts: string[] = [];
    for (const item of value) {
      if (typeof item === "string") parts.push(item);
    }
    raw = parts.join(", ");
  } else {
    return null;
  }

  // WHATWG HTML §4.8.4.3.6 "Parsing a srcset attribute"
  const sanitizedCandidates: string[] = [];
  let pos = 0;
  const n = raw.length;

  while (pos < n) {
    // 1. Skip leading ASCII whitespace and commas
    while (pos < n && (isAsciiWs(raw[pos]) || raw[pos] === ",")) {
      pos++;
    }
    if (pos >= n) break;

    // 2. Collect URL (non-ASCII-whitespace sequence)
    const urlStart = pos;
    while (pos < n && !isAsciiWs(raw[pos])) {
      pos++;
    }
    let candidateUrl = raw.slice(urlStart, pos);
    let descriptor = "";

    // 3. Trailing commas on URL terminate the candidate without a descriptor
    if (candidateUrl.endsWith(",")) {
      candidateUrl = candidateUrl.replace(/,+$/, "");
    } else {
      // 4. Descriptor tokenizer (in-descriptor / in-parens states)
      while (pos < n && isAsciiWs(raw[pos])) {
        pos++;
      }
      const descStart = pos;
      let inParens = false;
      let descEnd = n;
      while (pos < n) {
        const ch = raw[pos];
        if (!inParens) {
          if (ch === ",") {
            descEnd = pos;
            pos++;
            break;
          }
          if (ch === "(") {
            inParens = true;
          }
        } else if (ch === ")") {
          inParens = false;
        }
        pos++;
      }
      descriptor = raw
        .slice(descStart, descEnd)
        .replace(/^[ \t\n\f\r]+|[ \t\n\f\r]+$/g, "");
    }

    if (!candidateUrl) continue;

    const transformed = transformUrl(
      candidateUrl,
      allowedImagePrefixes,
      defaultOrigin,
      {
        isImage: true,
        allowDataImages,
        allowBlob,
      },
    );
    if (transformed !== null) {
      // Percent-encode trailing commas so WHATWG srcset parsing never strips them or
      // turns following descriptors into relative URLs on re-parse
      const safeUrl = transformed.replace(/,+$/, (m) => "%2C".repeat(m.length));
      if (descriptor && SRCSET_DESCRIPTOR_RE.test(descriptor)) {
        sanitizedCandidates.push(`${safeUrl} ${descriptor}`);
      } else {
        sanitizedCandidates.push(safeUrl);
      }
    }
  }

  return sanitizedCandidates.length > 0 ? sanitizedCandidates.join(", ") : null;
}

export function sanitizeArchive(
  value: unknown,
  allowedImagePrefixes: string[],
  defaultOrigin: string,
): string | null {
  let raw: string;
  if (typeof value === "string") {
    raw = value;
  } else if (safeIsArray(value)) {
    raw = value.filter((v): v is string => typeof v === "string").join(" ");
  } else {
    return null;
  }

  const tokens = raw.split(/[ \t\n\f\r,]+/).filter(Boolean);
  const valid: string[] = [];
  for (const token of tokens) {
    if (CONTROL_CHAR_RE.test(token)) continue;
    const transformed = transformUrl(
      token,
      allowedImagePrefixes,
      defaultOrigin,
      {
        isImage: true,
        httpOnly: true,
        allowDataImages: false,
        allowBlob: false,
      },
    );
    if (transformed !== null) {
      valid.push(transformed);
    }
  }

  return valid.length > 0 ? valid.join(" ") : null;
}

export function sanitizePing(
  value: unknown,
  allowedLinkPrefixes: string[],
  defaultOrigin: string,
): string | null {
  let tokens: string[];
  if (typeof value === "string") {
    tokens = value.split(/[ \t\n\f\r]+/);
  } else if (safeIsArray(value)) {
    tokens = value.flatMap((v) =>
      typeof v === "string" ? v.split(/[ \t\n\f\r]+/) : [],
    );
  } else {
    return null;
  }

  const valid: string[] = [];
  for (const token of tokens) {
    if (!token || CONTROL_CHAR_RE.test(token)) continue;
    const transformed = transformUrl(
      token,
      allowedLinkPrefixes,
      defaultOrigin,
      {
        isImage: false,
        httpOnly: true,
        allowDataImages: false,
        allowBlob: false,
      },
    );
    if (transformed !== null) {
      valid.push(transformed);
    }
  }

  return valid.length > 0 ? valid.join(" ") : null;
}
