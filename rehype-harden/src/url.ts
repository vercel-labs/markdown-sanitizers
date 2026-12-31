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

const SCHEME_WHITESPACE_RE =
  /^[a-z][a-z0-9+.-]*:[\s\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]/i;
const MALFORMED_HTTP_SCHEME_RE = /^https?:(?!\/\/)/i;
const FORBIDDEN_OPAQUE_HOST_RE = /[ <>"`^{}|[\]\\#/?:@]/;

function isValidHttpHostname(hostname: string): boolean {
  if (!hostname) return false;
  if (hostname.startsWith("[") && hostname.endsWith("]")) {
    return /^\[[0-9a-f:.]+\]$/i.test(hostname);
  }
  return (
    /^[a-z0-9._-]+$/i.test(hostname) &&
    !hostname.includes("..") &&
    !hostname.startsWith(".")
  );
}

export function rejectUnsafeHost(parsed: URL): URL | null {
  if (parsed.protocol === "http:" || parsed.protocol === "https:") {
    if (!isValidHttpHostname(parsed.hostname)) {
      return null;
    }
    return parsed;
  }
  if (parsed.hostname) {
    if (
      !(parsed.hostname.startsWith("[") && parsed.hostname.endsWith("]")) &&
      FORBIDDEN_OPAQUE_HOST_RE.test(parsed.hostname)
    ) {
      return null;
    }
    return parsed;
  }
  // Inspect //authority inside pathname for engines that parse non-special schemes with empty hostname
  if (parsed.pathname.startsWith("//")) {
    const rest = parsed.pathname.slice(2);
    const slashIdx = rest.indexOf("/");
    const authority = slashIdx === -1 ? rest : rest.slice(0, slashIdx);
    const atIdx = authority.lastIndexOf("@");
    const hostPort = atIdx === -1 ? authority : authority.slice(atIdx + 1);
    if (hostPort.startsWith("[")) {
      const closeBracket = hostPort.indexOf("]");
      if (closeBracket === -1) return null;
      const afterBracket = hostPort.slice(closeBracket + 1);
      if (afterBracket && !/^:\d*$/.test(afterBracket)) return null;
    } else {
      const colonIdx = hostPort.indexOf(":");
      const host = colonIdx === -1 ? hostPort : hostPort.slice(0, colonIdx);
      const port = colonIdx === -1 ? "" : hostPort.slice(colonIdx + 1);
      if (
        (colonIdx !== -1 && !/^\d*$/.test(port)) ||
        FORBIDDEN_OPAQUE_HOST_RE.test(host)
      ) {
        return null;
      }
    }
  }
  return parsed;
}

function parseUrl(url: unknown, defaultOrigin: string): URL | null {
  if (typeof url !== "string") return null;
  const trimmed = url.trim();
  if (!trimmed) return null;
  if (
    SCHEME_WHITESPACE_RE.test(trimmed) ||
    MALFORMED_HTTP_SCHEME_RE.test(trimmed)
  ) {
    return null;
  }
  try {
    // Try to parse as absolute URL first
    return rejectUnsafeHost(new URL(trimmed));
  } catch {
    // If that fails and we have a defaultOrigin, try with it
    if (defaultOrigin) {
      try {
        return rejectUnsafeHost(new URL(trimmed, defaultOrigin));
      } catch {
        return null;
      }
    }
    // For root-relative URLs without defaultOrigin, use a dummy base to parse them.
    // Document-relative URLs (./, ../, bare) are handled strictly by keepAsWritten.
    if (trimmed.startsWith("/") && !NETWORK_PATH_PREFIX_RE.test(trimmed)) {
      try {
        return rejectUnsafeHost(new URL(trimmed, "http://example.com"));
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

const UNSAFE_DOCUMENT_RELATIVE_RE = /[\s"'`\\<>]/;
const PERCENT_ENCODED_DOT_TRAVERSAL_RE =
  /(?:^|\/|%2f|%5c)(?:%2e(?:\.|%2e)|\.%2e)(?:\/|%2f|%5c|$)|(?:^|\/|%2f|%5c)\.\.(?:%2f|%5c)|(?:%2f|%5c)\.\.(?:\/|%2f|%5c|$)/i;
const DOCUMENT_RELATIVE_PATH_ENCODE_RE = /[\^|{}]/g;
const DOCUMENT_RELATIVE_PATH_ENCODE_MAP: Record<string, string> = {
  "^": "%5E",
  "|": "%7C",
  "{": "%7B",
  "}": "%7D",
};

function hasLoneSurrogate(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= value.length) return true;
      const next = value.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) return true;
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

/**
 * Whether `url` is a document-relative reference (e.g. `docs/guide.md`,
 * `./a.md`, `../b/c.md`, `a.md#heading`, `?q=1`) that is safe to preserve
 * relative to the current page when wildcard prefixes are enabled without a
 * `defaultOrigin`.
 */
function isDocumentRelativeUrl(url: string): boolean {
  if (
    !url ||
    url.startsWith("/") ||
    url.startsWith("#") ||
    UNSAFE_DOCUMENT_RELATIVE_RE.test(url) ||
    hasLoneSurrogate(url)
  ) {
    return false;
  }
  const sepIdx = url.search(/[/?#]/);
  const firstSegment = sepIdx === -1 ? url : url.slice(0, sepIdx);
  if (firstSegment.includes(":")) {
    return false;
  }
  for (const base of ["http://a.invalid/x/", "http://b.invalid/x/"]) {
    try {
      if (new URL(url, base).origin !== new URL(base).origin) {
        return false;
      }
    } catch {
      return false;
    }
  }
  return true;
}

function canonicalizeDocumentRelativeUrl(url: string): string {
  const qIdx = url.indexOf("?");
  const hIdx = url.indexOf("#");
  const pathEnd =
    qIdx === -1
      ? hIdx === -1
        ? url.length
        : hIdx
      : hIdx === -1
        ? qIdx
        : Math.min(qIdx, hIdx);
  const rawPath = url.slice(0, pathEnd);
  const safePath = rawPath.replace(
    DOCUMENT_RELATIVE_PATH_ENCODE_RE,
    (ch) => DOCUMENT_RELATIVE_PATH_ENCODE_MAP[ch],
  );
  if (safePath === rawPath) {
    return url;
  }
  return `${safePath}${url.slice(pathEnd)}`;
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
function canonicalizePathname(pathname: string): string {
  return pathname.replace(/\^/g, "%5E").replace(/\|/g, "%7C");
}

function serializeHttpUrl(parsedUrl: URL): string {
  const safePathname = canonicalizePathname(parsedUrl.pathname);
  if (safePathname === parsedUrl.pathname) {
    return parsedUrl.href;
  }
  const auth =
    parsedUrl.username || parsedUrl.password
      ? `${parsedUrl.username}${parsedUrl.password ? `:${parsedUrl.password}` : ""}@`
      : "";
  return `${parsedUrl.protocol}//${auth}${parsedUrl.host}${safePathname}${parsedUrl.search}${parsedUrl.hash}`;
}

const NON_HTTP_PATH_ENCODE_RE = /[ "<>`{}^|]/g;
const NON_HTTP_PATH_ENCODE_MAP: Record<string, string> = {
  " ": "%20",
  '"': "%22",
  "<": "%3C",
  ">": "%3E",
  "`": "%60",
  "{": "%7B",
  "}": "%7D",
  "^": "%5E",
  "|": "%7C",
};

function canonicalizeNonHttpPath(path: string): string {
  return path.replace(
    NON_HTTP_PATH_ENCODE_RE,
    (ch) => NON_HTTP_PATH_ENCODE_MAP[ch],
  );
}

const NON_HTTP_QUERY_ENCODE_RE = /[ "'<>]/g;
const NON_HTTP_QUERY_ENCODE_MAP: Record<string, string> = {
  " ": "%20",
  '"': "%22",
  "'": "%27",
  "<": "%3C",
  ">": "%3E",
};

function canonicalizeNonHttpQuery(query: string): string {
  return query.replace(
    NON_HTTP_QUERY_ENCODE_RE,
    (ch) => NON_HTTP_QUERY_ENCODE_MAP[ch],
  );
}

const NON_HTTP_USERINFO_ENCODE_RE = /[ "<>`^{}|[\]\\;=?/@:]/g;

function encodeUserinfoPart(part: string): string {
  return part.replace(
    NON_HTTP_USERINFO_ENCODE_RE,
    (ch) => "%" + ch.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0"),
  );
}

export function serializeNonHttpUrl(parsedUrl: URL): string {
  let safePathname: string;
  if (!parsedUrl.hostname && parsedUrl.pathname.startsWith("//")) {
    const slashIdx = parsedUrl.pathname.indexOf("/", 2);
    const rawAuthority =
      slashIdx === -1
        ? parsedUrl.pathname.slice(2)
        : parsedUrl.pathname.slice(2, slashIdx);
    const atIdx = rawAuthority.lastIndexOf("@");
    const rawUserinfo = atIdx === -1 ? "" : rawAuthority.slice(0, atIdx);
    const rawHostPort =
      atIdx === -1 ? rawAuthority : rawAuthority.slice(atIdx + 1);
    const cleanHostPort =
      rawHostPort.endsWith(":") &&
      !(rawHostPort.startsWith("[") && rawHostPort.endsWith("]"))
        ? rawHostPort.slice(0, -1)
        : rawHostPort;
    let cleanAuthority = cleanHostPort;
    if (atIdx !== -1) {
      const colonIdx = rawUserinfo.indexOf(":");
      const encodedUserinfo =
        colonIdx === -1
          ? encodeUserinfoPart(rawUserinfo)
          : `${encodeUserinfoPart(rawUserinfo.slice(0, colonIdx))}:${encodeUserinfoPart(rawUserinfo.slice(colonIdx + 1))}`;
      cleanAuthority = `${encodedUserinfo}@${cleanHostPort}`;
    }
    const pathPart =
      slashIdx === -1
        ? atIdx !== -1 && parsedUrl.hash
          ? "/"
          : ""
        : canonicalizeNonHttpPath(parsedUrl.pathname.slice(slashIdx));
    safePathname = "//" + cleanAuthority + pathPart;
  } else if (parsedUrl.hostname || parsedUrl.pathname.startsWith("/")) {
    safePathname = canonicalizeNonHttpPath(parsedUrl.pathname);
    if (
      safePathname === "" &&
      parsedUrl.hostname &&
      (parsedUrl.username || parsedUrl.password) &&
      parsedUrl.hash
    ) {
      safePathname = "/";
    }
  } else {
    safePathname = canonicalizePathname(parsedUrl.pathname);
  }
  const rawSearch = parsedUrl.search ?? "";
  const safeSearch = canonicalizeNonHttpQuery(rawSearch);
  if (safePathname === parsedUrl.pathname && safeSearch === rawSearch) {
    return parsedUrl.href;
  }
  const href = parsedUrl.href;
  const qIdx = href.indexOf("?");
  const hIdx = href.indexOf("#");
  const tailIdx =
    qIdx === -1
      ? hIdx === -1
        ? href.length
        : hIdx
      : hIdx === -1
        ? qIdx
        : Math.min(qIdx, hIdx);
  const head = href.slice(0, tailIdx);
  const rebuiltHead = head.endsWith(parsedUrl.pathname)
    ? head.slice(0, head.length - parsedUrl.pathname.length) + safePathname
    : head;
  let tail = href.slice(tailIdx);
  if (safeSearch !== rawSearch && qIdx !== -1 && (hIdx === -1 || qIdx < hIdx)) {
    const queryEnd = hIdx === -1 ? href.length : hIdx;
    tail =
      canonicalizeNonHttpQuery(href.slice(qIdx, queryEnd)) +
      href.slice(queryEnd);
  }
  return rebuiltHead + tail;
}

function toPathRelativeUrl(parsedUrl: URL): string {
  const safePathname = canonicalizePathname(parsedUrl.pathname);
  const path = safePathname + parsedUrl.search + parsedUrl.hash;
  if (safePathname.startsWith("//")) {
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
const FRAGMENT_DIRECTIVE_RE = /(?::|%3a)(?:~|%7e)(?::|%3a)/i;

// All Unicode Control (Cc) & Format (Cf) codepoints plus Mongolian vowel separator and LS/PS

const ENCODED_CONTROL_CHAR_RE = /%(?:0[0-9a-f]|1[0-9a-f]|7f)/i;

function hexDigitValue(code: number): number {
  if (code >= 48 && code <= 57) return code - 48;
  if (code >= 65 && code <= 70) return code - 55;
  if (code >= 97 && code <= 102) return code - 87;
  return -1;
}

function parsePercentByte(str: string, idx: number): number {
  if (idx + 2 >= str.length || str.charCodeAt(idx) !== 37) return -1;
  const hi = hexDigitValue(str.charCodeAt(idx + 1));
  const lo = hexDigitValue(str.charCodeAt(idx + 2));
  return hi === -1 || lo === -1 ? -1 : (hi << 4) | lo;
}

export function hasControlChars(candidate: string): boolean {
  if (typeof candidate !== "string") return true;
  if (CONTROL_CHAR_RE.test(candidate)) return true;
  if (!candidate.includes("%")) return false;
  if (ENCODED_CONTROL_CHAR_RE.test(candidate)) return true;

  const n = candidate.length;
  let i = candidate.indexOf("%");
  while (i !== -1 && i + 2 < n) {
    const b0 = parsePercentByte(candidate, i);
    if (b0 === -1) {
      i = candidate.indexOf("%", i + 1);
      continue;
    }

    if (b0 <= 0x7f) {
      // ASCII controls 0x00..0x1F and 0x7F already caught by ENCODED_CONTROL_CHAR_RE
      i = candidate.indexOf("%", i + 3);
      continue;
    }

    let cp = -1;
    let consumed = 3;

    if (b0 >= 0xc2 && b0 <= 0xdf) {
      const b1 = parsePercentByte(candidate, i + 3);
      if (b1 >= 0x80 && b1 <= 0xbf) {
        cp = ((b0 & 0x1f) << 6) | (b1 & 0x3f);
        consumed = 6;
      }
    } else if (b0 >= 0xe0 && b0 <= 0xef) {
      const b1 = parsePercentByte(candidate, i + 3);
      const b2 = parsePercentByte(candidate, i + 6);
      const b1Valid =
        b0 === 0xe0
          ? b1 >= 0xa0 && b1 <= 0xbf
          : b0 === 0xed
            ? b1 >= 0x80 && b1 <= 0x9f
            : b1 >= 0x80 && b1 <= 0xbf;
      if (b1Valid && b2 >= 0x80 && b2 <= 0xbf) {
        cp = ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f);
        consumed = 9;
      }
    } else if (b0 >= 0xf0 && b0 <= 0xf4) {
      const b1 = parsePercentByte(candidate, i + 3);
      const b2 = parsePercentByte(candidate, i + 6);
      const b3 = parsePercentByte(candidate, i + 9);
      const b1Valid =
        b0 === 0xf0
          ? b1 >= 0x90 && b1 <= 0xbf
          : b0 === 0xf4
            ? b1 >= 0x80 && b1 <= 0x8f
            : b1 >= 0x80 && b1 <= 0xbf;
      if (b1Valid && b2 >= 0x80 && b2 <= 0xbf && b3 >= 0x80 && b3 <= 0xbf) {
        cp =
          ((b0 & 0x07) << 18) |
          ((b1 & 0x3f) << 12) |
          ((b2 & 0x3f) << 6) |
          (b3 & 0x3f);
        consumed = 12;
      }
    }

    if (cp !== -1 && CONTROL_CHAR_RE.test(String.fromCodePoint(cp))) {
      return true;
    }

    i = candidate.indexOf("%", i + consumed);
  }

  return false;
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

const BLOB_UNSAFE_INNER_RE = /(?:\.|%2e){2}|\\|%5c|%20/i;

export function validateBlobUrl(rawUrl: string, parsedUrl: URL): string | null {
  if (hasControlChars(rawUrl)) {
    return null;
  }
  const trimmed = rawUrl.trim();
  if (
    !trimmed ||
    /\s/.test(trimmed) ||
    hasControlChars(parsedUrl.href)
  ) {
    return null;
  }
  const inner = parsedUrl.pathname;
  if (
    !inner ||
    BLOB_UNSAFE_INNER_RE.test(trimmed.slice(5)) ||
    BLOB_UNSAFE_INNER_RE.test(inner + parsedUrl.search + parsedUrl.hash)
  ) {
    return null;
  }
  if (asciiToLowerCase(inner).startsWith("null/")) {
    if (
      !/^null\/[^/\s#?]+$/i.test(inner) ||
      /%2f/i.test(inner) ||
      ENCODED_TRAVERSAL_RE.test(inner) ||
      parsedUrl.search ||
      parsedUrl.hash ||
      trimmed.includes("#") ||
      trimmed.includes("?")
    ) {
      return null;
    }
    return `blob:null/${inner.slice("null/".length)}`;
  }
  if (!/^https?:\/\//i.test(inner)) {
    return null;
  }
  if (ENCODED_TRAVERSAL_RE.test(inner)) {
    return null;
  }
  try {
    const innerUrl = new URL(inner);
    if (innerUrl.protocol !== "https:" && innerUrl.protocol !== "http:") {
      return null;
    }
    if (
      !isValidHttpHostname(innerUrl.hostname) ||
      innerUrl.username ||
      innerUrl.password
    ) {
      return null;
    }
    if (innerUrl.pathname.length <= 1) {
      return null;
    }
    if (BLOB_UNSAFE_INNER_RE.test(innerUrl.origin + innerUrl.pathname)) {
      return null;
    }
    return `blob:${innerUrl.origin}${canonicalizePathname(innerUrl.pathname)}${parsedUrl.search}${parsedUrl.hash}`;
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
    if (hasControlChars(trimmed) || FRAGMENT_DIRECTIVE_RE.test(trimmed)) {
      return null;
    }
    if (trimmed === "#") {
      return "#";
    }
    try {
      const testUrl = new URL(trimmed, "http://example.com");
      if (
        testUrl.pathname === "/" &&
        testUrl.search === "" &&
        testUrl.hash &&
        !FRAGMENT_DIRECTIVE_RE.test(testUrl.hash)
      ) {
        return testUrl.hash;
      }
    } catch {
      return null;
    }
    return null;
  }

  // Without a defaultOrigin there is no base to resolve a document-relative
  // URL against, so wildcard mode preserves it relative to the current page
  // after running all security checks below.
  const keepAsWritten =
    !defaultOrigin &&
    allowedPrefixes.includes("*") &&
    isDocumentRelativeUrl(trimmed);

  const parsedUrl = keepAsWritten
    ? new URL(trimmed, "http://example.com")
    : parseUrl(url, defaultOrigin);
  if (!parsedUrl) return null;

  // Reject Scroll-to-Text-Fragment directives (#:~:text=...) across all URL schemes
  if (
    (parsedUrl.hash && FRAGMENT_DIRECTIVE_RE.test(parsedUrl.hash)) ||
    (trimmed.includes("#") &&
      FRAGMENT_DIRECTIVE_RE.test(trimmed.slice(trimmed.indexOf("#"))))
  ) {
    return null;
  }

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
    return serializeNonHttpUrl(parsedUrl);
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
    // Validate raw trimmed string before returning it un-resolved, since
    // `new URL(trimmed, base)` resolves `..` and can pop segments containing
    // percent-encoded control/bidi/format characters (e.g. `a/%00/../b`).
    if (hasControlChars(trimmed)) {
      return null;
    }
    const qIdx = trimmed.indexOf("?");
    const hIdx = trimmed.indexOf("#");
    const pathEnd =
      qIdx === -1
        ? hIdx === -1
          ? trimmed.length
          : hIdx
        : hIdx === -1
          ? qIdx
          : Math.min(qIdx, hIdx);
    if (PERCENT_ENCODED_DOT_TRAVERSAL_RE.test(trimmed.slice(0, pathEnd))) {
      return null;
    }
    return canonicalizeDocumentRelativeUrl(trimmed);
  }

  // If the input is path relative, we output a path relative URL as well,
  // however, we always run the same checks on an absolute URL and we
  // always reconstruct the output from the parsed URL to ensure that
  // the output is always a valid URL.
  const inputWasRelative = isPathRelativeUrl(trimmed);
  // "*" is not a URL prefix; the wildcard check below handles it
  if (
    allowedPrefixes.some(
      (prefix) =>
        prefix !== "*" && matchesAllowedPrefix(parsedUrl, prefix, defaultOrigin),
    )
  ) {
    if (inputWasRelative) {
      return toPathRelativeUrl(parsedUrl);
    }
    return serializeHttpUrl(parsedUrl);
  }

  // Check for wildcard - allow all http/https URLs except credential-bearing authority confusion
  if (allowedPrefixes.includes("*")) {
    if (parsedUrl.username || parsedUrl.password) {
      return null;
    }
    if (inputWasRelative) {
      return toPathRelativeUrl(parsedUrl);
    }
    return serializeHttpUrl(parsedUrl);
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
      let end = candidateUrl.length;
      while (end > 0 && candidateUrl.charCodeAt(end - 1) === 44) end--;
      candidateUrl = candidateUrl.slice(0, end);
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
      let dStart = descStart;
      let dEnd = descEnd;
      while (dStart < dEnd && isAsciiWs(raw[dStart])) dStart++;
      while (dEnd > dStart && isAsciiWs(raw[dEnd - 1])) dEnd--;
      descriptor = raw.slice(dStart, dEnd);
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
      // Percent-encode leading and trailing commas so WHATWG srcset parsing never
      // strips them, reinterprets a smuggled remainder (e.g. `,//evil.com`), or
      // turns following descriptors into relative URLs on re-parse
      let start = 0;
      while (start < transformed.length && transformed.charCodeAt(start) === 44) {
        start++;
      }
      let end = transformed.length;
      while (end > start && transformed.charCodeAt(end - 1) === 44) {
        end--;
      }
      const safeUrl =
        start === 0 && end === transformed.length
          ? transformed
          : "%2C".repeat(start) +
            transformed.slice(start, end) +
            "%2C".repeat(transformed.length - end);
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
