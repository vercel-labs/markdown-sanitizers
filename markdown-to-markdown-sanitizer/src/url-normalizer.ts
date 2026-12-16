import type { SanitizeOptions } from "./types.js";

const ENCODED_TRAVERSAL_RE = /(?:^|\/|%2f|%5c)(?:\.|%2e){2}(?:\/|%2f|%5c|$)/i;
const FRAGMENT_DIRECTIVE_RE = /(?::|%3a)(?:~|%7e)(?::|%3a)/i;
const SCHEME_WHITESPACE_RE =
  /^[a-z][a-z0-9+.-]*:[\s\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]/i;
const MALFORMED_HTTP_SCHEME_RE = /^https?:(?!\/\/)/i;
const VALID_IPV6_HOSTNAME_RE = /^\[[0-9a-f:.]+\]$/i;
const VALID_DNS_HOSTNAME_RE = /^[a-z0-9._-]+$/i;
const HTML_ENTITY_AMP_RE = /&(?=#|[a-zA-Z][a-zA-Z0-9]{0,31};)/g;

function isValidHttpHostname(hostname: string): boolean {
  if (!hostname) return false;
  if (hostname.startsWith("[") && hostname.endsWith("]")) {
    return VALID_IPV6_HOSTNAME_RE.test(hostname);
  }
  return (
    VALID_DNS_HOSTNAME_RE.test(hostname) &&
    !hostname.includes("..") &&
    !hostname.startsWith(".")
  );
}
// All Unicode Control (Cc) & Format (Cf) codepoints plus Mongolian vowel separator and LS/PS
const CONTROL_CHAR_RE = /[\p{Cc}\p{Cf}\u180e\u2028\u2029]/u;
const ENCODED_CONTROL_CHAR_RE = /%(?:0[0-9a-f]|1[0-9a-f]|7f)/i;
const ALLOWED_PROTOCOL_PREFIXES = new Set(["http:", "https:"]);
const HASH_BASE_URL = "https://example.invalid/";
const CANONICAL_ARRAY_INDEX_RE = /^(?:0|[1-9]\d*)$/;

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

function safeIsArray(value: unknown): value is unknown[] {
  try {
    return Array.isArray(value);
  } catch {
    return false;
  }
}

export function snapshotStringArrayOption(opt: unknown): string[] | undefined {
  if (opt === undefined) {
    return undefined;
  }
  if (!safeIsArray(opt)) {
    return [];
  }
  const out: string[] = [];
  try {
    const len = opt.length;
    if (len > 1024) {
      const keys = Object.keys(opt);
      for (let i = 0; i < keys.length; i++) {
        const key = keys[i];
        if (!CANONICAL_ARRAY_INDEX_RE.test(key)) continue;
        const idx = Number(key);
        if (idx >= len || idx > 0xfffffffe) continue;
        try {
          const entry = opt[idx];
          if (typeof entry === "string") {
            out.push(entry);
          }
        } catch {
          // Ignore throwing element getters
        }
      }
    } else {
      for (let i = 0; i < len; i++) {
        if (!(i in opt)) continue;
        try {
          const entry = opt[i];
          if (typeof entry === "string") {
            out.push(entry);
          }
        } catch {
          // Ignore throwing element getters
        }
      }
    }
  } catch {
    return [];
  }
  return out;
}

function readOptionProp(obj: Record<string, unknown>, key: string): unknown {
  try {
    return obj[key];
  } catch {
    return undefined;
  }
}

export function snapshotSanitizeOptions(options: unknown): SanitizeOptions {
  if (!options || typeof options !== "object") {
    return {
      defaultOrigin: "",
      allowedLinkPrefixes: [],
      allowedImagePrefixes: [],
    };
  }
  const src = options as Record<string, unknown>;
  const rawDefaultOrigin = readOptionProp(src, "defaultOrigin");
  const rawDefaultLinkOrigin = readOptionProp(src, "defaultLinkOrigin");
  const rawDefaultImageOrigin = readOptionProp(src, "defaultImageOrigin");
  const rawAllowedLinkPrefixes = readOptionProp(src, "allowedLinkPrefixes");
  const rawAllowedImagePrefixes = readOptionProp(src, "allowedImagePrefixes");
  const rawUrlMaxLength = readOptionProp(src, "urlMaxLength");
  const rawMaxMarkdownLength = readOptionProp(src, "maxMarkdownLength");
  const rawSanitizeForCommonmark = readOptionProp(src, "sanitizeForCommonmark");
  const rawAllowedCodeBlockLanguages = readOptionProp(
    src,
    "allowedCodeBlockLanguages",
  );

  return {
    defaultOrigin: typeof rawDefaultOrigin === "string" ? rawDefaultOrigin : "",
    defaultLinkOrigin:
      typeof rawDefaultLinkOrigin === "string"
        ? rawDefaultLinkOrigin
        : undefined,
    defaultImageOrigin:
      typeof rawDefaultImageOrigin === "string"
        ? rawDefaultImageOrigin
        : undefined,
    allowedLinkPrefixes: snapshotStringArrayOption(rawAllowedLinkPrefixes),
    allowedImagePrefixes: snapshotStringArrayOption(rawAllowedImagePrefixes),
    urlMaxLength:
      typeof rawUrlMaxLength === "number" ? rawUrlMaxLength : undefined,
    maxMarkdownLength:
      typeof rawMaxMarkdownLength === "number"
        ? rawMaxMarkdownLength
        : undefined,
    sanitizeForCommonmark: Boolean(rawSanitizeForCommonmark),
    allowedCodeBlockLanguages:
      rawAllowedCodeBlockLanguages === undefined
        ? undefined
        : snapshotStringArrayOption(rawAllowedCodeBlockLanguages),
  };
}

function tryParseUrl(url: string, defaultOrigin?: string): URL | null {
  try {
    return defaultOrigin ? new URL(url, defaultOrigin) : new URL(url);
  } catch {
    return null;
  }
}

function sanitizeBaseOrigin(origin?: string): string | undefined {
  if (typeof origin !== "string") return undefined;
  const trimmed = origin.trim();
  if (!trimmed) return undefined;
  const parsed = tryParseUrl(trimmed);
  if (!parsed || !ALLOWED_PROTOCOL_PREFIXES.has(parsed.protocol)) {
    return undefined;
  }
  // Strip credentials, query, and hash so sensitive origin components never leak
  return `${parsed.origin}${parsed.pathname}`;
}

export class UrlNormalizer {
  private options: SanitizeOptions;
  private enforceUrlMaxLength: boolean;
  private urlMaxLength: number;
  private cleanDefaultOrigin: string | undefined;
  private cleanDefaultLinkOrigin: string | undefined;
  private cleanDefaultImageOrigin: string | undefined;

  constructor(options: SanitizeOptions) {
    const snap = snapshotSanitizeOptions(options);
    const rawMaxLen = snap.urlMaxLength;
    const isUnlimited = rawMaxLen === 0;
    const urlMaxLength =
      rawMaxLen === undefined || !Number.isFinite(rawMaxLen) || rawMaxLen < 0
        ? 200
        : Math.floor(rawMaxLen);
    this.enforceUrlMaxLength = !isUnlimited;
    this.urlMaxLength = urlMaxLength;
    this.options = {
      ...snap,
      urlMaxLength,
    };
    this.cleanDefaultOrigin = sanitizeBaseOrigin(snap.defaultOrigin);
    this.cleanDefaultLinkOrigin =
      sanitizeBaseOrigin(snap.defaultLinkOrigin) ?? this.cleanDefaultOrigin;
    this.cleanDefaultImageOrigin =
      sanitizeBaseOrigin(snap.defaultImageOrigin) ?? this.cleanDefaultOrigin;
  }

  normalizeUrl(
    url: string,
    defaultOrigin?: string,
    checkMaxLength = true,
  ): string {
    if (typeof url !== "string") {
      return "";
    }
    if (CONTROL_CHAR_RE.test(url.replace(/[\t\r\n]/g, ""))) {
      return "";
    }
    try {
      const cleanBase = sanitizeBaseOrigin(defaultOrigin);
      // Restore percent-encoded IPv6 host brackets emitted by markdown parsers
      const canonicalInput = url
        .trim()
        .replace(
          /^(https?:\/\/(?:[^/?#\\]*@)?)%5b([0-9a-f:.]+)%5d(?=(?::\d*)?(?:[/?#]|$))/i,
          "$1[$2]",
        );
      if (
        SCHEME_WHITESPACE_RE.test(canonicalInput) ||
        MALFORMED_HTTP_SCHEME_RE.test(canonicalInput) ||
        hasControlChars(canonicalInput.replace(/[\t\r\n]/g, ""))
      ) {
        return "";
      }
      const parsed = cleanBase
        ? new URL(canonicalInput, cleanBase)
        : new URL(canonicalInput);
      if (
        ALLOWED_PROTOCOL_PREFIXES.has(parsed.protocol) &&
        !isValidHttpHostname(parsed.hostname)
      ) {
        return "";
      }
      if (hasControlChars(parsed.href)) {
        return "";
      }
      // Reject Scroll-to-Text-Fragment directives (#:~:text=...)
      if (
        (parsed.hash && FRAGMENT_DIRECTIVE_RE.test(parsed.hash)) ||
        (canonicalInput.includes("#") &&
          FRAGMENT_DIRECTIVE_RE.test(
            canonicalInput.slice(canonicalInput.indexOf("#")),
          ))
      ) {
        return "";
      }
      const normalized = parsed.href;
      if (
        checkMaxLength &&
        this.enforceUrlMaxLength &&
        normalized.length > this.urlMaxLength
      ) {
        return "";
      }
      // Replace characters that could confuse markdown with %-encoded characters,
      // without corrupting IPv6 host brackets in origin/host.
      // Also percent-encode "&" in non-query components (and entity-like "&" in
      // query strings) so downstream Markdown renderers cannot decode HTML
      // character references inside emitted URLs.
      const encodeComponent = (part: string) =>
        part.replace(/[\!\(\)\[\]`\\|\^]/g, (match) =>
          match === "^" ? "%5E" : `%${match.charCodeAt(0).toString(16)}`,
        );
      let encoded: string;
      if (parsed.origin && parsed.origin !== "null") {
        const userInfo =
          parsed.username || parsed.password
            ? `${encodeComponent(parsed.username).replace(/&/g, "%26")}${parsed.password ? `:${encodeComponent(parsed.password).replace(/&/g, "%26")}` : ""}@`
            : "";
        const safePath = encodeComponent(parsed.pathname).replace(/&/g, "%26");
        let safeSearch = encodeComponent(parsed.search).replace(
          HTML_ENTITY_AMP_RE,
          "%26",
        );
        if (parsed.hash && safeSearch.endsWith("&")) {
          safeSearch = safeSearch.slice(0, -1) + "%26";
        }
        const safeHash = encodeComponent(parsed.hash).replace(/&/g, "%26");
        encoded = `${parsed.protocol}//${userInfo}${parsed.host}${safePath}${safeSearch}${safeHash}`;
      } else {
        encoded = encodeComponent(normalized).replace(
          HTML_ENTITY_AMP_RE,
          "%26",
        );
      }
      if (
        checkMaxLength &&
        this.enforceUrlMaxLength &&
        encoded.length > this.urlMaxLength
      ) {
        return "";
      }
      return encoded;
    } catch {
      // Invalid URL - reject
      return "";
    }
  }

  private isAllowedUrlInternal(
    normalizedUrl: string,
    defaultOrigin: string | undefined,
    allowedPrefixes: string[],
  ): boolean {
    if (!normalizedUrl) return false;

    const normalizedUrlUrl = tryParseUrl(normalizedUrl, defaultOrigin);
    if (!normalizedUrlUrl) return false;

    if (!ALLOWED_PROTOCOL_PREFIXES.has(normalizedUrlUrl.protocol)) {
      return false;
    }

    // Reject percent-encoded dot-dot path-separator traversal
    if (ENCODED_TRAVERSAL_RE.test(normalizedUrlUrl.pathname)) {
      return false;
    }

    // Check if normalized URL starts with any allowed prefix
    return allowedPrefixes.some((prefix) => {
      if (typeof prefix !== "string") return false;
      const trimmedPrefix = prefix.trim();
      if (!trimmedPrefix || trimmedPrefix === "." || trimmedPrefix === "..") {
        return false;
      }

      // Handle wildcard prefix "*" (allow credential-free http/https URLs)
      if (trimmedPrefix === "*") {
        if (normalizedUrlUrl.username || normalizedUrlUrl.password) {
          return false;
        }
        return true;
      }

      // Handle protocol-only prefixes like "https:" or "http:"
      if (/^[a-z][a-z0-9+.-]*:$/i.test(trimmedPrefix)) {
        const proto = trimmedPrefix.toLowerCase();
        if (!ALLOWED_PROTOCOL_PREFIXES.has(proto)) {
          return false;
        }
        if (normalizedUrlUrl.username || normalizedUrlUrl.password) {
          return false;
        }
        return normalizedUrlUrl.protocol === proto;
      }

      // Handle protocol with slashes like "https://"
      if (/^[a-z][a-z0-9+.-]*:\/\/$/i.test(trimmedPrefix)) {
        const proto = trimmedPrefix.slice(0, -2).toLowerCase();
        if (!ALLOWED_PROTOCOL_PREFIXES.has(proto)) {
          return false;
        }
        if (normalizedUrlUrl.username || normalizedUrlUrl.password) {
          return false;
        }
        return normalizedUrlUrl.protocol === proto;
      }

      // Handle full URL prefixes (do not apply urlMaxLength to trusted prefixes)
      const normalizedPrefix = this.normalizeUrl(
        trimmedPrefix,
        defaultOrigin,
        false,
      );
      if (!normalizedPrefix) return false;
      const normalizedPrefixUrl = tryParseUrl(normalizedPrefix, defaultOrigin);
      if (!normalizedPrefixUrl) return false;
      if (!ALLOWED_PROTOCOL_PREFIXES.has(normalizedPrefixUrl.protocol)) {
        return false;
      }
      if (normalizedPrefixUrl.origin !== normalizedUrlUrl.origin) {
        return false;
      }
      if (
        (normalizedUrlUrl.username || normalizedUrlUrl.password) &&
        (normalizedUrlUrl.username !== normalizedPrefixUrl.username ||
          normalizedUrlUrl.password !== normalizedPrefixUrl.password)
      ) {
        return false;
      }

      // Enforce path-segment boundary matching
      if (normalizedPrefixUrl.pathname.endsWith("/")) {
        if (
          !normalizedUrlUrl.pathname.startsWith(normalizedPrefixUrl.pathname)
        ) {
          return false;
        }
      } else if (
        normalizedUrlUrl.pathname !== normalizedPrefixUrl.pathname &&
        !normalizedUrlUrl.pathname.startsWith(
          normalizedPrefixUrl.pathname + "/",
        )
      ) {
        return false;
      }

      // Enforce query parameter boundary matching when prefix includes query string
      if (normalizedPrefixUrl.search) {
        if (normalizedUrlUrl.pathname !== normalizedPrefixUrl.pathname) {
          return false;
        }
        if (
          normalizedUrlUrl.search !== normalizedPrefixUrl.search &&
          !normalizedUrlUrl.search.startsWith(normalizedPrefixUrl.search + "&")
        ) {
          return false;
        }
      }

      // Enforce fragment equality when prefix includes a hash
      if (normalizedPrefixUrl.hash) {
        if (
          normalizedUrlUrl.pathname !== normalizedPrefixUrl.pathname ||
          normalizedUrlUrl.search !== normalizedPrefixUrl.search ||
          normalizedUrlUrl.hash !== normalizedPrefixUrl.hash
        ) {
          return false;
        }
      }

      return true;
    });
  }

  isAllowedUrl(normalizedUrl: string): boolean {
    return this.isAllowedUrlInternal(
      normalizedUrl,
      this.cleanDefaultLinkOrigin,
      this.options.allowedLinkPrefixes || []
    );
  }

  isAllowedImageUrl(normalizedUrl: string): boolean {
    return this.isAllowedUrlInternal(
      normalizedUrl,
      this.cleanDefaultImageOrigin,
      this.options.allowedImagePrefixes || []
    );
  }

  sanitizeUrl(url: string, type: "href" | "src"): string {
    if (typeof url !== "string") {
      return type === "src" ? "/forbidden" : "#";
    }
    if (CONTROL_CHAR_RE.test(url.replace(/[\t\r\n]/g, ""))) {
      return type === "src" ? "/forbidden" : "#";
    }
    const trimmed = url.trim();
    // Allow hash-only (fragment-only) URLs for links - they navigate within the current page
    if (type === "href" && trimmed.startsWith("#")) {
      if (hasControlChars(trimmed) || FRAGMENT_DIRECTIVE_RE.test(trimmed)) {
        return "#";
      }
      if (trimmed === "#") {
        return "#";
      }
      const parsedURL = tryParseUrl(trimmed, HASH_BASE_URL);
      if (
        parsedURL &&
        parsedURL.origin === "https://example.invalid" &&
        parsedURL.pathname === "/" &&
        parsedURL.search === "" &&
        parsedURL.hash.startsWith("#")
      ) {
        const hash = parsedURL.hash;
        if (hasControlChars(hash) || FRAGMENT_DIRECTIVE_RE.test(hash)) {
          return "#";
        }
        if (this.enforceUrlMaxLength && hash.length > this.urlMaxLength) {
          return "#";
        }
        // Percent-encode characters that can interfere with markdown link/table/autolink/entity syntax
        const encoded = hash
          .replace(/[\\`<>\[\]()'"!\s|.@&\^]/g, (match) =>
            match === "^"
              ? "%5E"
              : `%${match.charCodeAt(0).toString(16).padStart(2, "0")}`,
          )
          .replace(/\/\//g, "%2f%2f");
        if (this.enforceUrlMaxLength && encoded.length > this.urlMaxLength) {
          return "#";
        }
        return encoded;
      }
      // If it's not a valid hash-only URL, fall through to normal validation
    }

    const normalizedUrl = this.normalizeUrl(
      url,
      type === "src"
        ? this.cleanDefaultImageOrigin
        : this.cleanDefaultLinkOrigin
    );
    // Check if URL is allowed based on type
    if (type === "src") {
      if (!this.isAllowedImageUrl(normalizedUrl)) {
        return "/forbidden";
      }
    } else {
      if (!this.isAllowedUrl(normalizedUrl)) {
        return "#";
      }
    }

    return normalizedUrl;
  }
}
