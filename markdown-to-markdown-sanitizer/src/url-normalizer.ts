import type { SanitizeOptions } from "./types.js";

const ENCODED_TRAVERSAL_RE = /(?:^|\/|%2f|%5c)(?:\.|%2e){2}(?:\/|%2f|%5c|$)/i;
const ALLOWED_PROTOCOL_PREFIXES = new Set(["http:", "https:"]);
const HASH_BASE_URL = "https://example.invalid/";
const CANONICAL_ARRAY_INDEX_RE = /^(?:0|[1-9]\d*)$/;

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
    try {
      const cleanBase = sanitizeBaseOrigin(defaultOrigin);
      // Restore percent-encoded IPv6 host brackets emitted by markdown parsers
      const canonicalInput = url
        .trim()
        .replace(
          /^(https?:\/\/(?:[^/?#\\]*@)?)%5b([0-9a-f:.]+)%5d(?=(?::\d*)?(?:[/?#]|$))/i,
          "$1[$2]",
        );
      const parsed = cleanBase
        ? new URL(canonicalInput, cleanBase)
        : new URL(canonicalInput);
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
      const encodeComponent = (part: string) =>
        part.replace(
          /[\!\(\)\[\]`\\|]/g,
          (match) => `%${match.charCodeAt(0).toString(16)}`,
        );
      let encoded: string;
      if (parsed.origin && parsed.origin !== "null") {
        const userInfo =
          parsed.username || parsed.password
            ? `${encodeComponent(parsed.username)}${parsed.password ? `:${encodeComponent(parsed.password)}` : ""}@`
            : "";
        encoded = `${parsed.protocol}//${userInfo}${parsed.host}${encodeComponent(parsed.pathname + parsed.search + parsed.hash)}`;
      } else {
        encoded = encodeComponent(normalized);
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
    const trimmed = url.trim();
    // Allow hash-only (fragment-only) URLs for links - they navigate within the current page
    if (type === "href" && trimmed.startsWith("#")) {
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
        if (this.enforceUrlMaxLength && hash.length > this.urlMaxLength) {
          return "#";
        }
        // Percent-encode characters that can interfere with markdown link/table/autolink syntax
        const encoded = hash
          .replace(
            /[\\`<>\[\]()'"!\s|.@]/g,
            (match) => `%${match.charCodeAt(0).toString(16).padStart(2, "0")}`,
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
