import { defaultUrlTransform } from "react-markdown";
import { safeIsArray } from "./options";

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
  "moz-extension:",
  "edge:",
  "ms-appx:",
  "ms-appx-web:",
  "intent:",
  "market:",
]);

export const BUILTIN_SAFE_LINK_PROTOCOLS = new Set([
  "mailto:",
  "irc:",
  "ircs:",
  "xmpp:",
]);

export const SAFE_DATA_IMAGE_RE =
  /^data:image\/(png|jpe?g|gif|webp|avif|bmp|x-icon|vnd\.microsoft\.icon|svg\+xml)((?:;[a-z0-9-]+=[a-z0-9._+-]+)*)(;base64)?,([\s\S]+)$/i;

export const BASE64_PAYLOAD_RE = /^[A-Za-z0-9+/= \t\r\n\f]+$/;

// All Unicode control (\p{Cc}) and format (\p{Cf}) characters, plus U+180E, U+2028, U+2029
export const CONTROL_CHAR_RE = new RegExp("[\\p{Cc}\\p{Cf}\\u180e\\u2028\\u2029]", "u");

function hexNibble(code: number): number {
  if (code >= 48 && code <= 57) return code - 48;
  if (code >= 65 && code <= 70) return code - 55;
  if (code >= 97 && code <= 102) return code - 87;
  return -1;
}

function readPercentByte(input: string, idx: number): number {
  if (idx + 2 >= input.length || input.charCodeAt(idx) !== 37) {
    return -1;
  }
  const hi = hexNibble(input.charCodeAt(idx + 1));
  const lo = hexNibble(input.charCodeAt(idx + 2));
  return hi >= 0 && lo >= 0 ? (hi << 4) | lo : -1;
}

function hasPercentEncodedControlChars(input: string): boolean {
  let i = input.indexOf("%");
  if (i === -1) {
    return false;
  }
  const len = input.length;
  while (i < len) {
    if (input.charCodeAt(i) !== 37) {
      i = input.indexOf("%", i + 1);
      if (i === -1) {
        return false;
      }
    }

    const b0 = readPercentByte(input, i);
    if (b0 < 0) {
      i += 1;
      continue;
    }

    // 1-byte UTF-8 (ASCII: U+0000..U+007F)
    if (b0 <= 0x7f) {
      if (b0 <= 0x1f || b0 === 0x7f) {
        return true;
      }
      i += 3;
      continue;
    }

    // 2-byte UTF-8 (U+0080..U+07FF)
    if (b0 >= 0xc2 && b0 <= 0xdf) {
      const b1 = readPercentByte(input, i + 3);
      if (b1 >= 0x80 && b1 <= 0xbf) {
        const cp = ((b0 & 0x1f) << 6) | (b1 & 0x3f);
        if (cp <= 0x9f || CONTROL_CHAR_RE.test(String.fromCodePoint(cp))) {
          return true;
        }
        i += 6;
        continue;
      }
      i += 3;
      continue;
    }

    // 3-byte UTF-8 (U+0800..U+FFFF excluding surrogates U+D800..U+DFFF)
    if (b0 >= 0xe0 && b0 <= 0xef) {
      const b1 = readPercentByte(input, i + 3);
      const b1Min = b0 === 0xe0 ? 0xa0 : 0x80;
      const b1Max = b0 === 0xed ? 0x9f : 0xbf;
      if (b1 >= b1Min && b1 <= b1Max) {
        const b2 = readPercentByte(input, i + 6);
        if (b2 >= 0x80 && b2 <= 0xbf) {
          const cp = ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f);
          if (CONTROL_CHAR_RE.test(String.fromCodePoint(cp))) {
            return true;
          }
          i += 9;
          continue;
        }
      }
      i += 3;
      continue;
    }

    // 4-byte UTF-8 (U+10000..U+10FFFF)
    if (b0 >= 0xf0 && b0 <= 0xf4) {
      const b1 = readPercentByte(input, i + 3);
      const b1Min = b0 === 0xf0 ? 0x90 : 0x80;
      const b1Max = b0 === 0xf4 ? 0x8f : 0xbf;
      if (b1 >= b1Min && b1 <= b1Max) {
        const b2 = readPercentByte(input, i + 6);
        if (b2 >= 0x80 && b2 <= 0xbf) {
          const b3 = readPercentByte(input, i + 9);
          if (b3 >= 0x80 && b3 <= 0xbf) {
            const cp =
              ((b0 & 0x07) << 18) |
              ((b1 & 0x3f) << 12) |
              ((b2 & 0x3f) << 6) |
              (b3 & 0x3f);
            if (CONTROL_CHAR_RE.test(String.fromCodePoint(cp))) {
              return true;
            }
            i += 12;
            continue;
          }
        }
      }
      i += 3;
      continue;
    }

    // Invalid UTF-8 lead or stray continuation byte
    i += 3;
  }
  return false;
}

export function hasControlChars(url: string): boolean {
  if (typeof url !== "string") {
    return true;
  }
  return CONTROL_CHAR_RE.test(url) || hasPercentEncodedControlChars(url);
}

export function isValidDataImageUrl(url: string): boolean {
  if (typeof url !== "string" || !url || CONTROL_CHAR_RE.test(url)) {
    return false;
  }
  const match = SAFE_DATA_IMAGE_RE.exec(url);
  if (!match) {
    return false;
  }
  const isBase64 = Boolean(match[3]);
  const payload = match[4];
  if (isBase64 && (!payload.trim() || !BASE64_PAYLOAD_RE.test(payload))) {
    return false;
  }
  return true;
}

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

function tryParseUrl(url: string): URL | null {
  const trimmed = url.trim();
  if (/^https?:(?!\/\/)/i.test(trimmed)) {
    return null;
  }
  try {
    const parsed = new URL(url);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      if (!isValidHttpHostname(parsed.hostname)) {
        return null;
      }
    } else if (
      parsed.hostname &&
      !(parsed.hostname.startsWith("[") && parsed.hostname.endsWith("]")) &&
      FORBIDDEN_OPAQUE_HOST_RE.test(parsed.hostname)
    ) {
      return null;
    } else if (!parsed.hostname && parsed.pathname.startsWith("//")) {
      const rest = parsed.pathname.slice(2);
      const slashIdx = rest.indexOf("/");
      const authority = slashIdx === -1 ? rest : rest.slice(0, slashIdx);
      const atIdx = authority.lastIndexOf("@");
      const hostPort = atIdx === -1 ? authority : authority.slice(atIdx + 1);
      if (hostPort && !hostPort.startsWith("[")) {
        const colonIdx = hostPort.lastIndexOf(":");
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
  } catch {
    return null;
  }
}

function getParsedProtocol(url: string): string | null {
  const parsed = tryParseUrl(url);
  return parsed ? parsed.protocol.toLowerCase() : null;
}

const NETWORK_PATH_RE = /^[\u0000-\u0020]*(?:\/[\t\r\n]*[\/\\]|\\)/;

const SCHEME_WHITESPACE_RE =
  /^[a-z][a-z0-9+.-]*:[\s\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]/i;

const TEXT_FRAGMENT_DIRECTIVE_RE = /(?:(?::|%3a)(?:~|%7e)(?::|%3a))/i;

function hasScrollToTextFragment(url: string): boolean {
  const hashIndex = url.indexOf("#");
  if (hashIndex === -1) {
    return false;
  }
  return TEXT_FRAGMENT_DIRECTIVE_RE.test(url.slice(hashIndex + 1));
}

export function asciiToLowerCase(value: string): string {
  let out = "";
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    out += code >= 65 && code <= 90 ? String.fromCharCode(code + 32) : value[i];
  }
  return out;
}

export function isDangerousUrl(
  url: unknown,
  allowImgData: boolean,
  preParsed?: URL | null,
): boolean {
  if (typeof url !== "string") {
    return true;
  }
  const cleaned = url.replace(/[\u0000-\u0020]+/g, "");
  const directParsed = preParsed !== undefined ? preParsed : tryParseUrl(url);
  const parsedProtocol =
    (directParsed ? directParsed.protocol.toLowerCase() : null) ??
    getParsedProtocol(cleaned);
  if (parsedProtocol === "blob:" && !isValidBlobUrl(url)) {
    return true;
  }
  if (parsedProtocol && BLOCKED_PROTOCOLS.has(parsedProtocol)) {
    if (
      parsedProtocol === "data:" &&
      allowImgData &&
      isValidDataImageUrl(url)
    ) {
      return false;
    }
    return true;
  }

  const colonIndex = cleaned.indexOf(":");
  if (colonIndex > 0) {
    const slashIndex = cleaned.indexOf("/");
    const queryIndex = cleaned.indexOf("?");
    const hashIndex = cleaned.indexOf("#");
    const beforeSpecial =
      (slashIndex === -1 || colonIndex < slashIndex) &&
      (queryIndex === -1 || colonIndex < queryIndex) &&
      (hashIndex === -1 || colonIndex < hashIndex);
    if (beforeSpecial) {
      const rawScheme = `${cleaned.slice(0, colonIndex).toLowerCase()}:`;
      if (BLOCKED_PROTOCOLS.has(rawScheme)) {
        if (
          rawScheme === "data:" &&
          allowImgData &&
          isValidDataImageUrl(url)
        ) {
          return false;
        }
        return true;
      }
    }
  }

  return false;
}

const BLOB_UNSAFE_INNER_RE = /(?:\.|%2e){2}|\\|%5c|%20/i;

export function isValidBlobUrl(url: string): boolean {
  if (typeof url !== "string" || hasControlChars(url)) {
    return false;
  }
  const trimmed = url.trim();
  if (!/^blob:/i.test(trimmed) || /\s/.test(trimmed)) {
    return false;
  }
  const inner = trimmed.slice(5);
  if (!inner || inner === "invalid" || BLOB_UNSAFE_INNER_RE.test(inner)) {
    return false;
  }
  if (/^null\/[^/\s#?]+$/i.test(inner)) {
    return !/%2f/i.test(inner);
  }
  if (!/^https?:\/\//i.test(inner)) {
    return false;
  }
  try {
    const innerUrl = new URL(inner);
    if (innerUrl.protocol !== "https:" && innerUrl.protocol !== "http:") {
      return false;
    }
    if (
      !isValidHttpHostname(innerUrl.hostname) ||
      innerUrl.username ||
      innerUrl.password
    ) {
      return false;
    }
    if (BLOB_UNSAFE_INNER_RE.test(innerUrl.origin + innerUrl.pathname)) {
      return false;
    }
    return innerUrl.pathname.length > 1;
  } catch {
    return false;
  }
}

const VALID_URI_SCHEME_RE = /^[a-z][a-z0-9+.-]*:$/;

export function normalizeAllowedProtocols(protocols?: string[]): string[] | undefined {
  if (!safeIsArray(protocols)) {
    return undefined;
  }
  const seen = new Set<string>();
  const normalized: string[] = [];
  for (let i = 0; i < protocols.length; i++) {
    const entry = protocols[i];
    if (typeof entry !== "string") {
      continue;
    }
    const trimmed = asciiToLowerCase(entry.trim());
    if (!trimmed) {
      continue;
    }
    const withColon =
      trimmed === "*" || trimmed.charAt(trimmed.length - 1) === ":"
        ? trimmed
        : `${trimmed}:`;
    if (
      (withColon !== "*" && !VALID_URI_SCHEME_RE.test(withColon)) ||
      BLOCKED_PROTOCOLS.has(withColon) ||
      seen.has(withColon)
    ) {
      continue;
    }
    seen.add(withColon);
    normalized.push(withColon);
  }
  return normalized;
}

export function enforceUrlPolicy(
  candidate: unknown,
  isAnchorHref: boolean,
  isBlobTarget: boolean,
  allowImgData: boolean,
  allowedProtocolSet: Set<string>,
): string {
  if (typeof candidate !== "string" || !candidate) {
    return "";
  }

  const parsedUrl = tryParseUrl(candidate);
  if (isDangerousUrl(candidate, allowImgData, parsedUrl)) {
    return "";
  }

  if (hasControlChars(candidate) || hasScrollToTextFragment(candidate)) {
    return "";
  }

  const trimmed = candidate.trim();
  if (SCHEME_WHITESPACE_RE.test(trimmed)) {
    return "";
  }
  if (trimmed.startsWith("#") && !isAnchorHref) {
    return "";
  }

  if (NETWORK_PATH_RE.test(candidate)) {
    return "";
  }

  if (/^[a-z][a-z0-9+.-]*:/i.test(trimmed) && !parsedUrl) {
    return "";
  }

  const parsedProtocol = parsedUrl ? parsedUrl.protocol.toLowerCase() : null;
  if (parsedProtocol) {
    if (parsedProtocol === "http:" || parsedProtocol === "https:") {
      if (parsedUrl!.username || parsedUrl!.password) {
        return "";
      }
      return candidate;
    }

    if (parsedProtocol === "data:") {
      return allowImgData && isValidDataImageUrl(candidate) ? candidate : "";
    }

    if (parsedProtocol === "blob:") {
      if (
        isBlobTarget &&
        (allowedProtocolSet.has("*") || allowedProtocolSet.has("blob:")) &&
        isValidBlobUrl(candidate)
      ) {
        return candidate;
      }
      return "";
    }

    if (isAnchorHref) {
      if (
        BUILTIN_SAFE_LINK_PROTOCOLS.has(parsedProtocol) ||
        allowedProtocolSet.has("*") ||
        allowedProtocolSet.has(parsedProtocol)
      ) {
        return candidate;
      }
    }

    return "";
  }

  return defaultUrlTransform(candidate);
}

export function isBlobScheme(url: string): boolean {
  const cleaned = url.replace(/[\u0000-\u0020]+/g, "");
  const proto = getParsedProtocol(url) ?? getParsedProtocol(cleaned);
  return proto === "blob:" || /^blob:/i.test(cleaned);
}

export function filterSrcsetBlobCandidates(
  srcset: string,
  allowValidBlob: boolean,
): string {
  const kept: string[] = [];
  let i = 0;
  const len = srcset.length;

  while (i < len) {
    while (i < len && /[ \t\n\r\f,]/.test(srcset[i])) {
      i++;
    }
    if (i >= len) {
      break;
    }

    const urlStart = i;
    while (i < len && !/[ \t\n\r\f]/.test(srcset[i])) {
      i++;
    }
    let url = srcset.slice(urlStart, i);
    let descriptor = "";

    if (url.charAt(url.length - 1) === ",") {
      let end = url.length;
      while (end > 0 && url.charCodeAt(end - 1) === 44) {
        end--;
      }
      url = url.slice(0, end);
    } else {
      const descStart = i;
      let inParens = false;
      while (i < len) {
        const ch = srcset[i];
        if (ch === "(") {
          inParens = true;
        } else if (ch === ")") {
          inParens = false;
        } else if (ch === "," && !inParens) {
          break;
        }
        i++;
      }
      descriptor = srcset.slice(descStart, i).trim();
      if (i < len && srcset[i] === ",") {
        i++;
      }
    }

    if (!url) {
      continue;
    }
    if (isBlobScheme(url) && !(allowValidBlob && isValidBlobUrl(url))) {
      continue;
    }
    kept.push(descriptor ? `${url} ${descriptor}` : url);
  }

  return kept.join(", ");
}
