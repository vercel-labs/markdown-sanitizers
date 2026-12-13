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

function decodeValidPercentRuns(input: string): string {
  return input.replace(/(?:%[0-9a-f]{2})+/gi, (seq) => {
    try {
      return decodeURIComponent(seq);
    } catch {
      let out = "";
      let idx = 0;
      while (idx < seq.length) {
        let matched = false;
        for (let bytes = 4; bytes >= 1; bytes--) {
          const end = idx + bytes * 3;
          if (end <= seq.length) {
            const slice = seq.slice(idx, end);
            try {
              out += decodeURIComponent(slice);
              idx = end;
              matched = true;
              break;
            } catch {
              // try shorter UTF-8 sequence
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
}

export function hasControlChars(url: string): boolean {
  if (CONTROL_CHAR_RE.test(url)) {
    return true;
  }
  const partiallyDecoded = decodeValidPercentRuns(url);
  if (partiallyDecoded !== url && CONTROL_CHAR_RE.test(partiallyDecoded)) {
    return true;
  }
  if (/%(?:0[0-9a-f]|1[0-9a-f]|7f)/i.test(url)) {
    return true;
  }
  return false;
}

export function isValidDataImageUrl(url: string): boolean {
  if (!url || CONTROL_CHAR_RE.test(url)) {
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

function getParsedProtocol(url: string): string | null {
  try {
    return new URL(url).protocol.toLowerCase();
  } catch {
    return null;
  }
}

const NETWORK_PATH_RE = /^[\u0000-\u0020]*(?:\/[\t\r\n]*[\/\\]|\\)/;

export function asciiToLowerCase(value: string): string {
  let out = "";
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    out += code >= 65 && code <= 90 ? String.fromCharCode(code + 32) : value[i];
  }
  return out;
}

export function isDangerousUrl(url: unknown, allowImgData: boolean): boolean {
  if (typeof url !== "string") {
    return true;
  }
  const cleaned = url.replace(/[\u0000-\u0020]+/g, "");
  const parsedProtocol = getParsedProtocol(url) ?? getParsedProtocol(cleaned);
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

const BLOB_UNSAFE_INNER_RE = /(?:\.|%2e){2}|\\|%20/i;

export function isValidBlobUrl(url: string): boolean {
  if (
    !/^blob:/i.test(url) ||
    CONTROL_CHAR_RE.test(url) ||
    /\s/.test(url)
  ) {
    return false;
  }
  const inner = url.slice(5);
  if (!inner || inner === "invalid" || BLOB_UNSAFE_INNER_RE.test(inner)) {
    return false;
  }
  if (/^null\/[^/\s#?]+$/i.test(inner)) {
    return true;
  }
  if (!/^https?:\/\//i.test(inner)) {
    return false;
  }
  try {
    const innerUrl = new URL(inner);
    if (innerUrl.protocol !== "https:" && innerUrl.protocol !== "http:") {
      return false;
    }
    if (!innerUrl.hostname || innerUrl.username || innerUrl.password) {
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
  if (
    typeof candidate !== "string" ||
    !candidate ||
    isDangerousUrl(candidate, allowImgData)
  ) {
    return "";
  }

  if (hasControlChars(candidate)) {
    return "";
  }

  const trimmed = candidate.trim();
  if (trimmed.startsWith("#") && !isAnchorHref) {
    return "";
  }

  if (NETWORK_PATH_RE.test(candidate)) {
    return "";
  }

  const parsedProtocol = getParsedProtocol(candidate);
  if (parsedProtocol) {
    if (parsedProtocol === "http:" || parsedProtocol === "https:") {
      try {
        const parsed = new URL(candidate);
        if (parsed.username || parsed.password) {
          return "";
        }
      } catch {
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
      url = url.replace(/,+$/, "");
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
