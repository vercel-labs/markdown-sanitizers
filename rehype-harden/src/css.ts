import {
  CONTROL_CHAR_RE,
  asciiToLowerCase,
  isAsciiWs,
} from "./utils.js";
import { SAFE_SVG_FRAGMENT_RE, transformUrl } from "./url.js";

function isCssIdentChar(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return (
    (code >= 97 && code <= 122) ||
    (code >= 65 && code <= 90) ||
    (code >= 48 && code <= 57) ||
    ch === "_" ||
    ch === "-"
  );
}

function appendSeparatedCssToken(
  out: string,
  token: string,
  nextChar: string | undefined,
): string {
  const last = out.length > 0 ? out[out.length - 1] : "";
  const prefix =
    (last !== "" && isCssIdentChar(last)) ||
    (last === ")" && token.length > 0 && isCssIdentChar(token[0]))
      ? " "
      : "";
  const suffix =
    nextChar !== undefined && isCssIdentChar(nextChar) ? " " : "";
  return out + prefix + token + suffix;
}

function formatSafeCssUrlToken(transformed: string): string {
  const safe =
    transformed.includes("/*") || transformed.includes("*/")
      ? transformed.replace(/\/\*/g, "/%2A").replace(/\*\//g, "%2A/")
      : transformed;
  return `url("${safe}")`;
}

function isHexDigit(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 70) ||
    (code >= 97 && code <= 102)
  );
}

/**
 * Single quote-aware pass of CSS comment stripping, line-continuation removal,
 * and CSS backslash/hex escape decoding.
 * Returns null (fail-closed) on unclosed strings or unescaped newlines in strings.
 */
export function decodeCssOnce(css: string): string | null {
  // Fast path: no escapes, comments, or quotes to process
  if (
    !css.includes("\\") &&
    !css.includes("/*") &&
    !css.includes('"') &&
    !css.includes("'")
  ) {
    return css;
  }

  const n = css.length;
  let out = "";
  let i = 0;
  let quote: string | null = null;

  while (i < n) {
    const ch = css[i];

    if (quote !== null) {
      // Unescaped newline inside a CSS string is a <bad-string-token>
      if (ch === "\n" || ch === "\r" || ch === "\f") {
        return null;
      }
      if (ch === "\\") {
        if (i + 1 >= n) {
          return null;
        }
        const next = css[i + 1];
        // Line continuation inside string: strip backslash + newline
        if (next === "\r") {
          i += i + 2 < n && css[i + 2] === "\n" ? 3 : 2;
          continue;
        }
        if (next === "\n" || next === "\f") {
          i += 2;
          continue;
        }
        if (isHexDigit(next)) {
          let end = i + 2;
          while (end < n && end < i + 7 && isHexDigit(css[end])) end++;
          const cp = parseInt(css.slice(i + 1, end), 16);
          // Consume optional single whitespace terminator (treating \r\n as one)
          if (end < n) {
            if (css[end] === "\r" && end + 1 < n && css[end + 1] === "\n") {
              end += 2;
            } else if (isAsciiWs(css[end])) {
              end++;
            }
          }
          const decoded =
            cp === 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)
              ? "\ufffd"
              : String.fromCodePoint(cp);
          // Never allow an escape inside a string to emit an unescaped quote, backslash, or newline
          if (
            decoded === quote ||
            decoded === "\\" ||
            decoded === "\n" ||
            decoded === "\r" ||
            decoded === "\f"
          ) {
            out += "\ufffd";
          } else {
            out += decoded;
          }
          i = end;
          continue;
        }
        // Single-char escape inside string: never emit unescaped closing quote or backslash
        if (next === quote || next === "\\") {
          out += "\ufffd";
        } else {
          out += next;
        }
        i += 2;
        continue;
      }
      if (ch === quote) {
        quote = null;
      }
      out += ch;
      i++;
      continue;
    }

    // Outside quoted string
    if (ch === '"' || ch === "'") {
      quote = ch;
      out += ch;
      i++;
      continue;
    }

    // Strip CSS comments outside quoted strings, emitting a space token separator per CSS Syntax Level 3
    if (ch === "/" && i + 1 < n && css[i + 1] === "*") {
      const end = css.indexOf("*/", i + 2);
      if (out.length > 0 && !isAsciiWs(out[out.length - 1])) {
        out += " ";
      }
      if (end === -1) {
        break;
      }
      i = end + 2;
      continue;
    }

    if (ch === "\\") {
      if (i + 1 >= n) {
        // Trailing stray backslash preserved so final check fails closed
        out += "\\";
        i++;
        continue;
      }
      const next = css[i + 1];
      // Strip backslash line continuations
      if (next === "\r") {
        i += i + 2 < n && css[i + 2] === "\n" ? 3 : 2;
        continue;
      }
      if (next === "\n" || next === "\f") {
        i += 2;
        continue;
      }
      if (isHexDigit(next)) {
        let end = i + 2;
        while (end < n && end < i + 7 && isHexDigit(css[end])) end++;
        const cp = parseInt(css.slice(i + 1, end), 16);
        if (end < n) {
          if (css[end] === "\r" && end + 1 < n && css[end + 1] === "\n") {
            end += 2;
          } else if (isAsciiWs(css[end])) {
            end++;
          }
        }
        const decoded =
          cp === 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)
            ? "\ufffd"
            : String.fromCodePoint(cp);
        // Never allow an escape outside a string to spoof string, paren, or backslash delimiters
        if (
          decoded === '"' ||
          decoded === "'" ||
          decoded === "(" ||
          decoded === ")" ||
          decoded === "\\"
        ) {
          out += "\ufffd";
        } else {
          out += decoded;
        }
        i = end;
        continue;
      }
      // Single-char escape outside string: never spoof string, paren, or backslash delimiters
      if (
        next === '"' ||
        next === "'" ||
        next === "(" ||
        next === ")" ||
        next === "\\"
      ) {
        out += "\ufffd";
      } else {
        out += next;
      }
      i += 2;
      continue;
    }

    out += ch;
    i++;
  }

  // Fail closed on unclosed string literal
  if (quote !== null) {
    return null;
  }

  return out;
}

const MAX_CSS_DECODE_PASSES = 16;

export function decodeCssToFixedPoint(css: string): string | null {
  let current = css;
  for (let pass = 0; pass < MAX_CSS_DECODE_PASSES; pass++) {
    const next = decodeCssOnce(current);
    if (next === null) {
      return null;
    }
    if (next === current) {
      return current;
    }
    current = next;
  }
  // Still mutating after max passes: fail closed
  return null;
}

const CSS_VENDOR_PREFIXES = ["", "-webkit-", "-moz-", "-o-", "-ms-"] as const;

function matchVendorPrefixedKeyword(
  lower: string,
  index: number,
  baseName: string,
): number {
  for (const prefix of CSS_VENDOR_PREFIXES) {
    const full = prefix + baseName;
    if (
      lower.startsWith(full, index) &&
      (index + full.length >= lower.length ||
        !isCssIdentChar(lower[index + full.length]))
    ) {
      return full.length;
    }
  }
  return 0;
}

export function hasCssDangerousSink(css: string): boolean {
  const lower = asciiToLowerCase(css);
  if (
    !lower.includes("expression") &&
    !lower.includes("behavior") &&
    !lower.includes("-moz-binding") &&
    !lower.includes("attr") &&
    !lower.includes("element")
  ) {
    if (!lower.includes('"') && !lower.includes("'")) {
      return false;
    }
  }
  const n = lower.length;
  let quote: string | null = null;

  for (let i = 0; i < n; i++) {
    const ch = lower[i];
    if (quote !== null) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }

    // First-character dispatch avoids repeated startsWith calls
    if (ch !== "a" && ch !== "e" && ch !== "b" && ch !== "-") {
      continue;
    }

    const prev = i === 0 ? "" : lower[i - 1];
    if (prev && isCssIdentChar(prev)) continue;

    // Reject all CSS attr() functions (including vendor-prefixed e.g. -webkit-attr()) unconditionally
    if (ch === "a" || ch === "-") {
      const attrLen = matchVendorPrefixedKeyword(lower, i, "attr");
      if (attrLen > 0) {
        let j = i + attrLen;
        while (j < n && isAsciiWs(lower[j])) j++;
        if (j < n && lower[j] === "(") return true;
      }
    }

    // Reject expression() and vendor-prefixed -webkit-expression() / -moz-expression()
    if (ch === "e" || ch === "-") {
      const exprLen = matchVendorPrefixedKeyword(lower, i, "expression");
      if (exprLen > 0) {
        let j = i + exprLen;
        while (j < n && isAsciiWs(lower[j])) j++;
        if (j < n && lower[j] === "(") return true;
      }
    }

    // Reject element(#id) and vendor-prefixed -moz-element(#id) / -webkit-element(#id)
    if (ch === "e" || ch === "-") {
      const elLen = matchVendorPrefixedKeyword(lower, i, "element");
      if (elLen > 0) {
        let j = i + elLen;
        while (j < n && isAsciiWs(lower[j])) j++;
        if (j < n && lower[j] === "(") return true;
      }
    }

    // Check behavior: and -moz-binding: after any non-ident char (including '}')
    if (ch === "b" && lower.startsWith("behavior", i)) {
      let j = i + 8;
      while (j < n && isAsciiWs(lower[j])) j++;
      if (j < n && lower[j] === ":") return true;
    } else if (ch === "-" && lower.startsWith("-moz-binding", i)) {
      let j = i + 12;
      while (j < n && isAsciiWs(lower[j])) j++;
      if (j < n && lower[j] === ":") return true;
    }
  }

  // Fail closed on unclosed string
  return quote !== null;
}

export function stripCssAtDirectivesLinear(css: string): string {
  if (!css.includes("@")) return css;
  const lower = asciiToLowerCase(css);
  const n = css.length;
  let out = "";
  let i = 0;
  let quote: string | null = null;

  while (i < n) {
    const ch = css[i];
    if (quote !== null) {
      if (ch === quote) quote = null;
      out += ch;
      i++;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      out += ch;
      i++;
      continue;
    }
    if (lower[i] === "@") {
      let keywordLen = 0;
      if (lower.startsWith("@import", i)) {
        keywordLen = 7;
      } else if (lower.startsWith("@namespace", i)) {
        keywordLen = 10;
      }
      if (
        keywordLen > 0 &&
        (i + keywordLen >= n || !isCssIdentChar(lower[i + keywordLen]))
      ) {
        // Skip directive up to matching top-level ';' (consumed) or unquoted '}' (preserved)
        let j = i + keywordLen;
        let dirQuote: string | null = null;
        let dirParenDepth = 0;
        let dirBracketDepth = 0;
        while (j < n) {
          const dch = css[j];
          if (dirQuote) {
            if (dch === dirQuote) dirQuote = null;
          } else if (dch === '"' || dch === "'") {
            dirQuote = dch;
          } else if (dch === "(") {
            dirParenDepth++;
          } else if (dch === ")" && dirParenDepth > 0) {
            dirParenDepth--;
          } else if (dch === "[") {
            dirBracketDepth++;
          } else if (dch === "]" && dirBracketDepth > 0) {
            dirBracketDepth--;
          } else if (
            dch === ";" &&
            dirParenDepth === 0 &&
            dirBracketDepth === 0
          ) {
            j++;
            break;
          } else if (
            dch === "}" &&
            dirParenDepth === 0 &&
            dirBracketDepth === 0
          ) {
            // Leave closing block brace intact
            break;
          }
          j++;
        }
        if (
          out.length > 0 &&
          isCssIdentChar(out[out.length - 1]) &&
          j < n &&
          isCssIdentChar(css[j])
        ) {
          out += " ";
        }
        i = j;
        continue;
      }
    }
    out += ch;
    i++;
  }

  return out;
}

const CSS_IMAGE_SET_RESOLUTION_RE = /^\d+(?:\.\d+)?(?:x|dppx|dpi|dpcm)$/i;

function hasNonCssWsControlChars(value: string): boolean {
  return CONTROL_CHAR_RE.test(value.replace(/[\t\r\n\f]/g, ""));
}

function parseCssUrlArgument(
  inner: string,
  allowUnquoted: boolean,
): string | null {
  if (hasNonCssWsControlChars(inner)) return null;
  const trimmed = inner.trim();
  if (!trimmed) return null;
  if (trimmed[0] === '"' || trimmed[0] === "'") {
    const quote = trimmed[0];
    const closeIdx = trimmed.indexOf(quote, 1);
    if (closeIdx === -1 || closeIdx !== trimmed.length - 1) {
      return null;
    }
    const rawQuoted = trimmed.slice(1, closeIdx);
    if (hasNonCssWsControlChars(rawQuoted)) return null;
    return rawQuoted.trim();
  }
  if (!allowUnquoted) {
    return null;
  }
  if (
    trimmed.includes("(") ||
    trimmed.includes(")") ||
    trimmed.includes('"') ||
    trimmed.includes("'")
  ) {
    return null;
  }
  return trimmed;
}

function findQuoteAwareCloseParen(str: string, openParenIdx: number): number {
  let depth = 1;
  let quote: string | null = null;
  for (let i = openParenIdx + 1; i < str.length; i++) {
    const ch = str[i];
    if (quote !== null) {
      if (ch === quote) quote = null;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === "(") {
      depth++;
    } else if (ch === ")") {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

export function sanitizeCssImageSetsLinear(
  css: string,
  allowedImagePrefixes: string[],
  defaultOrigin: string,
  allowDataImages: boolean,
): string | null {
  const lower = asciiToLowerCase(css);
  if (!lower.includes("image-set")) {
    return css;
  }
  const n = css.length;
  let result = "";
  let i = 0;
  let outerQuote: string | null = null;
  let braceDepth = 0;
  let pendingNonImageAtRule = false;
  let nonImageAtRuleDepth = -1;

  while (i < n) {
    const ch = css[i];
    if (outerQuote !== null) {
      if (ch === outerQuote) outerQuote = null;
      result += ch;
      i++;
      continue;
    }
    if (ch === '"' || ch === "'") {
      outerQuote = ch;
      result += ch;
      i++;
      continue;
    }
    if (ch === "@") {
      if (
        (lower.startsWith("@font-face", i) &&
          (i + 10 >= n || !isCssIdentChar(lower[i + 10]))) ||
        (lower.startsWith("@color-profile", i) &&
          (i + 14 >= n || !isCssIdentChar(lower[i + 14])))
      ) {
        pendingNonImageAtRule = true;
      }
      result += ch;
      i++;
      continue;
    }
    if (ch === "{") {
      braceDepth++;
      if (pendingNonImageAtRule) {
        if (nonImageAtRuleDepth === -1) {
          nonImageAtRuleDepth = braceDepth;
        }
        pendingNonImageAtRule = false;
      }
      result += ch;
      i++;
      continue;
    }
    if (ch === "}") {
      if (braceDepth > 0) {
        braceDepth--;
      }
      if (nonImageAtRuleDepth !== -1 && braceDepth < nonImageAtRuleDepth) {
        nonImageAtRuleDepth = -1;
      }
      result += ch;
      i++;
      continue;
    }
    if (ch === ";") {
      pendingNonImageAtRule = false;
      result += ch;
      i++;
      continue;
    }

    let fnName = "";
    if (i === 0 || !isCssIdentChar(lower[i - 1])) {
      const fnLen = matchVendorPrefixedKeyword(lower, i, "image-set");
      if (fnLen > 0) {
        fnName = css.slice(i, i + fnLen);
      }
    }

    if (fnName) {
      let j = i + fnName.length;
      while (j < n && isAsciiWs(css[j])) j++;
      if (j < n && css[j] === "(") {
        const closeParenIdx = findQuoteAwareCloseParen(css, j);
        if (closeParenIdx === -1) {
          return null;
        }

        const inner = css.slice(j + 1, closeParenIdx);
        const rawCandidates: string[] = [];
        let partStart = 0;
        let pDepth = 0;
        let pQuote: string | null = null;
        for (let m = 0; m < inner.length; m++) {
          const ich = inner[m];
          if (pQuote) {
            if (ich === pQuote) pQuote = null;
          } else if (ich === '"' || ich === "'") {
            pQuote = ich;
          } else if (ich === "(") {
            pDepth++;
          } else if (ich === ")" && pDepth > 0) {
            pDepth--;
          } else if (ich === "," && pDepth === 0) {
            rawCandidates.push(inner.slice(partStart, m).trim());
            partStart = m + 1;
          }
        }
        rawCandidates.push(inner.slice(partStart).trim());

        const safeCandidates: string[] = [];
        for (const candidate of rawCandidates) {
          if (!candidate) continue;
          let candidateUrl: string | null = null;
          let rest = "";

          const candLower = asciiToLowerCase(candidate);
          if (candLower.startsWith("url")) {
            let p = 3;
            while (p < candidate.length && isAsciiWs(candidate[p])) p++;
            if (p < candidate.length && candidate[p] === "(") {
              const closeIdx = findQuoteAwareCloseParen(candidate, p);
              if (closeIdx !== -1) {
                candidateUrl = parseCssUrlArgument(
                  candidate.slice(p + 1, closeIdx),
                  true,
                );
                rest = candidate.slice(closeIdx + 1).trim();
              }
            }
          } else if (candidate[0] === '"' || candidate[0] === "'") {
            const q = candidate[0];
            const closeIdx = candidate.indexOf(q, 1);
            if (closeIdx !== -1) {
              const rawCand = candidate.slice(1, closeIdx);
              candidateUrl = hasNonCssWsControlChars(rawCand)
                ? null
                : rawCand.trim();
              rest = candidate.slice(closeIdx + 1).trim();
            }
          }

          if (!candidateUrl) continue;

          const transformed = transformUrl(
            candidateUrl,
            allowedImagePrefixes,
            defaultOrigin,
            {
              isImage: true,
              allowDataImages: allowDataImages && nonImageAtRuleDepth === -1,
              allowBlob: false,
            },
          );
          if (
            transformed === null ||
            transformed.includes('"') ||
            transformed.includes("\\")
          ) {
            continue;
          }

          const typeMatch = rest.match(
            /\btype\(\s*["'](image\/[a-z0-9.+-]+)["']\s*\)/i,
          );
          const restWithoutType = typeMatch
            ? rest.replace(typeMatch[0], " ")
            : rest;
          const resToken = restWithoutType
            .split(/\s+/)
            .find((tok) => CSS_IMAGE_SET_RESOLUTION_RE.test(tok));
          const parts = [formatSafeCssUrlToken(transformed)];
          if (typeMatch) {
            parts.push(`type("${asciiToLowerCase(typeMatch[1])}")`);
          }
          if (resToken) {
            parts.push(resToken);
          }
          safeCandidates.push(parts.join(" "));
        }

        const replacement =
          safeCandidates.length > 0
            ? `${fnName}(${safeCandidates.join(", ")})`
            : "none";
        result = appendSeparatedCssToken(
          result,
          replacement,
          css[closeParenIdx + 1],
        );
        i = closeParenIdx + 1;
        continue;
      }
    }

    result += ch;
    i++;
  }

  return outerQuote === null ? result : null;
}

export function sanitizeCssUrlFunctionsLinear(
  css: string,
  allowedImagePrefixes: string[],
  defaultOrigin: string,
  allowDataImages: boolean,
  allowFragmentOnly: boolean,
): string | null {
  const lower = asciiToLowerCase(css);
  if (
    !lower.includes("url") &&
    !lower.includes("src") &&
    !lower.includes("image")
  ) {
    return css;
  }
  const n = css.length;
  let result = "";
  let i = 0;
  let outerQuote: string | null = null;
  let braceDepth = 0;
  let pendingNonImageAtRule = false;
  let nonImageAtRuleDepth = -1;

  while (i < n) {
    const ch = css[i];
    if (outerQuote !== null) {
      if (ch === outerQuote) outerQuote = null;
      result += ch;
      i++;
      continue;
    }
    if (ch === '"' || ch === "'") {
      outerQuote = ch;
      result += ch;
      i++;
      continue;
    }
    if (ch === "@") {
      if (
        (lower.startsWith("@font-face", i) &&
          (i + 10 >= n || !isCssIdentChar(lower[i + 10]))) ||
        (lower.startsWith("@color-profile", i) &&
          (i + 14 >= n || !isCssIdentChar(lower[i + 14])))
      ) {
        pendingNonImageAtRule = true;
      }
      result += ch;
      i++;
      continue;
    }
    if (ch === "{") {
      braceDepth++;
      if (pendingNonImageAtRule) {
        if (nonImageAtRuleDepth === -1) {
          nonImageAtRuleDepth = braceDepth;
        }
        pendingNonImageAtRule = false;
      }
      result += ch;
      i++;
      continue;
    }
    if (ch === "}") {
      if (braceDepth > 0) {
        braceDepth--;
      }
      if (nonImageAtRuleDepth !== -1 && braceDepth < nonImageAtRuleDepth) {
        nonImageAtRuleDepth = -1;
      }
      result += ch;
      i++;
      continue;
    }
    if (ch === ";") {
      pendingNonImageAtRule = false;
      result += ch;
      i++;
      continue;
    }

    let fnKind: "url" | "src" | "image" | null = null;
    let fnLen = 0;
    if (i === 0 || !isCssIdentChar(lower[i - 1])) {
      const urlLen = matchVendorPrefixedKeyword(lower, i, "url");
      if (urlLen > 0) {
        fnKind = "url";
        fnLen = urlLen;
      } else {
        const srcLen = matchVendorPrefixedKeyword(lower, i, "src");
        if (srcLen > 0) {
          fnKind = "src";
          fnLen = srcLen;
        } else {
          const imgLen = matchVendorPrefixedKeyword(lower, i, "image");
          if (imgLen > 0) {
            fnKind = "image";
            fnLen = imgLen;
          }
        }
      }
    }

    if (fnKind !== null) {
      let j = i + fnLen;
      while (j < n && isAsciiWs(css[j])) j++;
      if (j < n && css[j] === "(") {
        if (fnKind === "image") {
          const closeParenIdx = findQuoteAwareCloseParen(css, j);
          if (closeParenIdx === -1) return null;

          const rawInner = css.slice(j + 1, closeParenIdx);
          const parsedArg = parseCssUrlArgument(rawInner, false);
          let replacement = "none";
          if (parsedArg !== null) {
            const transformed = transformUrl(
              parsedArg,
              allowedImagePrefixes,
              defaultOrigin,
              {
                isImage: true,
                allowDataImages: allowDataImages && nonImageAtRuleDepth === -1,
                allowBlob: false,
              },
            );
            if (
              transformed !== null &&
              !transformed.includes('"') &&
              !transformed.includes("\\")
            ) {
              replacement = formatSafeCssUrlToken(transformed);
            }
          }
          // Multi-arg or complex CSS4 image() falls back safely to none
          result = appendSeparatedCssToken(
            result,
            replacement,
            css[closeParenIdx + 1],
          );
          i = closeParenIdx + 1;
          continue;
        }

        let k = j + 1;
        while (k < n && isAsciiWs(css[k])) k++;
        if (k >= n) return null;

        let rawInnerUrl: string;
        if (css[k] === '"' || css[k] === "'") {
          const quote = css[k];
          k++;
          const urlStart = k;
          while (k < n && css[k] !== quote) k++;
          if (k >= n) return null; // unclosed quote
          rawInnerUrl = css.slice(urlStart, k);
          k++; // skip closing quote
          while (k < n && isAsciiWs(css[k])) k++;
          if (k >= n || css[k] !== ")") return null; // unclosed or trailing tokens
          k++; // skip ')'
        } else {
          if (fnKind === "src") {
            // CSS4 src() requires a quoted string; consume balanced parens so src(var(--x)) leaves no stray ')'
            const closeIdx = findQuoteAwareCloseParen(css, j);
            if (closeIdx === -1) return null;
            result = appendSeparatedCssToken(
              result,
              "none",
              css[closeIdx + 1],
            );
            i = closeIdx + 1;
            continue;
          }
          const urlStart = k;
          while (k < n && css[k] !== ")") k++;
          if (k >= n) return null; // unclosed paren
          rawInnerUrl = css.slice(urlStart, k);
          const checkTrimmed = rawInnerUrl.trim();
          if (
            checkTrimmed.includes("(") ||
            checkTrimmed.includes('"') ||
            checkTrimmed.includes("'")
          ) {
            return null;
          }
          k++; // skip ')'
        }

        if (hasNonCssWsControlChars(rawInnerUrl)) {
          result = appendSeparatedCssToken(result, "none", css[k]);
          i = k;
          continue;
        }
        const innerUrl = rawInnerUrl.trim();

        let replacement = "none";
        if (allowFragmentOnly && innerUrl.startsWith("#")) {
          if (SAFE_SVG_FRAGMENT_RE.test(innerUrl)) {
            replacement = `url(${innerUrl})`;
          }
        } else {
          const transformed = transformUrl(
            innerUrl,
            allowedImagePrefixes,
            defaultOrigin,
            {
              isImage: true,
              allowDataImages: allowDataImages && nonImageAtRuleDepth === -1,
              allowBlob: false,
            },
          );
          if (
            transformed !== null &&
            !transformed.includes('"') &&
            !transformed.includes("\\")
          ) {
            replacement = formatSafeCssUrlToken(transformed);
          }
        }

        result = appendSeparatedCssToken(result, replacement, css[k]);
        i = k;
        continue;
      }
    }

    result += ch;
    i++;
  }

  return outerQuote === null ? result : null;
}

export function hasResidualUnsafeCssOutsideStrings(css: string): boolean {
  if (
    css.includes("\\") ||
    css.includes("/*") ||
    css.includes("*/") ||
    /@import(?=$|[^a-z0-9_-])/i.test(css)
  ) {
    return true;
  }
  const lower = asciiToLowerCase(css);
  const n = lower.length;
  let quote: string | null = null;
  let parenDepth = 0;
  for (let i = 0; i < n; i++) {
    const ch = lower[i];
    if (quote !== null) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === "(") {
      parenDepth++;
      continue;
    }
    if (ch === ")") {
      if (parenDepth === 0) return true;
      parenDepth--;
      continue;
    }
    if (ch === "/" && i + 1 < n && lower[i + 1] === "*") {
      return true;
    }
    if (ch === "@") {
      if (
        (lower.startsWith("@import", i) &&
          (i + 7 >= n || !isCssIdentChar(lower[i + 7]))) ||
        (lower.startsWith("@namespace", i) &&
          (i + 10 >= n || !isCssIdentChar(lower[i + 10])))
      ) {
        return true;
      }
    }
  }
  return quote !== null || parenDepth !== 0;
}

const SAFE_CSS_TYPE_FN_RE = /^type\(\s*["']image\/[a-z0-9.+-]+["']\s*\)$/i;

export function sanitizeCssCrossFadeLinear(
  css: string,
  allowedImagePrefixes: string[],
  defaultOrigin: string,
  allowDataImages: boolean,
): string | null {
  const lower = asciiToLowerCase(css);
  if (!lower.includes("cross-fade") && !lower.includes("filter")) {
    return css;
  }
  const n = css.length;
  let result = "";
  let i = 0;
  let outerQuote: string | null = null;

  while (i < n) {
    const ch = css[i];
    if (outerQuote !== null) {
      if (ch === outerQuote) outerQuote = null;
      result += ch;
      i++;
      continue;
    }
    if (ch === '"' || ch === "'") {
      outerQuote = ch;
      result += ch;
      i++;
      continue;
    }

    let fnName = "";
    if (i === 0 || !isCssIdentChar(lower[i - 1])) {
      const fnLen =
        matchVendorPrefixedKeyword(lower, i, "cross-fade") ||
        matchVendorPrefixedKeyword(lower, i, "filter");
      if (fnLen > 0) {
        fnName = css.slice(i, i + fnLen);
      }
    }

    if (fnName) {
      let j = i + fnName.length;
      while (j < n && isAsciiWs(css[j])) j++;
      if (j < n && css[j] === "(") {
        const closeParenIdx = findQuoteAwareCloseParen(css, j);
        if (closeParenIdx === -1) {
          return null;
        }

        // Rewrite bare quoted string URLs inside cross-fade(...) while preserving
        // percentages, colors, nested url(...), src(...), image(...), and type(...).
        // Reject var(...) / env(...) inside cross-fade(...) fail-closed to "none".
        let innerOut = "";
        let hasVarOrEnv = false;
        let k = j + 1;
        while (k < closeParenIdx) {
          const ich = css[k];
          if (k === j + 1 || !isCssIdentChar(lower[k - 1])) {
            if (lower.startsWith("var", k) || lower.startsWith("env", k)) {
              let p = k + 3;
              while (p < closeParenIdx && isAsciiWs(css[p])) p++;
              if (p < closeParenIdx && css[p] === "(") {
                hasVarOrEnv = true;
                break;
              }
            }
            let kwLen =
              matchVendorPrefixedKeyword(lower, k, "image") ||
              matchVendorPrefixedKeyword(lower, k, "url") ||
              matchVendorPrefixedKeyword(lower, k, "src");
            let isTypeFn = false;
            if (kwLen === 0 && lower.startsWith("type", k)) {
              kwLen = 4;
              isTypeFn = true;
            }
            if (kwLen > 0) {
              let p = k + kwLen;
              while (p < closeParenIdx && isAsciiWs(css[p])) p++;
              if (p < closeParenIdx && css[p] === "(") {
                const nestedClose = findQuoteAwareCloseParen(css, p);
                if (nestedClose === -1 || nestedClose > closeParenIdx) {
                  return null;
                }
                const nestedSlice = css.slice(k, nestedClose + 1);
                if (isTypeFn && !SAFE_CSS_TYPE_FN_RE.test(nestedSlice)) {
                  hasVarOrEnv = true;
                  break;
                }
                innerOut += nestedSlice;
                k = nestedClose + 1;
                continue;
              }
            }
          }

          if (ich === '"' || ich === "'") {
            const endQuote = css.indexOf(ich, k + 1);
            if (endQuote === -1 || endQuote >= closeParenIdx) {
              return null;
            }
            const rawCand = css.slice(k + 1, endQuote);
            let replacement = "none";
            if (!hasNonCssWsControlChars(rawCand)) {
              const candidateUrl = rawCand.trim();
              const transformed = transformUrl(
                candidateUrl,
                allowedImagePrefixes,
                defaultOrigin,
                {
                  isImage: true,
                  allowDataImages,
                  allowBlob: false,
                },
              );
              if (
                transformed !== null &&
                !transformed.includes('"') &&
                !transformed.includes("\\")
              ) {
                replacement = formatSafeCssUrlToken(transformed);
              }
            }
            const nextChar =
              endQuote + 1 < closeParenIdx ? css[endQuote + 1] : undefined;
            innerOut = appendSeparatedCssToken(innerOut, replacement, nextChar);
            k = endQuote + 1;
            continue;
          }

          innerOut += ich;
          k++;
        }

        const replacement = hasVarOrEnv ? "none" : `${fnName}(${innerOut})`;
        result = appendSeparatedCssToken(
          result,
          replacement,
          css[closeParenIdx + 1],
        );
        i = closeParenIdx + 1;
        continue;
      }
    }

    result += ch;
    i++;
  }

  return outerQuote === null ? result : null;
}

export function sanitizeCssValue(
  css: string,
  allowedImagePrefixes: string[],
  defaultOrigin: string,
  allowDataImages: boolean,
  allowFragmentOnly = false,
): string {
  if (typeof css !== "string") {
    return "";
  }
  // Decode CSS comments, line continuations, and hex/char escapes to a fixed point
  const decoded = decodeCssToFixedPoint(css);
  if (decoded === null) {
    return "";
  }
  let sanitized = decoded;

  // Fail closed on legacy script-execution CSS sinks or attr(...)
  if (hasCssDangerousSink(sanitized)) {
    return "";
  }

  // Strip @import and @namespace directives in O(n)
  sanitized = stripCssAtDirectivesLinear(sanitized);

  // Sanitize image-set() / -webkit-image-set() in O(n)
  const afterImageSet = sanitizeCssImageSetsLinear(
    sanitized,
    allowedImagePrefixes,
    defaultOrigin,
    allowDataImages,
  );
  if (afterImageSet === null) {
    return "";
  }

  // Sanitize cross-fade() / -webkit-cross-fade() bare quoted URLs in O(n)
  const afterCrossFade = sanitizeCssCrossFadeLinear(
    afterImageSet,
    allowedImagePrefixes,
    defaultOrigin,
    allowDataImages,
  );
  if (afterCrossFade === null) {
    return "";
  }

  // Sanitize url(...), src(...), and image(...) in O(n)
  const afterUrls = sanitizeCssUrlFunctionsLinear(
    afterCrossFade,
    allowedImagePrefixes,
    defaultOrigin,
    allowDataImages,
    allowFragmentOnly,
  );
  if (afterUrls === null) {
    return "";
  }

  // Final fail-closed check: no dangerous sinks, directives, stray escapes, or comments outside strings
  if (
    hasCssDangerousSink(afterUrls) ||
    hasResidualUnsafeCssOutsideStrings(afterUrls)
  ) {
    return "";
  }

  return afterUrls;
}

const META_REFRESH_RE =
  /^\s*(\d+(?:\.\d*)?)\s*(?:([;,])\s*(?:url\s*=\s*)?([\s\S]*))?$/i;

export function sanitizeMetaRefreshContent(
  content: string,
  allowedLinkPrefixes: string[],
  defaultOrigin: string,
): string | null {
  if (typeof content !== "string") {
    return null;
  }
  if (CONTROL_CHAR_RE.test(content.replace(/[\t\r\n]/g, ""))) {
    return null;
  }
  const match = META_REFRESH_RE.exec(content);
  if (!match) {
    return null;
  }
  const delay = match[1];
  const sep = match[2];
  const rest = (match[3] ?? "").trim();

  // Block URL-less self-refresh (e.g. content="0" or content="5") to prevent infinite reload DoS
  if (!sep || !rest) {
    return null;
  }

  let candidateUrl: string;
  if (rest[0] === '"' || rest[0] === "'") {
    const quote = rest[0];
    const closeIdx = rest.indexOf(quote, 1);
    if (closeIdx === -1) {
      return null;
    }
    // Reject any trailing tokens after closing quote (e.g. second url=)
    if (rest.slice(closeIdx + 1).trim().length > 0) {
      return null;
    }
    candidateUrl = rest.slice(1, closeIdx).trim();
  } else {
    // Unquoted URL must not contain separators, whitespace, or quotes
    if (/[;,\s'"]/.test(rest)) {
      return null;
    }
    candidateUrl = rest;
  }

  const transformed = transformUrl(
    candidateUrl,
    allowedLinkPrefixes,
    defaultOrigin,
    {
      isImage: false,
      httpOnly: true,
      allowDataImages: false,
      allowBlob: false,
    },
  );
  if (transformed === null || transformed.includes('"')) {
    return null;
  }

  // Reconstruct cleanly from scratch; double-quote if URL contains separators, whitespace, or quotes
  if (/[;,\s']/.test(transformed)) {
    return `${delay}; url="${transformed}"`;
  }
  return `${delay}; url=${transformed}`;
}
