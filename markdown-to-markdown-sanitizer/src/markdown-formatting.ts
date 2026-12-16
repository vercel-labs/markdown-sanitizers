import type { DomLikeNode } from "./dom-helpers.js";

const BLOCK_DESCENDANT_TAGS = new Set([
  "TABLE",
  "THEAD",
  "TBODY",
  "TFOOT",
  "TR",
  "TD",
  "TH",
  "PRE",
  "BLOCKQUOTE",
  "UL",
  "OL",
  "LI",
  "HR",
  "H1",
  "H2",
  "H3",
  "H4",
  "H5",
  "H6",
  "P",
  "DIV",
  "DL",
  "DT",
  "DD",
]);

export function hasBlockDescendant(
  node: DomLikeNode | null | undefined,
): boolean {
  if (!node || !node.childNodes) {
    return false;
  }
  for (let i = 0; i < node.childNodes.length; i++) {
    const child = node.childNodes[i];
    if (child.nodeType !== 1) continue;
    if (
      BLOCK_DESCENDANT_TAGS.has(child.nodeName) ||
      hasBlockDescendant(child)
    ) {
      return true;
    }
  }
  return false;
}

const STARTS_WITH_WORD_RE = /^[\p{L}\p{N}]/u;
const ENDS_WITH_WORD_RE = /[\p{L}\p{N}]$/u;
const STARTS_WITH_FLANKING_WORD_RE =
  /^[^\s!"#$%&'()*+,\-./:;<=>?@[\\\]^`{|}~]/u;
const ENDS_WITH_FLANKING_WORD_RE =
  /[^\s!"#$%&'()*+,\-./:;<=>?@[\\\]^`{|}~]$/u;
const INLINE_FORMAT_ANCESTOR_TAGS = new Set([
  "EM",
  "I",
  "STRONG",
  "B",
  "DEL",
  "S",
  "STRIKE",
  "A",
]);
const DELIMITER_FLANKING_ANCESTOR_TAGS = new Set([
  "EM",
  "I",
  "STRONG",
  "B",
  "DEL",
  "S",
  "STRIKE",
]);

export function hasImmediatePreceder(node: DomLikeNode): boolean {
  let cur: DomLikeNode | null = node;
  while (cur) {
    let prev = cur.previousSibling ?? null;
    while (prev) {
      if (prev.nodeType === 3) {
        const val = prev.nodeValue ?? "";
        if (val.length > 0) {
          return ENDS_WITH_FLANKING_WORD_RE.test(val);
        }
      } else if (prev.nodeType === 1) {
        if (BLOCK_DESCENDANT_TAGS.has(prev.nodeName) || prev.nodeName === "BR") {
          return false;
        }
        if (
          prev.nodeName === "CODE" ||
          prev.nodeName === "IMG" ||
          INLINE_FORMAT_ANCESTOR_TAGS.has(prev.nodeName)
        ) {
          return true;
        }
        const txt = prev.textContent ?? "";
        if (txt.length > 0) {
          return !/\s$/.test(txt);
        }
      }
      prev = prev.previousSibling ?? null;
    }
    const parent: DomLikeNode | null = cur.parentNode ?? null;
    if (!parent || !DELIMITER_FLANKING_ANCESTOR_TAGS.has(parent.nodeName)) {
      return false;
    }
    cur = parent;
  }
  return false;
}

export function hasImmediateFollower(node: DomLikeNode): boolean {
  let cur: DomLikeNode | null = node;
  while (cur) {
    let next = cur.nextSibling ?? null;
    while (next) {
      if (next.nodeType === 3) {
        const val = next.nodeValue ?? "";
        if (val.length > 0) {
          return STARTS_WITH_FLANKING_WORD_RE.test(val);
        }
      } else if (next.nodeType === 1) {
        if (BLOCK_DESCENDANT_TAGS.has(next.nodeName) || next.nodeName === "BR") {
          return false;
        }
        if (
          next.nodeName === "CODE" ||
          next.nodeName === "IMG" ||
          INLINE_FORMAT_ANCESTOR_TAGS.has(next.nodeName)
        ) {
          return true;
        }
        const txt = next.textContent ?? "";
        if (txt.length > 0) {
          return !/^\s/.test(txt);
        }
      }
      next = next.nextSibling ?? null;
    }
    const parent: DomLikeNode | null = cur.parentNode ?? null;
    if (!parent || !DELIMITER_FLANKING_ANCESTOR_TAGS.has(parent.nodeName)) {
      return false;
    }
    cur = parent;
  }
  return false;
}

export function wrapInlineDelimiterSafely(
  safeContent: string,
  delimiter: string,
  node: DomLikeNode,
  hasCodeInDoc: boolean,
  codeOpenMark: string,
  codeCloseMark: string,
): string {
  if (!hasCodeInDoc) {
    return delimiter + safeContent + delimiter;
  }
  let stripped = safeContent;
  if (codeOpenMark && stripped.startsWith(codeOpenMark)) {
    stripped = stripped.slice(codeOpenMark.length);
  }
  if (codeCloseMark && stripped.endsWith(codeCloseMark)) {
    stripped = stripped.slice(0, -codeCloseMark.length);
  }
  const startsWithPunct =
    stripped.length > 0 && !STARTS_WITH_WORD_RE.test(stripped);
  const endsWithPunct =
    stripped.length > 0 && !ENDS_WITH_WORD_RE.test(stripped);
  const needsLeadingSpace = startsWithPunct && hasImmediatePreceder(node);
  const needsTrailingSpace = endsWithPunct && hasImmediateFollower(node);
  if (!needsLeadingSpace && !needsTrailingSpace) {
    return delimiter + safeContent + delimiter;
  }
  const parentName = node.parentNode?.nodeName ?? "";
  if (DELIMITER_FLANKING_ANCESTOR_TAGS.has(parentName)) {
    return safeContent;
  }
  const leadingSpace = needsLeadingSpace ? " " : "";
  const trailingSpace = needsTrailingSpace ? " " : "";
  return leadingSpace + delimiter + safeContent + delimiter + trailingSpace;
}

export function escapePipesForTableCell(text: string): string {
  // Ensure pipes inside table cells are escaped
  if (!text.includes("|")) {
    return text;
  }
  let out = "";
  let segmentStart = 0;
  let backslashes = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === "\\") {
      backslashes++;
    } else if (ch === "|") {
      if (backslashes % 2 === 0) {
        out += text.slice(segmentStart, i) + "\\|";
        segmentStart = i + 1;
      }
      backslashes = 0;
    } else {
      backslashes = 0;
    }
  }
  if (segmentStart === 0) {
    return text;
  }
  return out + text.slice(segmentStart);
}

// eslint-disable-next-line no-control-regex
export const LINE_SEPARATOR_RE = /\r\n|[\r\n\u000B\u000C\u0085\u2028\u2029]/g;
// eslint-disable-next-line no-control-regex
export const HAS_LINE_SEPARATOR_RE = /[\r\n\u000B\u000C\u0085\u2028\u2029]/;
const INLINE_EDGE_WS_CHAR_RE = /^[\s\u0085\p{Zs}]$/u;
const HORIZONTAL_WS_CHAR_RE = /^[ \t\p{Zs}]$/u;
// eslint-disable-next-line no-control-regex
const LINE_BREAK_CHAR_RE = /^[\r\n\u000B\u000C\u0085\u2028\u2029]$/;

export function trimInlineDelimiterEdges(content: string): string {
  let start = 0;
  let end = content.length;
  while (start < end && INLINE_EDGE_WS_CHAR_RE.test(content[start])) {
    start++;
  }
  while (end > start && INLINE_EDGE_WS_CHAR_RE.test(content[end - 1])) {
    end--;
  }
  return content.slice(start, end);
}

export function collapseBlankLines(content: string): string {
  if (!HAS_LINE_SEPARATOR_RE.test(content)) {
    return content;
  }
  let out = "";
  let i = 0;
  const len = content.length;
  while (i < len) {
    const runStart = i;
    while (i < len && HORIZONTAL_WS_CHAR_RE.test(content[i])) {
      i++;
    }
    let breakCount = 0;
    let afterLastBreak = i;
    while (i < len && LINE_BREAK_CHAR_RE.test(content[i])) {
      if (content[i] === "\r" && i + 1 < len && content[i + 1] === "\n") {
        i += 2;
      } else {
        i += 1;
      }
      breakCount++;
      afterLastBreak = i;
      while (i < len && HORIZONTAL_WS_CHAR_RE.test(content[i])) {
        i++;
      }
    }
    if (breakCount >= 2) {
      out += "  \n";
      if (i > afterLastBreak) {
        out += content.slice(afterLastBreak, i);
      }
    } else if (i > runStart) {
      out += content.slice(runStart, i);
    } else {
      out += content[i];
      i++;
    }
  }
  return out;
}

export function collapseLineSeparatorsToSpace(content: string): string {
  if (!HAS_LINE_SEPARATOR_RE.test(content)) {
    return content;
  }
  let out = "";
  let i = 0;
  const len = content.length;
  while (i < len) {
    if (INLINE_EDGE_WS_CHAR_RE.test(content[i])) {
      const runStart = i;
      let hasLineBreak = false;
      while (i < len && INLINE_EDGE_WS_CHAR_RE.test(content[i])) {
        if (LINE_BREAK_CHAR_RE.test(content[i])) {
          hasLineBreak = true;
        }
        i++;
      }
      out += hasLineBreak ? " " : content.slice(runStart, i);
    } else {
      out += content[i];
      i++;
    }
  }
  return out;
}

export const HAS_MARKDOWN_SYNTAX_CHAR_RE =
  /[\<\>\&\"\'\[\]\:\=\/\!\(\)\\\@\.\`\~\|]/;
export const MARKDOWN_SYNTAX_CHAR_RE =
  /[\<\>\&\"\'\[\]\:\=\/\!\(\)\\\@\.\`\~\|]/g;

export function isFirstElementSibling(node: DomLikeNode): boolean {
  let prev = node.previousSibling ?? null;
  while (prev) {
    if (prev.nodeType === 1) {
      return false;
    }
    prev = prev.previousSibling ?? null;
  }
  return true;
}

export function formatTableCell(content: string, isFirst: boolean): string {
  const prefix = isFirst ? "| " : " ";
  const safeContent = escapePipesForTableCell(
    content.replace(LINE_SEPARATOR_RE, " ").trim(),
  );
  return prefix + safeContent + " |";
}

function escapeRegex(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

const INLINE_CODE_MARKER_ID_RE = /[\uE000\uE001]([1-9]\d*)\uE002/g;

export function pickInlineCodeMarkers(source: string): [string, string] {
  if (!source.includes("\uE000") && !source.includes("\uE001")) {
    return ["\uE000", "\uE001"];
  }
  // At most floor(source.length / 3) markers fit in source, so at least one ID
  // in [1, limit] is guaranteed to be unused.
  const limit = Math.floor(source.length / 3) + 1;
  const seen = new Set<number>();
  INLINE_CODE_MARKER_ID_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = INLINE_CODE_MARKER_ID_RE.exec(source)) !== null) {
    const id = Number(match[1]);
    if (id <= limit) {
      seen.add(id);
    }
  }
  let counter = 1;
  while (seen.has(counter)) {
    counter++;
  }
  return [`\uE000${counter}\uE002`, `\uE001${counter}\uE002`];
}

function separateTildeRunsBeforeInlineCode(
  text: string,
  openMark: string,
  delDelimiterLen = 1,
): string {
  if (!openMark || !text.includes("~")) {
    return text;
  }
  let out = "";
  let segmentStart = 0;
  let searchFrom = 0;
  while (searchFrom < text.length) {
    const pos = text.indexOf(openMark, searchFrom);
    if (pos === -1) {
      break;
    }
    let tildeStart = pos;
    while (tildeStart > 0 && text[tildeStart - 1] === "~") {
      tildeStart--;
    }
    const tildeRunLen = pos - tildeStart;
    if (tildeRunLen > delDelimiterLen) {
      let backslashes = 0;
      for (let i = tildeStart - 1; i >= 0 && text[i] === "\\"; i--) {
        backslashes++;
      }
      if (backslashes % 2 === 0) {
        const splitPos = tildeStart + delDelimiterLen;
        out += text.slice(segmentStart, splitPos) + " ";
        segmentStart = splitPos;
      }
    }
    searchFrom = pos + openMark.length;
  }
  if (segmentStart === 0) {
    return text;
  }
  return out + text.slice(segmentStart);
}

export function enforceInlineCodeBoundaries(
  markdown: string,
  openMark: string,
  closeMark: string,
  delDelimiterLen = 1,
): string {
  const openRe = escapeRegex(openMark);
  const closeRe = escapeRegex(closeMark);
  let out = markdown;
  // Separate adjacent inline code spans in the emitted stream
  out = out.replace(new RegExp(`${closeRe}${openRe}`, "g"), " ");
  // Separate literal backticks adjacent to inline code spans
  out = out.replace(new RegExp("`" + openRe, "g"), "` ");
  out = out.replace(new RegExp(closeRe + "`", "g"), " `");
  // Separate any trailing backslash immediately before an inline code span
  // (some renderers treat even backslash runs before "`" as escaping the "`")
  out = out.replace(new RegExp("\\\\" + openRe, "g"), "\\ ");
  // Separate adjacent unescaped strikethrough markers before an inline code span (e.g. ~a~~`b`~ -> ~a~ ~`b`~),
  // without splitting a backslash-escaped \~ from a following closing ~.
  out = separateTildeRunsBeforeInlineCode(out, openMark, delDelimiterLen);
  // Remove remaining boundary markers
  out = out.replace(new RegExp(`${openRe}|${closeRe}`, "g"), "");
  return out;
}

export function formatInlineCode(
  content: string,
  inTableCell: boolean,
  openMark = "",
  closeMark = "",
): string {
  if (!content) return "";
  let code = content.replace(LINE_SEPARATOR_RE, " ");
  if (inTableCell) {
    code = escapePipesForTableCell(code);
  }
  const extraSpace =
    code.startsWith("`") ||
    code.endsWith("`") ||
    code.endsWith("\\") ||
    (code.startsWith(" ") && code.endsWith(" ") && /[^ ]/.test(code))
      ? " "
      : "";
  // Choose a delimiter longer than any backtick run in the content
  let maxBackticks = 0;
  const backtickRegex = /`+/g;
  let match: RegExpExecArray | null;
  while ((match = backtickRegex.exec(code))) {
    if (match[0].length > maxBackticks) {
      maxBackticks = match[0].length;
    }
  }
  const delimiter = "`".repeat(maxBackticks + 1);
  return (
    openMark +
    delimiter +
    extraSpace +
    code +
    extraSpace +
    delimiter +
    closeMark
  );
}

export function formatFencedCodeBlock(
  code: string,
  language: string,
  fenceOption: string,
): string {
  const normalizedCode = code.replace(LINE_SEPARATOR_RE, "\n");
  const fenceChar = (fenceOption || "```").charAt(0);
  const escapedFenceChar = fenceChar.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  let fenceSize = Math.max(3, (fenceOption || "```").length);
  const fenceInCodeRegex = new RegExp(`${escapedFenceChar}{3,}`, "g");

  let match: RegExpExecArray | null;
  while ((match = fenceInCodeRegex.exec(normalizedCode))) {
    if (match[0].length >= fenceSize) {
      fenceSize = match[0].length + 1;
    }
  }

  const fence = fenceChar.repeat(fenceSize);
  return (
    "\n\n" +
    fence +
    language +
    "\n" +
    normalizedCode.replace(/\n$/, "") +
    "\n" +
    fence +
    "\n\n"
  );
}

function hasOddTrailingBackslashes(str: string): boolean {
  let count = 0;
  for (let i = str.length - 1; i >= 0 && str[i] === "\\"; i--) {
    count++;
  }
  return count % 2 === 1;
}

export function guardTrailingBackslash(content: string): string {
  return hasOddTrailingBackslashes(content) ? content + "\\" : content;
}

export function commonmarkEscape(str: string): string {
  if (typeof str !== "string") {
    return "";
  }
  const markdownSyntaxCharacters = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
  // From the CommonMark spec 0.31.2 section 2.4:
  // Any ASCII punctuation character may be backslash-escaped.
  // Backslashes before other characters are treated as literal backslashes.
  // If a backslash is itself escaped, the following character is not escaped.

  let result = "";
  let i = 0;

  while (i < str.length) {
    const char = str[i];

    if (char === "\\") {
      // Check if this is an escaped backslash (\\)
      if (i + 1 < str.length && str[i + 1] === "\\") {
        // This is an escaped backslash - keep both backslashes
        result += "\\\\";
        i += 2;
        continue;
      }

      // Check if the next character is escapable (a punctuation character)
      if (i + 1 < str.length && markdownSyntaxCharacters.includes(str[i + 1])) {
        // Valid escape sequence - keep the backslash and the character as is
        result += str[i] + str[i + 1];
        i += 2;
        continue;
      }

      // Backslash before non-escapable character - treat backslash as literal
      // Don't escape it, just add it as is
      result += char;
      i++;
    } else if (markdownSyntaxCharacters.includes(char)) {
      // Escape special markdown characters
      result += "\\" + char;
      i++;
    } else {
      // Regular character
      result += char;
      i++;
    }
  }

  return result;
}

export function toWellFormedString(str: string): string {
  const maybeWellFormed = (str as string & { toWellFormed?: () => string })
    .toWellFormed;
  if (typeof maybeWellFormed === "function") {
    return maybeWellFormed.call(str);
  }
  let out = "";
  let segmentStart = 0;
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 < str.length) {
        const next = str.charCodeAt(i + 1);
        if (next >= 0xdc00 && next <= 0xdfff) {
          i++;
          continue;
        }
      }
      out += str.slice(segmentStart, i) + "\uFFFD";
      segmentStart = i + 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      out += str.slice(segmentStart, i) + "\uFFFD";
      segmentStart = i + 1;
    }
  }
  if (segmentStart === 0) {
    return str;
  }
  return out + str.slice(segmentStart);
}

/**
 * Fenced code block language identifiers commonly executed or rendered as
 * diagrams, maps, 3D models, or math widgets by Git platforms (GitHub, GitLab,
 * Gitea/Forgejo, Azure DevOps, and GitLab's PlantUML/Kroki integrations).
 */
export const DEFAULT_BLOCKED_CODE_BLOCK_LANGUAGES: readonly string[] =
  Object.freeze([
    // GitHub built-in rendered blocks
    "mermaid",
    "mermaidjs",
    "mmd",
    "geojson",
    "topojson",
    "stl",
    "math",
    // GitLab built-in & default-enabled diagram/math renderers
    "plantuml",
    "puml",
    "c4plantuml",
    "katex",
    "latex",
    "tex",
    // GitLab Kroki & common diagram/embed renderers
    "kroki",
    "graphviz",
    "dot",
    "d2",
    "vega",
    "vegalite",
    "vega-lite",
    "bytefield",
    "dbml",
    "ditaa",
    "erd",
    "nomnoml",
    "structurizr",
    "svgbob",
    "umlet",
    "wavedrom",
    "blockdiag",
    "seqdiag",
    "actdiag",
    "nwdiag",
    "packetdiag",
    "rackdiag",
    "bpmn",
    "excalidraw",
    "pikchr",
    "symbolator",
    "tikz",
    "wireviz",
    "diagramsnet",
    "svg",
  ]);

const DEFAULT_BLOCKED_CODE_BLOCK_LANGUAGE_SET = new Set(
  DEFAULT_BLOCKED_CODE_BLOCK_LANGUAGES,
);
const SAFE_CODE_LANG_CHAR_RE = /[^a-zA-Z0-9_+#.-]/g;
const SAFE_CODE_LANG_TOKEN_RE = /[a-zA-Z0-9_+#.-]+/;
const COLLAPSE_LANG_PUNCT_RE = /[._+#-]+/g;

export type CodeBlockLanguagePolicy =
  | "default"
  | "all"
  | ReadonlySet<string>;

function isLangPunctCode(code: number): boolean {
  // . (46), _ (95), + (43), # (35), - (45)
  return (
    code === 46 || code === 95 || code === 43 || code === 35 || code === 45
  );
}

function trimEdgeLangPunct(str: string): string {
  let start = 0;
  let end = str.length;
  while (start < end && isLangPunctCode(str.charCodeAt(start))) {
    start++;
  }
  while (end > start && isLangPunctCode(str.charCodeAt(end - 1))) {
    end--;
  }
  return str.slice(start, end);
}

function isDefaultBlockedCodeBlockLanguage(candidate: string): boolean {
  const lower = candidate.toLowerCase();
  if (!lower) return false;
  if (DEFAULT_BLOCKED_CODE_BLOCK_LANGUAGE_SET.has(lower)) return true;

  const trimmed = trimEdgeLangPunct(lower);
  if (!trimmed) return false;
  if (DEFAULT_BLOCKED_CODE_BLOCK_LANGUAGE_SET.has(trimmed)) return true;

  const collapsed = trimmed.replace(COLLAPSE_LANG_PUNCT_RE, "");
  if (collapsed && DEFAULT_BLOCKED_CODE_BLOCK_LANGUAGE_SET.has(collapsed)) {
    return true;
  }

  // Check the delimiter-separated leading token (e.g. "mermaid-dark",
  // "kroki-d2", "plantuml.puml") without matching unrelated words such as
  // "text", "dotnet", or "mathematica".
  for (let i = 0; i < trimmed.length; i++) {
    if (isLangPunctCode(trimmed.charCodeAt(i))) {
      const baseToken = trimmed.slice(0, i);
      if (baseToken && DEFAULT_BLOCKED_CODE_BLOCK_LANGUAGE_SET.has(baseToken)) {
        return true;
      }
      break;
    }
  }
  return false;
}

export function compileCodeBlockLanguagePolicy(
  allowedCodeBlockLanguages?: readonly string[],
): CodeBlockLanguagePolicy {
  if (allowedCodeBlockLanguages === undefined) {
    return "default";
  }
  const allowed = new Set<string>();
  for (let i = 0; i < allowedCodeBlockLanguages.length; i++) {
    const entry = allowedCodeBlockLanguages[i];
    if (typeof entry !== "string") continue;
    const trimmedEntry = entry.trim();
    if (trimmedEntry === "*") {
      return "all";
    }
    const normalized = trimmedEntry
      .replace(SAFE_CODE_LANG_CHAR_RE, "")
      .toLowerCase();
    if (normalized) {
      allowed.add(normalized);
    }
  }
  return allowed;
}

export function sanitizeCodeBlockLanguage(
  rawLanguage: string,
  policy: CodeBlockLanguagePolicy = "default",
): string {
  if (typeof rawLanguage !== "string" || !rawLanguage) {
    return "";
  }
  const sanitized = rawLanguage.replace(SAFE_CODE_LANG_CHAR_RE, "");
  if (!sanitized) {
    return "";
  }

  if (policy === "all") {
    return sanitized;
  }

  if (policy !== "default") {
    return policy.has(sanitized.toLowerCase()) ? sanitized : "";
  }

  if (isDefaultBlockedCodeBlockLanguage(sanitized)) {
    return "";
  }
  const firstTokenMatch = rawLanguage.match(SAFE_CODE_LANG_TOKEN_RE);
  if (
    firstTokenMatch &&
    firstTokenMatch[0] !== sanitized &&
    isDefaultBlockedCodeBlockLanguage(firstTokenMatch[0])
  ) {
    return "";
  }

  return sanitized;
}
