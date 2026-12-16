import { unified } from "unified";
import remarkParse from "remark-parse";
import remarkRehype from "remark-rehype";
import rehypeRaw from "rehype-raw";
import rehypeStringify from "rehype-stringify";
import TurndownService from "turndown";
import {
  snapshotSanitizeOptions,
  UrlNormalizer,
} from "./url-normalizer.js";
import { HtmlSanitizer } from "./html-sanitizer.js";
import {
  canUseFencedCodeBlock,
  DomLikeNode,
  findAncestor,
  hasAncestor,
  hasInlineCodeInDom,
  isHeadingRow,
  isInsideHeadedTableCell,
  tableHasHeadingRow,
} from "./dom-helpers.js";
import {
  CodeBlockLanguagePolicy,
  collapseBlankLines,
  collapseLineSeparatorsToSpace,
  commonmarkEscape,
  compileCodeBlockLanguagePolicy,
  enforceInlineCodeBoundaries,
  formatFencedCodeBlock,
  formatInlineCode,
  formatTableCell,
  guardTrailingBackslash,
  HAS_LINE_SEPARATOR_RE,
  HAS_MARKDOWN_SYNTAX_CHAR_RE,
  hasBlockDescendant,
  isFirstElementSibling,
  LINE_SEPARATOR_RE,
  MARKDOWN_SYNTAX_CHAR_RE,
  pickInlineCodeMarkers,
  sanitizeCodeBlockLanguage,
  toWellFormedString,
  trimInlineDelimiterEdges,
  wrapInlineDelimiterSafely,
} from "./markdown-formatting.js";
import { SanitizeOptions } from "./types.js";

// Re-export types and escaping helper for convenience
export type { SanitizeOptions, HtmlSanitizeOptions } from "./types.js";
export {
  commonmarkEscape,
  DEFAULT_BLOCKED_CODE_BLOCK_LANGUAGES,
} from "./markdown-formatting.js";

const STRIKETHROUGH_TAGS = new Set(["DEL", "S", "STRIKE"]);
const PRE_TAGS = new Set(["PRE"]);
const LINK_TAGS = new Set(["A"]);
const LI_TAGS = new Set(["LI"]);
const BLOCKQUOTE_TAGS = new Set(["BLOCKQUOTE"]);
const SHOWDOWN_UNSAFE_CODE_RE = /<\/?code\b|\\</i;
const PRE_OPEN_TAG_RE = /<pre\b/i;
const PRE_CLOSE_TAG_RE = /<\/pre\b/i;
const CODE_OPEN_TAG_RE = /<code\b/i;
const CODE_CLOSE_TAG_RE = /<\/code\b/i;

function hasShowdownPreCodeTag(code: string): boolean {
  return (
    (PRE_OPEN_TAG_RE.test(code) && CODE_OPEN_TAG_RE.test(code)) ||
    (CODE_CLOSE_TAG_RE.test(code) && PRE_CLOSE_TAG_RE.test(code))
  );
}

function escapeLeadingFrontmatter(markdown: string): string {
  let i = 0;
  while (i < markdown.length && /\s/.test(markdown[i])) {
    i++;
  }
  if (markdown.startsWith("+++", i) || markdown.startsWith("---", i)) {
    return markdown.slice(0, i) + "\\" + markdown.slice(i);
  }
  if (markdown.startsWith("«««", i)) {
    return markdown.slice(0, i) + "&#xab;" + markdown.slice(i + 1);
  }
  return markdown;
}

function breakAutolinkLiteralsInSegment(seg: string): string {
  // Break GFM/linkify post-unescape autolink triggers (//, www., mailto:, email)
  // that extensions like remark-gfm otherwise linkify after backslash unescaping.
  return seg
    .replace(/\\\/(?=\\\/)/g, "\\/\u200B")
    .replace(/(www)\\\./gi, "$1\u200B\\.")
    .replace(/(mailto)\\:/gi, "$1\u200B\\:")
    .replace(/(?<!\u200B)\\@(?=[A-Za-z0-9]|\\[_-])/g, "\u200B\\@");
}

function parseFencePrefix(
  line: string,
): { char: string; len: number; rest: string } | null {
  let i = 0;
  while (i < line.length) {
    const ch = line[i];
    if (ch === " " || ch === "\t" || ch === ">") {
      i++;
    } else {
      break;
    }
  }
  const fenceChar = line[i];
  if (fenceChar !== "`" && fenceChar !== "~") {
    return null;
  }
  let end = i;
  while (end < line.length && line[end] === fenceChar) {
    end++;
  }
  const len = end - i;
  if (len < 3) {
    return null;
  }
  return { char: fenceChar, len, rest: line.slice(end) };
}

function processLineOutsideInlineCode(
  line: string,
  codeOpenMark: string,
  codeCloseMark: string,
): string {
  if (!codeOpenMark || !codeCloseMark || !line.includes(codeOpenMark)) {
    return breakAutolinkLiteralsInSegment(line);
  }
  let out = "";
  let pos = 0;
  while (pos < line.length) {
    const openIdx = line.indexOf(codeOpenMark, pos);
    if (openIdx === -1) {
      out += breakAutolinkLiteralsInSegment(line.slice(pos));
      break;
    }
    if (openIdx > pos) {
      out += breakAutolinkLiteralsInSegment(line.slice(pos, openIdx));
    }
    const closeIdx = line.indexOf(
      codeCloseMark,
      openIdx + codeOpenMark.length,
    );
    if (closeIdx === -1) {
      out += line.slice(openIdx);
      break;
    }
    const spanEnd = closeIdx + codeCloseMark.length;
    out += line.slice(openIdx, spanEnd);
    pos = spanEnd;
  }
  return out;
}

function breakCommonmarkAutolinkLiterals(
  markdown: string,
  codeOpenMark: string,
  codeCloseMark: string,
): string {
  if (!markdown.includes("\\")) {
    return markdown;
  }
  const lines = markdown.split("\n");
  let openFenceChar = "";
  let openFenceLen = 0;
  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    const fence = parseFencePrefix(line);
    if (openFenceChar) {
      if (
        fence &&
        fence.char === openFenceChar &&
        fence.len >= openFenceLen &&
        fence.rest.trim() === ""
      ) {
        openFenceChar = "";
        openFenceLen = 0;
      }
      continue;
    }
    if (fence && (fence.char === "~" || !fence.rest.includes("`"))) {
      openFenceChar = fence.char;
      openFenceLen = fence.len;
      continue;
    }
    lines[idx] = processLineOutsideInlineCode(
      line,
      codeOpenMark,
      codeCloseMark,
    );
  }
  return lines.join("\n");
}

export class MarkdownSanitizer {
  private options: SanitizeOptions;
  private codeBlockLanguagePolicy: CodeBlockLanguagePolicy;
  private markdownToHtmlProcessor: ReturnType<typeof unified>;
  private htmlToMarkdownProcessor: TurndownService;
  private urlNormalizer: UrlNormalizer;
  private htmlSanitizer: HtmlSanitizer;
  private codeOpenMark = "";
  private codeCloseMark = "";
  private hasCodeInDoc = false;
  private escapeEmphasisInText = false;

  constructor(options: SanitizeOptions) {
    this.options = snapshotSanitizeOptions(options);
    this.codeBlockLanguagePolicy = compileCodeBlockLanguagePolicy(
      this.options.allowedCodeBlockLanguages,
    );

    // Create unified processor for markdown to HTML with raw HTML support
    this.markdownToHtmlProcessor = unified()
      .use(remarkParse)
      .use(remarkRehype, { allowDangerousHtml: true })
      .use(rehypeRaw)
      .use(rehypeStringify) as unknown as ReturnType<typeof unified>;

    // Create turndown processor for HTML to markdown with GFM support
    this.htmlToMarkdownProcessor = new TurndownService({
      headingStyle: "atx",
      codeBlockStyle: "fenced",
      fence: "```",
      emDelimiter: "*",
      strongDelimiter: "**",
      linkStyle: "inlined",
      linkReferenceStyle: "collapsed",
      keepReplacement: (content) => content,
    });
    const defaultEscape = this.htmlToMarkdownProcessor.escape;
    this.htmlToMarkdownProcessor.escape = (str: string) => {
      if (this.options.sanitizeForCommonmark) {
        return commonmarkEscape(str);
      }
      // If anything dangerous is found, encode it using HTML entities which
      // are supported by markdown. When inline code/pre is present in the
      // document, also escape * and _ so text delimiters cannot pair across
      // code spans in downstream emStrong tokenizers.
      if (HAS_MARKDOWN_SYNTAX_CHAR_RE.test(str)) {
        const encoded = str.replace(
          MARKDOWN_SYNTAX_CHAR_RE,
          (char) => `&${char.charCodeAt(0).toString(16)};`,
        );
        return this.escapeEmphasisInText
          ? encoded.replace(/([*_])/g, "\\$1")
          : encoded;
      }
      return defaultEscape(str).replace(/^([ \t]*)(\+\+\+)/gm, "$1\\$2");
    };

    // ATX headings flattened to single line so <br> never splits a heading into a sibling paragraph
    this.htmlToMarkdownProcessor.addRule("heading", {
      filter: ["h1", "h2", "h3", "h4", "h5", "h6"],
      replacement: (content, node) => {
        const hLevel = Number(node.nodeName.charAt(1));
        const singleLine = collapseLineSeparatorsToSpace(content).trim();
        if (!singleLine) {
          return "";
        }
        return "\n\n" + "#".repeat(hLevel) + " " + singleLine + "\n\n";
      },
    });

    // Emphasis, strong, and inline link rules with trailing-backslash and paragraph-break protection
    this.htmlToMarkdownProcessor.addRule("emphasis", {
      filter: ["em", "i"],
      replacement: (content, node, options) => {
        if (!content.trim()) {
          return "";
        }
        if (hasBlockDescendant(node as unknown as DomLikeNode)) {
          return content;
        }
        const collapsed = collapseBlankLines(trimInlineDelimiterEdges(content));
        if (!collapsed.trim()) {
          return "";
        }
        // Prevent emStrong tokenizers from matching "*" inside enclosed inline code spans
        if (
          this.codeOpenMark &&
          collapsed.includes(this.codeOpenMark) &&
          collapsed.includes("*")
        ) {
          return collapsed;
        }
        const safeContent = this.options.sanitizeForCommonmark
          ? guardTrailingBackslash(collapsed)
          : collapsed;
        const delimiter = options.emDelimiter ?? "*";
        return wrapInlineDelimiterSafely(
          safeContent,
          delimiter,
          node as unknown as DomLikeNode,
          this.hasCodeInDoc,
          this.codeOpenMark,
          this.codeCloseMark,
        );
      },
    });

    this.htmlToMarkdownProcessor.addRule("strong", {
      filter: ["strong", "b"],
      replacement: (content, node, options) => {
        if (!content.trim()) {
          return "";
        }
        if (hasBlockDescendant(node as unknown as DomLikeNode)) {
          return content;
        }
        const collapsed = collapseBlankLines(trimInlineDelimiterEdges(content));
        if (!collapsed.trim()) {
          return "";
        }
        // Prevent emStrong tokenizers from matching "*" inside enclosed inline code spans
        if (
          this.codeOpenMark &&
          collapsed.includes(this.codeOpenMark) &&
          collapsed.includes("*")
        ) {
          return collapsed;
        }
        const safeContent = this.options.sanitizeForCommonmark
          ? guardTrailingBackslash(collapsed)
          : collapsed;
        const delimiter = options.strongDelimiter ?? "**";
        return wrapInlineDelimiterSafely(
          safeContent,
          delimiter,
          node as unknown as DomLikeNode,
          this.hasCodeInDoc,
          this.codeOpenMark,
          this.codeCloseMark,
        );
      },
    });

    this.htmlToMarkdownProcessor.addRule("inlineLink", {
      filter: (node, options) =>
        Boolean(
          options.linkStyle === "inlined" &&
            node.nodeName === "A" &&
            node.getAttribute("href"),
        ),
      replacement: (content, node) => {
        const rawHref = node.getAttribute("href") ?? "";
        const escapedHref = rawHref.replace(/([<>()])/g, "\\$1");
        const href =
          escapedHref.indexOf(" ") >= 0 ? `<${escapedHref}>` : escapedHref;
        const rawTitle = node.getAttribute("title");
        const cleanTitle = rawTitle
          ? rawTitle.replace(/\n[\s\n]*/g, "\n")
          : "";
        const title = cleanTitle ? cleanTitle.replace(/"/g, '\\"') : "";
        const titlePart = title ? ` "${title}"` : "";
        const singleLineContent = collapseLineSeparatorsToSpace(content).trim();
        const inListItem = hasAncestor(
          node as unknown as DomLikeNode,
          LI_TAGS,
        );
        // Prevent list-leading [], [x], [X] links from triggering Showdown tasklist
        // checkbox replacement and corrupting adjacent HTML tags.
        if (inListItem && !singleLineContent) {
          return "";
        }
        let safeContent = this.options.sanitizeForCommonmark
          ? guardTrailingBackslash(singleLineContent)
          : singleLineContent;
        if (inListItem) {
          if (safeContent === "x") {
            safeContent = "&#x78;";
          } else if (safeContent === "X") {
            safeContent = "&#x58;";
          }
        }
        return `[${safeContent}](${href}${titlePart})`;
      },
    });

    // GFM strikethrough
    this.htmlToMarkdownProcessor.addRule("strikethrough", {
      filter: (node) => STRIKETHROUGH_TAGS.has(node.nodeName),
      replacement: (content, node) => {
        if (!content.trim()) {
          return "";
        }
        if (hasAncestor(node as unknown as DomLikeNode, STRIKETHROUGH_TAGS)) {
          return content;
        }
        // GFM strikethrough cannot span multiple lines or block boundaries
        if (HAS_LINE_SEPARATOR_RE.test(content)) {
          return content;
        }
        // When the document contains inline code, unwrap strikethrough that
        // contains literal or escaped "~" so closing delimiters cannot collide
        // with internal tildes or split into an unbalanced "~" before code spans.
        if (this.hasCodeInDoc && content.includes("~")) {
          return content;
        }
        // When strikethrough contains inline code, only wrap a clean single code span
        // with no internal "~" or extra text so downstream GFM del tokenizers cannot
        // leave an unmatched "~" that breaks into a subsequent code span.
        if (this.codeOpenMark && content.includes(this.codeOpenMark)) {
          const isCleanSingleCodeSpan =
            !content.includes("~") &&
            content.startsWith(this.codeOpenMark) &&
            content.endsWith(this.codeCloseMark) &&
            content.indexOf(this.codeCloseMark) ===
              content.length - this.codeCloseMark.length;
          if (!isCleanSingleCodeSpan) {
            return content;
          }
        }
        const trimmedContent = trimInlineDelimiterEdges(content);
        if (!trimmedContent) {
          return "";
        }
        const safeContent = this.options.sanitizeForCommonmark
          ? guardTrailingBackslash(trimmedContent)
          : trimmedContent;
        return wrapInlineDelimiterSafely(
          safeContent,
          "~~",
          node as unknown as DomLikeNode,
          this.hasCodeInDoc,
          this.codeOpenMark,
          this.codeCloseMark,
        );
      },
    });

    // GFM table rules
    this.htmlToMarkdownProcessor.addRule("tableSection", {
      filter: ["thead", "tbody", "tfoot"],
      replacement: (content) => content,
    });

    this.htmlToMarkdownProcessor.addRule("tableCell", {
      filter: ["th", "td"],
      replacement: (content, node) => {
        const domNode = node as unknown as DomLikeNode;
        const table = findAncestor(domNode, "TABLE");
        if (!tableHasHeadingRow(table)) {
          const trimmed = content.trim();
          return trimmed ? trimmed + " " : "";
        }
        return formatTableCell(content, isFirstElementSibling(domNode));
      },
    });

    this.htmlToMarkdownProcessor.addRule("tableRow", {
      filter: "tr",
      replacement: (content, node) => {
        const domNode = node as unknown as DomLikeNode;
        const table = findAncestor(domNode, "TABLE");
        if (!tableHasHeadingRow(table)) {
          const trimmed = content.trim();
          return trimmed ? trimmed + "\n\n" : "";
        }
        let borderCells = "";
        if (isHeadingRow(domNode)) {
          let cell = domNode.firstChild ?? null;
          let isFirst = true;
          while (cell) {
            if (cell.nodeType === 1) {
              borderCells += formatTableCell("---", isFirst);
              isFirst = false;
            }
            cell = cell.nextSibling ?? null;
          }
        }
        return "\n" + content + (borderCells ? "\n" + borderCells : "");
      },
    });

    this.htmlToMarkdownProcessor.addRule("table", {
      filter: "table",
      replacement: (content, node) => {
        const domNode = node as unknown as DomLikeNode;
        if (!tableHasHeadingRow(domNode)) {
          const trimmed = content.trim();
          return trimmed ? "\n\n" + trimmed + "\n\n" : "";
        }
        return "\n\n" + content.replace(/\n{2,}/g, "\n") + "\n\n";
      },
    });

    // Inline code formatting
    this.htmlToMarkdownProcessor.addRule("code", {
      filter: (node) =>
        node.nodeName === "CODE" &&
        !hasAncestor(node as unknown as DomLikeNode, PRE_TAGS),
      replacement: (content, node) => {
        const domNode = node as unknown as DomLikeNode;
        if (
          (hasAncestor(domNode, LINK_TAGS) && /[`\]<]/.test(content)) ||
          (!this.options.sanitizeForCommonmark &&
            SHOWDOWN_UNSAFE_CODE_RE.test(content))
        ) {
          return this.htmlToMarkdownProcessor.escape(
            content.replace(LINE_SEPARATOR_RE, " "),
          );
        }
        return formatInlineCode(
          content,
          isInsideHeadedTableCell(domNode),
          this.codeOpenMark,
          this.codeCloseMark,
        );
      },
    });

    // Fenced code block formatting for preformatted elements
    this.htmlToMarkdownProcessor.addRule("fencedCodeBlock", {
      filter: (node, options) =>
        Boolean(options.codeBlockStyle === "fenced" && node.nodeName === "PRE"),
      replacement: (_content, node, options) => {
        const domNode = node as unknown as DomLikeNode;
        const code = domNode.textContent ?? "";
        if (!canUseFencedCodeBlock(domNode)) {
          if (
            (hasAncestor(domNode, LINK_TAGS) && /[`\]<]/.test(code)) ||
            (!this.options.sanitizeForCommonmark &&
              SHOWDOWN_UNSAFE_CODE_RE.test(code))
          ) {
            return this.htmlToMarkdownProcessor.escape(
              code.replace(LINE_SEPARATOR_RE, " "),
            );
          }
          return formatInlineCode(
            code,
            isInsideHeadedTableCell(domNode),
            this.codeOpenMark,
            this.codeCloseMark,
          );
        }

        // Prevent non-CommonMark renderers (e.g. Showdown hashCodeTags,
        // hashPreCodeTags, and backslashEscapesHTMLTags) from interpreting raw
        // <code>, <pre><code>, or \< sequences before code block parsing.
        if (
          !this.options.sanitizeForCommonmark &&
          ((hasAncestor(domNode, BLOCKQUOTE_TAGS) &&
            SHOWDOWN_UNSAFE_CODE_RE.test(code)) ||
            hasShowdownPreCodeTag(code))
        ) {
          return (
            "\n\n" +
            this.htmlToMarkdownProcessor.escape(
              code.replace(LINE_SEPARATOR_RE, " "),
            ) +
            "\n\n"
          );
        }

        let language = "";
        if (domNode.firstChild && domNode.firstChild.nodeName === "CODE") {
          const className = domNode.firstChild.getAttribute?.("class") ?? "";
          const rawLanguage =
            className.match(/(?:^|\s)language-(\S+)/)?.[1] ?? "";
          language = sanitizeCodeBlockLanguage(
            rawLanguage,
            this.codeBlockLanguagePolicy,
          );
        }

        return formatFencedCodeBlock(code, language, options.fence ?? "```");
      },
    });

    // Initialize URL normalizer
    this.urlNormalizer = new UrlNormalizer({
      allowedLinkPrefixes: this.options.allowedLinkPrefixes,
      allowedImagePrefixes: this.options.allowedImagePrefixes,
      defaultOrigin: this.options.defaultOrigin,
      defaultLinkOrigin: this.options.defaultLinkOrigin,
      defaultImageOrigin: this.options.defaultImageOrigin,
      urlMaxLength: this.options.urlMaxLength,
    });

    // Initialize HTML sanitizer
    this.htmlSanitizer = new HtmlSanitizer(
      this.urlNormalizer,
      this.options.allowedCodeBlockLanguages,
    );
  }

  sanitize(markdown: string): string {
    if (typeof markdown !== "string") {
      return "";
    }
    markdown = toWellFormedString(markdown);

    // DoS protection: limit input size
    const rawMaxLength = this.options.maxMarkdownLength;
    if (
      rawMaxLength !== undefined &&
      Number.isFinite(rawMaxLength) &&
      rawMaxLength > 0 &&
      rawMaxLength < 1
    ) {
      return "";
    }
    const maxLength =
      rawMaxLength === undefined ||
      !Number.isFinite(rawMaxLength) ||
      rawMaxLength < 0
        ? 100000
        : Math.floor(rawMaxLength);
    if (maxLength > 0 && markdown.length > maxLength) {
      // Truncate without splitting a UTF-16 surrogate pair
      let cut = maxLength;
      const prev = markdown.charCodeAt(cut - 1);
      const next = markdown.charCodeAt(cut);
      if (prev >= 0xd800 && prev <= 0xdbff && next >= 0xdc00 && next <= 0xdfff) {
        cut -= 1;
      }
      markdown = markdown.substring(0, cut);
    }

    try {
      // Step 1: Parse markdown and convert to HTML using remark
      const html = String(this.markdownToHtmlProcessor.processSync(markdown));

      // Step 2: Sanitize the HTML into a DOM tree
      const sanitizedDom = this.htmlSanitizer.sanitizeHtmlToDom(html, {
        separateAfterTrailingBackslash: Boolean(
          this.options.sanitizeForCommonmark,
        ),
      });
      if (!sanitizedDom) {
        return "";
      }

      // Step 3: Convert sanitized DOM directly to markdown using turndown
      const [openMark, closeMark] = pickInlineCodeMarkers(
        html + "\n" + (sanitizedDom.textContent ?? ""),
      );
      this.codeOpenMark = openMark;
      this.codeCloseMark = closeMark;
      this.hasCodeInDoc = hasInlineCodeInDom(
        sanitizedDom as unknown as DomLikeNode,
      );
      this.escapeEmphasisInText = Boolean(
        !this.options.sanitizeForCommonmark && this.hasCodeInDoc,
      );
      let result: string;
      try {
        result = this.htmlToMarkdownProcessor.turndown(sanitizedDom);
      } finally {
        this.codeOpenMark = "";
        this.codeCloseMark = "";
        this.hasCodeInDoc = false;
        this.escapeEmphasisInText = false;
      }

      if (this.options.sanitizeForCommonmark) {
        result = breakCommonmarkAutolinkLiterals(result, openMark, closeMark);
      }

      result = enforceInlineCodeBoundaries(result, openMark, closeMark, 2);

      if (!this.options.sanitizeForCommonmark) {
        result = escapeLeadingFrontmatter(result);
      }

      // Ensure trailing newline to match expected test output
      if (result && !result.endsWith("\n")) {
        result += "\n";
      }

      return result;
    } catch (error) {
      // Fallback: return empty string if processing fails
      console.error("Markdown sanitization failed:", error);
      return "";
    }
  }
}

// Convenience function for one-shot sanitization
export function sanitizeMarkdown(
  markdown: string,
  options: SanitizeOptions,
): string {
  const sanitizer = new MarkdownSanitizer(options);
  return sanitizer.sanitize(markdown);
}
