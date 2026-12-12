import { unified } from "unified";
import remarkParse from "remark-parse";
import remarkRehype from "remark-rehype";
import rehypeRaw from "rehype-raw";
import rehypeStringify from "rehype-stringify";
import TurndownService from "turndown";
import { UrlNormalizer } from "./url-normalizer.js";
import {
  DomLikeNode,
  HtmlSanitizer,
  isHeadingRow,
  isInsideHeadedTableCell,
  tableHasHeadingRow,
} from "./html-sanitizer.js";
import { SanitizeOptions } from "./types.js";

// Re-export types for convenience
export type { SanitizeOptions, HtmlSanitizeOptions } from "./types.js";

function findAncestor(
  node: DomLikeNode | null | undefined,
  tagName: string,
): DomLikeNode | null {
  let current = node?.parentNode ?? null;
  while (current) {
    if (current.nodeName === tagName) {
      return current;
    }
    current = current.parentNode ?? null;
  }
  return null;
}

function hasAncestor(
  node: DomLikeNode | null | undefined,
  tagNames: Set<string>,
): boolean {
  let current = node?.parentNode ?? null;
  while (current) {
    if (tagNames.has(current.nodeName)) {
      return true;
    }
    current = current.parentNode ?? null;
  }
  return false;
}

function escapePipesForTableCell(text: string): string {
  // Ensure pipes inside table cells are escaped
  return text.replace(/(\\*)\|/g, (_match, slashes: string) =>
    slashes.length % 2 === 0 ? `${slashes}\\|` : `${slashes}|`,
  );
}

function formatTableCell(content: string, node: DomLikeNode): string {
  const siblings = node.parentNode?.childNodes
    ? Array.from(node.parentNode.childNodes)
    : [];
  const index = siblings.indexOf(node);
  const prefix = index === 0 ? "| " : " ";
  const safeContent = escapePipesForTableCell(
    content.replace(/\r?\n|\r/g, " ").trim(),
  );
  return prefix + safeContent + " |";
}

function escapeRegex(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function pickInlineCodeMarkers(source: string): [string, string] {
  let openMark = "\uE000";
  let closeMark = "\uE001";
  let counter = 0;
  while (source.includes(openMark) || source.includes(closeMark)) {
    counter++;
    openMark = `\uE000${counter}\uE002`;
    closeMark = `\uE001${counter}\uE002`;
  }
  return [openMark, closeMark];
}

function enforceInlineCodeBoundaries(
  markdown: string,
  openMark: string,
  closeMark: string,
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
  // Remove remaining boundary markers
  out = out.replace(new RegExp(`${openRe}|${closeRe}`, "g"), "");
  return out;
}

function formatInlineCode(
  content: string,
  inTableCell: boolean,
  openMark = "",
  closeMark = "",
): string {
  if (!content) return "";
  let code = content.replace(/\r?\n|\r/g, " ");
  if (inTableCell) {
    code = escapePipesForTableCell(code);
  }
  const extraSpace = /^`|^ .*?[^ ].* $|`$/.test(code) ? " " : "";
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
  return openMark + delimiter + extraSpace + code + extraSpace + delimiter + closeMark;
}

function formatFencedCodeBlock(
  code: string,
  language: string,
  fenceOption: string,
): string {
  const fenceChar = (fenceOption || "```").charAt(0);
  const escapedFenceChar = fenceChar.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  let fenceSize = Math.max(3, (fenceOption || "```").length);
  const fenceInCodeRegex = new RegExp(`${escapedFenceChar}{3,}`, "g");

  let match: RegExpExecArray | null;
  while ((match = fenceInCodeRegex.exec(code))) {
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
    code.replace(/\n$/, "") +
    "\n" +
    fence +
    "\n\n"
  );
}

const STRIKETHROUGH_TAGS = new Set(["DEL", "S", "STRIKE"]);
const PRE_TAGS = new Set(["PRE"]);

export function commonmarkEscape(str: string): string {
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

export class MarkdownSanitizer {
  private options: SanitizeOptions;
  private markdownToHtmlProcessor: ReturnType<typeof unified>;
  private htmlToMarkdownProcessor: TurndownService;
  private urlNormalizer: UrlNormalizer;
  private htmlSanitizer: HtmlSanitizer;
  private codeOpenMark = "";
  private codeCloseMark = "";

  constructor(options: SanitizeOptions) {
    this.options = options;
    if (!this.options.defaultOrigin) {
      throw new Error("defaultOrigin is required");
    }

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
      const markdownSyntaxCharacters =
        /[\<\>\&\"\'\[\]\:\=\/\!\(\)\\\@\.\`\~\|]/g;
      // If anything dangerous is found, encode it using HTML entities which
      // are supported by markdown.
      if (markdownSyntaxCharacters.test(str)) {
        return str.replace(
          markdownSyntaxCharacters,
          (char) => `&${char.charCodeAt(0).toString(16)};`,
        );
      }
      return defaultEscape(str);
    };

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
        return "~" + content + "~";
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
        return formatTableCell(content, domNode);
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
        if (isHeadingRow(domNode) && domNode.childNodes) {
          const cells = Array.from(domNode.childNodes).filter(
            (n) => n.nodeType === 1,
          );
          for (const cellNode of cells) {
            borderCells += formatTableCell("---", cellNode);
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
        if (isInsideHeadedTableCell(domNode)) {
          return formatInlineCode(
            code,
            true,
            this.codeOpenMark,
            this.codeCloseMark,
          );
        }

        let language = "";
        if (domNode.firstChild && domNode.firstChild.nodeName === "CODE") {
          const className = domNode.firstChild.getAttribute?.("class") ?? "";
          const rawLanguage =
            className.match(/(?:^|\s)language-(\S+)/)?.[1] ?? "";
          language = rawLanguage.replace(/[^a-zA-Z0-9_+#.-]/g, "");
        }

        return formatFencedCodeBlock(code, language, options.fence ?? "```");
      },
    });

    // Initialize URL normalizer
    this.urlNormalizer = new UrlNormalizer({
      allowedLinkPrefixes: options.allowedLinkPrefixes,
      allowedImagePrefixes: options.allowedImagePrefixes,
      defaultOrigin: options.defaultOrigin,
      defaultLinkOrigin: options.defaultLinkOrigin,
      defaultImageOrigin: options.defaultImageOrigin,
      urlMaxLength: options.urlMaxLength,
    });

    // Initialize HTML sanitizer
    this.htmlSanitizer = new HtmlSanitizer(this.urlNormalizer);
  }

  sanitize(markdown: string): string {
    // DoS protection: limit input size
    const maxLength = this.options.maxMarkdownLength ?? 100000;
    if (maxLength > 0 && markdown.length > maxLength) {
      // Truncate instead of throwing
      markdown = markdown.substring(0, maxLength);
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
      let result: string;
      try {
        result = this.htmlToMarkdownProcessor.turndown(sanitizedDom);
      } finally {
        this.codeOpenMark = "";
        this.codeCloseMark = "";
      }

      result = enforceInlineCodeBoundaries(result, openMark, closeMark);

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
