import DOMPurify from "dompurify";
import { JSDOM } from "jsdom";
import { UrlNormalizer } from "./url-normalizer.js";
import {
  DomLikeNode,
  escapeTrailingBackslashesBeforeDelimiters,
  hasInlineCodeInDom,
  mergeAdjacentInlineFormattingSiblings,
  normalizeAndPruneSubtree,
  separateAdjacentCodeNodes,
  unwrapRedundantWrappers,
} from "./dom-helpers.js";
import {
  CodeBlockLanguagePolicy,
  compileCodeBlockLanguagePolicy,
  sanitizeCodeBlockLanguage,
  toWellFormedString,
} from "./markdown-formatting.js";

export type { DomLikeNode } from "./dom-helpers.js";
export {
  canUseFencedCodeBlock,
  hasInlineCodeInDom,
  isHeadingRow,
  isInsideHeadedTableCell,
  tableHasHeadingRow,
} from "./dom-helpers.js";

// Setup DOMPurify with JSDOM
const window = new JSDOM("").window;

// Configure DOMPurify allow-lists
export const ALLOWED_TAGS = [
  // Text formatting
  "strong",
  "b",
  "em",
  "i",
  "code",
  "tt",
  "s",
  "strike",
  "del",
  "ins",
  "sub",
  "sup",

  // Links and images
  "a",
  "img",

  // Lists
  "ul",
  "ol",
  "li",

  // Headers and text structure
  "h1",
  "h2",
  "h3",
  "h4",
  "h5",
  "h6",
  "p",
  "blockquote",
  "q",

  // Line breaks and horizontal rules
  "br",
  "hr",

  // Code blocks and preformatted text
  "pre",
  "samp",
  "kbd",
  "var",

  // Tables
  "table",
  "thead",
  "tbody",
  "tfoot",
  "tr",
  "td",
  "th",

  // Definition lists
  "dl",
  "dt",
  "dd",

  // Details/summary
  "details",
  "summary",

  // Div and span with restrictions
  "div",
  "span",
];

export const ALLOWED_ATTR = [
  // Link attributes
  "href",
  "title",

  // Image attributes
  "src",
  "alt",

  // List attributes
  "start",

  // Restricted in afterSanitizeAttributes to safe language-* on <code> only
  "class",
];

export class HtmlSanitizer {
  private urlNormalizer: UrlNormalizer | null;
  private codeBlockLanguagePolicy: CodeBlockLanguagePolicy;

  constructor(
    urlNormalizer: UrlNormalizer,
    allowedCodeBlockLanguages?: readonly string[],
  ) {
    try {
      this.urlNormalizer =
        urlNormalizer && typeof urlNormalizer.sanitizeUrl === "function"
          ? urlNormalizer
          : null;
    } catch {
      this.urlNormalizer = null;
    }
    this.codeBlockLanguagePolicy = compileCodeBlockLanguagePolicy(
      allowedCodeBlockLanguages,
    );
  }

  private safeSanitizeUrl(url: string, type: "href" | "src"): string {
    const fallback = type === "src" ? "/forbidden" : "#";
    if (!this.urlNormalizer) {
      return fallback;
    }
    try {
      const result = this.urlNormalizer.sanitizeUrl(url, type);
      return typeof result === "string" ? result : fallback;
    } catch {
      return fallback;
    }
  }

  private createPurify(returnDom: boolean) {
    const customPurify = DOMPurify(window);

    customPurify.setConfig({
      ALLOWED_TAGS: ALLOWED_TAGS,
      ALLOWED_ATTR: ALLOWED_ATTR,
      ALLOW_DATA_ATTR: false,
      ALLOW_UNKNOWN_PROTOCOLS: false,
      SAFE_FOR_TEMPLATES: true,
      WHOLE_DOCUMENT: false,
      RETURN_DOM: returnDom,
      RETURN_DOM_FRAGMENT: false,
      FORCE_BODY: false,
      IN_PLACE: false,
      KEEP_CONTENT: true,
      ADD_TAGS: ["#text"],
      ADD_ATTR: [],
      FORBID_TAGS: [],
      FORBID_ATTR: [],
    });

    // Add hook to handle URL sanitization and dangerous content in attributes
    customPurify.addHook("afterSanitizeAttributes", (node) => {
      // Handle href attributes
      if (node.hasAttribute && node.hasAttribute("href")) {
        const url = node.getAttribute("href") || "";
        const sanitizedUrl = this.safeSanitizeUrl(url, "href");
        node.setAttribute("href", sanitizedUrl);
      }

      // Handle src attributes
      if (node.hasAttribute && node.hasAttribute("src")) {
        const url = node.getAttribute("src") || "";
        const sanitizedUrl = this.safeSanitizeUrl(url, "src");
        node.setAttribute("src", sanitizedUrl);
      }

      const sanitizeAttributeValue = (_: string) => {
        // Title and alt parsing is too ambiguous. We need to fully remove it
        return "";
      };

      // Handle alt attributes that might contain HTML
      if (node.hasAttribute && node.hasAttribute("alt")) {
        const alt = node.getAttribute("alt") || "";
        node.setAttribute("alt", sanitizeAttributeValue(alt));
      }
      // Handle title attributes that might contain HTML
      if (node.hasAttribute && node.hasAttribute("title")) {
        const title = node.getAttribute("title") || "";
        node.setAttribute("title", sanitizeAttributeValue(title));
      }

      // Restrict start strictly to valid CommonMark 1-9 digit integers on <ol> only
      if (node.hasAttribute && node.hasAttribute("start")) {
        if (node.nodeName === "OL") {
          const rawStart = (node.getAttribute("start") || "").trim();
          if (/^\d{1,9}$/.test(rawStart)) {
            node.setAttribute("start", rawStart);
          } else {
            node.removeAttribute("start");
          }
        } else {
          node.removeAttribute("start");
        }
      }

      // Restrict class strictly to sanitized language-* tokens on <code> only
      if (node.hasAttribute && node.hasAttribute("class")) {
        if (node.nodeName === "CODE") {
          const className = node.getAttribute("class") || "";
          const rawLang =
            className.match(/(?:^|\s)language-(\S+)/)?.[1] ?? "";
          const safeLang = sanitizeCodeBlockLanguage(
            rawLang,
            this.codeBlockLanguagePolicy,
          );
          if (safeLang) {
            node.setAttribute("class", `language-${safeLang}`);
          } else {
            node.removeAttribute("class");
          }
        } else {
          node.removeAttribute("class");
        }
      }
    });

    return customPurify;
  }

  sanitizeHtmlToDom(
    html: string,
    options?: { separateAfterTrailingBackslash?: boolean },
  ): HTMLElement | null {
    if (typeof html !== "string") {
      return null;
    }
    // Reject overly large content without parsing to avoid performance issues
    if (html.length > 10000) {
      // 10KB limit
      return null;
    }
    html = toWellFormedString(html);

    const customPurify = this.createPurify(true);
    let result: HTMLElement;
    try {
      result = customPurify.sanitize(html) as unknown as HTMLElement;
    } finally {
      customPurify.removeAllHooks();
    }

    if (!result || result.childNodes.length === 0) {
      return null;
    }

    let separateAfterTrailingBackslash = false;
    try {
      separateAfterTrailingBackslash = Boolean(
        options?.separateAfterTrailingBackslash,
      );
    } catch {
      separateAfterTrailingBackslash = false;
    }

    const hasCode = hasInlineCodeInDom(result as unknown as DomLikeNode);
    unwrapRedundantWrappers(result, 0, 0, false, hasCode ? 1 : 2);
    normalizeAndPruneSubtree(result);
    mergeAdjacentInlineFormattingSiblings(result);
    result.normalize();
    separateAdjacentCodeNodes(result, separateAfterTrailingBackslash);
    if (separateAfterTrailingBackslash) {
      escapeTrailingBackslashesBeforeDelimiters(result);
    }

    return result;
  }

  sanitizeHtml(html: string): string {
    if (typeof html !== "string") {
      return "";
    }
    // Reject overly large content without parsing to avoid performance issues
    if (html.length > 10000) {
      // 10KB limit
      return "";
    }
    html = toWellFormedString(html);

    const customPurify = this.createPurify(true);
    let dom: HTMLElement;
    try {
      dom = customPurify.sanitize(html) as unknown as HTMLElement;
    } finally {
      customPurify.removeAllHooks();
    }

    if (!dom || dom.childNodes.length === 0) {
      return "";
    }

    normalizeAndPruneSubtree(dom);
    const result = dom.innerHTML;

    // Post-process to ensure trailing newlines match expected output
    // Only add newline if result is not empty
    if (!result) return result;
    return result.endsWith("\n") ? result : result + "\n";
  }
}
