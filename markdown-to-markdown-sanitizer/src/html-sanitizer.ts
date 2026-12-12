import DOMPurify from "dompurify";
import { JSDOM } from "jsdom";
import { UrlNormalizer } from "./url-normalizer.js";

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

export interface DomLikeNode {
  nodeName: string;
  nodeType?: number;
  parentNode?: DomLikeNode | null;
  previousSibling?: DomLikeNode | null;
  firstChild?: DomLikeNode | null;
  childNodes?: ArrayLike<DomLikeNode>;
  rows?: ArrayLike<DomLikeNode>;
  textContent?: string | null;
  getAttribute?: (name: string) => string | null;
}

function isFirstTbody(element: DomLikeNode): boolean {
  const previousSibling = element.previousSibling;
  return (
    element.nodeName === "TBODY" &&
    (!previousSibling ||
      (previousSibling.nodeName === "THEAD" &&
        /^\s*$/i.test(previousSibling.textContent ?? "")))
  );
}

export function isHeadingRow(tr: DomLikeNode | null | undefined): boolean {
  if (!tr || !tr.parentNode) {
    return false;
  }
  const elementCells = tr.childNodes
    ? Array.from(tr.childNodes).filter((n) => n.nodeType === 1)
    : [];
  if (elementCells.length === 0) {
    return false;
  }
  const parentNode = tr.parentNode;
  if (parentNode.nodeName === "THEAD") {
    return true;
  }
  if (
    parentNode.firstChild === tr &&
    (parentNode.nodeName === "TABLE" || isFirstTbody(parentNode))
  ) {
    return elementCells.every((n) => n.nodeName === "TH");
  }
  return false;
}

export function tableHasHeadingRow(table: DomLikeNode | null): boolean {
  if (!table || !table.rows || table.rows.length === 0) {
    return false;
  }
  return isHeadingRow(table.rows[0]);
}

export function isInsideHeadedTableCell(
  node: DomLikeNode | null | undefined,
): boolean {
  let inCell = false;
  let current = node?.parentNode ?? null;
  while (current) {
    if (current.nodeName === "TD" || current.nodeName === "TH") {
      inCell = true;
    } else if (current.nodeName === "TABLE" && inCell) {
      if (tableHasHeadingRow(current)) {
        return true;
      }
    }
    current = current.parentNode ?? null;
  }
  return false;
}

const VOID_OR_MEANINGFUL_TAGS = new Set([
  "IMG",
  "BR",
  "HR",
  "A",
  "TABLE",
  "THEAD",
  "TBODY",
  "TFOOT",
  "TR",
  "TD",
  "TH",
  "PRE",
]);

const BLANK_REMOVABLE_TAGS = new Set([
  "SPAN",
  "DIV",
  "INS",
  "SUB",
  "SUP",
  "Q",
  "TT",
  "SAMP",
  "KBD",
  "VAR",
  "DETAILS",
  "SUMMARY",
  "STRONG",
  "B",
  "EM",
  "I",
  "DEL",
  "S",
  "STRIKE",
  "CODE",
]);

const BLOCK_OR_BOUNDARY_TAGS = new Set([
  "BODY",
  "P",
  "DIV",
  "BLOCKQUOTE",
  "PRE",
  "H1",
  "H2",
  "H3",
  "H4",
  "H5",
  "H6",
  "UL",
  "OL",
  "LI",
  "TABLE",
  "THEAD",
  "TBODY",
  "TFOOT",
  "TR",
  "TD",
  "TH",
  "DL",
  "DT",
  "DD",
  "HR",
  "BR",
  "IMG",
]);

const DELIMITER_INLINE_TAGS = new Set(["STRONG", "B", "EM", "I", "A"]);
const STRIKETHROUGH_DOM_TAGS = new Set(["DEL", "S", "STRIKE"]);

function isMeaningfulElement(el: Element): boolean {
  if (el.nodeName === "IMG") {
    return Boolean((el.getAttribute("src") ?? "").trim());
  }
  if (el.nodeName === "A") {
    return Boolean((el.getAttribute("href") ?? "").trim());
  }
  return VOID_OR_MEANINGFUL_TAGS.has(el.nodeName);
}

function hasMeaningfulDescendant(el: Element): boolean {
  for (let i = 0; i < el.children.length; i++) {
    const child = el.children[i];
    if (isMeaningfulElement(child) || hasMeaningfulDescendant(child)) {
      return true;
    }
  }
  return false;
}

const TRIMMING_DELIMITER_TAGS = new Set([
  "STRONG",
  "B",
  "EM",
  "I",
  "DEL",
  "S",
  "STRIKE",
]);

function normalizeNoOpElements(node: Node): void {
  const children = Array.from(node.childNodes);
  for (const child of children) {
    if (child.nodeType !== 1) continue;
    const el = child as Element;
    if (el.nodeName === "PRE") continue;

    normalizeNoOpElements(el);

    if (el.nodeName === "IMG" && !(el.getAttribute("src") ?? "").trim()) {
      el.parentNode?.removeChild(el);
      continue;
    }

    if (el.nodeName === "A" && !(el.getAttribute("href") ?? "").trim()) {
      const parent = el.parentNode;
      if (parent) {
        while (el.firstChild) {
          parent.insertBefore(el.firstChild, el);
        }
        parent.removeChild(el);
      }
      continue;
    }

    if (
      TRIMMING_DELIMITER_TAGS.has(el.nodeName) &&
      /^\s*$/.test(el.textContent ?? "") &&
      !el.querySelector("img[src], a[href], hr, pre")
    ) {
      el.parentNode?.removeChild(el);
      continue;
    }

    if (
      el.nodeName === "TABLE" &&
      !tableHasHeadingRow(el as unknown as DomLikeNode) &&
      /^\s*$/.test(el.textContent ?? "") &&
      !el.querySelector("img[src], a[href], hr, pre")
    ) {
      el.parentNode?.removeChild(el);
    }
  }
}

function removeBlankInlineWrappers(node: Node): void {
  const children = Array.from(node.childNodes);
  for (const child of children) {
    if (child.nodeType === 1) {
      const el = child as Element;
      if (el.nodeName === "PRE") {
        continue;
      }
      removeBlankInlineWrappers(el);
      if (
        BLANK_REMOVABLE_TAGS.has(el.nodeName) &&
        /^\s*$/.test(el.textContent ?? "") &&
        !hasMeaningfulDescendant(el)
      ) {
        el.parentNode?.removeChild(el);
      }
    }
  }
}

type InlineLeafState =
  | { kind: "none" }
  | { kind: "code" }
  | { kind: "text"; value: string };

function separateAdjacentCodeNodes(
  root: Element,
  separateAfterTrailingBackslash: boolean,
): void {
  const ownerDocument = root.ownerDocument;
  if (!ownerDocument) return;

  let lastLeaf: InlineLeafState = { kind: "none" };

  const insertSpaceIfNeeded = (el: Element): void => {
    const needsSpace =
      lastLeaf.kind === "code" ||
      (lastLeaf.kind === "text" &&
        (lastLeaf.value.endsWith("`") ||
          (separateAfterTrailingBackslash && lastLeaf.value.endsWith("\\"))));
    if (needsSpace && el.parentNode) {
      el.parentNode.insertBefore(ownerDocument.createTextNode(" "), el);
    }
  };

  const walk = (container: Node, inStrikethrough: boolean): void => {
    const children = Array.from(container.childNodes);
    for (const child of children) {
      if (child.nodeType === 3) {
        const val = child.nodeValue ?? "";
        if (val.length > 0) {
          lastLeaf =
            lastLeaf.kind === "text"
              ? { kind: "text", value: lastLeaf.value + val }
              : { kind: "text", value: val };
        }
        continue;
      }

      if (child.nodeType !== 1) {
        continue;
      }

      const el = child as Element;
      const tag = el.nodeName;

      if (tag === "PRE") {
        if (isInsideHeadedTableCell(el as unknown as DomLikeNode)) {
          insertSpaceIfNeeded(el);
          lastLeaf = { kind: "code" };
        } else {
          lastLeaf = { kind: "none" };
        }
        continue;
      }

      if (tag === "CODE") {
        insertSpaceIfNeeded(el);
        lastLeaf = { kind: "code" };
        continue;
      }

      if (STRIKETHROUGH_DOM_TAGS.has(tag)) {
        if (inStrikethrough) {
          walk(el, true);
        } else {
          lastLeaf = { kind: "none" };
          walk(el, true);
          lastLeaf = { kind: "none" };
        }
        continue;
      }

      if (BLOCK_OR_BOUNDARY_TAGS.has(tag) || DELIMITER_INLINE_TAGS.has(tag)) {
        lastLeaf = { kind: "none" };
        if (tag !== "IMG" && tag !== "BR" && tag !== "HR") {
          walk(el, inStrikethrough);
        }
        lastLeaf = { kind: "none" };
        continue;
      }

      // Transparent inline container (e.g. <span>, <ins>, <sub>, <details>, <summary>)
      walk(el, inStrikethrough);
    }
  };

  walk(root, false);
}

export class HtmlSanitizer {
  private urlNormalizer: UrlNormalizer;

  constructor(urlNormalizer: UrlNormalizer) {
    this.urlNormalizer = urlNormalizer;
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
        const sanitizedUrl = this.urlNormalizer.sanitizeUrl(url, "href");
        node.setAttribute("href", sanitizedUrl);
      }

      // Handle src attributes
      if (node.hasAttribute && node.hasAttribute("src")) {
        const url = node.getAttribute("src") || "";
        const sanitizedUrl = this.urlNormalizer.sanitizeUrl(url, "src");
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

      // Restrict class strictly to sanitized language-* tokens on <code> only
      if (node.hasAttribute && node.hasAttribute("class")) {
        if (node.nodeName === "CODE") {
          const className = node.getAttribute("class") || "";
          const rawLang =
            className.match(/(?:^|\s)language-(\S+)/)?.[1] ?? "";
          const safeLang = rawLang.replace(/[^a-zA-Z0-9_+#.-]/g, "");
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
    // Reject overly large content without parsing to avoid performance issues
    if (html.length > 10000) {
      // 10KB limit
      return null;
    }

    const customPurify = this.createPurify(true);
    const result = customPurify.sanitize(html) as unknown as HTMLElement;
    customPurify.removeAllHooks();

    if (!result || result.childNodes.length === 0) {
      return null;
    }

    normalizeNoOpElements(result);
    removeBlankInlineWrappers(result);
    separateAdjacentCodeNodes(
      result,
      Boolean(options?.separateAfterTrailingBackslash),
    );

    return result;
  }

  sanitizeHtml(html: string): string {
    // Reject overly large content without parsing to avoid performance issues
    if (html.length > 10000) {
      // 10KB limit
      return "";
    }

    const customPurify = this.createPurify(false);
    const result = String(customPurify.sanitize(html));
    customPurify.removeAllHooks();

    // Post-process to ensure trailing newlines match expected output
    // Only add newline if result is not empty
    if (!result) return result;
    return result.endsWith("\n") ? result : result + "\n";
  }
}
