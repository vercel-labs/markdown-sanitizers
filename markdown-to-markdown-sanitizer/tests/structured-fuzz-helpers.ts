import { JSDOM } from "jsdom";
import { remark } from "remark";
import remarkHtml from "remark-html";
import { marked } from "marked";
import MarkdownIt from "markdown-it";
import { Converter as ShowdownConverter } from "showdown";
import { Parser as CommonMarkParser, HtmlRenderer } from "commonmark";
import {
  DEFAULT_BLOCKED_CODE_BLOCK_LANGUAGES,
  MarkdownSanitizer,
} from "../src/index";

export const BASE_FUZZ_SEED = (() => {
  const raw = process.env.FUZZ_SEED;
  if (raw === undefined || raw === "") {
    return 0x5eed1337;
  }
  const parsed = Number(raw);
  return Number.isFinite(parsed) ? parsed >>> 0 : 0x5eed1337;
})();

export const ALLOWED_LINK_PREFIXES = [
  "https://example.com",
  "https://trusted.org",
];
export const ALLOWED_IMAGE_PREFIXES = [
  "https://example.com",
  "https://images.com",
  "https://prefix.com/prefix/",
];

export const ALLOWED_RENDERED_TAGS = new Set([
  "A",
  "H1",
  "H2",
  "H3",
  "H4",
  "H5",
  "H6",
  "P",
  "IMG",
  "UL",
  "OL",
  "LI",
  "BLOCKQUOTE",
  "CODE",
  "PRE",
  "HR",
  "TABLE",
  "TBODY",
  "THEAD",
  "TFOOT",
  "TR",
  "TD",
  "TH",
  "SPAN",
  "BR",
  "DIV",
  "STRONG",
  "EM",
  "B",
  "I",
  "U",
  "S",
  "SUP",
  "SUB",
  "SMALL",
  "BIG",
  "DEL",
  "INS",
  "Q",
  "TT",
  "SAMP",
  "KBD",
  "VAR",
  "DL",
  "DT",
  "DD",
  "DETAILS",
  "SUMMARY",
]);

export const ALLOWED_RENDERED_ATTRS = new Set([
  "href",
  "src",
  "alt",
  "title",
  "class",
  "start",
  "align",
]);

const remarkProcessor = remark().use(remarkHtml, { allowDangerousHtml: true });
const markdownIt = new MarkdownIt({
  html: true,
  linkify: false,
  typographer: false,
});
const markdownItLinkify = new MarkdownIt({
  html: true,
  linkify: true,
  typographer: false,
});
export const showdown = new ShowdownConverter({
  noHeaderId: true,
  ghCodeBlocks: true,
  parseImgDimensions: true,
  simplifiedAutoLink: true,
  literalMidWordUnderscores: true,
  strikethrough: true,
  tables: true,
  tasklists: true,
});
const commonmarkParser = new CommonMarkParser();
const commonmarkRenderer = new HtmlRenderer({ safe: false });

const sharedDom = new JSDOM("");
export const sharedDocument = sharedDom.window.document;

export type RendererEntry = [string, (md: string) => string];

export const RENDERERS: RendererEntry[] = [
  ["remark", (md) => String(remarkProcessor.processSync(md))],
  [
    "marked",
    (md) =>
      marked.parse(md, { async: false, gfm: true, breaks: false }) as string,
  ],
  ["markdown-it", (md) => markdownIt.render(md)],
  ["markdown-it-linkify", (md) => markdownItLinkify.render(md)],
  ["showdown", (md) => showdown.makeHtml(md)],
  ["commonmark", (md) => commonmarkRenderer.render(commonmarkParser.parse(md))],
];

export function isAllowedHref(href: string): boolean {
  if (!href || href === "#" || href.startsWith("#")) {
    return true;
  }
  return ALLOWED_LINK_PREFIXES.some((prefix) => {
    if (!href.startsWith(prefix)) return false;
    if (prefix.endsWith("/") || href.length === prefix.length) return true;
    const next = href.charAt(prefix.length);
    return next === "/" || next === "?" || next === "#";
  });
}

export function isAllowedImgSrc(src: string): boolean {
  if (!src || src === "/forbidden") {
    return true;
  }
  return ALLOWED_IMAGE_PREFIXES.some((prefix) => {
    if (!src.startsWith(prefix)) return false;
    if (prefix.endsWith("/") || src.length === prefix.length) return true;
    const next = src.charAt(prefix.length);
    return next === "/" || next === "?" || next === "#";
  });
}

export function assertSafeRenderedHtml(
  html: string,
  context: string,
  rendererName: string,
): void {
  const container = sharedDocument.createElement("div");
  container.innerHTML = html;
  const elements = container.querySelectorAll("*");

  for (let i = 0; i < elements.length; i++) {
    const el = elements[i];
    const tag = el.tagName;

    if (!ALLOWED_RENDERED_TAGS.has(tag)) {
      throw new Error(
        `Disallowed element <${tag.toLowerCase()}> in ${context}\nhtml=${JSON.stringify(html)}`,
      );
    }

    for (let j = 0; j < el.attributes.length; j++) {
      const attr = el.attributes[j];
      const attrName = attr.name.toLowerCase();
      if (
        rendererName === "showdown" &&
        tag === "LI" &&
        attrName === "style" &&
        el.getAttribute("class") === "task-list-item" &&
        attr.value === "list-style-type: none;"
      ) {
        continue;
      }
      if (!ALLOWED_RENDERED_ATTRS.has(attrName)) {
        throw new Error(
          `Disallowed attribute "${attrName}" on <${tag.toLowerCase()}> in ${context}\nhtml=${JSON.stringify(html)}`,
        );
      }
    }

    if (tag === "A") {
      const href = el.getAttribute("href") ?? "";
      if (!isAllowedHref(href)) {
        throw new Error(
          `Untrusted link href=${JSON.stringify(href)} in ${context}\nhtml=${JSON.stringify(html)}`,
        );
      }
    }

    if (tag === "IMG") {
      const src = el.getAttribute("src") ?? "";
      if (!isAllowedImgSrc(src)) {
        throw new Error(
          `Untrusted image src=${JSON.stringify(src)} in ${context}\nhtml=${JSON.stringify(html)}`,
        );
      }
    }

    if (tag === "CODE") {
      const cls = el.getAttribute("class") ?? "";
      for (const token of cls.split(/\s+/)) {
        if (!token) continue;
        const lang = token
          .replace(/^(?:language|lang)-/i, "")
          .toLowerCase();
        if (DEFAULT_BLOCKED_CODE_BLOCK_LANGUAGES.includes(lang)) {
          throw new Error(
            `Blocked executable code-block language "${token}" in ${context}\nhtml=${JSON.stringify(html)}`,
          );
        }
      }
    }
  }
}

export function assertAllRenderersSafe(
  sanitized: string,
  label: string,
  mode: "default" | "commonmark",
): void {
  // sanitizeForCommonmark targets CommonMark-compliant renderers (remark, marked,
  // markdown-it, commonmark); showdown does not implement CommonMark \< escaping.
  const activeRenderers =
    mode === "commonmark"
      ? RENDERERS.filter(([name]) => name !== "showdown")
      : RENDERERS;

  for (const [rendererName, render] of activeRenderers) {
    const html = render(sanitized);
    assertSafeRenderedHtml(
      html,
      `${label} | renderer=${rendererName} | sanitized=${JSON.stringify(sanitized)}`,
      rendererName,
    );
  }
}

export function createSanitizers(): Array<
  ["default" | "commonmark", MarkdownSanitizer]
> {
  return [
    [
      "default",
      new MarkdownSanitizer({
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: ALLOWED_LINK_PREFIXES,
        allowedImagePrefixes: ALLOWED_IMAGE_PREFIXES,
        sanitizeForCommonmark: false,
      }),
    ],
    [
      "commonmark",
      new MarkdownSanitizer({
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: ALLOWED_LINK_PREFIXES,
        allowedImagePrefixes: ALLOWED_IMAGE_PREFIXES,
        sanitizeForCommonmark: true,
      }),
    ],
  ];
}

// Deterministic Mulberry32 PRNG
export function createRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function pick<T>(rng: () => number, items: readonly T[]): T {
  return items[Math.floor(rng() * items.length)];
}
