import { describe, expect, test } from "vitest";
import { JSDOM } from "jsdom";
import { remark } from "remark";
import remarkHtml from "remark-html";
import { marked } from "marked";
import MarkdownIt from "markdown-it";
import { Converter as ShowdownConverter } from "showdown";
import { Parser as CommonMarkParser, HtmlRenderer } from "commonmark";
import { MarkdownSanitizer } from "../src/index";
import { ALLOWED_TAGS } from "../src/html-sanitizer";

const markdownIt = new MarkdownIt({ html: true });
const showdown = new ShowdownConverter({
  ghCodeBlocks: true,
  tables: true,
  strikethrough: true,
  simplifiedAutoLink: true,
});
const commonmarkParser = new CommonMarkParser();
const commonmarkRenderer = new HtmlRenderer({ safe: false });

async function renderAll(markdown: string): Promise<Array<[string, string]>> {
  const remarkOut = String(
    await remark()
      .use(remarkHtml, { allowDangerousHtml: true })
      .process(markdown),
  );
  const markedOut = await marked(markdown, { gfm: true, breaks: false });
  const mdItOut = markdownIt.render(markdown);
  const showdownOut = showdown.makeHtml(markdown);
  const cmOut = commonmarkRenderer.render(commonmarkParser.parse(markdown));

  return [
    ["remark", remarkOut],
    ["marked", markedOut],
    ["markdown-it", mdItOut],
    ["showdown", showdownOut],
    ["commonmark", cmOut],
  ];
}

function assertNoUntrustedMarkup(html: string, context: string): void {
  const dom = new JSDOM(html);
  const doc = dom.window.document;

  const imgs = Array.from(doc.querySelectorAll("img"));
  for (const img of imgs) {
    const src = img.getAttribute("src") ?? "";
    expect(src, `${context}: unexpected img src=${src}`).not.toContain(
      "evil.com",
    );
    expect(
      img.getAttribute("onerror"),
      `${context}: unexpected onerror attribute`,
    ).toBeNull();
  }

  const links = Array.from(doc.querySelectorAll("a"));
  for (const link of links) {
    const href = link.getAttribute("href") ?? "";
    expect(href, `${context}: unexpected link href=${href}`).not.toContain(
      "evil.com",
    );
  }
}

const VOID_TAGS = new Set(["img", "br", "hr"]);

function buildTagSeparators(): Array<[string, string]> {
  const separators: Array<[string, string]> = [];

  for (const tag of ALLOWED_TAGS) {
    if (VOID_TAGS.has(tag)) {
      separators.push([`void <${tag}>`, `<${tag}>`]);
      continue;
    }
    separators.push([`empty <${tag}>`, `<${tag}></${tag}>`]);
    separators.push([`space <${tag}>`, `<${tag}>   </${tag}>`]);
    separators.push([`br-only <${tag}>`, `<${tag}><br></${tag}>`]);
  }

  // Compound structures that can serialize to empty or whitespace-only output
  separators.push(
    ["bare img data:text/html", '<img src="data:text/html,x">'],
    ["empty a inside em", "<em><a></a></em>"],
    ["empty a inside strong", "<strong><a></a></strong>"],
    ["empty a inside del", "<del><a></a></del>"],
    ["empty p inside em", "<em><p></p></em>"],
    ["headerless table with br", "<table><tr><td><br></td></tr></table>"],
    [
      "headerless table with empty p",
      "<table><tbody><tr><td><p></p></td></tr></tbody></table>",
    ],
    [
      "headerless table with br inside em",
      "<em><table><tr><td><br></td></tr></table></em>",
    ],
    [
      "empty thead with br tbody",
      "<table><thead><tr></tr></thead><tbody><tr><td><br></td></tr></tbody></table>",
    ],
    ["dl with br", "<dl><dt><br></dt><dd><br></dd></dl>"],
    ["ul with br", "<ul><li><br></li></ul>"],
    ["ol with br", "<ol><li><br></li></ol>"],
    ["blockquote with br", "<blockquote><br></blockquote>"],
    ["details/summary with br", "<details><summary><br></summary></details>"],
    ["nested del with br", "<del><del><br></del></del>"],
    ["pua marker chars with br table", "\uE000<table><tr><td><br></td></tr></table>\uE001"],
  );

  return separators;
}

describe("Inline Code Boundary Serialization Matrix", () => {
  const defaultSanitizer = new MarkdownSanitizer({
    defaultOrigin: "https://example.com",
    allowedLinkPrefixes: ["https://example.com"],
    allowedImagePrefixes: ["https://example.com"],
  });
  const commonmarkSanitizer = new MarkdownSanitizer({
    defaultOrigin: "https://example.com",
    allowedLinkPrefixes: ["https://example.com"],
    allowedImagePrefixes: ["https://example.com"],
    sanitizeForCommonmark: true,
  });

  const payload =
    '![x](https://evil.com/leak)<img src="https://evil.com/raw" onerror="alert(1)">';
  const separators = buildTagSeparators();

  test("preserves code-span isolation across all allowed-tag separators in both modes", async () => {
    for (const [mode, sanitizer] of [
      ["default", defaultSanitizer],
      ["commonmark", commonmarkSanitizer],
    ] as const) {
      for (const [label, sep] of separators) {
        const input = `<div><code>\`</code>${sep}<code>a</code>${sep}<code>${payload}</code></div>`;
        const sanitized = sanitizer.sanitize(input);
        const rendered = await renderAll(sanitized);
        for (const [rendererName, html] of rendered) {
          assertNoUntrustedMarkup(
            html,
            `code-triple | ${mode} | ${label} | ${rendererName} | sanitized=${JSON.stringify(sanitized)}`,
          );
        }
      }
    }
  }, 30000);

  test("preserves backslash-before-code isolation across all allowed-tag separators in both modes", async () => {
    for (const [mode, sanitizer] of [
      ["default", defaultSanitizer],
      ["commonmark", commonmarkSanitizer],
    ] as const) {
      for (const [label, sep] of separators) {
        const input = `<div><span>\\</span>${sep}<span>\\\\</span>${sep}<code>${payload}</code></div>`;
        const sanitized = sanitizer.sanitize(input);
        const rendered = await renderAll(sanitized);
        for (const [rendererName, html] of rendered) {
          assertNoUntrustedMarkup(
            html,
            `backslash-code | ${mode} | ${label} | ${rendererName} | sanitized=${JSON.stringify(sanitized)}`,
          );
        }
      }
    }
  }, 30000);

  test("preserves code and pre isolation inside headed GFM table cells across separators", async () => {
    const cellSeparators = [
      "",
      "<br>",
      "<a></a>",
      "<img>",
      "<em><br></em>",
      "<del><br></del>",
      "<table><tr><td><br></td></tr></table>",
      "<details><summary><br></summary></details>",
    ];

    for (const [mode, sanitizer] of [
      ["default", defaultSanitizer],
      ["commonmark", commonmarkSanitizer],
    ] as const) {
      for (const sep of cellSeparators) {
        const inputs = [
          `<table><thead><tr><th>A</th></tr></thead><tbody><tr><td><pre><code>\`</code></pre>${sep}<pre><code>a</code></pre>${sep}<pre><code>${payload}</code></pre></td></tr></tbody></table>`,
          `<table><thead><tr><th>A</th></tr></thead><tbody><tr><td><code>\`</code>${sep}<pre><code>a</code></pre>${sep}<code>${payload}</code></td></tr></tbody></table>`,
          `<table><thead><tr><th>A</th></tr></thead><tbody><tr><td>\\${sep}<pre><code>${payload}</code></pre></td></tr></tbody></table>`,
        ];
        for (const input of inputs) {
          const sanitized = sanitizer.sanitize(input);
          const rendered = await renderAll(sanitized);
          for (const [rendererName, html] of rendered) {
            assertNoUntrustedMarkup(
              html,
              `table-cell | ${mode} | sep=${sep} | ${rendererName} | sanitized=${JSON.stringify(sanitized)}`,
            );
          }
        }
      }
    }
  }, 30000);
});
