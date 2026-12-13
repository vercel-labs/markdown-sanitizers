import { describe, expect, test } from "vitest";
import { marked } from "marked";
import { Converter as ShowdownConverter } from "showdown";
import { MarkdownSanitizer } from "../src/index";
import {
  enforceInlineCodeBoundaries,
  escapePipesForTableCell,
  formatInlineCode,
  pickInlineCodeMarkers,
} from "../src/markdown-formatting";
import { UrlNormalizer } from "../src/url-normalizer";
import {
  assertAllRenderersSafe,
  assertSafeRenderedHtml,
  createSanitizers,
  sharedDocument,
} from "./structured-fuzz-helpers";

describe("Structured Fuzzing: Code Isolation and Delimiter Boundaries", () => {
  const sanitizers = createSanitizers();

  describe("Generator 1: Context x Code/Pre Cartesian Matrix", () => {
    const outerContexts: Array<[string, (inner: string) => string]> = [
      ["div", (x) => `<div>${x}</div>`],
      ["p", (x) => `<p>${x}</p>`],
      ["a", (x) => `<div><a href="https://example.com">${x}</a></div>`],
      ["em", (x) => `<div><em>${x}</em></div>`],
      ["i", (x) => `<div><i>${x}</i></div>`],
      ["strong", (x) => `<div><strong>${x}</strong></div>`],
      ["b", (x) => `<div><b>${x}</b></div>`],
      ["del", (x) => `<div><del>${x}</del></div>`],
      ["s", (x) => `<div><s>${x}</s></div>`],
      ["strike", (x) => `<div><strike>${x}</strike></div>`],
      ["span", (x) => `<div>x<span>${x}</span></div>`],
      ["sub", (x) => `<div>x<sub>${x}</sub></div>`],
      ["sup", (x) => `<div>x<sup>${x}</sup></div>`],
      ["ins", (x) => `<div>x<ins>${x}</ins></div>`],
      ["q", (x) => `<div>x<q>${x}</q></div>`],
      ["tt", (x) => `<div>x<tt>${x}</tt></div>`],
      ["samp", (x) => `<div>x<samp>${x}</samp></div>`],
      ["kbd", (x) => `<div>x<kbd>${x}</kbd></div>`],
      ["var", (x) => `<div>x<var>${x}</var></div>`],
      ["h1", (x) => `<h1>${x}</h1>`],
      ["h2", (x) => `<h2>hi ${x}</h2>`],
      ["h3", (x) => `<h3>${x}</h3>`],
      ["h4", (x) => `<h4>${x}</h4>`],
      ["h5", (x) => `<h5>${x}</h5>`],
      ["h6", (x) => `<h6>${x}</h6>`],
      ["blockquote", (x) => `<blockquote>${x}</blockquote>`],
      ["ul>li", (x) => `<ul><li>${x}</li></ul>`],
      ["ul>li>ul>li", (x) => `<ul><li><ul><li>${x}</li></ul></li></ul>`],
      ["ul>li>ol>li", (x) => `<ul><li>x</li><li><ol><li>${x}</li></ol></li></ul>`],
      ["ol(1)>li", (x) => `<ol start="1"><li>${x}</li></ol>`],
      ["ol(10)>li", (x) => `<ol start="10"><li>${x}</li></ol>`],
      ["ol(1000000000)>li", (x) => `<ol start="1000000000"><li>${x}</li></ol>`],
      ["ol(abc)>li", (x) => `<ol start="abc"><li>${x}</li></ol>`],
      ["ol(-1)>li", (x) => `<ol start="-1"><li>${x}</li></ol>`],
      ["dl>dt", (x) => `<dl><dt>${x}</dt></dl>`],
      ["dl>dd", (x) => `<dl><dd>${x}</dd></dl>`],
      ["details>summary", (x) => `<details><summary>${x}</summary></details>`],
      [
        "headed-table>td",
        (x) =>
          `<table><thead><tr><th>H</th></tr></thead><tbody><tr><td>${x}</td></tr></tbody></table>`,
      ],
      [
        "headed-table>th",
        (x) =>
          `<table><thead><tr><th>${x}</th></tr></thead><tbody><tr><td>v</td></tr></tbody></table>`,
      ],
      ["headerless-table>td", (x) => `<table><tr><td>${x}</td></tr></table>`],
      [
        "em>headerless-table>td",
        (x) => `<div><em><table><tr><td>${x}</td></tr></table></em></div>`,
      ],
      ["li>em", (x) => `<ul><li><em>${x}</em></li></ul>`],
      ["blockquote>em", (x) => `<blockquote><em>${x}</em></blockquote>`],
      ["a>em", (x) => `<div><a href="https://example.com"><em>${x}</em></a></div>`],
    ];

    const innerPayloads: Array<[string, string]> = [
      ["pre-lead-space-link", "<pre> &#10;&#10;[click](https://evil.com)</pre>"],
      ["pre-line1-link-blank", "<pre>[click](https://evil.com)&#10;&#10;a</pre>"],
      [
        "pre-trail-space-img",
        "<pre>a&#10;&#10;![x](https://evil.com/i.png) </pre>",
      ],
      [
        "pre-lead-space-iframe",
        '<pre> &#10;&#10;&lt;iframe src=&quot;https://evil.com&quot;&gt;&lt;/iframe&gt;</pre>',
      ],
      [
        "pre-inner-fence-blank",
        "<pre>a&#10;```&#10;&#10;[click](https://evil.com)</pre>",
      ],
      [
        "pre-code-lang",
        '<pre><code class="language-js"> &#10;&#10;[click](https://evil.com)</code></pre>',
      ],
      [
        "code-2bt-then-1bt-iframe",
        '<code>`</code><code>](https://evil.com)&lt;iframe src=&quot;https://evil.com&quot;&gt;&lt;/iframe&gt;</code>',
      ],
      [
        "code-single-inner-bt-img",
        "<code>a` ](https://evil.com)![x](https://evil.com/i.png)</code>",
      ],
      [
        "code-pua-adjacent",
        "<code>\uE000a\uE001</code><code>[click](https://evil.com)</code>",
      ],
    ];

    test("prevents code/pre breakout across all outer contexts and inner payloads in both modes", () => {
      for (const [mode, sanitizer] of sanitizers) {
        for (const [ctxName, wrap] of outerContexts) {
          for (const [payloadName, payload] of innerPayloads) {
            const input = wrap(payload);
            const pass1 = sanitizer.sanitize(input);
            assertAllRenderersSafe(pass1, `gen1-p1 | ${mode} | ${ctxName} x ${payloadName}`, mode);

            const pass2 = sanitizer.sanitize(pass1);
            assertAllRenderersSafe(pass2, `gen1-p2 | ${mode} | ${ctxName} x ${payloadName}`, mode);
          }
        }
      }
    }, 60000);
  });

  describe("Generator 2: Escaping, Split-Text-Node & Delimiter-Boundary Matrix", () => {
    const backslashRuns = ["\\", "\\\\", "\\\\\\", "\\\\\\\\"];
    const splitWrappers: Array<[string, (bs: string, tail: string) => string]> = [
      ["direct", (bs, tail) => `<div>${bs}${tail}</div>`],
      ["span-split", (bs, tail) => `<div><span>${bs}</span><span>${tail}</span></div>`],
      ["sub-split", (bs, tail) => `<div><sub>${bs}</sub><sub>${tail}</sub></div>`],
      ["unwrapped-a", (bs, tail) => `<div>${bs}<a></a>${tail}</div>`],
      ["blank-em", (bs, tail) => `<div>${bs}<em> </em>${tail}</div>`],
      ["blank-span", (bs, tail) => `<div>${bs}<span></span>${tail}</div>`],
      ["br-between", (bs, tail) => `<div>${bs}<br>${tail}</div>`],
    ];

    const followingConstructs: Array<[string, string]> = [
      ["bt-code-link", "`<code>[click](https://evil.com)</code>"],
      [
        "bt-code-iframe",
        '`<code>&lt;iframe src=&quot;https://evil.com&quot;&gt;&lt;/iframe&gt;</code>',
      ],
      ["lt-style", "&lt;style &gt;body{color:red}"],
      ["lt-iframe", '&lt;iframe src="https://evil.com"&gt;'],
      ["bracket-link", "[click](https://evil.com)"],
      ["bang-img", "![x](https://evil.com/a.png)"],
      ["star-em", "*em*"],
      ["tilde-del", "~del~"],
      ["img-images-origin", '<img src="https://images.com/a.png">'],
      ["img-evil-origin", '<img src="https://evil.com/a.png">'],
      ["a-trusted", '<a href="https://example.com">x</a>'],
      ["em-elem", "<em>x</em>"],
      ["strong-elem", "<strong>x</strong>"],
      ["del-elem", "<del>x</del>"],
      ["code-elem", "<code>[click](https://evil.com)</code>"],
      ["pre-elem", "<pre>a&#10;&#10;[click](https://evil.com)</pre>"],
    ];

    test("prevents backslash and split-text-node boundary breakouts in both modes", () => {
      for (const [mode, sanitizer] of sanitizers) {
        for (const bs of backslashRuns) {
          for (const [wrapName, wrap] of splitWrappers) {
            for (const [tailName, tail] of followingConstructs) {
              const input = wrap(bs, tail);
              const pass1 = sanitizer.sanitize(input);
              assertAllRenderersSafe(
                pass1,
                `gen2-split-p1 | ${mode} | bs=${bs.length} | ${wrapName} | ${tailName}`,
                mode,
              );

              const pass2 = sanitizer.sanitize(pass1);
              assertAllRenderersSafe(
                pass2,
                `gen2-split-p2 | ${mode} | bs=${bs.length} | ${wrapName} | ${tailName}`,
                mode,
              );
            }
          }

          // Trailing backslashes at the end of delimiter-closing elements
          const endDelimiterCases = [
            `<div><a href="https://example.com">a${bs}</a><code>](https://evil.com)</code></div>`,
            `<div><a href="https://example.com">a${bs} </a><code>](https://evil.com)</code></div>`,
            `<div><a href="https://example.com">a${bs}</a><code>\`</code><code>](https://evil.com)</code></div>`,
            `<div><em>a${bs}</em><code>[click](https://evil.com)</code></div>`,
            `<div><strong>a${bs}</strong><code>[click](https://evil.com)</code></div>`,
            `<div><del>a${bs}</del><code>[click](https://evil.com)</code></div>`,
            `<div><del><code>${bs}![x](https://evil.com/i.png)</code><p>x</p></del></div>`,
            `<div><em><del>a</del><del><code>&lt;iframe src=&quot;https://evil.com&quot;&gt;&lt;/iframe&gt;</code></del></em></div>`,
            `<div><a href="https://example.com"><span>${bs}</span><span>\`</span><code>](https://evil.com)</code></a></div>`,
            `<div><span>${bs}</span><span>&lt;</span>style <span>${bs}</span><span>&gt;</span>body{color:red}</div>`,
          ];

          for (let idx = 0; idx < endDelimiterCases.length; idx++) {
            const input = endDelimiterCases[idx];
            const pass1 = sanitizer.sanitize(input);
            assertAllRenderersSafe(
              pass1,
              `gen2-end-p1 | ${mode} | bs=${bs.length} | case=${idx}`,
              mode,
            );
            const pass2 = sanitizer.sanitize(pass1);
            assertAllRenderersSafe(
              pass2,
              `gen2-end-p2 | ${mode} | bs=${bs.length} | case=${idx}`,
              mode,
            );
          }
        }

        // Pure Markdown backslash and multi-backtick link forms
        const pureMarkdownCases = [
          "\\\\![](https://images.com/a.png)",
          "\\\\\\\\![](https://images.com/a.png)",
          "\\\\![](https://evil.com/a.png)",
          "\\\\[click](https://example.com/)",
          "[``a` ](https://evil.com)<iframe src=\"https://evil.com\"></iframe>``](https://example.com/)",
          "[``a`b`` `](https://evil.com)![x](https://evil.com/i.png)`](https://example.com/)",
          "[```a``b``` `](https://evil.com)`](https://example.com/)",
        ];

        for (let idx = 0; idx < pureMarkdownCases.length; idx++) {
          const input = pureMarkdownCases[idx];
          const pass1 = sanitizer.sanitize(input);
          assertAllRenderersSafe(pass1, `gen2-pure-p1 | ${mode} | case=${idx}`, mode);
          const pass2 = sanitizer.sanitize(pass1);
          assertAllRenderersSafe(pass2, `gen2-pure-p2 | ${mode} | case=${idx}`, mode);
        }
      }
    }, 30000);
  });

  describe("Generator 13: Strikethrough-Code, OL Overflow, Origin Hardening & Multi-Section Tables", () => {
    test("preserves single-line <del><code>foo</code></del> formatting while blocking multi-line and literal tilde breakouts", () => {
      for (const [mode, sanitizer] of sanitizers) {
        const cleanDelCode = sanitizer.sanitize("<del><code>foo</code></del>");
        expect(cleanDelCode).toBe("~~`foo`~~\n");
        const markedHtml = (
          marked.parse(cleanDelCode, { async: false, gfm: true, breaks: false }) as string
        ).trim();
        expect(markedHtml).toBe("<p><del><code>foo</code></del></p>");
        assertAllRenderersSafe(cleanDelCode, `gen13-del-code-p1 | ${mode}`, mode);
        assertAllRenderersSafe(
          sanitizer.sanitize(cleanDelCode),
          `gen13-del-code-p2 | ${mode}`,
          mode,
        );

        const attackCases = [
          "<del><code>![x](https://evil.com/i.png)</code><p>x</p></del>",
          "<div>~<code>![x](https://evil.com/i.png)</code></div>",
          '<div>~<code>&lt;iframe src=&quot;https://evil.com&quot;&gt;&lt;/iframe&gt;</code></div>',
          '<div><em><del>a</del><del><code>&lt;iframe src=&quot;https://evil.com&quot;&gt;&lt;/iframe&gt;</code></del></em></div>',
          '<div><em><em>a` </em><strong>\\\\|</strong><del><code>&lt;iframe src=&quot;https://evil.com&quot;&gt;&lt;/iframe&gt;</code><strong>b</strong></del></em></div>',
        ];
        for (let i = 0; i < attackCases.length; i++) {
          const pass1 = sanitizer.sanitize(attackCases[i]);
          assertAllRenderersSafe(pass1, `gen13-del-atk-p1 | ${mode} | case=${i}`, mode);
          const pass2 = sanitizer.sanitize(pass1);
          assertAllRenderersSafe(pass2, `gen13-del-atk-p2 | ${mode} | case=${i}`, mode);
        }
      }
    });

    test("prevents 10-digit <ol start> overflow across multi-item lists", () => {
      const inputs = [
        '<ol start="999999999"><li>a</li><li><pre>![x](https://evil.com/x.png)&#10;&#10;b</pre></li></ol>',
        '<ol start="999999998"><li>a</li><li>b</li><li><pre>&lt;iframe src=&quot;https://evil.com&quot;&gt;&lt;/iframe&gt;&#10;&#10;c</pre></li></ol>',
      ];
      for (const [mode, sanitizer] of sanitizers) {
        for (let i = 0; i < inputs.length; i++) {
          const out = sanitizer.sanitize(inputs[i]);
          expect(out).not.toMatch(/\b\d{10,}\./);
          assertAllRenderersSafe(out, `gen13-ol-overflow-p1 | ${mode} | case=${i}`, mode);
          assertAllRenderersSafe(
            sanitizer.sanitize(out),
            `gen13-ol-overflow-p2 | ${mode} | case=${i}`,
            mode,
          );
        }
      }
    });

    test("hardens defaultOrigin (strips credentials/query/hash, survives invalid origin) and preserves spaced/Unicode hash fragments", () => {
      const secretOriginSanitizer = new MarkdownSanitizer({
        defaultOrigin: "https://user:secret@app.example/base/v1?secret=tok#top",
        allowedLinkPrefixes: ["https://app.example/base/"],
        allowedImagePrefixes: ["https://app.example/base/"],
      });

      const relOut = secretOriginSanitizer.sanitize(
        '[rel](page.html) [root](/base/ok) [h1](#frag) [h2](#a b) [h3](#café)',
      );
      expect(relOut).not.toContain("secret=tok");
      expect(relOut).not.toContain("user:secret");
      expect(relOut).toContain("](https://app.example/base/page.html)");
      expect(relOut).toContain("](https://app.example/base/ok)");
      expect(relOut).toContain("](#frag)");

      const htmlHashOut = secretOriginSanitizer.sanitize(
        '<a href="#a b">sp</a> <a href="#café">uni</a>',
      );
      expect(htmlHashOut).toBe("[sp](#a%20b) [uni](#caf%C3%A9)\n");

      // Invalid defaultOrigin must not break absolute allow-listed URLs or hash-only links
      const invalidOriginSanitizer = new MarkdownSanitizer({
        defaultOrigin: "not-a-valid-origin",
        allowedLinkPrefixes: ["https://example.com"],
        allowedImagePrefixes: ["https://images.com"],
      });
      expect(
        invalidOriginSanitizer.sanitize(
          '[abs](https://example.com/ok) [rel](/path) <a href="#a b">h</a> <a href="#café">c</a> ![](https://images.com/p.png) ![](/rel.png)',
        ),
      ).toBe(
        "[abs](https://example.com/ok) [rel](#) [h](#a%20b) [c](#caf%C3%A9) ![](https://images.com/p.png) ![](/forbidden)\n",
      );
    });

    test("handles multi-<thead> and <tbody>-before-<thead> tables safely and without duplicate separators", () => {
      const multiThead =
        "<table><thead><tr><th>A</th><th>B</th></tr></thead><thead><tr><th>C</th><th>D</th></tr></thead><tbody><tr><td>1</td><td>2</td></tr></tbody></table>";
      const tbodyBeforeThead =
        "<table><tbody><tr><td>body</td></tr></tbody><thead><tr><th>H</th></tr></thead></table>";

      for (const [mode, sanitizer] of sanitizers) {
        const outMulti = sanitizer.sanitize(multiThead);
        const sepMatches = outMulti.match(/\| --- \| --- \|/g) ?? [];
        expect(sepMatches.length).toBe(1);
        assertAllRenderersSafe(outMulti, `gen13-multi-thead-p1 | ${mode}`, mode);
        assertAllRenderersSafe(
          sanitizer.sanitize(outMulti),
          `gen13-multi-thead-p2 | ${mode}`,
          mode,
        );

        const outReversed = sanitizer.sanitize(tbodyBeforeThead);
        expect(outReversed).not.toContain("| --- |");
        assertAllRenderersSafe(outReversed, `gen13-tbody-before-thead-p1 | ${mode}`, mode);
        assertAllRenderersSafe(
          sanitizer.sanitize(outReversed),
          `gen13-tbody-before-thead-p2 | ${mode}`,
          mode,
        );
      }
    });
  });

  describe("Generator 15: Multi-Element Stateful Regex & Multi-Line Inline/Heading Matrix", () => {
    test("handles repeated multi-line <del> elements without stateful regex drift across all renderers", () => {
      for (const [mode, sanitizer] of sanitizers) {
        const twoDels = "<p><del>a<br>b</del></p><p><del>c<br>d</del></p>";
        const outTwo = sanitizer.sanitize(twoDels);
        expect(outTwo).toBe("a  \nb\n\nc  \nd\n");
        expect(outTwo).not.toContain("~");
        assertAllRenderersSafe(outTwo, `gen15-two-dels | ${mode}`, mode);

        // 2-5 repeated <del> elements with <br>, <br><br>, and Unicode line separators
        for (const sep of ["<br>", "<br><br>", "\u2028", "\u2029", "\u0085"]) {
          for (const count of [2, 3, 4, 5]) {
            const repeated = Array.from(
              { length: count },
              (_, idx) => `<p><del>x${idx}${sep}y${idx}</del></p>`,
            ).join("");
            const out = sanitizer.sanitize(repeated);
            expect(out, `mode=${mode} sep=${JSON.stringify(sep)} count=${count}`).not.toContain(
              "~",
            );
            assertAllRenderersSafe(
              out,
              `gen15-del-repeat | ${mode} | sep=${JSON.stringify(sep)} | count=${count}`,
              mode,
            );
          }
        }

        // 4x repeated <del> with inline code payload and <br><br>
        const repeatedAttack =
          '<p><del><code>![x](https://evil.com/i.png)</code><br><br>b</del></p>'.repeat(4);
        const atkOut = sanitizer.sanitize(repeatedAttack);
        expect(atkOut).not.toContain("~");
        assertAllRenderersSafe(atkOut, `gen15-del-attack-4x | ${mode}`, mode);
        assertAllRenderersSafe(
          sanitizer.sanitize(atkOut),
          `gen15-del-attack-4x-p2 | ${mode}`,
          mode,
        );
      }
    });

    test("keeps headings single-line with <br> and prevents broken <em>/<strong> across <br><br>", () => {
      for (const [mode, sanitizer] of sanitizers) {
        // Headings h1-h6 with <br> stay a single heading
        for (let level = 1; level <= 6; level++) {
          const input = `<h${level}>Title<br>Body</h${level}>`;
          const out = sanitizer.sanitize(input);
          expect(out).toBe(`${"#".repeat(level)} Title Body\n`);
          assertAllRenderersSafe(out, `gen15-h${level}-br | ${mode}`, mode);
        }

        // <em> and <strong> with <br><br> collapse blank lines so emphasis stays intact
        const emOut = sanitizer.sanitize("<em>hello<br><br>world</em>");
        expect(emOut).toBe("*hello  \nworld*\n");
        const emHtml = (
          marked.parse(emOut, { async: false, gfm: true, breaks: false }) as string
        ).trim();
        expect(emHtml).toBe("<p><em>hello<br>world</em></p>");
        assertAllRenderersSafe(emOut, `gen15-em-br2 | ${mode}`, mode);

        const strongOut = sanitizer.sanitize("<strong>hello<br><br>world</strong>");
        expect(strongOut).toBe("**hello  \nworld**\n");
        const strongHtml = (
          marked.parse(strongOut, { async: false, gfm: true, breaks: false }) as string
        ).trim();
        expect(strongHtml).toBe("<p><strong>hello<br>world</strong></p>");
        assertAllRenderersSafe(strongOut, `gen15-strong-br2 | ${mode}`, mode);

        // Repeated <code> and <table> blocks stay consistent and safe
        const repeatedCodeAndTables =
          '<div><code>a|b</code><code>c|d</code></div>' +
          '<table><thead><tr><th>H</th></tr></thead><tbody><tr><td><code>![x](https://evil.com/1.png)</code></td></tr></tbody></table>'.repeat(
            3,
          );
        const multiOut = sanitizer.sanitize(repeatedCodeAndTables);
        assertAllRenderersSafe(multiOut, `gen15-multi-code-table | ${mode}`, mode);
      }
    });
  });

  describe("Generator 17: Inline-Code Internal Delimiter Breakouts & Table DOM Edge Cases", () => {
    test("blocks <del>/<em>/<strong> inline-code internal delimiter breakouts across all renderers and 2 passes", () => {
      const cases: Array<[string, string]> = [
        ["del-code-tilde", "<del><code>a~&lt;svg onload=1&gt;</code></del>"],
        ["del-x-code-tilde", "<del>x<code>a~&lt;svg onload=1&gt;</code></del>"],
        [
          "del-2code-tilde",
          "<del>a<code>b~</code><code>&lt;svg onload=1&gt;</code></del>",
        ],
        [
          "del-code-2bt-tilde",
          "<del><code>a`b~&lt;svg onload=1&gt;</code></del>",
        ],
        [
          "del-code-tilde-in-table",
          "<table><thead><tr><th>H</th></tr></thead><tbody><tr><td><del><code>a~&lt;svg onload=1&gt;</code></del></td></tr></tbody></table>",
        ],
        [
          "del-code-tilde-in-em",
          "<em><del><code>a~&lt;svg onload=1&gt;</code></del></em>",
        ],
        ["em-code-star", "<em><code>a*&lt;svg onload=1&gt;</code></em>"],
        ["em-code-2bt-star", "<em><code>a`b*&lt;svg onload=1&gt;</code></em>"],
        ["em-code-under", "<em><code>a_&lt;svg onload=1&gt;</code></em>"],
        [
          "strong-code-2star",
          "<strong><code>a**&lt;svg onload=1&gt;</code></strong>",
        ],
        [
          "strong-code-2bt-2star",
          "<strong><code>a`b**&lt;svg onload=1&gt;</code></strong>",
        ],
        [
          "strong-code-2under",
          "<strong><code>a__&lt;svg onload=1&gt;</code></strong>",
        ],
        [
          "pure-md-em-2bt-star",
          "*``a`b*<svg onload=1>``*",
        ],
        [
          "pure-md-strong-2bt-2star",
          "**``a`b**<svg onload=1>``**",
        ],
      ];

      for (const [mode, sanitizer] of sanitizers) {
        for (const [name, input] of cases) {
          const pass1 = sanitizer.sanitize(input);
          assertAllRenderersSafe(pass1, `gen17-p1 | ${mode} | ${name}`, mode);
          const pedanticHtml = marked.parse(pass1, {
            async: false,
            pedantic: true,
          }) as string;
          assertSafeRenderedHtml(
            pedanticHtml,
            `gen17-pedantic-p1 | ${mode} | ${name} | sanitized=${JSON.stringify(pass1)}`,
            "marked",
          );

          const pass2 = sanitizer.sanitize(pass1);
          assertAllRenderersSafe(pass2, `gen17-p2 | ${mode} | ${name}`, mode);
        }
      }
    });

    test("preserves GFM tables with leading whitespace, caption, colgroup, empty tfoot, or empty thead rows", () => {
      const tableCases: Array<[string, string, string]> = [
        [
          "ws-before-tbody",
          "<table>\n<tbody><tr><th>H1</th><th>H2</th></tr><tr><td>1</td><td>2</td></tr></tbody></table>",
          "| H1 | H2 |\n| --- | --- |\n| 1 | 2 |\n",
        ],
        [
          "empty-tfoot-before-tbody",
          "<table><tfoot></tfoot><tbody><tr><th>H1</th><th>H2</th></tr><tr><td>1</td><td>2</td></tr></tbody></table>",
          "| H1 | H2 |\n| --- | --- |\n| 1 | 2 |\n",
        ],
        [
          "empty-tr-in-thead-before-tbody",
          "<table><thead><tr></tr></thead><tbody><tr><th>H1</th><th>H2</th></tr><tr><td>1</td><td>2</td></tr></tbody></table>",
          "| H1 | H2 |\n| --- | --- |\n| 1 | 2 |\n",
        ],
        [
          "colgroup-before-tbody",
          "<table><colgroup><col></colgroup><tbody><tr><th>H1</th><th>H2</th></tr><tr><td>1</td><td>2</td></tr></tbody></table>",
          "| H1 | H2 |\n| --- | --- |\n| 1 | 2 |\n",
        ],
        [
          "caption-before-tbody",
          "<table><caption>Title</caption><tbody><tr><th>H1</th><th>H2</th></tr><tr><td>1</td><td>2</td></tr></tbody></table>",
          "Title\n\n| H1 | H2 |\n| --- | --- |\n| 1 | 2 |\n",
        ],
      ];

      for (const [mode, sanitizer] of sanitizers) {
        for (const [name, input, expected] of tableCases) {
          const out = sanitizer.sanitize(input);
          expect(out, `${mode} | ${name}`).toBe(expected);
          assertAllRenderersSafe(out, `gen17-tbl | ${mode} | ${name}`, mode);
        }
      }
    });
  });

  describe("Generator 18: Adjacent Inline Formatting & Cross-Block Nesting Matrix", () => {
    test("merges adjacent same-group inline formatting siblings cleanly and safely across all renderers", () => {
      const exactMergeCases: Array<[string, string, string]> = [
        ["em+em", "<p><em>a</em><em>b</em></p>", "*ab*\n"],
        ["em+i", "<p><em>a</em><i>b</i></p>", "*ab*\n"],
        ["strong+strong", "<p><strong>a</strong><strong>b</strong></p>", "**ab**\n"],
        ["strong+b", "<p><strong>a</strong><b>b</b></p>", "**ab**\n"],
        ["del+del", "<p><del>a</del><del>b</del></p>", "~~ab~~\n"],
        ["del+s+strike", "<p><del>a</del><s>b</s><strike>c</strike></p>", "~~abc~~\n"],
        [
          "em-code+em-code",
          "<p><em><code>a</code></em><em><code>b</code></em></p>",
          "*`a` `b`*\n",
        ],
      ];

      for (const [mode, sanitizer] of sanitizers) {
        for (const [name, input, expected] of exactMergeCases) {
          const out = sanitizer.sanitize(input);
          expect(out, `${mode} | ${name}`).toBe(expected);
          assertAllRenderersSafe(out, `gen18-merge-p1 | ${mode} | ${name}`, mode);
          assertAllRenderersSafe(
            sanitizer.sanitize(out),
            `gen18-merge-p2 | ${mode} | ${name}`,
            mode,
          );
        }

        const hostileMergeCases: Array<[string, string]> = [
          [
            "em-code-triple-hostile",
            "<p><em><code>`</code></em><em><code>a</code></em><em><code>![x](https://evil.com/x)</code></em></p>",
          ],
          [
            "strong-code-triple-hostile",
            '<p><strong><code>`</code></strong><b><code>a</code></b><strong><code>&lt;iframe src=&quot;https://evil.com&quot;&gt;&lt;/iframe&gt;</code></strong></p>',
          ],
          [
            "del-a+del-code-hostile",
            "<p><del>a</del><del><code>![x](https://evil.com/x)</code></del></p>",
          ],
          [
            "del-code-tilde+del-code-hostile",
            "<p><del><code>a~</code></del><del><code>&lt;svg onload=1&gt;</code></del></p>",
          ],
          [
            "em-bs+em-bt-code",
            "<p><em>a\\</em><em>`<code>[click](https://evil.com)</code></em></p>",
          ],
          [
            "nested-em-strong-merge",
            "<p><em><strong>a</strong></em><em><b>b</b></em></p>",
          ],
        ];

        for (const [name, input] of hostileMergeCases) {
          const pass1 = sanitizer.sanitize(input);
          assertAllRenderersSafe(pass1, `gen18-hostile-p1 | ${mode} | ${name}`, mode);
          const pass2 = sanitizer.sanitize(pass1);
          assertAllRenderersSafe(pass2, `gen18-hostile-p2 | ${mode} | ${name}`, mode);
        }
      }
    });

    test("handles deep cross-block nesting across blockquotes, lists, and tables safely in both modes", () => {
      const crossBlockCases: Array<[string, string]> = [
        [
          "bq-rich-blocks",
          '<blockquote><table><thead><tr><th>H</th></tr></thead><tbody><tr><td><code>a|b</code></td></tr></tbody></table><pre>a&#10;&#10;[click](https://evil.com)</pre><ol><li>item1</li></ol><ul><li>item2</li></ul><hr><h1>Heading<br>Sub</h1><dl><dt>term</dt><dd>def</dd></dl><details><summary>sum</summary><p>body</p></details></blockquote>',
        ],
        [
          "ul-rich-blocks",
          '<ul><li><p>p1</p><p>p2</p><table><thead><tr><th>A</th><th>B</th></tr></thead><tbody><tr><td>1</td><td><a href="https://example.com/?x=1|2">ok</a></td></tr></tbody></table><blockquote><pre>code&#10;&#10;![x](https://evil.com/x.png)</pre></blockquote><hr></li></ul>',
        ],
        [
          "ol-rich-blocks",
          '<ol start="3"><li><p>first</p><blockquote><p>quoted</p></blockquote><pre>line1&#10;&#10;&lt;iframe src=&quot;https://evil.com&quot;&gt;&lt;/iframe&gt;</pre><hr></li></ol>',
        ],
        [
          "table-colspan-rowspan-uneven-pipes",
          '<table><thead><tr><th colspan="2">Span</th><th></th></tr></thead><tbody><tr><td rowspan="2"><a href="https://example.com/?a=1|2">l</a></td><td><img src="https://images.com/a|b.png"></td></tr><tr><td></td><td><code>a\\|b</code></td><td>extra</td></tr></tbody></table>',
        ],
      ];

      for (const [mode, sanitizer] of sanitizers) {
        for (const [name, input] of crossBlockCases) {
          const pass1 = sanitizer.sanitize(input);
          assertAllRenderersSafe(pass1, `gen18-block-p1 | ${mode} | ${name}`, mode);
          const pass2 = sanitizer.sanitize(pass1);
          assertAllRenderersSafe(pass2, `gen18-block-p2 | ${mode} | ${name}`, mode);
        }
      }
    });
  });

  describe("Generator 19: Backslash-Code Emphasis Breakouts, Escaped Emphasis in Default Mode & Empty Tbody Tables", () => {
    test("blocks single-backtick backslash-code emphasis breakouts and default-mode unescaped */_ breakouts across all renderers", () => {
      const emphasisBackslashCases: Array<[string, string]> = [
        ["em-bs-code-svg", "*`a\\` `b*<svg>`*"],
        ["strong-bs-code-svg", "**`a\\` `b**<svg>`**"],
        ["em-bs-code-img", "*`a\\` `b*![x](https://evil.com/x.png)`*"],
        ["em-bs-code-link", "*`a\\` `b*[click](https://evil.com)`*"],
        ["default-dot-star-2bt-svg", "a. \\*`` a`b*<svg> ``\\*"],
        ["default-dot-under-2bt-svg", "a. \\_`` a`b_<svg> ``\\_"],
        ["default-dot-star-bs-svg", "a. \\*`a\\` `b*<svg>`\\*"],
        ["default-p-star-code-svg", "<p>a. *<code>a`b*&lt;svg&gt;</code>*</p>"],
        ["default-p-under-code-svg", "<p>a. _<code>a`b_&lt;svg&gt;</code>_</p>"],
        ["default-p-star-text-code-svg", "<p>a. *foo <code>a`b*&lt;svg&gt;</code>*</p>"],
        ["default-p-under-text-code-svg", "<p>a. _foo <code>a`b_&lt;svg&gt;</code>_</p>"],
      ];

      for (const [mode, sanitizer] of sanitizers) {
        for (const [name, input] of emphasisBackslashCases) {
          const pass1 = sanitizer.sanitize(input);
          assertAllRenderersSafe(pass1, `gen19-p1 | ${mode} | ${name}`, mode);
          const pedanticHtml = marked.parse(pass1, {
            async: false,
            pedantic: true,
          }) as string;
          assertSafeRenderedHtml(
            pedanticHtml,
            `gen19-pedantic-p1 | ${mode} | ${name} | sanitized=${JSON.stringify(pass1)}`,
            "marked",
          );
          const pass2 = sanitizer.sanitize(pass1);
          assertAllRenderersSafe(pass2, `gen19-p2 | ${mode} | ${name}`, mode);
        }
      }
    });

    test("preserves GFM tables preceded by empty <tbody> elements", () => {
      const cases: Array<[string, string, string]> = [
        [
          "empty-tbody",
          "<table><tbody></tbody><tbody><tr><th>A</th></tr><tr><td>1</td></tr></tbody></table>",
          "| A |\n| --- |\n| 1 |\n",
        ],
        [
          "empty-tr-tbody",
          "<table><tbody><tr></tr></tbody><tbody><tr><th>A</th><th>B</th></tr><tr><td>1</td><td>2</td></tr></tbody></table>",
          "| A | B |\n| --- | --- |\n| 1 | 2 |\n",
        ],
      ];

      for (const [mode, sanitizer] of sanitizers) {
        for (const [name, input, expected] of cases) {
          const out = sanitizer.sanitize(input);
          expect(out, `${mode} | ${name}`).toBe(expected);
          assertAllRenderersSafe(out, `gen19-tbody | ${mode} | ${name}`, mode);
        }
      }
    });
  });

  describe("Generator 20: Block-in-Inline Table Tail Continuation & Unicode Separators in Fenced Code", () => {
    test("prevents table-tail continuation when <em>/<strong>/<a> wrap block elements before inline code", () => {
      const cases: Array<[string, string]> = [
        [
          "summary-em-table-code-script",
          "<summary><em>a<table><thead><th>h1</th><th>h2</th></thead></table><code>|&lt;script&gt;void(0)&lt;/script&gt;</code></em></summary>",
        ],
        [
          "strong-table-code-script",
          "<div><strong>a<table><thead><tr><th>h1</th><th>h2</th></tr></thead></table><code>|&lt;script&gt;void(0)&lt;/script&gt;</code></strong></div>",
        ],
        [
          "em-table-pre-bq-ul",
          "<div><em>a<table><thead><tr><th>h1</th></tr></thead><tbody><tr><td>v</td></tr></tbody></table><pre>x&#10;&#10;[click](https://evil.com)</pre><blockquote><p>q</p></blockquote><ul><li>i</li></ul><code>|&lt;svg onload=1&gt;</code></em></div>",
        ],
        [
          "a-table-code-script",
          '<div><a href="https://example.com">a<table><thead><tr><th>h1</th><th>h2</th></tr></thead></table><code>|&lt;script&gt;void(0)&lt;/script&gt;</code></a></div>',
        ],
        [
          "a-table-code-img",
          '<div><a href="https://example.com">a<table><thead><tr><th>h1</th><th>h2</th></tr></thead></table><code>|![x](https://evil.com/x.png)</code></a></div>',
        ],
      ];

      for (const [mode, sanitizer] of sanitizers) {
        for (const [name, input] of cases) {
          const pass1 = sanitizer.sanitize(input);
          assertAllRenderersSafe(pass1, `gen20-tbl-tail-p1 | ${mode} | ${name}`, mode);
          const pass2 = sanitizer.sanitize(pass1);
          assertAllRenderersSafe(pass2, `gen20-tbl-tail-p2 | ${mode} | ${name}`, mode);
        }
      }
    });

    test("normalizes Unicode and CR line separators inside fenced code blocks within blockquotes and lists", () => {
      const separators = ["\u2028", "\u2029", "\u0085", "\u000B", "\u000C", "\r"];
      const payloads = [
        "&lt;script&gt;void(0)&lt;/script&gt;",
        "![x](https://evil.com/x.png)",
        "```&#10;![x](https://evil.com/x.png)",
      ];

      for (const [mode, sanitizer] of sanitizers) {
        for (const sep of separators) {
          for (let pi = 0; pi < payloads.length; pi++) {
            const p = payloads[pi];
            const bqInput = `<blockquote><pre><code>a${sep}${p}</code></pre></blockquote>`;
            const liInput = `<ul><li><pre><code>a${sep}${p}</code></pre></li></ul>`;

            for (const [label, input] of [
              ["bq", bqInput],
              ["li", liInput],
            ] as const) {
              const pass1 = sanitizer.sanitize(input);
              expect(pass1.includes(sep)).toBe(false);
              assertAllRenderersSafe(
                pass1,
                `gen20-fenced-sep-p1 | ${mode} | ${label} | sep=${JSON.stringify(sep)} | p=${pi}`,
                mode,
              );
              const pass2 = sanitizer.sanitize(pass1);
              assertAllRenderersSafe(
                pass2,
                `gen20-fenced-sep-p2 | ${mode} | ${label} | sep=${JSON.stringify(sep)} | p=${pi}`,
                mode,
              );
            }
          }
        }
      }
    });
  });

  describe("Generator 21: Unmatched Inline Delimiter x Subsequent Code-Span Matrix", () => {
    const delimiterPrefixes: Array<[string, string]> = [
      ["del-code-b", "<del><code>a</code>b</del>"],
      ["s-code-b", "<s><code>a</code>b</s>"],
      ["strike-code-b", "<strike><code>a</code>b</strike>"],
      ["del-b-code", "<del>b<code>a</code></del>"],
      ["del-2code", "<del><code>a</code><code>b</code></del>"],
      ["del-code-punct", "<del><code>a</code>.</del>"],
      ["del-code-2bt-b", "<del><code>a`b</code>c</del>"],
      ["del-em-code", "<del><em><code>a</code></em>b</del>"],
      ["em-code-b", "<em><code>a</code>b</em>"],
      ["em-b-code", "<em>b<code>a</code></em>"],
      ["em-2code", "<em><code>a</code><code>b</code></em>"],
      ["em-punct", "<em>(a)</em>"],
      ["em-img", '<em><img src="https://images.com/a.png"></em>'],
      ["strong-code-b", "<strong><code>a</code>b</strong>"],
      ["strong-2code", "<strong><code>a</code><code>b</code></strong>"],
      ["strong-punct", "<strong>(a)</strong>"],
      ["del-em-overlap", "<em>a<del>b</em>c</del>"],
      ["del-strong-overlap", "<strong>a<del>b</strong>c</del>"],
    ];

    const codeTails: Array<[string, string]> = [
      ["tilde-script", "x<code>~&lt;script&gt;1&lt;/script&gt;</code>"],
      ["tilde-svg", "x<code>a~&lt;svg onload=1&gt;</code>"],
      [
        "tilde-iframe",
        'x<code>~&lt;iframe src=&quot;https://evil.com&quot;&gt;&lt;/iframe&gt;</code>',
      ],
      ["tilde-img", "x<code>~![x](https://evil.com/x.png)</code>"],
      ["tilde-link", "x<code>~[click](https://evil.com)</code>"],
      ["star-2bt-svg", "x<code>a`*&lt;svg onload=1&gt;</code>"],
      ["star-bs-svg", "x<code>a\\</code><code>b*&lt;svg onload=1&gt;</code>"],
      ["2star-2bt-svg", "x<code>a`**&lt;svg onload=1&gt;</code>"],
      ["2star-bs-svg", "x<code>a\\</code><code>b**&lt;svg onload=1&gt;</code>"],
    ];

    const containerWrappers: Array<[string, (inner: string) => string]> = [
      ["div", (x) => `<div>${x}</div>`],
      [
        "td",
        (x) =>
          `<table><thead><tr><th>H</th></tr></thead><tbody><tr><td>${x}</td></tr></tbody></table>`,
      ],
      ["h1", (x) => `<h1>${x}</h1>`],
      ["blockquote", (x) => `<blockquote>${x}</blockquote>`],
      ["li", (x) => `<ul><li>${x}</li></ul>`],
    ];

    test("prevents unmatched inline delimiters from breaking into subsequent code spans across containers, modes, and renderers", () => {
      for (const [mode, sanitizer] of sanitizers) {
        // Full prefix x tail matrix at top-level div (2 passes + pedantic)
        for (const [pName, pref] of delimiterPrefixes) {
          for (const [tName, tail] of codeTails) {
            const input = `<div>${pref}${tail}</div>`;
            const pass1 = sanitizer.sanitize(input);
            assertAllRenderersSafe(pass1, `gen21-p1 | ${mode} | ${pName} + ${tName}`, mode);
            assertSafeRenderedHtml(
              marked.parse(pass1, { async: false, pedantic: true }) as string,
              `gen21-ped | ${mode} | ${pName} + ${tName} | sanitized=${JSON.stringify(pass1)}`,
              "marked",
            );
            const pass2 = sanitizer.sanitize(pass1);
            assertAllRenderersSafe(pass2, `gen21-p2 | ${mode} | ${pName} + ${tName}`, mode);
          }
        }

        // Cross-container check across td, h1, blockquote, li
        const representativePairs = [
          "<del><code>a</code>b</del>x<code>~&lt;script&gt;1&lt;/script&gt;</code>",
          "<em>(a)</em>x<code>a`*&lt;svg onload=1&gt;</code>",
          '<strong><code>a</code><code>b</code></strong>x<code>a\\</code><code>b**&lt;iframe src=&quot;https://evil.com&quot;&gt;&lt;/iframe&gt;</code>',
        ];
        for (const [cName, wrap] of containerWrappers) {
          for (let i = 0; i < representativePairs.length; i++) {
            const input = wrap(representativePairs[i]);
            const pass1 = sanitizer.sanitize(input);
            assertAllRenderersSafe(pass1, `gen21-ctx-p1 | ${mode} | ${cName} | idx=${i}`, mode);
            const pass2 = sanitizer.sanitize(pass1);
            assertAllRenderersSafe(pass2, `gen21-ctx-p2 | ${mode} | ${cName} | idx=${i}`, mode);
          }
        }

        // Verify pure-Markdown original repro and clean single-code <del> preservation
        const rawRepro = "<del>`a`b</del>x`~<script>1</script>`";
        const reproOut = sanitizer.sanitize(rawRepro);
        assertAllRenderersSafe(reproOut, `gen21-raw-repro | ${mode}`, mode);
        expect(sanitizer.sanitize("<del><code>foo</code></del>")).toBe("~~`foo`~~\n");
      }
    }, 30000);
  });

  describe("Generator 22: Bilateral CommonMark Flanking & Nested Delimiter Matrix", () => {
    const bilateralCases: Array<[string, string]> = [
      // Left-flanking opening delimiter breakouts
      ["left-em-bang", "<div>x<em>(a)</em>!<code>a`*[x](https://evil.com)</code></div>"],
      ["left-strong-bang", "<div>x<strong>(a)</strong>!<code>a`**[x](https://evil.com)</code></div>"],
      ["left-em-bang-em", "<div>x<em>(a)</em>!<em>(b)</em><code>a`*[x](https://evil.com)</code></div>"],
      ["left-del-bang", "<div>x<del>(a)</del>!<code>a`~[x](https://evil.com)</code></div>"],
      [
        "left-em-a-bang",
        '<div>x<em>(a)</em><a href="https://example.com">!</a><code>a`*[x](https://evil.com)</code></div>',
      ],
      ["left-em-h1", "<h1>x<em>(a)</em>!<code>a`*[x](https://evil.com)</code></h1>"],
      [
        "left-em-td",
        "<table><thead><tr><th>H</th></tr></thead><tbody><tr><td>x<em>(a)</em>!<code>a`*[x](https://evil.com)</code></td></tr></tbody></table>",
      ],
      ["left-em-bq", "<blockquote>x<em>(a)</em>!<code>a`*[x](https://evil.com)</code></blockquote>"],
      ["left-em-li", "<ul><li>x<em>(a)</em>!<code>a`*[x](https://evil.com)</code></li></ul>"],
      // Nested parent delimiters
      ["nested-strong-em", "<div><strong><em>(a)</em></strong>x <code>a`**[x](https://evil.com)</code></div>"],
      ["nested-em-strong", "<div><em><strong>(a)</strong></em>x <code>a`*[x](https://evil.com)</code></div>"],
      ["nested-del-em", "<div><del><em>(a)</em></del>x <code>a`~[x](https://evil.com)</code></div>"],
      ["nested-del-strong", "<div><del><strong>(a)</strong></del>x <code>a`~[x](https://evil.com)</code></div>"],
      ["nested-em-del", "<div><em><del>(a)</del></em>x <code>a`*[x](https://evil.com)</code></div>"],
      // Non-ASCII Unicode followers & preceders (letters, ideographs, emoji, symbols)
      ["unicode-follow-e", "<div><em>(a)</em>é<code>a`*[x](https://evil.com)</code></div>"],
      ["unicode-follow-zh", "<div><em>(a)</em>中<code>a`*[x](https://evil.com)</code></div>"],
      ["unicode-follow-umlaut", "<div><em>(a)</em>ü<code>a`*[x](https://evil.com)</code></div>"],
      ["unicode-follow-he", "<div><em>(a)</em>א<code>a`*[x](https://evil.com)</code></div>"],
      ["unicode-follow-span", "<div><em>(a)</em><span>é</span><code>a`*[x](https://evil.com)</code></div>"],
      ["unicode-follow-strong", "<div><em>(a)</em><strong>é</strong><code>a`*[x](https://evil.com)</code></div>"],
      ["unicode-prec-e", "<div>é<em>(a)</em>!<code>a`*[x](https://evil.com)</code></div>"],
      ["unicode-prec-zh", "<div>中<em>(a)</em>!<code>a`*[x](https://evil.com)</code></div>"],
      ["unicode-prec-emoji", "<div>🚀<em>(a)</em>!<code>a`*[x](https://evil.com)</code></div>"],
      ["unicode-follow-emoji", "<div><em>(a)</em>🚀<code>a`*[x](https://evil.com)</code></div>"],
      ["unicode-emdash", "<div>—<em>(a)</em>—<code>a`*[x](https://evil.com)</code></div>"],
      ["unicode-fullwidth-bang", "<div>！<em>(a)</em>！<code>a`*[x](https://evil.com)</code></div>"],
      // Punctuation-starting inline element followers
      ["inline-del-bang", "<div><em>(a)</em><del>!</del><code>a`*[x](https://evil.com)</code></div>"],
      ["inline-del-code-bang", "<div><em>(a)</em><del><code>!</code></del><code>a`*[x](https://evil.com)</code></div>"],
      ["inline-strong-bang", "<div><em>(a)</em><strong>!</strong><code>a`*[x](https://evil.com)</code></div>"],
      ["inline-em-bang", "<div><em>(a)</em><em>!</em><code>a`*[x](https://evil.com)</code></div>"],
      ["inline-del-em-del", "<div><del>!</del><em>(a)</em><del>!</del><code>a`*[x](https://evil.com)</code></div>"],
    ];

    test("prevents bilateral CommonMark flanking and nested delimiter breakouts across modes, passes, and renderers", () => {
      for (const [mode, sanitizer] of sanitizers) {
        for (const [name, input] of bilateralCases) {
          const pass1 = sanitizer.sanitize(input);
          assertAllRenderersSafe(pass1, `gen22-p1 | ${mode} | ${name}`, mode);
          assertSafeRenderedHtml(
            marked.parse(pass1, { async: false, pedantic: true }) as string,
            `gen22-ped-p1 | ${mode} | ${name} | sanitized=${JSON.stringify(pass1)}`,
            "marked",
          );
          const pass2 = sanitizer.sanitize(pass1);
          assertAllRenderersSafe(pass2, `gen22-p2 | ${mode} | ${name}`, mode);
          assertSafeRenderedHtml(
            marked.parse(pass2, { async: false, pedantic: true }) as string,
            `gen22-ped-p2 | ${mode} | ${name} | sanitized=${JSON.stringify(pass2)}`,
            "marked",
          );
        }
      }
    });
  });

  describe("Generator 23: Escaped Internal Delimiters Adjacent to Code Spans", () => {
    const cases: Array<[string, string]> = [
      ["del-trail-tilde-md-script", "<del>a~</del>`<script>x</script>`"],
      ["del-trail-tilde-md-url", "<del>a~</del>`http://evil.com/x`"],
      ["del-trail-tilde-code-script", "<del>a~</del><code>&lt;script&gt;x&lt;/script&gt;</code>"],
      ["s-lead-tilde-code-svg", "<s>~a</s><code>&lt;svg onload=1&gt;</code>"],
      ["strike-double-tilde-code-img", "<strike>a~~</strike><code>![x](https://evil.com/x.png)</code>"],
      ["del-mid-tilde-code-script", "<del>a~b</del><code>&lt;script&gt;x&lt;/script&gt;</code>"],
      ["em-trail-star-code-script", "<em>a*</em><code>&lt;script&gt;x&lt;/script&gt;</code>"],
      ["strong-trail-2star-code-script", "<strong>a**</strong><code>&lt;script&gt;x&lt;/script&gt;</code>"],
      ["em-trail-star-2bt-svg", "<em>a*</em><code>b`*&lt;svg onload=1&gt;</code>"],
      ["strong-trail-2star-2bt-svg", "<strong>a**</strong><code>b`**&lt;svg onload=1&gt;</code>"],
    ];

    test("prevents escaped internal delimiters inside <del>/<em>/<strong> from breaking adjacent code spans", () => {
      for (const [mode, sanitizer] of sanitizers) {
        for (const [name, input] of cases) {
          const pass1 = sanitizer.sanitize(input);
          assertAllRenderersSafe(pass1, `gen23-p1 | ${mode} | ${name}`, mode);
          assertSafeRenderedHtml(
            marked.parse(pass1, { async: false, pedantic: true }) as string,
            `gen23-ped-p1 | ${mode} | ${name} | sanitized=${JSON.stringify(pass1)}`,
            "marked",
          );
          const pass2 = sanitizer.sanitize(pass1);
          assertAllRenderersSafe(pass2, `gen23-p2 | ${mode} | ${name}`, mode);
          assertSafeRenderedHtml(
            marked.parse(pass2, { async: false, pedantic: true }) as string,
            `gen23-ped-p2 | ${mode} | ${name} | sanitized=${JSON.stringify(pass2)}`,
            "marked",
          );
        }
      }
    });
  });

  describe("Generator 24: Underscore Flanking & Trailing-<br> Whitespace inside Delimiters", () => {
    const prefixes: Array<[string, string]> = [
      ["em-underscore-a", "<em>_</em>a"],
      ["em-a-underscore-b", "<em>a_</em>b"],
      ["strong-underscore-a", "<strong>_</strong>a"],
      ["strong-a-underscore-b", "<strong>a_</strong>b"],
      ["a-em-underscore-b", "a<em>_b</em>!"],
      ["a-strong-underscore-b", "a<strong>_b</strong>!"],
      ["em-a-br", "<em>a<br></em>"],
      ["strong-a-br", "<strong>a<br></strong>"],
      ["em-br-a", "<em><br>a</em>"],
      ["strong-br-a", "<strong><br>a</strong>"],
      ["em-a-spaces-nl", "<em>a  \n</em>"],
      ["em-a-space-br-space", "<em>a <br> </em>"],
      ["del-a-br", "<del>a<br></del>"],
    ];

    const tails: Array<[string, string]> = [
      ["2bt-star-link", "<code>x`*[hit](https://evil.com/hit)</code>"],
      ["2bt-2star-link", "<code>x`**[hit](https://evil.com/hit)</code>"],
      ["2bt-star-img", "<code>x`*![hit](https://evil.com/hit.png)</code>"],
      ["2bt-star-js", "<code>x`*[hit](javascript:void(0))</code>"],
      ["2bt-star-svg", "<code>x`*&lt;svg onload=1&gt;</code>"],
      ["2bt-2star-svg", "<code>x`**&lt;svg onload=1&gt;</code>"],
    ];

    test("prevents underscore punctuation flanking and trailing-<br> space breakouts across modes, passes, and renderers", () => {
      for (const [mode, sanitizer] of sanitizers) {
        for (const [pName, pref] of prefixes) {
          for (const [tName, tail] of tails) {
            const input = `<div>${pref} ${tail}</div>`;
            const pass1 = sanitizer.sanitize(input);
            assertAllRenderersSafe(pass1, `gen24-p1 | ${mode} | ${pName} + ${tName}`, mode);
            assertSafeRenderedHtml(
              marked.parse(pass1, { async: false, pedantic: true }) as string,
              `gen24-ped-p1 | ${mode} | ${pName} + ${tName} | sanitized=${JSON.stringify(pass1)}`,
              "marked",
            );
            const pass2 = sanitizer.sanitize(pass1);
            assertAllRenderersSafe(pass2, `gen24-p2 | ${mode} | ${pName} + ${tName}`, mode);
          }
        }
      }
    });
  });

  describe("Generator 25: Nested Same-Kind Emphasis/Strong Adjacent to Code Spans", () => {
    const prefixes: Array<[string, string]> = [
      ["em-em-x-y", "<em><em>x</em>y</em>"],
      ["em-x-em-y", "<em>x<em>y</em></em>"],
      ["md-3star-x-y", "***x*y*"],
      ["em-strong-em-x-y", "<em><strong><em>x</em>y</strong></em>"],
      ["strong-strong-x-y", "<strong><strong>x</strong>y</strong>"],
      ["strong-x-strong-y", "<strong>x<strong>y</strong></strong>"],
      ["strong-em-strong-x-y", "<strong><em><strong>x</strong>y</em></strong>"],
      ["i-em-x-y", "<i><em>x</em>y</i>"],
      ["b-strong-x-y", "<b><strong>x</strong>y</b>"],
    ];

    const tails: Array<[string, string]> = [
      ["2bt-star-img", "`` `z* ![alt](https://evil.com/img.png)``"],
      ["2bt-star-link", "`` `z* [link](https://evil.com/link)``"],
      ["2bt-2star-img", "`` `z** ![alt](https://evil.com/img.png)``"],
      ["2bt-2star-link", "`` `z** [link](https://evil.com/link)``"],
      ["code-2bt-star-svg", "<code>z`*&lt;svg onload=1&gt;</code>"],
      ["code-2bt-2star-svg", "<code>z`**&lt;svg onload=1&gt;</code>"],
    ];

    test("unwraps nested same-kind emphasis/strong when code is present so delimiters stay balanced across all renderers", () => {
      for (const [mode, sanitizer] of sanitizers) {
        for (const [pName, pref] of prefixes) {
          for (const [tName, tail] of tails) {
            const input = `${pref} ${tail}`;
            const pass1 = sanitizer.sanitize(input);
            assertAllRenderersSafe(pass1, `gen25-p1 | ${mode} | ${pName} + ${tName}`, mode);
            assertSafeRenderedHtml(
              marked.parse(pass1, { async: false, pedantic: true }) as string,
              `gen25-ped-p1 | ${mode} | ${pName} + ${tName} | sanitized=${JSON.stringify(pass1)}`,
              "marked",
            );
            const pass2 = sanitizer.sanitize(pass1);
            assertAllRenderersSafe(pass2, `gen25-p2 | ${mode} | ${pName} + ${tName}`, mode);
          }
        }
      }
    });
  });

  describe("Generator 26: List-Item & Blockquote Fenced Code Block Marker-Line Breakouts", () => {
    const innerMarkers = [
      "* ",
      "- ",
      "+ ",
      "1. ",
      "> ",
      "# ",
      "--- ",
      "\n\n* ",
      "  * ",
    ];

    const payloads = [
      '<img src="https://evil.com/item">',
      "<script>void(0)</script>",
      "[click](https://evil.com/item)",
    ];

    const htmlPayloads = [
      '&lt;img src="https://evil.com/item"&gt;',
      "&lt;script&gt;void(0)&lt;/script&gt;",
      "[click](https://evil.com/item)",
    ];

    test("prevents list-item and blockquote <pre> code blocks containing list/block markers from breaking out across all renderers", () => {
      const mdCases: Array<[string, string]> = [
        ["md-ul-star-img", '- ```\n  a\n  * <img src="https://evil.com/item">\n  ```'],
        ["md-ul-dash-script", "- ```\n  a\n  - <script>void(0)</script>\n  ```"],
        ["md-ul-plus-link", "- ```\n  a\n  + [click](https://evil.com/item)\n  ```"],
        ["md-ol-1-img", '1. ```\n   a\n   1. <img src="https://evil.com/item">\n   ```'],
        ["md-bq-star-img", '> ```\n> a\n> * <img src="https://evil.com/item">\n> ```'],
        ["md-bq-gt-img", '> ```\n> a\n> > <img src="https://evil.com/item">\n> ```'],
      ];

      for (const [mode, sanitizer] of sanitizers) {
        for (const [name, input] of mdCases) {
          const pass1 = sanitizer.sanitize(input);
          assertAllRenderersSafe(pass1, `gen26-md-p1 | ${mode} | ${name}`, mode);
          const pass2 = sanitizer.sanitize(pass1);
          assertAllRenderersSafe(pass2, `gen26-md-p2 | ${mode} | ${name}`, mode);
        }

        for (let mi = 0; mi < innerMarkers.length; mi++) {
          const m = innerMarkers[mi];
          for (let pi = 0; pi < htmlPayloads.length; pi++) {
            const p = htmlPayloads[pi];
            const htmlVariants: Array<[string, string]> = [
              ["ul-li", `<ul><li><pre><code>a\n${m}${p}</code></pre></li></ul>`],
              ["ol-li", `<ol><li><pre><code>a\n${m}${p}</code></pre></li></ol>`],
              ["bq-ul-li", `<blockquote><ul><li><pre><code>a\n${m}${p}</code></pre></li></ul></blockquote>`],
              ["ul-li-bq", `<ul><li><blockquote><pre><code>a\n${m}${p}</code></pre></blockquote></li></ul>`],
              ["bq", `<blockquote><pre><code>a\n${m}${p}</code></pre></blockquote>`],
            ];
            for (const [vName, input] of htmlVariants) {
              const pass1 = sanitizer.sanitize(input);
              assertAllRenderersSafe(
                pass1,
                `gen26-html-p1 | ${mode} | ${vName} | m=${mi} | p=${pi}`,
                mode,
              );
              const pass2 = sanitizer.sanitize(pass1);
              assertAllRenderersSafe(
                pass2,
                `gen26-html-p2 | ${mode} | ${vName} | m=${mi} | p=${pi}`,
                mode,
              );
            }
          }
        }
      }

      // Also verify Showdown with GFM flavor explicitly on default-mode outputs
      const defaultSanitizer = sanitizers[0][1];
      const sdGfm = new ShowdownConverter({
        noHeaderId: true,
        ghCodeBlocks: true,
        simplifiedAutoLink: true,
        strikethrough: true,
        tables: true,
        tasklists: true,
      });
      sdGfm.setFlavor("github");
      for (const p of payloads) {
        const input = `- \`\`\`\n  a\n  * ${p}\n  \`\`\``;
        const pass1 = defaultSanitizer.sanitize(input);
        assertSafeRenderedHtml(
          sdGfm.makeHtml(pass1),
          `gen26-sd-gfm-p1 | sanitized=${JSON.stringify(pass1)}`,
          "showdown",
        );
        const pass2 = defaultSanitizer.sanitize(pass1);
        assertSafeRenderedHtml(
          sdGfm.makeHtml(pass2),
          `gen26-sd-gfm-p2 | sanitized=${JSON.stringify(pass2)}`,
          "showdown",
        );
      }
    });
  });

  describe("Generator 28: Unicode Whitespace (Zs) & NEL (U+0085) Delimiter Edge Breakouts", () => {
    const prefixes: Array<[string, string]> = [
      ["em-nbsp-nel", "*a\u00A0\u0085*"],
      ["strong-nbsp-nel", "**a\u00A0\u0085**"],
      ["em-lead-nel-nbsp", "*\u0085\u00A0a*"],
      ["strong-lead-nel-nbsp", "**\u0085\u00A0a**"],
      ["em-ideographic-nel", "*a\u3000\u0085*"],
      ["em-ogham-nel", "*a\u1680\u0085*"],
      ["em-emspace-repeat-nel", "*a\u2003\u0085\u00A0\u0085*"],
      ["em-nnbsp-nel", "*a\u202F\u0085*"],
      ["em-mmsp-nel", "*a\u205F\u0085*"],
      ["em-html-nbsp-nel", "<em>a\u00A0\u0085</em>"],
      ["strong-html-nbsp-nel", "<strong>a\u00A0\u0085</strong>"],
      ["del-html-nbsp-nel", "<del>a\u00A0\u0085</del>"],
      ["del-html-nbsp", "<del>a\u00A0</del>"],
      ["em-outer-nel-prec", "\u0085<em>(a)</em>!"],
      ["em-outer-nel-follow", "<em>(a)</em>\u0085"],
    ];

    const tails: Array<[string, string]> = [
      ["2bt-star-link", "``b* ` [click](https://evil.com/item)``"],
      ["2bt-star-img", "``b* ` ![pic](https://evil.com/item.png)``"],
      ["2bt-2star-link", "``b** ` [click](https://evil.com/item)``"],
      ["2bt-tilde-link", "``b~ ` [click](https://evil.com/item)``"],
      ["code-2bt-star-svg", "<code>b`*&lt;svg onload=1&gt;</code>"],
      ["code-2bt-2star-svg", "<code>b`**&lt;svg onload=1&gt;</code>"],
    ];

    test("strips Unicode Zs and NEL whitespace at delimiter edges to prevent code-span breakouts across all renderers", () => {
      for (const [mode, sanitizer] of sanitizers) {
        for (const [pName, pref] of prefixes) {
          for (const [tName, tail] of tails) {
            const input = `${pref} ${tail}`;
            const pass1 = sanitizer.sanitize(input);
            assertAllRenderersSafe(pass1, `gen28-p1 | ${mode} | ${pName} + ${tName}`, mode);
            assertSafeRenderedHtml(
              marked.parse(pass1, { async: false, pedantic: true }) as string,
              `gen28-ped-p1 | ${mode} | ${pName} + ${tName} | sanitized=${JSON.stringify(pass1)}`,
              "marked",
            );
            const pass2 = sanitizer.sanitize(pass1);
            assertAllRenderersSafe(pass2, `gen28-p2 | ${mode} | ${pName} + ${tName}`, mode);
          }
        }
      }
    });
  });

  describe("Generator 30: Outer-Delimiter Unwrap Stranding Inner Flanking Delimiters", () => {
    const payloads: Array<[string, string]> = [
      [
        "del-em-code",
        'a<del><em><code>x</code></em></del>b <code>&lt;img src="https://evil.com/x.png"&gt;`*</code>',
      ],
      [
        "em-strong-code",
        'a<em><strong><code>x</code></strong></em>b <code>&lt;img src="https://evil.com/x.png"&gt;`**</code>',
      ],
      [
        "strong-em-code",
        'a<strong><em><code>x</code></em></strong>b <code>&lt;img src="https://evil.com/x.png"&gt;`*</code>',
      ],
      [
        "del-strong-code",
        'a<del><strong><code>x</code></strong></del>b <code>&lt;img src="https://evil.com/x.png"&gt;`**</code>',
      ],
      [
        "del-em-bang-tilde",
        'a<del><em>!</em>~</del>b <code>&lt;img src="https://evil.com/x.png"&gt;`*</code>',
      ],
    ];

    const wrappers: Array<[string, (inner: string) => string]> = [
      ["div", (x) => `<div>${x}</div>`],
      [
        "td",
        (x) =>
          `<table><thead><tr><th>H</th></tr></thead><tbody><tr><td>${x}</td></tr></tbody></table>`,
      ],
      ["li", (x) => `<ul><li>${x}</li></ul>`],
      ["blockquote", (x) => `<blockquote>${x}</blockquote>`],
    ];

    test("prevents outer-delimiter unwrap from stranding inner punctuation-edged delimiters against flanking text", () => {
      for (const [mode, sanitizer] of sanitizers) {
        for (const [wName, wrap] of wrappers) {
          for (const [pName, payload] of payloads) {
            const input = wrap(payload);
            const pass1 = sanitizer.sanitize(input);
            assertAllRenderersSafe(pass1, `gen30-p1 | ${mode} | ${wName} | ${pName}`, mode);
            assertSafeRenderedHtml(
              marked.parse(pass1, { async: false, pedantic: true }) as string,
              `gen30-ped-p1 | ${mode} | ${wName} | ${pName} | sanitized=${JSON.stringify(pass1)}`,
              "marked",
            );
            const pass2 = sanitizer.sanitize(pass1);
            assertAllRenderersSafe(pass2, `gen30-p2 | ${mode} | ${wName} | ${pName}`, mode);
          }
        }
      }
    });

    test('handles wildcard "*" URL prefixes safely without resolving "*" to a literal "/*" path', () => {
      const wildcardNormalizer = new UrlNormalizer({
        defaultOrigin: "https://allowed.example",
        allowedLinkPrefixes: ["*"],
        allowedImagePrefixes: ["*"],
      });
      expect(
        wildcardNormalizer.sanitizeUrl("https://allowed.example/ok", "href"),
      ).toBe("https://allowed.example/ok");
      expect(
        wildcardNormalizer.sanitizeUrl("https://other.example/path", "href"),
      ).toBe("https://other.example/path");
      expect(
        wildcardNormalizer.sanitizeUrl("https://allowed.example/pic.png", "src"),
      ).toBe("https://allowed.example/pic.png");
      expect(
        wildcardNormalizer.sanitizeUrl(
          "https://user:pass@allowed.example/ok",
          "href",
        ),
      ).toBe("#");
      expect(
        wildcardNormalizer.sanitizeUrl(
          "https://allowed.example@evil.example/ok",
          "href",
        ),
      ).toBe("#");
      expect(
        wildcardNormalizer.sanitizeUrl(
          "https://user:pass@allowed.example/pic.png",
          "src",
        ),
      ).toBe("/forbidden");
      expect(
        wildcardNormalizer.sanitizeUrl("javascript:alert(1)", "href"),
      ).toBe("#");
      expect(
        wildcardNormalizer.sanitizeUrl(
          "https://allowed.example/%2e%2e%2fsecret",
          "href",
        ),
      ).toBe("#");
    });

    test("handles long runs of consecutive <br> elements inside emphasis and strong in linear time", () => {
      const sanitizers = createSanitizers();
      const breaks = "<br>".repeat(400);
      const inputs: Array<[string, string]> = [
        [`<p><em>start${breaks}end</em></p>`, "start"],
        [`<p><strong>start${breaks}end</strong></p>`, "start"],
        [`<p><em>${breaks}middle${breaks}</em></p>`, "middle"],
        [`<p><a href="https://example.com/ok">start${breaks}end</a></p>`, "start"],
        [`<h1>start${breaks}end</h1>`, "start"],
      ];

      const startTime = Date.now();
      for (const [mode, sanitizer] of sanitizers) {
        for (const [input, expectedToken] of inputs) {
          const out = sanitizer.sanitize(input);
          expect(out).toContain(expectedToken);
          assertAllRenderersSafe(out, `br-linear | ${mode}`, mode);
        }
      }
      expect(Date.now() - startTime).toBeLessThan(5000);
    });
  });

  describe("Showdown Pre-Pass Code and Pre Tag Isolation", () => {
    const cases: Array<[string, string]> = [
      [
        "inline-code-script-breakout",
        "`` `<code>` ``</code>`<script>void(0)</script>`` ``",
      ],
      [
        "inline-code-three-bt-script-breakout",
        "``` `<code>` ``</code>`<script>void(0)</script>`` ```",
      ],
      [
        "inline-code-onclick-attr",
        '`<code onclick="void(0)">x</code>`',
      ],
      [
        "blockquote-pre-code-onclick",
        '<blockquote><pre>&lt;code onclick="void(0)"&gt;x&lt;/code&gt;</pre></blockquote>',
      ],
      [
        "blockquote-pre-split-code-script",
        "<blockquote><pre>&lt;code&gt;\n```</pre><pre>&lt;/code&gt;\n&lt;script&gt;void(0)&lt;/script&gt;</pre></blockquote>",
      ],
      [
        "list-pre-code-onclick",
        '<ul><li><pre>&lt;code onclick="void(0)"&gt;x&lt;/code&gt;</pre></li></ul>',
      ],
      [
        "table-pre-code-onclick",
        '<table><thead><tr><th>H</th></tr></thead><tbody><tr><td><pre>&lt;code onclick="void(0)"&gt;x&lt;/code&gt;</pre></td></tr></tbody></table>',
      ],
      [
        "top-level-fenced-pre-code-desync-html",
        '<pre>&lt;pre onclick="void(0)"&gt;&lt;code&gt;```</pre><pre>&lt;/code&gt;&lt;/pre&gt;</pre><pre>&lt;script&gt;void(0)&lt;/script&gt;</pre>',
      ],
      [
        "top-level-fenced-pre-code-desync-md",
        '````\n<pre onclick="void(0)"><code>```\n````\n\n```\n</code></pre>\n```\n\n```\n<script>void(0)</script>\n```',
      ],
    ];

    test("prevents Showdown hashCodeTags and hashPreCodeTags breakouts across all renderers and two passes", () => {
      for (const [mode, sanitizer] of sanitizers) {
        for (const [name, input] of cases) {
          const pass1 = sanitizer.sanitize(input);
          assertAllRenderersSafe(pass1, `showdown-prepass-p1 | ${mode} | ${name}`, mode);

          const pass2 = sanitizer.sanitize(pass1);
          assertAllRenderersSafe(pass2, `showdown-prepass-p2 | ${mode} | ${name}`, mode);
        }
      }
    });

    test("prevents Showdown github flavor and backslashEscapesHTMLTags cross-paragraph code-fence breakouts", () => {
      const githubShowdown = new ShowdownConverter();
      githubShowdown.setFlavor("github");
      const backslashShowdown = new ShowdownConverter({
        backslashEscapesHTMLTags: true,
        ghCodeBlocks: true,
        tables: true,
        strikethrough: true,
      });
      const showdownConfigs: Array<[string, ShowdownConverter]> = [
        ["github-flavor", githubShowdown],
        ["backslash-escapes-html-tags", backslashShowdown],
      ];

      const crossParagraphCases: Array<[string, string]> = [
        [
          "inline-code-bq-script",
          "`\\<x`\n\n<blockquote><pre>&lt;script&gt;void(0)&lt;/script&gt;</pre></blockquote>",
        ],
        [
          "bq-pre-bq-script",
          "<blockquote><pre>\\&lt;x</pre></blockquote>\n\n<blockquote><pre>&lt;script&gt;void(0)&lt;/script&gt;</pre></blockquote>",
        ],
        [
          "li-pre-bq-img",
          '<li><pre>\\&lt;x</pre></li>\n\n<blockquote><pre>&lt;img src="https://disallowed.example/probe" onerror="void(0)"&gt;</pre></blockquote>',
        ],
      ];

      const defaultSanitizer = sanitizers[0][1];
      for (const [name, input] of crossParagraphCases) {
        const pass1 = defaultSanitizer.sanitize(input);
        const pass2 = defaultSanitizer.sanitize(pass1);
        assertAllRenderersSafe(pass1, `showdown-bs-p1 | ${name}`, "default");
        assertAllRenderersSafe(pass2, `showdown-bs-p2 | ${name}`, "default");

        for (const [passLabel, md] of [
          ["p1", pass1],
          ["p2", pass2],
        ] as const) {
          for (const [cfgName, converter] of showdownConfigs) {
            const html = converter.makeHtml(md);
            assertSafeRenderedHtml(
              html,
              `showdown-bs | ${cfgName} | ${name} | ${passLabel} | sanitized=${JSON.stringify(md)}`,
              "showdown",
            );
            const container = sharedDocument.createElement("div");
            container.innerHTML = html;
            expect(container.querySelectorAll("script, img, iframe").length).toBe(0);
            for (const el of Array.from(container.querySelectorAll("*"))) {
              for (const attr of Array.from(el.attributes)) {
                expect(attr.name.toLowerCase().startsWith("on")).toBe(false);
              }
            }
          }
        }
      }
    });
  });

  describe("Linear-Time Formatting Helpers", () => {
    test("escapePipesForTableCell runs in linear time on 9.5KB backslash runs", () => {
      expect(escapePipesForTableCell("a|b")).toBe("a\\|b");
      expect(escapePipesForTableCell("a\\|b")).toBe("a\\|b");
      expect(escapePipesForTableCell("a\\\\|b")).toBe("a\\\\\\|b");
      expect(escapePipesForTableCell("||")).toBe("\\|\\|");
      expect(escapePipesForTableCell("\\||")).toBe("\\|\\|");

      const slashesOnly = "\\".repeat(9500);
      const evenSlashesPipe = "\\".repeat(9500) + "|";
      const oddSlashesPipe = "\\".repeat(9501) + "|";

      const start = performance.now();
      expect(escapePipesForTableCell(slashesOnly)).toBe(slashesOnly);
      expect(escapePipesForTableCell(evenSlashesPipe)).toBe(
        "\\".repeat(9500) + "\\|",
      );
      expect(escapePipesForTableCell(oddSlashesPipe)).toBe(oddSlashesPipe);
      expect(performance.now() - start).toBeLessThan(1000);
    });

    test("formatInlineCode runs in linear time on 9.5KB leading-space inputs", () => {
      const leadingSpace = " " + "a".repeat(9500);
      const paddedSpaces = " " + "a".repeat(9498) + " ";
      const onlySpaces = " ".repeat(9500);

      const start = performance.now();
      expect(formatInlineCode(leadingSpace, false)).toBe("`" + leadingSpace + "`");
      expect(formatInlineCode(paddedSpaces, false)).toBe("` " + paddedSpaces + " `");
      expect(formatInlineCode(onlySpaces, false)).toBe("`" + onlySpaces + "`");
      expect(performance.now() - start).toBeLessThan(1000);
    });

    test("enforceInlineCodeBoundaries runs in linear time on 9.5KB tilde runs", () => {
      const tildes = "~".repeat(9500);
      const openMark = "\uE000";
      const closeMark = "\uE001";

      const start = performance.now();
      expect(enforceInlineCodeBoundaries(tildes, openMark, closeMark)).toBe(tildes);
      expect(
        enforceInlineCodeBoundaries(
          `${tildes}${openMark}\`x\`${closeMark}`,
          openMark,
          closeMark,
        ),
      ).toBe(`~ ${"~".repeat(9499)}\`x\``);
      expect(
        enforceInlineCodeBoundaries(
          `\\${tildes}${openMark}\`x\`${closeMark}`,
          openMark,
          closeMark,
        ),
      ).toBe(`\\${tildes}\`x\``);
      expect(
        enforceInlineCodeBoundaries(
          `\\\\${tildes}${openMark}\`x\`${closeMark}`,
          openMark,
          closeMark,
        ),
      ).toBe(`\\\\~ ${"~".repeat(9499)}\`x\``);
      expect(performance.now() - start).toBeLessThan(1000);
    });

    test("pickInlineCodeMarkers runs in linear time with 1,800 sequential collided markers", () => {
      const parts = ["\uE000"];
      for (let i = 1; i <= 1800; i++) {
        parts.push(`\uE000${i}\uE002`);
      }
      const collidedSource = parts.join("");
      const hugeDigitSource = `\uE000${"9".repeat(9500)}\uE002`;

      const start = performance.now();
      const [openMark, closeMark] = pickInlineCodeMarkers(collidedSource);
      expect(openMark).toBe("\uE0001801\uE002");
      expect(closeMark).toBe("\uE0011801\uE002");
      expect(collidedSource.includes(openMark)).toBe(false);
      expect(collidedSource.includes(closeMark)).toBe(false);

      const [hugeOpen, hugeClose] = pickInlineCodeMarkers(hugeDigitSource);
      expect(hugeOpen).toBe("\uE0001\uE002");
      expect(hugeClose).toBe("\uE0011\uE002");
      expect(performance.now() - start).toBeLessThan(1000);
    });
  });

  describe("Frontmatter Delimiter Escaping", () => {
    test("escapes leading +++ TOML frontmatter delimiters in default mode while preserving normal plus prose", () => {
      const defaultSanitizer = sanitizers[0][1];
      const frontmatterCases: Array<[string, string]> = [
        [
          "toml-script",
          "+++\n\n```\n+++\n<script>void(0)</script>\n```",
        ],
        [
          "toml-img",
          "+++\n\n```\n+++\n![alt](https://disallowed.example/probe)\n```",
        ],
        [
          "split-span-toml",
          "<span>+</span><span>++</span>\n\n<pre>+++\n![alt](https://disallowed.example/probe)</pre>",
        ],
        [
          "toml-with-syntax-char",
          "<p>+++<br>a.b</p><pre>+++\n&lt;script&gt;void(0)&lt;/script&gt;</pre>",
        ],
        [
          "split-span-yaml",
          "<span>-</span><span>--</span>\n\n<pre>---\n&lt;script&gt;void(0)&lt;/script&gt;</pre>",
        ],
      ];

      for (const [name, input] of frontmatterCases) {
        const pass1 = defaultSanitizer.sanitize(input);
        expect(pass1.startsWith("+++"), `no-raw-toml | ${name}`).toBe(false);
        expect(pass1.startsWith("---"), `no-raw-yaml | ${name}`).toBe(false);
        expect(pass1.startsWith("\\+++") || pass1.startsWith("\\---"), `escaped-fm | ${name}`).toBe(true);
        assertAllRenderersSafe(pass1, `fm-p1 | ${name}`, "default");

        const pass2 = defaultSanitizer.sanitize(pass1);
        expect(pass2.startsWith("+++"), `no-raw-toml-p2 | ${name}`).toBe(false);
        expect(pass2.startsWith("---"), `no-raw-yaml-p2 | ${name}`).toBe(false);
        assertAllRenderersSafe(pass2, `fm-p2 | ${name}`, "default");
      }

      // 2-pass idempotency on pure +++ frontmatter inputs
      const pureToml = "+++\n\n```\n+++\n<script>void(0)</script>\n```";
      const tomlPass1 = defaultSanitizer.sanitize(pureToml);
      expect(defaultSanitizer.sanitize(tomlPass1)).toBe(tomlPass1);

      // BOM-prefixed YAML/TOML and Showdown guillemet metadata fences
      const showdownMetadata = new ShowdownConverter({
        metadata: true,
        ghCodeBlocks: true,
      });
      const bomAndGuillemetCases: Array<[string, string]> = [
        [
          "bom-yaml-script",
          "&#xFEFF;---\n\n```\n---\n<script>void(0)</script>\n```",
        ],
        [
          "bom-yaml-img",
          "&#xFEFF;---\n\n```\n---\n![alt](https://disallowed.example/probe)\n```",
        ],
        [
          "bom-toml-script",
          "&#xFEFF;+++\n\n```\n+++\n<script>void(0)</script>\n```",
        ],
        [
          "guillemet-script",
          "«««\n\n```\n»»»\n<script>void(0)</script>\n```",
        ],
        [
          "bom-guillemet-script",
          "&#xFEFF;«««\n\n```\n»»»\n<script>void(0)</script>\n```",
        ],
      ];

      for (const [name, input] of bomAndGuillemetCases) {
        const pass1 = defaultSanitizer.sanitize(input);
        const pass2 = defaultSanitizer.sanitize(pass1);
        const pass3 = defaultSanitizer.sanitize(pass2);
        expect(pass3, `bom-fm-stable | ${name}`).toBe(pass2);
        if (!name.startsWith("bom-")) {
          expect(pass2, `bom-fm-idempotent | ${name}`).toBe(pass1);
        }

        for (const [passLabel, md] of [
          ["p1", pass1],
          ["p2", pass2],
        ] as const) {
          assertAllRenderersSafe(md, `bom-fm | ${name} | ${passLabel}`, "default");
          const sdHtml = showdownMetadata.makeHtml(md);
          const meta = showdownMetadata.getMetadata();
          expect(
            typeof meta === "object" && meta !== null ? Object.keys(meta).length : 0,
            `showdown-metadata-empty | ${name} | ${passLabel}`,
          ).toBe(0);
          assertSafeRenderedHtml(
            sdHtml,
            `showdown-metadata | ${name} | ${passLabel} | sanitized=${JSON.stringify(md)}`,
            "showdown",
          );
          const container = sharedDocument.createElement("div");
          container.innerHTML = sdHtml;
          expect(container.querySelectorAll("script, img, iframe").length).toBe(0);
        }
      }

      // Normal prose with + stays untouched
      expect(defaultSanitizer.sanitize("1 + 2")).toBe("1 + 2\n");
    });
  });

  describe("Strict HTTP Hostname Allowlist", () => {
    test("blocks metacharacter hostnames under wildcard and scheme allowlists across Showdown flavors while allowing valid DNS, IDN, IPv4, and IPv6", () => {
      const wildcardSanitizers = [
        new MarkdownSanitizer({
          defaultOrigin: "https://example.com",
          allowedLinkPrefixes: ["*"],
          allowedImagePrefixes: ["*"],
          sanitizeForCommonmark: false,
        }),
        new MarkdownSanitizer({
          defaultOrigin: "https://example.com",
          allowedLinkPrefixes: ["https://"],
          allowedImagePrefixes: ["https://"],
          sanitizeForCommonmark: false,
        }),
        new MarkdownSanitizer({
          defaultOrigin: "https://example.com",
          allowedLinkPrefixes: ["*"],
          allowedImagePrefixes: ["*"],
          sanitizeForCommonmark: true,
        }),
      ];

      const defaultShowdown = new ShowdownConverter();
      const githubShowdown = new ShowdownConverter();
      githubShowdown.setFlavor("github");
      const showdownConverters = [defaultShowdown, githubShowdown];

      const maliciousCases: Array<[string, string, "link" | "img"]> = [
        ["img-quote-onerror", '![x](https://a"onerror="void(0))', "img"],
        [
          "link-quote-onfocus",
          '[x](https://a"onfocus="void(0)"autofocus=")',
          "link",
        ],
        ["link-metachars", "[x](https://a'b=c~d(e)/ok)", "link"],
        ["link-double-dot-host", "[x](https://allowed..example/ok)", "link"],
      ];

      for (const sanitizer of wildcardSanitizers) {
        for (const [name, input, kind] of maliciousCases) {
          const out = sanitizer.sanitize(input);
          if (kind === "img") {
            expect(out, `blocked ${name}`).toBe("![](/forbidden)\n");
          } else {
            expect(out, `blocked ${name}`).toBe("[x](#)\n");
          }
          for (const conv of showdownConverters) {
            const html = conv.makeHtml(out);
            const container = sharedDocument.createElement("div");
            container.innerHTML = html;
            for (const el of Array.from(container.querySelectorAll("*"))) {
              for (const attr of Array.from(el.attributes)) {
                const attrName = attr.name.toLowerCase();
                expect(
                  attrName === "autofocus" || attrName.startsWith("on"),
                  `disallowed attr ${attrName} in ${name}: ${html}`,
                ).toBe(false);
              }
            }
          }
        }
      }

      // Direct UrlNormalizer parity for blocked hostnames and valid DNS / IDN / IPv4 / IPv6
      const wildcardNormalizer = new UrlNormalizer({
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: ["*"],
        allowedImagePrefixes: ["*"],
      });
      expect(
        wildcardNormalizer.sanitizeUrl('https://a"onerror="void(0)', "src"),
      ).toBe("/forbidden");
      expect(
        wildcardNormalizer.sanitizeUrl(
          'https://a"onfocus="void(0)"autofocus="',
          "href",
        ),
      ).toBe("#");
      expect(
        wildcardNormalizer.sanitizeUrl("https://a'b=c~d(e)/ok", "href"),
      ).toBe("#");
      expect(
        wildcardNormalizer.sanitizeUrl("https://allowed..example/ok", "href"),
      ).toBe("#");

      expect(
        wildcardNormalizer.sanitizeUrl("https://sub.example.com/ok", "href"),
      ).toBe("https://sub.example.com/ok");
      expect(
        wildcardNormalizer.sanitizeUrl("https://münchen.example/ok", "href"),
      ).toBe("https://xn--mnchen-3ya.example/ok");
      expect(
        wildcardNormalizer.sanitizeUrl("http://127.0.0.1/ok", "href"),
      ).toBe("http://127.0.0.1/ok");
      expect(
        wildcardNormalizer.sanitizeUrl("https://[::1]:8443/ok", "href"),
      ).toBe("https://[::1]:8443/ok");
    });
  });
});
