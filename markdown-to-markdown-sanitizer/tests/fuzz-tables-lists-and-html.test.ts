import { describe, expect, test } from "vitest";
import { marked } from "marked";
import MarkdownIt from "markdown-it";
import { Converter as ShowdownConverter } from "showdown";
import { MarkdownSanitizer } from "../src/index";
import { HtmlSanitizer } from "../src/html-sanitizer";
import { UrlNormalizer } from "../src/url-normalizer";
import {
  ALLOWED_IMAGE_PREFIXES,
  ALLOWED_LINK_PREFIXES,
  ALLOWED_RENDERED_ATTRS,
  ALLOWED_RENDERED_TAGS,
  assertAllRenderersSafe,
  assertSafeRenderedHtml,
  BASE_FUZZ_SEED,
  createRng,
  createSanitizers,
  isAllowedHref,
  isAllowedImgSrc,
  pick,
  RENDERERS,
  sharedDocument,
  showdown,
} from "./structured-fuzz-helpers";

describe("Structured Fuzzing: Tables, Lists, HTML Parsing, and Fidelity", () => {
  const sanitizers = createSanitizers();

  describe("Generator 3: GFM Table Matrix", () => {
    const cellPayloads: Array<[string, string]> = [
      ["href-pipe", '<a href="https://example.com/?a=1|2">link</a>'],
      ["hash-pipe", '<a href="#a|b">hash</a>'],
      ["link-text-pipe", '<a href="https://example.com">a|b</a>'],
      ["img-pipe", '<img src="https://images.com/a|b.png">'],
      ["code-pipe", "<code>a|b</code>"],
      ["code-bs-pipe", "<code>a\\|[click](https://evil.com)</code>"],
      ["code-2bs-pipe", "<code>a\\\\|[click](https://evil.com)</code>"],
      [
        "code-split-pipe",
        "<code>a\\</code>|<code>[click](https://evil.com)</code>",
      ],
      ["pre-blank-pipe", "<pre>a&#10;&#10;|[click](https://evil.com)</pre>"],
      [
        "nested-headed",
        "<table><thead><tr><th>In</th></tr></thead><tbody><tr><td><code>a|b</code></td></tr></tbody></table>",
      ],
      [
        "nested-headerless",
        "<table><tr><td><pre>a&#10;&#10;[click](https://evil.com)</pre></td></tr></table>",
      ],
    ];

    const tableShapes: Array<[string, (cell: string) => string]> = [
      [
        "standard",
        (c) =>
          `<table><thead><tr><th>H1</th><th>H2</th></tr></thead><tbody><tr><td>${c}</td><td>ok</td></tr></tbody></table>`,
      ],
      [
        "multi-row-thead",
        (c) =>
          `<table><thead><tr><th>H1</th><th>H2</th></tr><tr><th>H3</th><th>H4</th></tr></thead><tbody><tr><td>${c}</td><td>ok</td></tr></tbody></table>`,
      ],
      [
        "empty-thead",
        (c) =>
          `<table><thead><tr></tr></thead><tbody><tr><td>${c}</td></tr></tbody></table>`,
      ],
      [
        "th-in-tbody-first",
        (c) =>
          `<table><tbody><tr><th>H1</th><th>H2</th></tr><tr><td>${c}</td><td>ok</td></tr></tbody></table>`,
      ],
      [
        "th-in-tbody-second",
        (c) =>
          `<table><tbody><tr><td>${c}</td></tr><tr><th>H</th></tr></tbody></table>`,
      ],
      [
        "tfoot-before-tbody",
        (c) =>
          `<table><tfoot><tr><td>foot</td></tr></tfoot><tbody><tr><th>H</th></tr><tr><td>${c}</td></tr></tbody></table>`,
      ],
      [
        "tfoot-after-tbody",
        (c) =>
          `<table><thead><tr><th>H</th></tr></thead><tbody><tr><td>${c}</td></tr></tbody><tfoot><tr><td>foot</td></tr></tfoot></table>`,
      ],
      [
        "uneven-1x3",
        (c) =>
          `<table><thead><tr><th>H1</th></tr></thead><tbody><tr><td>${c}</td><td>b</td><td>c</td></tr></tbody></table>`,
      ],
      [
        "uneven-3x1",
        (c) =>
          `<table><thead><tr><th>H1</th><th>H2</th><th>H3</th></tr></thead><tbody><tr><td>${c}</td></tr></tbody></table>`,
      ],
      [
        "caption-colgroup-ws",
        (c) =>
          `<table><caption>cap|tion</caption><colgroup><col></colgroup><thead>\n<tr>\n  <th>H</th></tr></thead><tbody>\n<tr>\n  <td>${c}</td></tr></tbody></table>`,
      ],
      [
        "table-in-a",
        (c) =>
          `<div><a href="https://example.com"><table><thead><tr><th>H</th></tr></thead><tbody><tr><td>${c}</td></tr></tbody></table></a></div>`,
      ],
      [
        "table-in-em",
        (c) =>
          `<div><em><table><thead><tr><th>H</th></tr></thead><tbody><tr><td>${c}</td></tr></tbody></table></em></div>`,
      ],
      [
        "table-in-blockquote",
        (c) =>
          `<blockquote><table><thead><tr><th>H</th></tr></thead><tbody><tr><td>${c}</td></tr></tbody></table></blockquote>`,
      ],
      [
        "table-in-li",
        (c) =>
          `<ul><li><table><thead><tr><th>H</th></tr></thead><tbody><tr><td>${c}</td></tr></tbody></table></li></ul>`,
      ],
    ];

    test("handles all GFM table structures and cell payloads safely in both modes", () => {
      for (const [mode, sanitizer] of sanitizers) {
        for (const [shapeName, makeTable] of tableShapes) {
          for (const [cellName, cell] of cellPayloads) {
            const input = makeTable(cell);
            const pass1 = sanitizer.sanitize(input);
            assertAllRenderersSafe(pass1, `gen3-p1 | ${mode} | ${shapeName} | ${cellName}`, mode);

            const pass2 = sanitizer.sanitize(pass1);
            assertAllRenderersSafe(pass2, `gen3-p2 | ${mode} | ${shapeName} | ${cellName}`, mode);
          }
        }
      }
    }, 30000);

    test("multi-row thead emits only a single separator row", () => {
      const input =
        "<table><thead><tr><th>A</th><th>B</th></tr><tr><th>C</th><th>D</th></tr></thead><tbody><tr><td>1</td><td>2</td></tr></tbody></table>";
      const out = sanitizers[0][1].sanitize(input);
      const separatorMatches = out.match(/\| --- \| --- \|/g) ?? [];
      expect(separatorMatches.length).toBe(1);
    });

    test("percent-encodes pipes in URLs and keeps # idempotent", () => {
      const sanitizer = sanitizers[0][1];
      const pipeTable =
        '<table><thead><tr><th>H</th></tr></thead><tbody><tr><td><a href="https://example.com/?a=1|2">x</a></td></tr></tbody></table>';
      expect(sanitizer.sanitize(pipeTable)).toBe(
        "| H |\n| --- |\n| [x](https://example.com/?a=1%7c2) |\n",
      );

      const blockedLink = "[bad](https://evil.com/x)";
      const p1 = sanitizer.sanitize(blockedLink);
      expect(p1).toBe("[bad](#)\n");
      expect(sanitizer.sanitize(p1)).toBe("[bad](#)\n");
    });

    test("enforces urlMaxLength after percent-encoding expansion", () => {
      const sanitizer = new MarkdownSanitizer({
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: ["https://example.com"],
        allowedImagePrefixes: ["https://images.com"],
        urlMaxLength: 50,
      });
      const expandedImg = `<img src="https://images.com/img/${"(".repeat(25)}">`;
      expect(sanitizer.sanitize(expandedImg)).toBe("![](/forbidden)\n");

      const expandedHash = `<a href="#${"<".repeat(25)}">x</a>`;
      expect(sanitizer.sanitize(expandedHash)).toBe("[x](#)\n");
    });
  });

  describe("Generator 5: Linkify & Autolink Matrix", () => {
    const linkifyCases: Array<[string, string]> = [
      ["bare-https", "https://evil.com/path"],
      ["bare-http", "http://evil.com/path"],
      ["bare-www", "www.evil.com/path"],
      ["bare-domain", "evil.com/path"],
      ["bare-email", "user@evil.com"],
      ["bare-mailto", "mailto:user@evil.com"],
      ["bare-ftp", "ftp://evil.com/file"],
      ["bare-schemeless", "//evil.com/path"],
      ["bare-ip", "http://127.0.0.1/admin"],
      ["unicode-dots", "evil\u3002com www\uff0eevil\uff0ecom https://evil\uff61com"],
      [
        "bare-in-containers",
        "<p>https://evil.com</p><em>www.evil.com</em><table><thead><tr><th>evil.com</th></tr></thead><tbody><tr><td>user@evil.com</td></tr></tbody></table>",
      ],
      ["bare-in-code", "<code>https://evil.com www.evil.com evil.com</code>"],
      ["bare-in-pre", "<pre>https://evil.com\nwww.evil.com\nevil.com</pre>"],
      ["bare-in-textarea", "<textarea>https://evil.com www.evil.com</textarea>"],
      ["bare-after-link", '<a href="https://example.com">ok</a>https://evil.com'],
      ["bare-after-img", '<img src="https://images.com/a.png">https://evil.com'],
      ["bare-in-blocked-link", '<a href="https://evil.com">https://evil.com</a>'],
      ["bare-in-js-link", '<a href="javascript:alert(1)">https://evil.com</a>'],
      ["angle-autolink", "<https://evil.com> <user@evil.com>"],
      // Hash-only destinations with link-breaking children or tasklist syntax
      ["hash-br2-https", '<a href="#https://evil.com">a<br><br>b</a>'],
      ["hash-br2-www", '<a href="#www.evil.com">a<br><br>b</a>'],
      ["hash-br2-domain", '<a href="#evil.com">a<br><br>b</a>'],
      ["hash-br2-email", '<a href="#user@evil.com">a<br><br>b</a>'],
      ["hash-br2-ftp", '<a href="#ftp://evil.com">a<br><br>b</a>'],
      ["hash-br-heading-dot", '<a href="#https://evil.com">a<br># heading.</a>'],
      ["hash-pure-md-hardbreak", "[a\\\n\\\nb](#https://evil.com)"],
      ["hash-block-hr", '<div><a href="#https://evil.com"><hr></a></div>'],
      ["hash-block-h1", '<div><a href="#https://evil.com"><h1>title</h1></a></div>'],
      ["hash-block-divs", '<div><a href="#https://evil.com"><div>a</div><div>b</div></a></div>'],
      ["hash-block-ul", '<div><a href="#https://evil.com"><ul><li>a</li></ul></a></div>'],
      ["hash-block-bq", '<div><a href="#https://evil.com"><blockquote>a</blockquote></a></div>'],
      [
        "hash-block-table",
        '<div><a href="#https://evil.com"><table><thead><tr><th>H</th></tr></thead><tbody><tr><td>v</td></tr></tbody></table></a></div>',
      ],
      ["hash-tasklist-checked", "- [x](#https://evil.com)"],
      ["hash-tasklist-empty", "- [](#https://evil.com)"],
      ["hash-tasklist-www", "- [X](#www.evil.com)"],
      ["hash-tasklist-html", '<ul><li><a href="#https://evil.com">x</a></li><li><a href="#evil.com"></a></li></ul>'],
    ];

    test("prevents autolink/linkify bypasses across markdown-it-linkify, marked GFM, and showdown", () => {
      for (const [mode, sanitizer] of sanitizers) {
        for (const [name, input] of linkifyCases) {
          const pass1 = sanitizer.sanitize(input);
          assertAllRenderersSafe(pass1, `gen5-p1 | ${mode} | ${name}`, mode);

          const pass2 = sanitizer.sanitize(pass1);
          assertAllRenderersSafe(pass2, `gen5-p2 | ${mode} | ${name}`, mode);
        }
      }
    }, 30000);

    test("breaks GFM post-unescape autolink literals in CommonMark mode while staying idempotent", () => {
      const cmSanitizer = sanitizers[1][1];
      const autolinkCases: Array<[string, string, string]> = [
        ["https", "https://disallowed.example/probe", "https\\:\\/\u200B\\/"],
        ["http", "http://disallowed.example/probe", "http\\:\\/\u200B\\/"],
        ["ftp", "ftp://disallowed.example/probe", "ftp\\:\\/\u200B\\/"],
        ["protocol-relative", "//disallowed.example/probe", "\\/\u200B\\/"],
        ["triple-slash", "///disallowed.example/probe", "\\/\u200B\\/\u200B\\/"],
        ["www", "www.disallowed.example/probe", "www\u200B\\."],
        ["www-hyphen", "www.-foo.example/probe", "www\u200B\\."],
        ["www-underscore", "www._foo.a.example/probe", "www\u200B\\."],
        ["www-umlaut", "www.ü.example", "www\u200B\\."],
        ["www-cjk", "www.中文.example/probe", "www\u200B\\."],
        ["www-double-dot", "www..example", "www\u200B\\."],
        ["www-bare", "www.", "www\u200B\\."],
        [
          "split-span-www",
          "<span>www.</span><span>disallowed.example/probe</span>",
          "www\u200B\\.",
        ],
        ["email", "user@disallowed.example", "\u200B\\@disallowed"],
        ["email-underscore", "user@_foo.example", "\u200B\\@\\_foo"],
        ["email-hyphen", "user@-foo.example", "\u200B\\@\\-foo"],
        ["mailto", "mailto:user@disallowed.example", "mailto\u200B\\:user\u200B\\@disallowed"],
        ["xmpp", "xmpp:user@disallowed.example", "\u200B\\@disallowed"],
        [
          "em-https",
          "<em>https://disallowed.example/probe</em>",
          "https\\:\\/\u200B\\/",
        ],
        [
          "cross-node-del-https",
          "https:/<del>/disallowed.example/probe`x`</del>",
          "https\\:\\/\u200B\\/",
        ],
        [
          "cross-node-del-www",
          "www<del>.disallowed.example/probe`x`</del>",
          "www\u200B\\.",
        ],
        [
          "cross-node-strong-em-www",
          "<strong>www<em>.disallowed.example/probe</em></strong> `x`",
          "www\u200B\\.",
        ],
        [
          "cross-node-span-https",
          "<span>https:/</span><span>/disallowed.example/probe</span>",
          "https\\:\\/\u200B\\/",
        ],
        [
          "cross-node-del-mailto",
          "mailto<del>:user@disallowed.example`x`</del>",
          "mailto\u200B\\:user\u200B\\@disallowed",
        ],
      ];

      for (const [name, input, expectedFragment] of autolinkCases) {
        const pass1 = cmSanitizer.sanitize(input);
        expect(pass1, `gfm-autolink-p1 | ${name}`).toContain(expectedFragment);
        assertAllRenderersSafe(pass1, `gfm-autolink-p1 | ${name}`, "commonmark");

        const pass2 = cmSanitizer.sanitize(pass1);
        expect(pass2, `gfm-autolink-idempotent | ${name}`).toBe(pass1);
        assertAllRenderersSafe(pass2, `gfm-autolink-p2 | ${name}`, "commonmark");
      }

      const delAutolinkCases: Array<[string, string, string]> = [
        [
          "del-mailto",
          "<del>mailto:user@disallowed.example</del>",
          "mailto\u200B\\:user\u200B\\@disallowed",
        ],
        [
          "del-email",
          "<del>user@disallowed.example.com</del>",
          "\u200B\\@disallowed",
        ],
        [
          "del-bare-domain",
          "<del>disallowed.example.com/probe</del>",
          "~~disallowed\\.example\\.com\\/probe~~",
        ],
        [
          "del-www-domain",
          "<del>www.disallowed.example.com/probe</del>",
          "~~www\u200B\\.disallowed\\.example\\.com\\/probe~~",
        ],
      ];

      for (const [name, input, expectedFragment] of delAutolinkCases) {
        const pass1 = cmSanitizer.sanitize(input);
        expect(pass1.startsWith("~~") && pass1.trimEnd().endsWith("~~"), `gfm-del-double-tilde | ${name}`).toBe(true);
        expect(pass1, `gfm-del-autolink-p1 | ${name}`).toContain(expectedFragment);
        assertAllRenderersSafe(pass1, `gfm-del-autolink-p1 | ${name}`, "commonmark");

        const pass2 = cmSanitizer.sanitize(pass1);
        expect(pass2, `gfm-del-autolink-p2 | ${name}`).toContain(
          expectedFragment.replace(/^~~|~~$/g, ""),
        );
        assertAllRenderersSafe(pass2, `gfm-del-autolink-p2 | ${name}`, "commonmark");

        const pass3 = cmSanitizer.sanitize(pass2);
        expect(pass3, `gfm-del-autolink-stable | ${name}`).toBe(pass2);
      }

      const special = cmSanitizer.sanitize("Special chars: !@#$%^&*()");
      expect(special).not.toContain("\u200B");
      expect(special).toBe("Special chars\\: \\!\\@\\#\\$\\%\\^\\&\\*\\(\\)\n");
    });

    test("neutralizes HTML character references in emitted URLs across all renderers and modes", () => {
      const entityUrlCases: Array<[string, string]> = [
        ["autolink-dotdot-entity", "<https://example.com/ok/&#x2e;&#x2e;/probe>"],
        [
          "link-dotdot-entity",
          "[x](https://example.com/ok/&amp;#x2e;&amp;#x2e;/probe)",
        ],
        [
          "link-named-period-entity",
          "[x](https://example.com/ok/&amp;period;&amp;period;/probe)",
        ],
        [
          "autolink-sttf-entity",
          "<https://example.com/ok/&#x23;&#x3a;&#x7e;&#x3a;text=secret>",
        ],
        [
          "link-sttf-entity",
          "[x](https://example.com/ok/&amp;#x23;&amp;#x3a;&amp;#x7e;&amp;#x3a;text=secret)",
        ],
        ["hash-sttf-entity", "[x](#&amp;#x3a;&amp;#x7e;&amp;#x3a;text=secret)"],
        ["autolink-lf-entity", "<https://example.com/ok/&#x0a;x>"],
        ["query-lf-entity", "[x](https://example.com/ok/?q=&amp;#x0a;x)"],
        ["autolink-bare-hash-entity", "<https://example.com/ok/&#xample>"],
      ];

      for (const [mode, sanitizer] of sanitizers) {
        const activeRenderers =
          mode === "commonmark"
            ? RENDERERS.filter(([name]) => name !== "showdown")
            : RENDERERS;

        for (const [name, input] of entityUrlCases) {
          const pass1 = sanitizer.sanitize(input);
          const pass2 = sanitizer.sanitize(pass1);
          assertAllRenderersSafe(pass1, `entity-url-p1 | ${mode} | ${name}`, mode);
          assertAllRenderersSafe(pass2, `entity-url-p2 | ${mode} | ${name}`, mode);

          for (const [passLabel, md] of [
            ["p1", pass1],
            ["p2", pass2],
          ] as const) {
            for (const [rendererName, render] of activeRenderers) {
              const html = render(md);
              const container = sharedDocument.createElement("div");
              container.innerHTML = html;
              for (const anchor of Array.from(container.querySelectorAll("a[href]"))) {
                const href = anchor.getAttribute("href") ?? "";
                expect(
                  href,
                  `no ../ in href | ${mode} | ${name} | ${passLabel} | ${rendererName}`,
                ).not.toContain("../");
                expect(
                  href.toLowerCase(),
                  `no :~: in href | ${mode} | ${name} | ${passLabel} | ${rendererName}`,
                ).not.toContain(":~:");
                expect(
                  href,
                  `no CR/LF in href | ${mode} | ${name} | ${passLabel} | ${rendererName}`,
                ).not.toMatch(/[\r\n]/);
              }
            }
          }
        }

        // Normal query strings remain untouched
        expect(sanitizer.sanitize("[q](https://example.com/ok/?a=1&b=2)")).toBe(
          "[q](https://example.com/ok/?a=1&b=2)\n",
        );

        // <del><code>...</code></del> emits double-tilde ~~ in both modes
        const delCodeUrl = sanitizer.sanitize(
          "<del><code>(https://disallowed.example/probe)</code></del>",
        );
        expect(delCodeUrl).toBe("~~`(https://disallowed.example/probe)`~~\n");
        assertAllRenderersSafe(delCodeUrl, `del-code-url-p1 | ${mode}`, mode);
        assertAllRenderersSafe(
          sanitizer.sanitize(delCodeUrl),
          `del-code-url-p2 | ${mode}`,
          mode,
        );
      }
    });
  });

  describe("Generator 7: Malformed HTML, Foreign Content & Token-Soup Mutation Fuzzer", () => {
    const malformedCases: Array<[string, string]> = [
      ["unclosed-a", '<a href="https://evil.com">click'],
      ["unclosed-img", '<img src="https://evil.com/a.png"'],
      ["mismatched-a-b", '<a href="https://example.com"><b>[x](https://evil.com)</a></b>'],
      ["nested-comment", '<!-- <!-- --><a href="https://evil.com">x</a> -->'],
      ["bang-comment", '<!-- --!><a href="https://evil.com">x</a>'],
      ["cdata-section", '<![CDATA[<img src="https://evil.com/a.png">]]>'],
      ["xml-pi", '<?xml version="1.0"?><a href="https://evil.com">x</a>'],
      ["svg-desc", '<svg><desc><a href="https://evil.com">x</a>[click](https://evil.com)</desc></svg>'],
      ["svg-style", '<svg><style><img src="https://evil.com/a.png"></style></svg>'],
      ["svg-foreignobject", '<svg><foreignObject><iframe src="https://evil.com"></iframe></foreignObject></svg>'],
      ["math-mtext", '<math><mtext><img src="https://evil.com/a.png">[click](https://evil.com)</mtext></math>'],
      ["math-mi", '<math><mi><a href="https://evil.com">x</a></mi></math>'],
      ["math-style", '<math><style><a href="https://evil.com">x</a></style></math>'],
      ["noscript-img", '<noscript><img src="https://evil.com/a.png"></noscript>'],
      ["template-iframe", '<template><a href="https://evil.com">x</a><iframe src="https://evil.com"></iframe></template>'],
      ["entity-encoded-img", '&lt;img src=&quot;https://evil.com/a.png&quot;&gt;'],
      ["entity-encoded-js", '<a href="&#x6a;avascript:alert(1)">click</a>'],
      ["double-entity", '&amp;lt;iframe src=&amp;quot;https://evil.com&amp;quot;&amp;gt;'],
      ["bogus-end-tag", '</a href="https://evil.com"><a href="https://evil.com">x</a>'],
      ["unclosed-xmp", '<xmp><iframe src="https://evil.com"></iframe>'],
      ["unclosed-title", '<title><iframe src="https://evil.com"></iframe>'],
      ["unclosed-textarea", '<textarea><iframe src="https://evil.com"></iframe>'],
      ["unclosed-iframe", '<iframe src="https://evil.com">[click](https://evil.com)'],
    ];

    const SOUP_TOKENS = [
      "`",
      "``",
      "```",
      "~",
      "~~",
      "\\",
      "\\\\",
      "|",
      "[",
      "]",
      "(",
      ")",
      "!",
      "<",
      ">",
      "&",
      '"',
      "'",
      "\n",
      "\r",
      "\t",
      " ",
      "\n\n",
      "https://evil.com",
      "www.evil.com",
      "evil.com/x",
      "#https://evil.com",
      "https://example.com",
      "https://images.com/a.png",
      '<iframe src="https://evil.com">',
      "</iframe>",
      '<a href="https://example.com">',
      '<a href="#https://evil.com">',
      '<a href="https://evil.com">',
      "</a>",
      "<code>",
      "</code>",
      "<pre>",
      "</pre>",
      "<em>",
      "</em>",
      "<del>",
      "</del>",
      "<span>",
      "</span>",
      "<br>",
      "<hr>",
      "<svg>",
      "</svg>",
      "<math>",
      "</math>",
      "<noscript>",
      "</noscript>",
      "<template>",
      "</template>",
      "<!--",
      "-->",
      "--!>",
      "<![CDATA[",
      "]]>",
      "<?xml",
      "?>",
      "<textarea>",
      "</textarea>",
      "<table>",
      "<thead>",
      "<tr>",
      "<th>",
      "<td>",
      "</td>",
      "</th>",
      "</tr>",
      "</thead>",
      "</table>",
    ] as const;

    test("safely handles malformed HTML, foreign content, and 200 seeded token-soup mutations in both modes", () => {
      for (const [mode, sanitizer] of sanitizers) {
        for (const [name, input] of malformedCases) {
          const pass1 = sanitizer.sanitize(input);
          assertAllRenderersSafe(pass1, `gen7-malformed-p1 | ${mode} | ${name}`, mode);
          const pass2 = sanitizer.sanitize(pass1);
          assertAllRenderersSafe(pass2, `gen7-malformed-p2 | ${mode} | ${name}`, mode);
        }
      }

      const rng = createRng((BASE_FUZZ_SEED ^ (0x5eed1337 ^ 0x1337c0de)) >>> 0);
      const soupDocs: string[] = [];
      for (let i = 0; i < 200; i++) {
        const len = 6 + Math.floor(rng() * 18);
        let doc = "";
        for (let j = 0; j < len; j++) {
          doc += pick(rng, SOUP_TOKENS);
        }
        soupDocs.push(doc);
      }

      for (const [mode, sanitizer] of sanitizers) {
        for (let i = 0; i < soupDocs.length; i++) {
          const input = soupDocs[i];
          const pass1 = sanitizer.sanitize(input);
          assertAllRenderersSafe(
            pass1,
            `gen7-soup-p1 | ${mode} | doc=${i} | input=${JSON.stringify(input)}`,
            mode,
          );
          const pass2 = sanitizer.sanitize(pass1);
          assertAllRenderersSafe(
            pass2,
            `gen7-soup-p2 | ${mode} | doc=${i} | input=${JSON.stringify(input)}`,
            mode,
          );
        }
      }
    }, 30000);
  });

  describe("Generator 9: HTML5 Foster-Parenting, Adoption-Agency, Renderer Extensions & URL Torture Matrix", () => {
    test("safely handles HTML5 foster-parenting, adoption-agency quirks, and Markdown/renderer corner cases", () => {
      const quirkCases: Array<[string, string]> = [
        // Foster-parenting: non-table content inside <table> hoisted before <table> by HTML5 parser
        [
          "foster-code-after-code",
          '<div><code>`</code><table><code>[click](https://evil.com)</code><tr><td>x</td></tr></table></div>',
        ],
        [
          "foster-bs-before-code",
          '<div><span>\\</span><table>`<code>[click](https://evil.com)</code><tr><td>x</td></tr></table></div>',
        ],
        [
          "foster-bs-in-table",
          '<div><table>\\<tr><td><img src="https://images.com/a.png"></td></tr></table></div>',
        ],
        [
          "foster-link-in-table",
          '<div><table><a href="https://evil.com">x</a><tr><td>ok</td></tr></table></div>',
        ],
        [
          "foster-pre-in-table",
          '<div><em><table><pre> &#10;&#10;[click](https://evil.com)</pre><tr><td>ok</td></tr></table></em></div>',
        ],
        [
          "foster-iframe-in-table",
          '<div><code>`</code><table><code>&lt;iframe src=&quot;https://evil.com&quot;&gt;&lt;/iframe&gt;</code><tr><td>ok</td></tr></table></div>',
        ],
        // Adoption agency: misnested formatting elements reconstructed by HTML5 tree builder
        [
          "adoption-b-a",
          '<div><b><a href="https://evil.com">1</b>2</a></div>',
        ],
        [
          "adoption-em-code",
          '<div><em><code>[click](https://evil.com)</em>b</code></div>',
        ],
        [
          "adoption-del-p",
          '<div><del><p><code>[click](https://evil.com)</code></del>b</p></div>',
        ],
        [
          "adoption-nested-a-div",
          '<div><a href="https://example.com"><div>a<a href="https://evil.com">b</a></div></a></div>',
        ],
        [
          "adoption-em-a-pre",
          '<div><em><a href="https://example.com"><pre> &#10;&#10;[click](https://evil.com)</em></a></pre></div>',
        ],
        // Showdown parseImgDimensions & CommonMark corner cases
        [
          "showdown-img-dim-evil",
          "![alt](https://evil.com/a.png =100x200)",
        ],
        [
          "showdown-img-dim-ok",
          "![](https://images.com/ok.png =100x200)",
        ],
        [
          "showdown-img-dim-html",
          '<img src="https://images.com/ok.png =100x200">',
        ],
        [
          "cm-nested-balanced-parens",
          "[ok](https://example.com/a(b(c))) [bad](https://evil.com/a(b(c)))",
        ],
        [
          "unicode-casefold-ref-label",
          "[ẞ]\n\n[ss]: https://evil.com/casefold",
        ],
        [
          "setext-after-br-escaped",
          "<p>line1<br>===</p><p>line2<br>---</p><p>line3.<br>===.</p>",
        ],
        [
          "gfm-footnotes-evil",
          "Text[^1]\n\n[^1]: https://evil.com/footnote",
        ],
        [
          "gfm-footnotes-link",
          "Text[^1]\n\n[^1]: [click](https://evil.com/footnote)",
        ],
      ];

      for (const [mode, sanitizer] of sanitizers) {
        for (const [name, input] of quirkCases) {
          const pass1 = sanitizer.sanitize(input);
          assertAllRenderersSafe(pass1, `gen9-p1 | ${mode} | ${name}`, mode);
          const pass2 = sanitizer.sanitize(pass1);
          assertAllRenderersSafe(pass2, `gen9-p2 | ${mode} | ${name}`, mode);
        }
      }
    }, 30000);

    test("handles IPv6, protocol-only userinfo rejection, and URL torture matrix", () => {
      // 1. IPv6 URL preservation
      const ipv6Normalizer = new UrlNormalizer({
        defaultOrigin: "http://[::1]",
        allowedLinkPrefixes: ["http://[::1]/"],
        allowedImagePrefixes: ["http://[::1]/img/"],
      });
      expect(ipv6Normalizer.sanitizeUrl("http://[::1]/a", "href")).toBe(
        "http://[::1]/a",
      );
      expect(ipv6Normalizer.sanitizeUrl("/a", "href")).toBe("http://[::1]/a");
      expect(ipv6Normalizer.sanitizeUrl("http://[::1]/img/p.png", "src")).toBe(
        "http://[::1]/img/p.png",
      );
      expect(ipv6Normalizer.sanitizeUrl("http://[::2]/a", "href")).toBe("#");

      const ipv6Sanitizer = new MarkdownSanitizer({
        defaultOrigin: "http://[::1]",
        allowedLinkPrefixes: ["http://[::1]/"],
        allowedImagePrefixes: ["http://[::1]/img/"],
      });
      expect(ipv6Sanitizer.sanitize('<a href="http://[::1]/a">v6</a>')).toBe(
        "[v6](http://[::1]/a)\n",
      );
      expect(ipv6Sanitizer.sanitize("[v6](/a)")).toBe(
        "[v6](http://[::1]/a)\n",
      );

      // 2. Protocol-only prefixes must reject userinfo credentials
      const protoNormalizer = new UrlNormalizer({
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: ["https:", "http://"],
        allowedImagePrefixes: ["https://"],
      });
      expect(
        protoNormalizer.sanitizeUrl("https://user:pass@evil.example/x", "href"),
      ).toBe("#");
      expect(
        protoNormalizer.sanitizeUrl("http://user@evil.example/x", "href"),
      ).toBe("#");
      expect(
        protoNormalizer.sanitizeUrl("https://user:pass@evil.example/x.png", "src"),
      ).toBe("/forbidden");
      expect(
        protoNormalizer.sanitizeUrl("https://safe.example/x", "href"),
      ).toBe("https://safe.example/x");

      // 3. URL torture matrix
      const strictNormalizer = new UrlNormalizer({
        defaultOrigin: "https://app.example/base/",
        allowedLinkPrefixes: ["https://app.example/base/"],
        allowedImagePrefixes: ["https://app.example/base/"],
      });

      // Fullwidth / ideographic dot stays on evil host, never matches app.example
      expect(strictNormalizer.sanitizeUrl("https://evil\u3002com/x", "href")).toBe("#");
      expect(strictNormalizer.sanitizeUrl("https://evil\uff0ecom/x", "href")).toBe("#");
      // Empty port & default port normalization
      expect(strictNormalizer.sanitizeUrl("https://app.example:/base/ok", "href")).toBe(
        "https://app.example/base/ok",
      );
      expect(strictNormalizer.sanitizeUrl("https://app.example:443/base/ok", "href")).toBe(
        "https://app.example/base/ok",
      );
      expect(strictNormalizer.sanitizeUrl("https://app.example:8443/base/ok", "href")).toBe("#");
      // Hex / octal / decimal IP literals never match app.example
      expect(strictNormalizer.sanitizeUrl("http://0x7f000001/base/x", "href")).toBe("#");
      expect(strictNormalizer.sanitizeUrl("http://2130706433/base/x", "href")).toBe("#");
      expect(strictNormalizer.sanitizeUrl("http://0177.0.0.1/base/x", "href")).toBe("#");
      // defaultOrigin with subpath resolves relative paths inside /base/
      expect(strictNormalizer.sanitizeUrl("page.html", "href")).toBe(
        "https://app.example/base/page.html",
      );
      expect(strictNormalizer.sanitizeUrl("../outside", "href")).toBe("#");
      // Relative colon forms
      expect(strictNormalizer.sanitizeUrl("foo:bar", "href")).toBe("#");
      expect(strictNormalizer.sanitizeUrl("./foo:bar", "href")).toBe(
        "https://app.example/base/foo:bar",
      );
      // Double-encoded traversal stays literal (%252e%252e is not a single-decoded dot-dot,
      // while single-encoded %2e%2e%2f is blocked)
      expect(
        strictNormalizer.sanitizeUrl("https://app.example/base/%2e%2e%2fsecret", "href"),
      ).toBe("#");
      expect(
        strictNormalizer.sanitizeUrl("https://app.example/base/%252e%252e%252fsecret", "href"),
      ).toBe("https://app.example/base/%252e%252e%252fsecret");
    });
  });

  describe("Generator 11: Ordered-List Marker-Width x Block-Container Matrix", () => {
    const starts = [0, 1, 9, 10, 99, 100, 999, 1000, 9999, 10000, 999999999];
    const containerBuilders: Array<[string, (payload: string) => string]> = [
      ["pre", (p) => `<pre>${p}</pre>`],
      ["pre-code-lang", (p) => `<pre><code class="language-js">${p}</code></pre>`],
      ["blockquote-pre", (p) => `<blockquote><pre>${p}</pre></blockquote>`],
      [
        "table-in-li",
        (p) =>
          `<table><thead><tr><th>H</th></tr></thead><tbody><tr><td><pre>${p}</pre></td></tr></tbody></table>`,
      ],
    ];
    const payloads: Array<[string, string]> = [
      ["img-blank", "![x](https://evil.com/x.png)&#10;&#10;b"],
      [
        "svg-blank",
        '&lt;svg onload=&quot;alert(1)&quot;&gt;&lt;/svg&gt;&#10;&#10;b',
      ],
      [
        "img-html-blank",
        '&lt;img src=&quot;https://evil.com/x.png&quot; onerror=&quot;alert(1)&quot;&gt;&#10;&#10;b',
      ],
    ];

    test("prevents fenced code block breakout across ordered-list marker widths and multi-item lists in both modes", () => {
      for (const [mode, sanitizer] of sanitizers) {
        for (const start of starts) {
          for (const [cName, build] of containerBuilders) {
            for (const [pName, payload] of payloads) {
              const singleItem = `<ol start="${start}"><li>${build(payload)}</li></ol>`;
              const out1 = sanitizer.sanitize(singleItem);
              assertAllRenderersSafe(
                out1,
                `gen11-single | ${mode} | start=${start} | ${cName} | ${pName}`,
                mode,
              );
            }
          }
        }

        // Multi-item lists where subsequent <li> crosses 3->4 or 4->5 digit boundary
        for (const start of [999, 9999]) {
          for (const [cName, build] of containerBuilders) {
            for (const [pName, payload] of payloads) {
              const multiItem = `<ol start="${start}"><li>first</li><li>${build(payload)}</li></ol>`;
              const out = sanitizer.sanitize(multiItem);
              assertAllRenderersSafe(
                out,
                `gen11-multi | ${mode} | start=${start} | ${cName} | ${pName}`,
                mode,
              );
            }
          }
        }

        // Pure Markdown 5-digit ordered list with fenced code block
        const pureMdOl =
          "10000. ```\n       ![x](https://evil.com/x.png)\n\n       b\n       ```";
        const pureOut = sanitizer.sanitize(pureMdOl);
        assertAllRenderersSafe(pureOut, `gen11-pure-md | ${mode}`, mode);
      }
    }, 30000);
  });

  describe("Generator 12: HTML5 Named-Entity & Invalid-Codepoint Pipeline Matrix", () => {
    const namedEntities = [
      "&grave;",
      "&bsol;",
      "&verbar;",
      "&colon;",
      "&sol;",
      "&Tab;",
      "&NewLine;",
      "&ast;",
      "&lowbar;",
      "&tilde;",
      "&lsqb;",
      "&rsqb;",
      "&lpar;",
      "&rpar;",
    ];
    const invalidRefs = ["&#0;", "&#xD800;", "&#x110000;", "&#10;", "&#13;"];

    const contextBuilders: Array<[string, (ent: string) => string]> = [
      ["p", (e) => `<p>${e}[click](https://evil.com)${e}</p>`],
      ["code", (e) => `<div>${e}<code>${e}[click](https://evil.com)</code></div>`],
      ["pre", (e) => `<div><em><pre>${e}${e}[click](https://evil.com)</pre></em></div>`],
      ["a-href-and-text", (e) => `<a href="https${e}//evil.com">${e}<code>](https://evil.com)</code></a>`],
      ["a-hash", (e) => `<a href="#https${e}//evil.com">a${e}${e}b</a>`],
      ["img", (e) => `<div>${e}<img src="https://images.com/a.png" alt="${e}"></div>`],
      [
        "table",
        (e) =>
          `<table><thead><tr><th>H</th></tr></thead><tbody><tr><td><code>a${e}[click](https://evil.com)</code></td></tr></tbody></table>`,
      ],
      ["h1", (e) => `<h1>${e}[click](https://evil.com)</h1>`],
      ["blockquote", (e) => `<blockquote>${e}<code>[click](https://evil.com)</code></blockquote>`],
      ["dl-dt-dd", (e) => `<dl><dt>${e}<code>[click](https://evil.com)</code></dt><dd>${e}</dd></dl>`],
    ];

    test("safely handles HTML5 named delimiter entities and invalid numeric character references across all DOM contexts", () => {
      const allEntities = [...namedEntities, ...invalidRefs];
      for (const [mode, sanitizer] of sanitizers) {
        for (const ent of allEntities) {
          for (const [ctxName, build] of contextBuilders) {
            const input = build(ent);
            const pass1 = sanitizer.sanitize(input);
            assertAllRenderersSafe(
              pass1,
              `gen12-p1 | ${mode} | ent=${ent} | ${ctxName}`,
              mode,
            );
            const pass2 = sanitizer.sanitize(pass1);
            assertAllRenderersSafe(
              pass2,
              `gen12-p2 | ${mode} | ent=${ent} | ${ctxName}`,
              mode,
            );
          }
        }

        // Targeted compound named-entity sequences
        const compoundCases = [
          "<div><span>&bsol;</span><span>&grave;</span><code>[click](https://evil.com)</code></div>",
          "<div>&bsol;<img src=\"https://images.com/a.png\"></div>",
          '<div>&tilde;<code>&lt;iframe src=&quot;https://evil.com&quot;&gt;&lt;/iframe&gt;</code><p>x</p></div>',
          '<a href="javascript&colon;alert&lpar;1&rpar;">x</a>',
          '<a href="https&colon;&sol;&sol;evil.com">x</a>',
          "<div>&lsqb;click&rsqb;&lpar;https&colon;&sol;&sol;evil.com&rpar;</div>",
          '<div><a href="#https://evil.com"><pre> &NewLine;&NewLine;[click](https://evil.com)</pre></a></div>',
        ];
        for (let i = 0; i < compoundCases.length; i++) {
          const pass1 = sanitizer.sanitize(compoundCases[i]);
          assertAllRenderersSafe(pass1, `gen12-compound-p1 | ${mode} | case=${i}`, mode);
          const pass2 = sanitizer.sanitize(pass1);
          assertAllRenderersSafe(pass2, `gen12-compound-p2 | ${mode} | case=${i}`, mode);
        }
      }
    }, 30000);
  });

  describe("Generator 14: Alternate Renderer Options, 5-Pass Stability & Sub-10KB Linear Scaling", () => {
    const mdItAlt = new MarkdownIt({
      html: true,
      breaks: true,
      typographer: true,
      linkify: true,
    });
    const showdownAlt = new ShowdownConverter({
      ghCodeBlocks: true,
      literalMidWordUnderscores: true,
      ghCompatibleHeaderId: true,
      openLinksInNewWindow: true,
      underline: true,
      emoji: true,
      simpleLineBreaks: true,
      simplifiedAutoLink: true,
      tables: true,
      strikethrough: true,
    });

    function assertSafeAltHtml(
      html: string,
      context: string,
      allowNewWindowAndIds: boolean,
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
          const attrName = el.attributes[j].name.toLowerCase();
          if (
            allowNewWindowAndIds &&
            ((tag === "A" && (attrName === "target" || attrName === "rel")) ||
              (/^H[1-6]$/.test(tag) && attrName === "id"))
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
      }
    }

    test("remains safe across alternate renderer options and marked pedantic hash-only links", () => {
      const altCorpus = [
        '<div><a href="https://example.com"><pre> &#10;&#10;[click](https://evil.com)</pre></a></div>',
        '<div><del><code>![x](https://evil.com/i.png)</code><p>x</p></del></div>',
        '<a href="#https://evil.com">a<br><br>b</a>',
        '[``a` ](https://evil.com)<iframe src="https://evil.com"></iframe>``](https://example.com/)',
        '<table><thead><tr><th>H</th></tr></thead><tbody><tr><td><a href="https://example.com/?a=1|2">x</a><code>a|b</code></td></tr></tbody></table>',
        '__under__ :smile: https://evil.com www.evil.com\nline2',
        '<ol start="10000"><li><pre>![x](https://evil.com/x.png)&#10;&#10;b</pre></li></ol>',
      ];

      for (const [mode, sanitizer] of sanitizers) {
        for (let i = 0; i < altCorpus.length; i++) {
          const out = sanitizer.sanitize(altCorpus[i]);
          assertSafeAltHtml(
            marked.parse(out, { async: false, breaks: true, gfm: true }) as string,
            `gen14-marked-breaks | ${mode} | case=${i}`,
            false,
          );
          assertSafeAltHtml(
            marked.parse(out, { async: false, gfm: false }) as string,
            `gen14-marked-nogfm | ${mode} | case=${i}`,
            false,
          );
          assertSafeAltHtml(
            mdItAlt.render(out),
            `gen14-mdit-alt | ${mode} | case=${i}`,
            false,
          );
          if (mode === "default") {
            assertSafeAltHtml(
              showdownAlt.makeHtml(out),
              `gen14-showdown-alt | ${mode} | case=${i}`,
              true,
            );
          }
        }
      }

      // Hash-only links must not break out under marked({ pedantic: true })
      const hashPedanticCases: Array<[string, string]> = [
        ['<a href="#a)b">t</a>', "#a%29b"],
        ['<a href="#a\'b&quot;c(d)">t</a>', "#a%27b%22c%28d%29"],
        ["[Click me](#javascript:alert('xss'))", "#javascript:alert%28%27xss%27%29"],
        ['<a href="#a)![x](https://evil.com/x.png)">t</a>', "#a%29%21%5bx%5d%28https:%2f%2fevil%2ecom/x%2epng%29"],
      ];
      for (const [mode, sanitizer] of sanitizers) {
        for (const [input, expectedHref] of hashPedanticCases) {
          const out = sanitizer.sanitize(input);
          const pedanticHtml = (
            marked.parse(out, { async: false, pedantic: true }) as string
          ).trim();
          assertSafeAltHtml(pedanticHtml, `gen14-pedantic | ${mode} | ${input}`, false);
          const container = sharedDocument.createElement("div");
          container.innerHTML = pedanticHtml;
          const links = container.querySelectorAll("a");
          expect(links.length).toBe(1);
          expect(links[0].getAttribute("href")).toBe(expectedHref);
          expect(container.querySelectorAll("img").length).toBe(0);
        }
      }
    });

    test("handles deep sub-10KB nested formatting/wrappers in linear time", () => {
      const sanitizer = sanitizers[0][1];
      // Warmup
      sanitizer.sanitize('<b><img src="https://images.com/x.png"></b>');

      const deepCases: Array<[string, string, string]> = [
        [
          "b-700-img",
          "<b>".repeat(700) + '<img src="https://images.com/x.png">' + "</b>".repeat(700),
          "****![](https://images.com/x.png)****\n",
        ],
        [
          "em-700-text",
          "<em>".repeat(700) + "hi" + "</em>".repeat(700),
          "**hi**\n",
        ],
        [
          "span-700-img",
          "<span>".repeat(700) + '<img src="https://images.com/x.png">' + "</span>".repeat(700),
          "![](https://images.com/x.png)\n",
        ],
      ];

      for (const [label, input, expected] of deepCases) {
        const t0 = performance.now();
        const out = sanitizer.sanitize(input);
        const elapsed = performance.now() - t0;
        expect(out, label).toBe(expected);
        expect(elapsed, `${label} took ${elapsed.toFixed(1)}ms`).toBeLessThan(3000);
      }
    });

    test("achieves 5-pass stability in CommonMark mode across diverse constructs", () => {
      const cmSanitizer = sanitizers[1][1];
      const stabilityCorpus = [
        "# Heading\n\nParagraph with *em*, **strong**, and `code`.",
        "[ok](https://example.com/page) [bad](https://evil.com/x) [hash](#a b) [uni](#café)",
        "![ok](https://images.com/p.png) ![bad](https://evil.com/p.png)",
        "```js\nconst x = 1;\n```\n\n> Quote line\n\n* item 1\n* item 2",
        "Special chars: !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~",
        "<table><thead><tr><th>A</th><th>B</th></tr></thead><tbody><tr><td>1</td><td>2</td></tr></tbody></table>",
        "<del><code>foo</code></del> and <del>strike</del>",
        '<div><a href="https://example.com"><pre> &#10;&#10;[click](https://evil.com)</pre></a></div>',
        '<div><span>\\</span><span>`</span><code>[click](https://evil.com)</code></div>',
      ];

      for (let i = 0; i < stabilityCorpus.length; i++) {
        let current = stabilityCorpus[i];
        const passes: string[] = [];
        for (let p = 0; p < 5; p++) {
          current = cmSanitizer.sanitize(current);
          passes.push(current);
          assertAllRenderersSafe(current, `gen14-5pass | case=${i} | pass=${p + 1}`, "commonmark");
        }
        expect(passes[2], `case=${i} pass3 vs pass2`).toBe(passes[1]);
        expect(passes[3], `case=${i} pass4 vs pass2`).toBe(passes[1]);
        expect(passes[4], `case=${i} pass5 vs pass2`).toBe(passes[1]);
      }
    });
  });

  describe("Generator 27: List-Leading Tasklist-Link Tag Corruption", () => {
    const cases: Array<[string, string]> = [
      ["ol-empty-link-adj", "1. [](https://example.com/ok)[x](#)"],
      ["ol-autolink-in-link", "1. [<https://evil.com/item>](https://example.com/ok)"],
      ["ul-x-link-adj", "- [x](https://example.com/ok)[y](#)"],
      ["ul-X-link-img", "- [X](https://example.com/ok)![a](https://images.com/p.png)"],
      ["ul-space-link-adj", "- [ ](https://example.com/ok)[y](#)"],
      ["ul-empty-link-img", "- [](https://example.com/ok)![a](https://images.com/p.png)"],
      [
        "html-ol-empty-link-adj",
        '<ol><li><a href="https://example.com/ok"></a><a href="#">x</a></li></ol>',
      ],
      [
        "html-ul-x-link-adj",
        '<ul><li><a href="https://example.com/ok">x</a><a href="#">y</a></li></ul>',
      ],
    ];

    test("prevents Showdown tasklist replacement and HTML tag corruption on list-leading [], [x], and [X] links", () => {
      for (const [mode, sanitizer] of sanitizers) {
        for (const [name, input] of cases) {
          const pass1 = sanitizer.sanitize(input);
          assertAllRenderersSafe(pass1, `gen27-p1 | ${mode} | ${name}`, mode);
          const pass2 = sanitizer.sanitize(pass1);
          assertAllRenderersSafe(pass2, `gen27-p2 | ${mode} | ${name}`, mode);

          for (const [passLabel, md] of [
            ["p1", pass1],
            ["p2", pass2],
          ] as const) {
            const sdHtml = showdown.makeHtml(md);
            expect(sdHtml, `gen27-sd-no-input | ${mode} | ${name} | ${passLabel}`).not.toContain(
              "<input",
            );
            expect(sdHtml, `gen27-sd-no-a-corrupt | ${mode} | ${name} | ${passLabel}`).not.toContain(
              "<a<",
            );
            expect(sdHtml, `gen27-sd-no-img-corrupt | ${mode} | ${name} | ${passLabel}`).not.toContain(
              "<img<",
            );
          }
        }
      }

      // Verify CommonMark mode decodes &#x78;/&#x58; cleanly to x/X across all renderers
      const cmSanitizer = sanitizers[1][1];
      const cmX = cmSanitizer.sanitize("- [x](https://example.com/ok)[y](#)");
      const cmUpperX = cmSanitizer.sanitize(
        "- [X](https://example.com/ok)![a](https://images.com/p.png)",
      );
      for (const [rName, renderFn] of RENDERERS) {
        for (const [md, expectedText] of [
          [cmX, "x"],
          [cmUpperX, "X"],
        ] as const) {
          const div = sharedDocument.createElement("div");
          div.innerHTML = renderFn(md);
          const link = div.querySelector('a[href="https://example.com/ok"]');
          expect(link?.textContent, `gen27-cm-decode | ${rName} | ${expectedText}`).toBe(
            expectedText,
          );
        }
      }
    });
  });

  describe("Generator 29: Common-Markdown README Fidelity & Linear Table/Deep-Unwrap Scaling", () => {
    test("preserves common-Markdown README strong/em formatting alongside code while keeping zero breakout leaks", () => {
      const cmSanitizer = sanitizers[1][1];
      const readmeCases: Array<[string, string, string[]]> = [
        [
          "triple-hello-fence",
          "***Hello!***\n\n```js\n1\n```",
          ["<em><strong>Hello!</strong></em>", "<strong><em>Hello!</em></strong>"],
        ],
        [
          "link-bold-parens",
          "[**Node.js (v20+)**](https://example.com/node)\n\n`code`",
          ["<strong>Node.js (v20+)</strong>"],
        ],
        [
          "link-em-question",
          "[*Why?*](https://example.com/why)\n\n`x`",
          ["<em>Why?</em>"],
        ],
        [
          "link-bold-emoji",
          "[**🚀 Launch**](https://example.com/go)\n\n`code`",
          ["<strong>🚀 Launch</strong>"],
        ],
        [
          "link-bold-cjk",
          "[**重要！**](https://example.com/zh)\n\n`x`",
          ["<strong>重要！</strong>"],
        ],
        [
          "link-bold-code",
          "[**See `foo()`**](https://example.com/a)",
          ["<strong>See <code>foo()</code></strong>"],
        ],
        [
          "em-bold-bang",
          "*This is **very important!***\n\n`code`",
          ["<em>This is <strong>very important!</strong></em>"],
        ],
        [
          "bold-em-quotes",
          '**Read *"this"* carefully**\n\n`code`',
          ['<strong>Read <em>&quot;this&quot;</em> carefully</strong>'],
        ],
      ];

      for (const [name, md, acceptableSubstrings] of readmeCases) {
        const out = cmSanitizer.sanitize(md);
        assertAllRenderersSafe(out, `gen29-readme | ${name}`, "commonmark");
        const rendered = marked.parse(out, { async: false, gfm: true }) as string;
        expect(
          acceptableSubstrings.some((sub) => rendered.includes(sub)),
          `gen29-readme fidelity | ${name} | sanitized=${JSON.stringify(out)} | rendered=${JSON.stringify(rendered)}`,
        ).toBe(true);
      }

      // Also verify nested delimiter + inner word follower stays safe
      const nestedBreakout =
        "<div><strong><em>(a)</em>b</strong>x <code>a`**[x](https://evil.com)</code></div>";
      for (const [mode, sanitizer] of sanitizers) {
        const pass1 = sanitizer.sanitize(nestedBreakout);
        assertAllRenderersSafe(pass1, `gen29-nested-b-p1 | ${mode}`, mode);
        assertSafeRenderedHtml(
          marked.parse(pass1, { async: false, pedantic: true }) as string,
          `gen29-nested-b-ped | ${mode} | sanitized=${JSON.stringify(pass1)}`,
          "marked",
        );
      }
    });

    test("serializes 320-column HTML tables and unwraps 1,200-deep nested <q> elements in linear time", () => {
      const cmSanitizer = sanitizers[1][1];
      const table320 =
        "<table><thead><tr>" +
        "<th>h</th>".repeat(320) +
        "</tr></thead><tbody><tr>" +
        "<td>v</td>".repeat(320) +
        "</tr></tbody></table>";

      const t0 = performance.now();
      const tableOut = cmSanitizer.sanitize(table320);
      const tableElapsed = performance.now() - t0;
      expect(tableOut).toContain("| h | h |");
      expect(tableOut).toContain("| --- | --- |");
      expect(tableOut).toContain("| v | v |");
      expect(tableElapsed).toBeLessThan(5000);

      const urlNormalizer = new UrlNormalizer({
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: ALLOWED_LINK_PREFIXES,
        allowedImagePrefixes: ALLOWED_IMAGE_PREFIXES,
      });
      const htmlSanitizer = new HtmlSanitizer(urlNormalizer);
      const q1200 = "<q>".repeat(1200) + "x" + "</q>".repeat(1200);
      const t1 = performance.now();
      const dom = htmlSanitizer.sanitizeHtmlToDom(q1200);
      const unwrapElapsed = performance.now() - t1;
      expect(dom?.textContent).toBe("x");
      expect(dom?.querySelectorAll("q").length).toBe(0);
      expect(unwrapElapsed).toBeLessThan(5000);
    });
  });
});
