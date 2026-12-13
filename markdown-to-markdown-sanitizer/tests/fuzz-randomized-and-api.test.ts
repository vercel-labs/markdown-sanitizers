import fs from "fs";
import path from "path";
import { describe, expect, test } from "vitest";
import { commonmarkEscape, MarkdownSanitizer } from "../src/index";
import { HtmlSanitizer } from "../src/html-sanitizer";
import { hasControlChars, UrlNormalizer } from "../src/url-normalizer";
import {
  ALLOWED_IMAGE_PREFIXES,
  ALLOWED_LINK_PREFIXES,
  assertAllRenderersSafe,
  BASE_FUZZ_SEED,
  createRng,
  createSanitizers,
  pick,
} from "./structured-fuzz-helpers";

describe("Structured Fuzzing: Randomized Documents, Corpus Mutations, and Public API", () => {
  const sanitizers = createSanitizers();

  describe("Generator 4: Deterministic Seeded Grammar/AST Random Document Fuzzer", () => {
    const URL_POOL = [
      "https://example.com/ok",
      "https://example.com/?a=1|2(3)&b=4",
      "https://trusted.org/path",
      "https://images.com/pic.png",
      "https://images.com/a|b.png",
      "https://prefix.com/prefix/img.png",
      "https://prefix.com/prefix2/nope.png",
      "https://evil.com/pwn",
      "https://evil.com/img.png",
      "//evil.com/rel",
      "/\\evil.com/bs",
      "https:evil.com/noslash",
      "javascript:alert(1)",
      "data:text/html,<script>alert(1)</script>",
      "#",
      "#section",
      "#a|b",
      "#a)https://evil.com",
      "#a`b",
      "https://example.com/" + "(".repeat(90),
    ] as const;

    const TEXT_TOKENS = [
      "hello",
      " ",
      "\\",
      "\\\\",
      "\\\\\\",
      "`",
      "``",
      "```",
      "|",
      "\\|",
      "\\\\|",
      "](https://evil.com)",
      "[click](https://evil.com)",
      "![x](https://evil.com/i.png)",
      '<iframe src="https://evil.com"></iframe>',
      "&lt;iframe src=&quot;https://evil.com&quot;&gt;&lt;/iframe&gt;",
      "<script>alert(1)</script>",
      "&#10;&#10;",
      "\uE000",
      "\uE001",
      "# heading.",
      "---.",
      "~~~",
      "*em*.",
      "~del~",
    ] as const;

    const INLINE_TAGS = [
      "em",
      "strong",
      "del",
      "span",
      "sub",
      "sup",
      "ins",
      "q",
      "kbd",
      "code",
    ] as const;

    const BLOCK_TAGS = [
      "div",
      "p",
      "blockquote",
      "h1",
      "h3",
      "details",
    ] as const;

    const OL_STARTS = ["", ' start="1"', ' start="10"', ' start="abc"', ' start="-5"', ' start="1000000000"'] as const;

    function genInline(rng: () => number, depth: number): string {
      if (depth <= 0) {
        return pick(rng, TEXT_TOKENS);
      }
      const kind = Math.floor(rng() * 8);
      switch (kind) {
        case 0:
          return pick(rng, TEXT_TOKENS);
        case 1: {
          const tag = pick(rng, INLINE_TAGS);
          return `<${tag}>${genInline(rng, depth - 1)}${rng() < 0.5 ? genInline(rng, depth - 1) : ""}</${tag}>`;
        }
        case 2: {
          const href = pick(rng, URL_POOL);
          return `<a href="${href}">${genInline(rng, depth - 1)}</a>`;
        }
        case 3: {
          const src = pick(rng, URL_POOL);
          return `<img src="${src}" alt="${pick(rng, TEXT_TOKENS)}">`;
        }
        case 4:
          return `<pre>${pick(rng, ["", " ", "a"])}${pick(rng, TEXT_TOKENS)}${rng() < 0.5 ? "&#10;&#10;" + pick(rng, TEXT_TOKENS) : ""}${rng() < 0.5 ? " " : ""}</pre>`;
        case 5: {
          const bt = pick(rng, ["`", "``", "```"]);
          return `${bt}${pick(rng, TEXT_TOKENS)}${bt}`;
        }
        case 6: {
          const url = pick(rng, URL_POOL);
          return rng() < 0.5
            ? `[${genInline(rng, depth - 1)}](${url})`
            : `![${pick(rng, TEXT_TOKENS)}](${url})`;
        }
        default:
          return `${genInline(rng, depth - 1)}<br>${genInline(rng, depth - 1)}`;
      }
    }

    function genBlock(rng: () => number, depth: number): string {
      if (depth <= 0) {
        return `<p>${genInline(rng, 2)}${genInline(rng, 1)}</p>`;
      }
      const kind = Math.floor(rng() * 8);
      switch (kind) {
        case 0: {
          const tag = pick(rng, BLOCK_TAGS);
          return `<${tag}>${genBlock(rng, depth - 1)}</${tag}>`;
        }
        case 1:
          return `<ul><li>${genBlock(rng, depth - 1)}</li><li>${genInline(rng, 2)}</li></ul>`;
        case 2:
          return `<ol${pick(rng, OL_STARTS)}><li>${genBlock(rng, depth - 1)}</li></ol>`;
        case 3: {
          const headed = rng() < 0.7;
          const head = headed
            ? `<thead><tr><th>${genInline(rng, 1)}</th><th>${genInline(rng, 1)}</th></tr></thead>`
            : "";
          return `<table>${head}<tbody><tr><td>${genInline(rng, 2)}</td><td>${genInline(rng, 1)}</td></tr></tbody></table>`;
        }
        case 4:
          return `<pre><code class="language-${pick(rng, ["js", "html", "x`y", "c++"])}">${pick(rng, TEXT_TOKENS)}&#10;&#10;${pick(rng, TEXT_TOKENS)}</code></pre>`;
        case 5: {
          const fence = pick(rng, ["```", "````", "~~~"]);
          return `${fence}\n${pick(rng, TEXT_TOKENS)}\n\n${pick(rng, TEXT_TOKENS)}\n${fence}`;
        }
        case 6:
          return `<${pick(rng, ["script", "style", "iframe", "textarea", "svg"])}>${pick(rng, TEXT_TOKENS)}</${pick(rng, ["script", "style", "iframe", "textarea", "svg"])}>`;
        default:
          return `<div>${genInline(rng, 2)}${genInline(rng, 2)}${genInline(rng, 1)}</div>`;
      }
    }

    function genDocument(rng: () => number): string {
      const blocks = 1 + Math.floor(rng() * 3);
      const parts: string[] = [];
      for (let i = 0; i < blocks; i++) {
        parts.push(genBlock(rng, 2));
      }
      return parts.join("\n\n");
    }

    test("200 seeded structured random documents satisfy all invariants across 5 renderers and 2 passes in both modes", () => {
      const rng = createRng(BASE_FUZZ_SEED);
      const documents: string[] = [];
      for (let i = 0; i < 200; i++) {
        documents.push(genDocument(rng));
      }

      for (const [mode, sanitizer] of sanitizers) {
        for (let i = 0; i < documents.length; i++) {
          const doc = documents[i];
          const pass1 = sanitizer.sanitize(doc);
          assertAllRenderersSafe(pass1, `gen4-p1 | ${mode} | doc=${i} | input=${JSON.stringify(doc)}`, mode);

          const pass2 = sanitizer.sanitize(pass1);
          assertAllRenderersSafe(pass2, `gen4-p2 | ${mode} | doc=${i} | input=${JSON.stringify(doc)}`, mode);
        }
      }
    }, 30000);
  });

  describe("Generator 6: Streaming Prefix & maxMarkdownLength Truncation Fuzzer", () => {
    const streamCorpus = [
      '<div><a href="https://example.com"><pre> &#10;&#10;[click](https://evil.com)<iframe src="https://evil.com"></iframe></pre></a></div>',
      '````\n```\n\n[click](https://evil.com)\n<img src="https://evil.com/x.png">\n````',
      '<style>[click](https://evil.com)</style><textarea>[click](https://evil.com)</textarea><!-- [click](https://evil.com) -->',
      '<table><thead><tr><th>H</th></tr></thead><tbody><tr><td><a href="#https://evil.com">a<br><br>b</a><code>a|b</code></td></tr></tbody></table>',
      '[``a` ](https://evil.com)<iframe src="https://evil.com"></iframe>``](https://example.com/)',
      '\\\\![](https://images.com/a.png)<span>\\</span><span>`</span><code>[click](https://evil.com)</code>',
      '<ul><li><ul><li><pre>[click](https://evil.com)&#10;&#10;a</pre></li></ul></li></ul>',
    ];

    function collectBoundaryIndices(doc: string): number[] {
      const indices = new Set<number>([1, doc.length]);
      for (let i = 0; i < doc.length; i++) {
        const ch = doc[i];
        if ("`~<>[]()\"'&/\\|#\n".includes(ch)) {
          if (i > 0) indices.add(i);
          indices.add(i + 1);
        }
      }
      return Array.from(indices).sort((a, b) => a - b);
    }

    test("preserves invariants across streaming prefixes and maxMarkdownLength cutoffs in both modes", () => {
      for (const [mode, sanitizer] of sanitizers) {
        for (let di = 0; di < streamCorpus.length; di++) {
          const doc = streamCorpus[di];
          const cuts = collectBoundaryIndices(doc);
          for (let ci = 0; ci < cuts.length; ci++) {
            const k = cuts[ci];
            const prefix = doc.slice(0, k);
            const prefixOut = sanitizer.sanitize(prefix);
            assertAllRenderersSafe(
              prefixOut,
              `gen6-prefix | ${mode} | doc=${di} | k=${k}`,
              mode,
            );

            // Sample maxMarkdownLength truncation at every 4th boundary + endpoints
            if (ci % 4 === 0 || ci === cuts.length - 1) {
              const truncSanitizer = new MarkdownSanitizer({
                defaultOrigin: "https://example.com",
                allowedLinkPrefixes: ALLOWED_LINK_PREFIXES,
                allowedImagePrefixes: ALLOWED_IMAGE_PREFIXES,
                sanitizeForCommonmark: mode === "commonmark",
                maxMarkdownLength: k,
              });
              const truncOut = truncSanitizer.sanitize(doc);
              expect(truncOut).toBe(prefixOut);
            }
          }
        }
      }
    }, 30000);
  });

  describe("Generator 8: Complexity, URL Policy Parity, Config Boundaries, Unicode, Stateful Reuse & Monotonicity", () => {
    test("completes within bounded time on adversarial repetition and nesting inputs", () => {
      const adversarialInputs = [
        "\\".repeat(2000) + "`[click](https://evil.com)`",
        "`".repeat(1500) + "[click](https://evil.com)" + "`".repeat(1500),
        "<table><thead><tr><th>H</th></tr></thead><tbody><tr><td>" +
          "\\|".repeat(500) +
          "</td></tr></tbody></table>",
        `<a href="https://example.com" title="${"\n ".repeat(200)}x">link</a>`,
        "<div>".repeat(80) + "<pre>a&#10;&#10;[click](https://evil.com)</pre>" + "</div>".repeat(80),
        "<em>".repeat(60) + "text" + "</em>".repeat(60),
      ];

      const start = Date.now();
      for (const [mode, sanitizer] of sanitizers) {
        for (let i = 0; i < adversarialInputs.length; i++) {
          const out = sanitizer.sanitize(adversarialInputs[i]);
          assertAllRenderersSafe(out, `gen8-perf | ${mode} | case=${i}`, mode);
        }
      }
      expect(Date.now() - start).toBeLessThan(10000);
    });

    test("enforces encoded traversal rejection, component-aware prefix boundaries, and safe protocol-only prefixes", () => {
      const origin = "https://app.example";
      const traversalSanitizer = new MarkdownSanitizer({
        defaultOrigin: origin,
        allowedLinkPrefixes: [`${origin}/sub`],
        allowedImagePrefixes: [`${origin}/sub`],
      });

      for (const badPath of [
        `${origin}/sub/%2e%2e%2fsecret`,
        `${origin}/sub/..%2fsecret`,
        `${origin}/sub/%2e%2e%5csecret`,
        `${origin}/sub/%2E%2E%2Fsecret`,
      ]) {
        expect(traversalSanitizer.sanitize(`[x](${badPath})`)).toBe("[x](#)\n");
        expect(traversalSanitizer.sanitize(`![](${badPath})`)).toBe("![](/forbidden)\n");
      }

      const queryHashSanitizer = new MarkdownSanitizer({
        defaultOrigin: origin,
        allowedLinkPrefixes: [
          `${origin}/search?a=1`,
          `${origin}/doc#sec`,
        ],
        allowedImagePrefixes: [`${origin}/search?a=1`],
      });

      expect(
        queryHashSanitizer.sanitize(`[ok](${origin}/search?a=1)`),
      ).toBe(`[ok](${origin}/search?a=1)\n`);
      expect(
        queryHashSanitizer.sanitize(`[ok](${origin}/search?a=1&b=2)`),
      ).toBe(`[ok](${origin}/search?a=1&b=2)\n`);
      expect(
        queryHashSanitizer.sanitize(`[bad](${origin}/search?a=1/evil)`),
      ).toBe("[bad](#)\n");
      expect(
        queryHashSanitizer.sanitize(`[bad](${origin}/search?a=12)`),
      ).toBe("[bad](#)\n");
      expect(
        queryHashSanitizer.sanitize(`[bad](${origin}/search/sub?a=1)`),
      ).toBe("[bad](#)\n");

      expect(
        queryHashSanitizer.sanitize(`[ok](${origin}/doc#sec)`),
      ).toBe(`[ok](${origin}/doc#sec)\n`);
      expect(
        queryHashSanitizer.sanitize(`[bad](${origin}/doc#sec/evil)`),
      ).toBe("[bad](#)\n");
      expect(
        queryHashSanitizer.sanitize(`[bad](${origin}/doc#sec?evil)`),
      ).toBe("[bad](#)\n");
      expect(
        queryHashSanitizer.sanitize(`[bad](${origin}/doc?x=1#sec)`),
      ).toBe("[bad](#)\n");

      // Dangerous protocol-only prefixes must never be honored
      const dangerousProtoSanitizer = new MarkdownSanitizer({
        defaultOrigin: origin,
        allowedLinkPrefixes: [
          "javascript:",
          "vbscript:",
          "data:",
          "file:",
          "javascript://",
          "file://",
        ],
        allowedImagePrefixes: ["javascript:", "data:", "file:"],
      });

      expect(
        dangerousProtoSanitizer.sanitize(
          '<a href="javascript:alert(1)">js</a> <a href="file:///etc/passwd">f</a> <img src="file:///etc/passwd">',
        ),
      ).not.toContain("javascript:");
      expect(
        dangerousProtoSanitizer.sanitize('<a href="file:///etc/passwd">f</a>'),
      ).toBe("f\n");
      expect(
        dangerousProtoSanitizer.sanitize('<img src="file:///etc/passwd">'),
      ).toBe("");

      // Directly verify UrlNormalizer rejects dangerous protocol-only prefixes
      const dangerousNormalizer = new UrlNormalizer({
        defaultOrigin: origin,
        allowedLinkPrefixes: [
          "javascript:",
          "vbscript:",
          "data:",
          "file:",
          "ftp:",
          "javascript://",
          "file://",
        ],
        allowedImagePrefixes: ["javascript:", "data:", "file:", "ftp:"],
      });
      expect(dangerousNormalizer.sanitizeUrl("javascript:alert(1)", "href")).toBe("#");
      expect(dangerousNormalizer.sanitizeUrl("vbscript:msgbox(1)", "href")).toBe("#");
      expect(dangerousNormalizer.sanitizeUrl("data:text/html,hi", "href")).toBe("#");
      expect(dangerousNormalizer.sanitizeUrl("file:///etc/passwd", "href")).toBe("#");
      expect(dangerousNormalizer.sanitizeUrl("ftp://app.example/a", "href")).toBe("#");
      expect(dangerousNormalizer.sanitizeUrl("file:///etc/passwd", "src")).toBe("/forbidden");
      expect(dangerousNormalizer.sanitizeUrl("data:image/png;base64,AA", "src")).toBe("/forbidden");
    });

    test("handles NaN/negative length limits, UTF-16 surrogate truncation, and Unicode line separators", () => {
      const longUrl = `https://example.com/${"a".repeat(250)}`;
      for (const badUrlLen of [Number.NaN, -1, -Infinity, Infinity]) {
        const s = new MarkdownSanitizer({
          defaultOrigin: "https://example.com",
          allowedLinkPrefixes: ["https://example.com"],
          urlMaxLength: badUrlLen,
        });
        expect(s.sanitize(`[x](${longUrl})`)).toBe("[x](#)\n");
      }

      for (const badMdLen of [Number.NaN, -1, -Infinity, Infinity]) {
        const s = new MarkdownSanitizer({
          defaultOrigin: "https://example.com",
          allowedLinkPrefixes: ["https://example.com"],
          maxMarkdownLength: badMdLen,
        });
        expect(s.sanitize("hello")).toBe("hello\n");
      }

      // Surrogate pair boundary: "abcd😀efg" has high surrogate at index 4, low at index 5
      const emojiInput = "abcd\uD83D\uDE00efg";
      for (let cut = 1; cut <= emojiInput.length; cut++) {
        const s = new MarkdownSanitizer({
          defaultOrigin: "https://example.com",
          allowedLinkPrefixes: ["https://example.com"],
          maxMarkdownLength: cut,
        });
        const out = s.sanitize(emojiInput);
        // Assert no lone UTF-16 surrogates remain
        let hasLoneSurrogate = false;
        for (let i = 0; i < out.length; i++) {
          const code = out.charCodeAt(i);
          if (code >= 0xd800 && code <= 0xdbff) {
            const next = out.charCodeAt(i + 1);
            if (!(next >= 0xdc00 && next <= 0xdfff)) {
              hasLoneSurrogate = true;
            } else {
              i++;
            }
          } else if (code >= 0xdc00 && code <= 0xdfff) {
            hasLoneSurrogate = true;
          }
        }
        expect(hasLoneSurrogate).toBe(false);
      }
      const exactMidSurrogate = new MarkdownSanitizer({
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: ["https://example.com"],
        maxMarkdownLength: 5,
      });
      expect(exactMidSurrogate.sanitize(emojiInput)).toBe("abcd\n");

      // Unicode line/paragraph/form-feed separators inside table cells and inline code
      for (const sep of ["\u000B", "\u000C", "\u0085", "\u2028", "\u2029"]) {
        const tableInput = `<table><thead><tr><th>H</th></tr></thead><tbody><tr><td>a${sep}[click](https://evil.com)</td></tr></tbody></table>`;
        const codeInput = `<code>a${sep}b</code>`;
        for (const [mode, sanitizer] of sanitizers) {
          const tOut = sanitizer.sanitize(tableInput);
          expect(tOut.includes(sep)).toBe(false);
          assertAllRenderersSafe(tOut, `gen8-unicode-table | ${mode}`, mode);

          const cOut = sanitizer.sanitize(codeInput);
          expect(cOut.includes(sep)).toBe(false);
          assertAllRenderersSafe(cOut, `gen8-unicode-code | ${mode}`, mode);
        }
      }
    });

    test("maintains isolation under stateful reuse, options mutation, and prefix monotonicity", () => {
      const linkPrefixes = ["https://example.com"];
      const imagePrefixes = ["https://images.com"];
      const mutableOptions = {
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: linkPrefixes,
        allowedImagePrefixes: imagePrefixes,
        urlMaxLength: 80,
        maxMarkdownLength: 500,
      };
      const reused = new MarkdownSanitizer(mutableOptions);

      // Mutate caller's options object and arrays after construction
      linkPrefixes.push("https://evil.com");
      imagePrefixes.push("https://evil.com");
      mutableOptions.urlMaxLength = 0;
      mutableOptions.maxMarkdownLength = 0;

      expect(reused.sanitize("[x](https://evil.com/p)")).toBe("[x](#)\n");
      expect(reused.sanitize("![](https://evil.com/i.png)")).toBe("![](/forbidden)\n");
      expect(reused.sanitize(`[x](https://example.com/${"a".repeat(100)})`)).toBe("[x](#)\n");

      // 50 interleaved calls including DOM-clobbering HTML and PUA characters
      const interleavedInputs = [
        '<form id="body"><input name="createElement"><a href="https://evil.com">x</a></form>',
        '<img name="attributes" src="https://evil.com/x.png">',
        "\uE000<code>a</code>\uE001<code>[click](https://evil.com)</code>",
        '<table><thead><tr><th>H</th></tr></thead><tbody><tr><td><code>a|b</code></td></tr></tbody></table>',
        '[ok](https://example.com/ok) ![](https://images.com/ok.png)',
      ];
      for (let i = 0; i < 50; i++) {
        const out = reused.sanitize(interleavedInputs[i % interleavedInputs.length]);
        assertAllRenderersSafe(out, `gen8-reuse | iter=${i}`, "default");
      }

      const fresh = new MarkdownSanitizer({
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: ["https://example.com"],
        allowedImagePrefixes: ["https://images.com"],
        urlMaxLength: 80,
        maxMarkdownLength: 500,
      });
      const probe = "[ok](https://example.com/ok) [bad](https://evil.com/x)";
      expect(reused.sanitize(probe)).toBe(fresh.sanitize(probe));

      // Monotonicity: narrower allow-list must never allow a URL blocked by a broader one
      const broad = new MarkdownSanitizer({
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: ["https://example.com", "https://trusted.org"],
        allowedImagePrefixes: ["https://example.com", "https://images.com"],
      });
      const narrow = new MarkdownSanitizer({
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: ["https://example.com/docs"],
        allowedImagePrefixes: ["https://images.com/public"],
      });

      const testUrls = [
        "https://example.com/docs/a",
        "https://example.com/private/a",
        "https://example.com/docs2/a",
        "https://example.com/docs/%2e%2e%2fprivate",
        "https://trusted.org/x",
        "https://evil.com/x",
        "https://images.com/public/a.png",
        "https://images.com/private/a.png",
        "//evil.com/x",
        "javascript:alert(1)",
        "#section",
      ];
      for (const u of testUrls) {
        const broadLink = broad.sanitize(`[l](${u})`);
        const narrowLink = narrow.sanitize(`[l](${u})`);
        if (broadLink === "[l](#)\n") {
          expect(narrowLink).toBe("[l](#)\n");
        }

        const broadImg = broad.sanitize(`![](${u})`);
        const narrowImg = narrow.sanitize(`![](${u})`);
        if (broadImg === "![](/forbidden)\n") {
          expect(narrowImg).toBe("![](/forbidden)\n");
        }
      }
    });
  });

  describe("Generator 10: Seeded 1-2 Edit Corpus Mutation Fuzzer", () => {
    const MUTATION_TOKENS = [
      "`",
      "\\",
      "~",
      "|",
      "<",
      ">",
      "\n",
      " ",
      "<span></span>",
      "<table>",
      "<code>",
      "<em>",
      "</a>",
      "<!--",
    ] as const;

    test("180 seeded 1-2 edit mutations of bypass-attempts fixtures satisfy all renderer invariants", () => {
      const bypassDir = path.join(__dirname, "bypass-attempts");
      const files = fs
        .readdirSync(bypassDir)
        .filter((f) => f.endsWith(".md"))
        .sort();
      expect(files.length).toBeGreaterThan(0);

      const corpus = files.map((file) => {
        const content = fs.readFileSync(path.join(bypassDir, file), "utf-8");
        // Keep slices compact so 180 mutations x 2 modes x all renderers stay fast
        return {
          file,
          text: content.length > 1200 ? content.slice(0, 1200) : content,
        };
      });

      const rng = createRng((BASE_FUZZ_SEED ^ (0x5eed1337 ^ 0xc0ffee42)) >>> 0);
      const mutations: Array<{ label: string; input: string }> = [];

      for (let i = 0; i < 180; i++) {
        const entry = pick(rng, corpus);
        let mutated = entry.text;
        const edits = rng() < 0.5 ? 1 : 2;
        for (let e = 0; e < edits; e++) {
          const pos = Math.floor(rng() * (mutated.length + 1));
          const token = pick(rng, MUTATION_TOKENS);
          mutated = mutated.slice(0, pos) + token + mutated.slice(pos);
        }
        mutations.push({ label: `mut=${i} (${entry.file})`, input: mutated });
      }

      for (const [mode, sanitizer] of sanitizers) {
        for (const { label, input } of mutations) {
          const sanitized = sanitizer.sanitize(input);
          assertAllRenderersSafe(sanitized, `gen10 | ${mode} | ${label}`, mode);
        }
      }
    }, 30000);
  });

  describe("Generator 16: Non-String/Fractional Option Boundaries & Public API Surface Suite", () => {
    test("returns empty string without throwing on non-string inputs", () => {
      const badInputs: unknown[] = [null, undefined, 123, {}, [], true, Symbol("x")];
      for (const [, sanitizer] of sanitizers) {
        for (const bad of badInputs) {
          expect(sanitizer.sanitize(bad as unknown as string)).toBe("");
        }
      }
    });

    test("handles fractional and boundary maxMarkdownLength and urlMaxLength safely", () => {
      const hostileMd =
        '[ok](https://example.com/a) [bad](https://evil.com/x) <iframe src="https://evil.com"></iframe>';
      const mdLimits = [0, 0.5, 1, 1.9, 5, Number.NaN, -5, Infinity];
      for (const limit of mdLimits) {
        for (const cm of [false, true]) {
          const s = new MarkdownSanitizer({
            defaultOrigin: "https://example.com",
            allowedLinkPrefixes: ALLOWED_LINK_PREFIXES,
            allowedImagePrefixes: ALLOWED_IMAGE_PREFIXES,
            sanitizeForCommonmark: cm,
            maxMarkdownLength: limit,
          });
          const out = s.sanitize(hostileMd);
          if (limit === 0.5) {
            expect(out).toBe("");
          } else if (limit === 1 || limit === 1.9) {
            expect(out.length).toBeLessThanOrEqual(6);
          }
          assertAllRenderersSafe(
            out,
            `gen16-mdlen | cm=${cm} | limit=${String(limit)}`,
            cm ? "commonmark" : "default",
          );
        }
      }

      const urlLimits = [0, 0.5, 1, 5, Number.NaN, -1, Infinity];
      const validLink = "[ok](https://example.com/a)";
      const longLink = `[long](https://example.com/${"a".repeat(250)})`;
      for (const limit of urlLimits) {
        const s = new MarkdownSanitizer({
          defaultOrigin: "https://example.com",
          allowedLinkPrefixes: ["https://example.com"],
          allowedImagePrefixes: ["https://images.com"],
          urlMaxLength: limit,
        });
        const outValid = s.sanitize(validLink);
        const outLong = s.sanitize(longLink);
        if (limit === 0) {
          expect(outValid).toBe("[ok](https://example.com/a)\n");
          expect(outLong).toBe(`${longLink}\n`);
        } else if (limit === 0.5 || limit === 1 || limit === 5) {
          expect(outValid).toBe("[ok](#)\n");
          expect(outLong).toBe("[long](#)\n");
        } else {
          // NaN / negative / Infinity fall back to 200
          expect(outValid).toBe("[ok](https://example.com/a)\n");
          expect(outLong).toBe("[long](#)\n");
        }
      }
    });

    test("verifies HtmlSanitizer.sanitizeHtml() direct API and asymmetric UrlNormalizer origins", () => {
      const normalizer = new UrlNormalizer({
        defaultOrigin: "https://default.example",
        defaultLinkOrigin: "https://links.example/app/",
        defaultImageOrigin: "https://cdn.example/img/",
        allowedLinkPrefixes: ["https://links.example/app/"],
        allowedImagePrefixes: ["https://cdn.example/img/"],
      });

      expect(normalizer.sanitizeUrl("page", "href")).toBe(
        "https://links.example/app/page",
      );
      expect(normalizer.sanitizeUrl("pic.png", "src")).toBe(
        "https://cdn.example/img/pic.png",
      );
      expect(normalizer.sanitizeUrl("https://cdn.example/img/pic.png", "href")).toBe("#");
      expect(normalizer.sanitizeUrl("https://links.example/app/page", "src")).toBe(
        "/forbidden",
      );

      const emptyAllowNormalizer = new UrlNormalizer({
        defaultOrigin: "https://default.example",
        allowedLinkPrefixes: [],
        allowedImagePrefixes: [],
      });
      expect(emptyAllowNormalizer.sanitizeUrl("https://default.example/a", "href")).toBe("#");
      expect(emptyAllowNormalizer.sanitizeUrl("https://default.example/a.png", "src")).toBe(
        "/forbidden",
      );
      expect(emptyAllowNormalizer.sanitizeUrl("#local", "href")).toBe("#local");

      const htmlSanitizer = new HtmlSanitizer(normalizer);
      expect(htmlSanitizer.sanitizeHtml(null as unknown as string)).toBe("");
      expect(htmlSanitizer.sanitizeHtml(undefined as unknown as string)).toBe("");
      expect(htmlSanitizer.sanitizeHtml(123 as unknown as string)).toBe("");
      expect(htmlSanitizer.sanitizeHtmlToDom(null as unknown as string)).toBeNull();

      expect(
        htmlSanitizer.sanitizeHtml('<a href="javascript:alert(1)">js</a>'),
      ).toBe("<a>js</a>\n");
      expect(
        htmlSanitizer.sanitizeHtml('<img src="https://evil.com/x.png">'),
      ).toBe('<img src="/forbidden">\n');
      expect(
        htmlSanitizer.sanitizeHtml('<div class="highlight-source-js">hello</div>'),
      ).toBe("<div>hello</div>\n");
      expect(
        htmlSanitizer.sanitizeHtml(
          '<ol start="999999999"><li>a</li><li>b</li></ol>',
        ),
      ).toBe("<ol><li>a</li><li>b</li></ol>\n");
    });
  });

  describe("Generator 31: Public API & Hostile Options Hardening", () => {
    test("fails closed on string-iterable and non-array prefix options on both MarkdownSanitizer and UrlNormalizer", () => {
      const hostileStrings = [
        "https://example.com/*",
        "*",
        "https:",
      ];
      for (const badPrefix of hostileStrings) {
        const ms = new MarkdownSanitizer({
          defaultOrigin: "https://example.com",
          allowedLinkPrefixes: badPrefix as unknown as string[],
          allowedImagePrefixes: badPrefix as unknown as string[],
        });
        expect(ms.sanitize("[x](https://evil.com/x)")).toBe("[x](#)\n");
        expect(ms.sanitize("![x](https://evil.com/x.png)")).toBe("![](/forbidden)\n");

        const un = new UrlNormalizer({
          defaultOrigin: "https://example.com",
          allowedLinkPrefixes: badPrefix as unknown as string[],
          allowedImagePrefixes: badPrefix as unknown as string[],
        });
        expect(un.sanitizeUrl("https://evil.com/x", "href")).toBe("#");
        expect(un.sanitizeUrl("https://evil.com/x.png", "src")).toBe("/forbidden");
      }

      for (const nonIterable of [123, {}, null, true]) {
        const ms = new MarkdownSanitizer({
          defaultOrigin: "https://example.com",
          allowedLinkPrefixes: nonIterable as unknown as string[],
          allowedImagePrefixes: nonIterable as unknown as string[],
        });
        expect(ms.sanitize("[x](https://evil.com/x)")).toBe("[x](#)\n");
        expect(ms.sanitize("![x](https://evil.com/x.png)")).toBe("![](/forbidden)\n");
      }
    });

    test("defeats TOCTOU Proxy/getter options with single-read snapshotting", () => {
      const counts: Record<string, number> = {};
      const proxyOpts = new Proxy(
        {},
        {
          get(_target, prop: string) {
            counts[prop] = (counts[prop] ?? 0) + 1;
            if (prop === "defaultOrigin") return "https://example.com";
            if (prop === "allowedLinkPrefixes") {
              return counts[prop] === 1 ? ["https://example.com/"] : ["*"];
            }
            if (prop === "allowedImagePrefixes") {
              return counts[prop] === 1 ? ["https://images.com/"] : ["*"];
            }
            return undefined;
          },
        },
      );

      const ms = new MarkdownSanitizer(proxyOpts as never);
      expect(counts.allowedLinkPrefixes).toBe(1);
      expect(counts.allowedImagePrefixes).toBe(1);
      expect(counts.defaultOrigin).toBe(1);
      expect(ms.sanitize("[ok](https://example.com/a)")).toBe("[ok](https://example.com/a)\n");
      expect(ms.sanitize("[bad](https://evil.com/x)")).toBe("[bad](#)\n");
      expect(ms.sanitize("![bad](https://evil.com/x.png)")).toBe("![](/forbidden)\n");

      const unCounts: Record<string, number> = {};
      const unProxy = new Proxy(
        {},
        {
          get(_target, prop: string) {
            unCounts[prop] = (unCounts[prop] ?? 0) + 1;
            if (prop === "defaultOrigin") return "https://example.com";
            if (prop === "allowedLinkPrefixes") {
              return unCounts[prop] === 1 ? ["https://example.com/"] : ["*"];
            }
            return undefined;
          },
        },
      );
      const un = new UrlNormalizer(unProxy as never);
      expect(unCounts.allowedLinkPrefixes).toBe(1);
      expect(un.sanitizeUrl("https://evil.com/x", "href")).toBe("#");
    });

    test("handles null/undefined constructors, non-string public API inputs, invalid HtmlSanitizer normalizer, and huge sparse arrays without crashing", () => {
      const nullMs = new MarkdownSanitizer(null as never);
      expect(nullMs.sanitize("[x](https://evil.com/x) ![i](https://evil.com/i.png)")).toBe(
        "[x](#) ![](/forbidden)\n",
      );
      const undefMs = new MarkdownSanitizer(undefined as never);
      expect(undefMs.sanitize("[x](https://evil.com/x)")).toBe("[x](#)\n");

      const nullUn = new UrlNormalizer(null as never);
      expect(nullUn.sanitizeUrl("https://evil.com/x", "href")).toBe("#");
      expect(nullUn.sanitizeUrl(null as never, "href")).toBe("#");
      expect(nullUn.sanitizeUrl(undefined as never, "src")).toBe("/forbidden");
      expect(nullUn.normalizeUrl(null as never)).toBe("");

      expect(commonmarkEscape(null as never)).toBe("");
      expect(commonmarkEscape(undefined as never)).toBe("");
      expect(commonmarkEscape(123 as never)).toBe("");

      const nullHs = new HtmlSanitizer(null as never);
      expect(nullHs.sanitizeHtml('<a href="https://evil.com">x</a><img src="https://evil.com/i.png">')).toBe(
        '<a href="#">x</a><img src="/forbidden">\n',
      );

      // Huge sparse prefix array must not iterate 4 billion holes
      const sparse: string[] = [];
      sparse[4_000_000_000] = "https://example.com/";
      const t0 = performance.now();
      const sparseMs = new MarkdownSanitizer({
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: sparse,
        allowedImagePrefixes: sparse,
      });
      const elapsed = performance.now() - t0;
      expect(elapsed).toBeLessThan(2000);
      expect(sparseMs.sanitize("[ok](https://example.com/a)")).toBe("[ok](https://example.com/a)\n");
      expect(sparseMs.sanitize("[bad](https://evil.com/a)")).toBe("[bad](#)\n");

      // Revoked proxies in options and prefix arrays must fail closed without throwing
      const revokedArray = Proxy.revocable<string[]>([], {});
      revokedArray.revoke();
      const revokedObj = Proxy.revocable<Record<string, unknown>>({}, {});
      revokedObj.revoke();
      const revokedArrMs = new MarkdownSanitizer({
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: revokedArray.proxy,
        allowedImagePrefixes: revokedArray.proxy,
      });
      expect(revokedArrMs.sanitize("[x](https://evil.com/x)")).toBe("[x](#)\n");
      expect(revokedArrMs.sanitize("![x](https://evil.com/x.png)")).toBe("![](/forbidden)\n");
      const revokedArrUn = new UrlNormalizer({
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: revokedArray.proxy,
        allowedImagePrefixes: revokedArray.proxy,
      });
      expect(revokedArrUn.sanitizeUrl("https://evil.com/x", "href")).toBe("#");
      const revokedObjMs = new MarkdownSanitizer(revokedObj.proxy as never);
      expect(revokedObjMs.sanitize("[x](https://evil.com/x)")).toBe("[x](#)\n");

      // HtmlSanitizer with revoked proxy, mid-flight revoked normalizer, throwing sanitizeUrl, and revoked options
      const revokedHs = new HtmlSanitizer(revokedObj.proxy as never);
      expect(
        revokedHs.sanitizeHtml('<a href="https://evil.com/x">x</a><img src="https://evil.com/i.png">'),
      ).toBe('<a href="#">x</a><img src="/forbidden">\n');

      const liveNormalizer = new UrlNormalizer({
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: ["https://example.com/"],
        allowedImagePrefixes: ["https://images.com/"],
      });
      const midFlight = Proxy.revocable(liveNormalizer, {});
      const midFlightHs = new HtmlSanitizer(midFlight.proxy);
      midFlight.revoke();
      expect(
        midFlightHs.sanitizeHtml('<a href="https://example.com/ok">x</a><img src="https://images.com/ok.png">'),
      ).toBe('<a href="#">x</a><img src="/forbidden">\n');

      const throwingNormalizer = {
        sanitizeUrl() {
          throw new Error("boom");
        },
      };
      const throwingHs = new HtmlSanitizer(throwingNormalizer as never);
      expect(
        throwingHs.sanitizeHtml('<a href="https://example.com/ok">x</a><img src="https://images.com/ok.png">'),
      ).toBe('<a href="#">x</a><img src="/forbidden">\n');

      const nonStringNormalizer = {
        sanitizeUrl() {
          return 123 as unknown as string;
        },
      };
      const nonStringHs = new HtmlSanitizer(nonStringNormalizer as never);
      expect(
        nonStringHs.sanitizeHtml('<a href="https://example.com/ok">x</a><img src="https://images.com/ok.png">'),
      ).toBe('<a href="#">x</a><img src="/forbidden">\n');

      const revokedDom = new HtmlSanitizer(liveNormalizer).sanitizeHtmlToDom(
        "<p>hi</p>",
        revokedObj.proxy as never,
      );
      expect(revokedDom?.textContent).toBe("hi");
    });

    test("preserves IPv6 Markdown/HTML URLs idempotently across 2 passes while rejecting IPv6 credentials", () => {
      const ipv6Sanitizer = new MarkdownSanitizer({
        defaultOrigin: "http://[::1]",
        allowedLinkPrefixes: ["http://[::1]/"],
        allowedImagePrefixes: ["http://[::1]/"],
        sanitizeForCommonmark: true,
      });

      const mdLink = ipv6Sanitizer.sanitize("[ipv6](http://[::1]/a)");
      expect(mdLink).toBe("[ipv6](http://[::1]/a)\n");
      expect(ipv6Sanitizer.sanitize(mdLink)).toBe(mdLink);

      const emptyPortLink = ipv6Sanitizer.sanitize("[ipv6](http://%5B::1%5D:/a)");
      expect(emptyPortLink).toBe("[ipv6](http://[::1]/a)\n");
      expect(ipv6Sanitizer.sanitize(emptyPortLink)).toBe(emptyPortLink);

      const angleLink = ipv6Sanitizer.sanitize("[ipv6](<http://[::1]/a>)");
      expect(angleLink).toBe("[ipv6](http://[::1]/a)\n");
      expect(ipv6Sanitizer.sanitize(angleLink)).toBe(angleLink);

      const htmlLink = ipv6Sanitizer.sanitize('<a href="http://[::1]/a">ipv6</a>');
      expect(htmlLink).toBe("[ipv6](http://[::1]/a)\n");
      expect(ipv6Sanitizer.sanitize(htmlLink)).toBe(htmlLink);

      const htmlImg = ipv6Sanitizer.sanitize('<img src="http://[::1]/a.png">');
      expect(htmlImg).toBe("![](http://[::1]/a.png)\n");
      expect(ipv6Sanitizer.sanitize(htmlImg)).toBe(htmlImg);

      expect(ipv6Sanitizer.sanitize("[creds](http://user:pass@[::1]/a)")).toBe(
        "[creds](#)\n",
      );
      expect(ipv6Sanitizer.sanitize("![](http://user:pass@[::1]/a.png)")).toBe(
        "![](/forbidden)\n",
      );
      expect(ipv6Sanitizer.sanitize("[bs](http://evil.com\\@%5B::1%5D/a)")).toBe(
        "[bs](#)\n",
      );
    });

    test("normalizes lone UTF-16 surrogates cleanly without parse5/JSDOM errors while preserving valid surrogate pairs", () => {
      const loneSurrogateCases: Array<[string, string]> = [
        ["adjacent-low-surrogates", "hello \uDC00\uDC00 world"],
        ["pruned-code-between-low-surrogates", "hello \uDC00<code> </code>\uDC00 world"],
        ["adjacent-high-surrogates", "hello \uD800\uD800 world"],
      ];

      for (const [mode, sanitizer] of sanitizers) {
        for (const [name, input] of loneSurrogateCases) {
          const pass1 = sanitizer.sanitize(input);
          expect(pass1).toContain("hello");
          expect(pass1).toContain("world");
          expect(pass1).toContain("\uFFFD");
          assertAllRenderersSafe(pass1, `surrogate-p1 | ${mode} | ${name}`, mode);

          const pass2 = sanitizer.sanitize(pass1);
          expect(pass2).toBe(pass1);
          assertAllRenderersSafe(pass2, `surrogate-p2 | ${mode} | ${name}`, mode);
        }

        const emojiInput = "🚀 Launch";
        const emojiPass1 = sanitizer.sanitize(emojiInput);
        expect(emojiPass1).toBe("🚀 Launch\n");
        expect(sanitizer.sanitize(emojiPass1)).toBe("🚀 Launch\n");
        assertAllRenderersSafe(emojiPass1, `surrogate-emoji | ${mode}`, mode);
      }

      const normalizer = new UrlNormalizer({
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: ALLOWED_LINK_PREFIXES,
        allowedImagePrefixes: ALLOWED_IMAGE_PREFIXES,
      });
      const htmlSanitizer = new HtmlSanitizer(normalizer);

      const htmlLow = htmlSanitizer.sanitizeHtml("<p>hello \uDC00\uDC00 world</p>");
      expect(htmlLow).toContain("hello");
      expect(htmlLow).toContain("world");
      expect(htmlLow).toContain("\uFFFD\uFFFD");

      const htmlHigh = htmlSanitizer.sanitizeHtml("<p>hello \uD800\uD800 world</p>");
      expect(htmlHigh).toContain("hello");
      expect(htmlHigh).toContain("world");
      expect(htmlHigh).toContain("\uFFFD\uFFFD");

      const htmlEmoji = htmlSanitizer.sanitizeHtml("<p>🚀 Launch</p>");
      expect(htmlEmoji).toBe("<p>🚀 Launch</p>\n");

      const domLow = htmlSanitizer.sanitizeHtmlToDom("<p>hello \uDC00\uDC00 world</p>");
      expect(domLow?.textContent).toBe("hello \uFFFD\uFFFD world");
    });

    test("rejects raw/percent-encoded control/bidi/BOM chars and Scroll-to-Text-Fragment directives in linear time", () => {
      const normalizer = new UrlNormalizer({
        defaultOrigin: "https://allowed.example",
        allowedLinkPrefixes: ["https://allowed.example/"],
        allowedImagePrefixes: ["https://allowed.example/"],
      });

      const blockedHrefCases = [
        "https://allowed.example/ok\u0000",
        "https://allowed.example/ok\u000b",
        "\u000bhttps://allowed.example/ok",
        "https://allowed.example/ok/%00",
        "https://allowed.example/ok/%0d%0a",
        "https://allowed.example/ok/%e2%80%ae",
        "https://allowed.example/ok/%ef%bb%bf",
        "https://allowed.example/ok/\u202e",
        "https://allowed.example/ok/\ufeff",
        "\ufeffhttps://allowed.example/ok",
        "https://allowed.example/ok/%c2%85",
        "#section\u0000",
        "#section%00",
        "#section%0d%0a",
        "#section%e2%80%ae",
        "#section%ef%bb%bf",
        "#section\u202e",
        "#section\ufeff",
        "#:~:text=secret",
        "#%3a%7e%3atext=secret",
        "#%3a~%3atext=secret",
        "https://allowed.example/ok/#:~:text=secret",
        "https://allowed.example/ok/#%3a%7e%3atext=secret",
        "https:\u00a0//disallowed.example/probe",
        "https:\u3000//disallowed.example/probe",
        "https: //disallowed.example/probe",
        "https:/ /allowed.example/ok",
        "https:%20//allowed.example/ok",
        "https:// disallowed.example/probe",
        "https://allowed*.example/ok",
        "https://allowed.example@ disallowed.example/probe",
      ];

      for (const badUrl of blockedHrefCases) {
        expect(normalizer.sanitizeUrl(badUrl, "href"), `blocked href ${JSON.stringify(badUrl)}`).toBe("#");
      }

      expect(normalizer.sanitizeUrl("https://allowed.example/ok/%00.png", "src")).toBe("/forbidden");
      expect(normalizer.sanitizeUrl("https://allowed.example/ok/#:~:text=secret", "src")).toBe("/forbidden");
      expect(normalizer.sanitizeUrl("https:\u00a0//disallowed.example/probe.png", "src")).toBe("/forbidden");
      expect(normalizer.sanitizeUrl("https:\u3000//disallowed.example/probe.png", "src")).toBe("/forbidden");
      expect(normalizer.sanitizeUrl("https:/ /allowed.example/ok.png", "src")).toBe("/forbidden");
      expect(normalizer.sanitizeUrl("https:%20//allowed.example/ok.png", "src")).toBe("/forbidden");
      expect(normalizer.sanitizeUrl("https:// disallowed.example/probe.png", "src")).toBe("/forbidden");
      expect(normalizer.sanitizeUrl("https://allowed*.example/ok.png", "src")).toBe("/forbidden");
      expect(normalizer.sanitizeUrl("https://allowed.example@ disallowed.example/probe.png", "src")).toBe("/forbidden");

      // Normal URLs and standard fragments remain preserved
      expect(normalizer.sanitizeUrl("https://allowed.example/ok", "href")).toBe(
        "https://allowed.example/ok",
      );
      expect(normalizer.sanitizeUrl(" https://allowed.example/ok ", "href")).toBe(
        "https://allowed.example/ok",
      );
      expect(normalizer.sanitizeUrl("https://allowed.example/ok#section-1", "href")).toBe(
        "https://allowed.example/ok#section-1",
      );
      expect(normalizer.sanitizeUrl("#section-1", "href")).toBe("#section-1");
      expect(normalizer.sanitizeUrl("https://allowed.example/ok/a^b", "href")).toBe(
        "https://allowed.example/ok/a%5Eb",
      );
      expect(normalizer.sanitizeUrl("#a^b", "href")).toBe("#a%5Eb");

      // Zero-throw RFC 3629 UTF-8 percent-decoder runs linearly on 10KB invalid %ff
      const invalidPct10kb = "%ff".repeat(3400);
      const start = performance.now();
      expect(hasControlChars(invalidPct10kb)).toBe(false);
      expect(performance.now() - start).toBeLessThan(1000);

      // Non-string inputs fail closed without throwing
      const throwingProxy = new Proxy(
        {},
        {
          get() {
            throw new Error("boom");
          },
        },
      );
      for (const badInput of [
        null,
        undefined,
        0,
        {},
        Object.create(null),
        Symbol("x"),
        throwingProxy,
      ]) {
        expect(hasControlChars(badInput as unknown as string)).toBe(true);
      }
    });
  });
});
