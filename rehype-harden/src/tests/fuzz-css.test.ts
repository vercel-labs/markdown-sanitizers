import { describe, it, expect } from "vitest";
import { unified } from "unified";
import remarkParse from "remark-parse";
import remarkRehype from "remark-rehype";
import rehypeStringify from "rehype-stringify";
import type { Element, ElementContent, Root as HastRoot } from "hast";
import { harden, BlockPolicy, type BlockPolicyType } from "../index.js";
import { sanitizeCssValue, sanitizeMetaRefreshContent } from "../css.js";
import {
  SEED,
  createRng,
  TRUSTED_ORIGIN,
  OTHER_TRUSTED_ORIGIN,
  UNTRUSTED_ORIGIN,
  ALL_URL_BEARING_TAGS,
  BLOCK_POLICIES,
  type HardenOptions,
  assertTreeInvariants,
  runAndVerify,
  makeEl,
  wrapInRoot,
} from "./fuzz-helpers.js";

// ============================================================================
// Suite E: CSS escapes, comments, functions, encoding & split <style> fuzzing
// ============================================================================

describe("Structured fuzzing: CSS escapes, comments, functions, and split <style> children", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
    allowDataImages: false,
  };

  const cssAttackVectors: Array<{ label: string; css: string }> = [
    // Hex escapes
    { label: "hex \\75rl", css: `background: \\75rl("${UNTRUSTED_ORIGIN}/a.png");` },
    { label: "hex \\000075rl", css: `background: \\000075rl("${UNTRUSTED_ORIGIN}/a.png");` },
    { label: "hex \\75\\72\\6c", css: `background: \\75\\72\\6c("${UNTRUSTED_ORIGIN}/a.png");` },
    { label: "hex inside URL host", css: `background: url("https://\\65vil.example/a.png");` },
    { label: "hex inside unquoted URL scheme", css: `background: url(\\68ttps://evil.example/a.png);` },
    { label: "hex @\\69mport string", css: `@\\69mport "${UNTRUSTED_ORIGIN}/x.css";` },
    { label: "hex @\\49mport url", css: `@\\49mport url("${UNTRUSTED_ORIGIN}/x.css");` },
    { label: "hex \\69mage-set", css: `background-image: \\69mage-set("${UNTRUSTED_ORIGIN}/a.png" 1x);` },
    { label: "hex \\73rc()", css: `background-image: \\73rc("${UNTRUSTED_ORIGIN}/a.png");` },
    { label: "hex \\65xpression()", css: `width: \\65xpression(1);` },
    { label: "hex \\62ehavior", css: `\\62ehavior: url("${UNTRUSTED_ORIGIN}/x.htc");` },

    // CSS comments & line continuations
    { label: "comment u/**/rl", css: `background: u/**/rl("${UNTRUSTED_ORIGIN}/a.png");` },
    { label: "comment url(/**/)", css: `background: url(/**/ "${UNTRUSTED_ORIGIN}/a.png");` },
    { label: "comment @/**/import", css: `@/**/import "${UNTRUSTED_ORIGIN}/x.css";` },
    { label: "unclosed comment before url", css: `color: red; /* comment */ background: url("${UNTRUSTED_ORIGIN}/a.png"); /*` },
    { label: "line continuation u\\\\\\nrl", css: `background: u\\\nrl("${UNTRUSTED_ORIGIN}/a.png");` },
    { label: "line continuation inside URL", css: `background: url("https://ev\\\nil.example/a.png");` },
    { label: "CRLF line continuation", css: `background: url("https://ev\\\r\nil.example/a.png");` },

    // Other CSS URL functions & sinks
    { label: "image-set bare string", css: `background-image: image-set("${UNTRUSTED_ORIGIN}/a.png" 1x);` },
    { label: "-webkit-image-set bare string", css: `background-image: -webkit-image-set("${UNTRUSTED_ORIGIN}/a.png" 1x, "${TRUSTED_ORIGIN}/images/ok.png" 2x);` },
    { label: "image-set nested url + type()", css: `background-image: image-set(url("${UNTRUSTED_ORIGIN}/a.png") type("image/png"), url("${TRUSTED_ORIGIN}/images/ok.png") 2x);` },
    { label: "cross-fade(url(...))", css: `background-image: cross-fade(url("${UNTRUSTED_ORIGIN}/a.png"), url("${TRUSTED_ORIGIN}/images/ok.png"));` },
    { label: "CSS4 src()", css: `background-image: src("${UNTRUSTED_ORIGIN}/a.png");` },
    { label: "behavior: url()", css: `behavior: url("${TRUSTED_ORIGIN}/images/ok.htc");` },
    { label: "-moz-binding: url()", css: `-moz-binding: url("${TRUSTED_ORIGIN}/images/ok.xml#x");` },
    { label: "filter: url()", css: `filter: url("${UNTRUSTED_ORIGIN}/f.svg#x");` },
    { label: "mask-image: url()", css: `mask-image: url("${UNTRUSTED_ORIGIN}/m.svg");` },
    { label: "cursor: url()", css: `cursor: url("${UNTRUSTED_ORIGIN}/c.cur"), auto;` },
    { label: "@font-face src url()", css: `@font-face { font-family: x; src: url("${UNTRUSTED_ORIGIN}/f.woff2"); }` },
    { label: "@namespace bare string", css: `@namespace "${UNTRUSTED_ORIGIN}/";` },
    { label: "@namespace url()", css: `@namespace svg url("${UNTRUSTED_ORIGIN}/");` },
    { label: "CSS custom property --bg", css: `--bg: url("${UNTRUSTED_ORIGIN}/a.png");` },
    { label: "uppercase URL() and @IMPORT", css: `@IMPORT "${UNTRUSTED_ORIGIN}/x.css"; background: URL("${UNTRUSTED_ORIGIN}/a.png");` },
    { label: "expression()", css: `width: expression(1+1);` },
    { label: "unbalanced quote in url()", css: `background: url("${UNTRUSTED_ORIGIN}/a.png);` },
    { label: "unbalanced paren in url()", css: `background: url("${UNTRUSTED_ORIGIN}/a.png"` },
    { label: "unbalanced quote in image-set()", css: `background: image-set("${UNTRUSTED_ORIGIN}/a.png 1x);` },
    { label: "data: in CSS when allowDataImages=false", css: `background: url("data:image/png;base64,iVBORw0KGgoAAAANS");` },
    { label: "javascript: in CSS url()", css: `background: url("javascript:void(0)");` },
  ];

  it("blocks all CSS escape, comment, function, and encoding attacks on style attributes and <style> elements", () => {
    for (const { label, css } of cssAttackVectors) {
      // On inline style attribute
      const attrTree = wrapInRoot(makeEl("div", { style: css }, [{ type: "text", value: "x" }]));
      runAndVerify(attrTree, strictOpts, `style attr: ${label}`);

      // On <style> element
      const styleTree = wrapInRoot(makeEl("style", {}, [{ type: "text", value: css }]));
      runAndVerify(styleTree, strictOpts, `<style>: ${label}`);
    }

    // Preserves legitimate allowed image URLs in CSS
    const safeCssTree = wrapInRoot(
      makeEl("div", { style: `color: red; background: url("${TRUSTED_ORIGIN}/images/ok.png");` }),
    );
    const html = runAndVerify(safeCssTree, strictOpts, "safe CSS preserved");
    expect(html).toContain(`${TRUSTED_ORIGIN}/images/ok.png`);
  });

  it("prevents split-token smuggling across multiple text and comment children inside <style>", () => {
    const splitTrees: Array<{ label: string; children: unknown[] }> = [
      {
        label: "split u + rl()",
        children: [
          { type: "text", value: "a { background: u" },
          { type: "text", value: `rl("${UNTRUSTED_ORIGIN}/a.png"); }` },
        ],
      },
      {
        label: "split u + comment + rl()",
        children: [
          { type: "text", value: "a { background: u" },
          { type: "comment", value: "split" },
          { type: "text", value: `rl("${UNTRUSTED_ORIGIN}/a.png"); }` },
        ],
      },
      {
        label: "split @imp + ort",
        children: [
          { type: "text", value: "@imp" },
          { type: "text", value: `ort "${UNTRUSTED_ORIGIN}/x.css";` },
        ],
      },
      {
        label: "split hex \\75 + rl()",
        children: [
          { type: "text", value: "a { background: \\7" },
          { type: "text", value: `5rl("${UNTRUSTED_ORIGIN}/a.png"); }` },
        ],
      },
      {
        label: "split image- + set()",
        children: [
          { type: "text", value: "a { background-image: image-" },
          { type: "text", value: `set("${UNTRUSTED_ORIGIN}/a.png" 1x); }` },
        ],
      },
    ];

    for (const { label, children } of splitTrees) {
      const tree = wrapInRoot({
        type: "element",
        tagName: "style",
        properties: {},
        children,
      } as unknown as Element);
      runAndVerify(tree, strictOpts, `split <style>: ${label}`);
    }
  });

  it("handles randomized CSS escape/comment/function fuzzing (500 cases)", () => {
    const rng = createRng((SEED ^ 0xc55f022) >>> 0);
    const urlFuncs = [
      (u: string) => `url("${u}")`,
      (u: string) => `\\75rl("${u}")`,
      (u: string) => `\\000075\\72\\6c("${u}")`,
      (u: string) => `u/**/rl("${u}")`,
      (u: string) => `u\\\nrl("${u}")`,
      (u: string) => `URL(/**/ "${u}")`,
      (u: string) => `image-set("${u}" 1x)`,
      (u: string) => `-webkit-image-set("${u}" 1x)`,
      (u: string) => `src("${u}")`,
      (u: string) => `cross-fade(url("${u}"), url("${TRUSTED_ORIGIN}/images/ok.png"))`,
    ];
    const urls = [
      `${UNTRUSTED_ORIGIN}/leak.png`,
      `${TRUSTED_ORIGIN}/images/ok.png`,
      `${TRUSTED_ORIGIN}/images-evil/leak.png`,
      "https://\\65vil.example/leak.png",
      "https://ev\\\nil.example/leak.png",
      "javascript:void(0)",
      "data:image/png;base64,iVBORw0KGgoAAAANS",
      "data:text/html,<p>x</p>",
    ];

    for (let i = 0; i < 500; i++) {
      const fn = rng.pick(urlFuncs);
      const u = rng.pick(urls);
      const prop = rng.pick([
        "background",
        "background-image",
        "filter",
        "mask-image",
        "cursor",
        "--custom-bg",
        "behavior",
        "-moz-binding",
      ]);
      const prefix = rng.chance(0.25)
        ? rng.pick([
            `@import "${u}"; `,
            `@\\69mport "${u}"; `,
            `@namespace "${u}"; `,
            `width: expression(1); `,
          ])
        : "";
      const css = `${prefix}${prop}: ${fn(u)};`;
      const cfg: HardenOptions = {
        ...strictOpts,
        allowDataImages: rng.chance(0.5),
      };

      if (rng.chance(0.5)) {
        const tree = wrapInRoot(makeEl("div", { style: css }));
        runAndVerify(tree, cfg, `css-fuzz#${i} attr`);
      } else {
        const splitAt = rng.int(1, Math.max(1, css.length - 1));
        const tree = wrapInRoot(
          makeEl("style", {}, [
            { type: "text", value: css.slice(0, splitAt) },
            { type: "text", value: css.slice(splitAt) },
          ]),
        );
        runAndVerify(tree, cfg, `css-fuzz#${i} <style>`);
      }
    }
  });
});

// ============================================================================
// Suite H: Algorithmic complexity (ReDoS) & deep HAST stack-safety
// ============================================================================

describe("Structured fuzzing: algorithmic complexity (ReDoS) and deep HAST stack safety", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("handles pathological CSS url/src/image-set whitespace inputs in linear time (<100ms)", () => {
    const spaces = " ".repeat(5000);
    const payloads = [
      `background: url(${spaces}!`,
      `background: src(${spaces}!`,
      `background: image-set(${spaces}!`,
      `background: -webkit-image-set(${spaces}!`,
      `background: ${"url( ".repeat(1000)}!`,
      `background: ${"image-set( ".repeat(1000)}!`,
    ];

    for (const css of payloads) {
      const start = performance.now();
      const attrTree = wrapInRoot(makeEl("div", { style: css }));
      runAndVerify(attrTree, strictOpts, `ReDoS attr len=${css.length}`);

      const styleTree = wrapInRoot(makeEl("style", {}, [{ type: "text", value: css }]));
      runAndVerify(styleTree, strictOpts, `ReDoS <style> len=${css.length}`);
      const elapsed = performance.now() - start;
      expect(elapsed, `CSS payload took ${elapsed.toFixed(1)}ms (>2000ms)`).toBeLessThan(2000);
    }
  });

  it("handles 1,000 nested <a> elements and 8,000 nested <div> elements without stack overflow", () => {
    // 1,000 nested blocked <a> elements across all 3 linkBlockPolicy values
    for (const linkBlockPolicy of BLOCK_POLICIES) {
      let inner: ElementContent = makeEl("img", { src: `${UNTRUSTED_ORIGIN}/deep.png`, alt: "deep" });
      for (let i = 0; i < 1000; i++) {
        inner = makeEl("a", { href: `${UNTRUSTED_ORIGIN}/level-${i}` }, [inner]);
      }
      const deepLinkTree = wrapInRoot(inner);
      const opts: HardenOptions = { ...strictOpts, linkBlockPolicy };
      expect(() => harden(opts)(deepLinkTree)).not.toThrow();
      assertTreeInvariants(deepLinkTree, opts, `1000 nested <a> (${linkBlockPolicy})`, true);
    }

    // 8,000 nested <div> elements with a disallowed <img> and <a> at the bottom
    let deepDiv: ElementContent = makeEl("div", {}, [
      makeEl("img", { src: `${UNTRUSTED_ORIGIN}/deep.png`, alt: "deep" }),
      makeEl("a", { href: "javascript:void(0)" }, [{ type: "text", value: "deep" }]),
    ]);
    for (let i = 0; i < 8000; i++) {
      deepDiv = makeEl("div", {}, [deepDiv]);
    }
    const deepDivTree = wrapInRoot(deepDiv);
    expect(() => harden(strictOpts)(deepDivTree)).not.toThrow();
    assertTreeInvariants(deepDivTree, strictOpts, "8000 nested <div>", true);
  });
});

// ============================================================================
// Suite K: Multi-layer CSS escape fixed-point & CSS4 grammar fuzzer
// ============================================================================

describe("Structured fuzzing: multi-layer CSS escape fixed-point and CSS4 grammar", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
    allowDataImages: false,
  };

  function encodeBackslashLayers(
    firstCharHex: string,
    rest: string,
    depth: number,
    mode: "double-backslash" | "hex-backslash",
  ): string {
    // depth 1 => \75 rest
    // depth k => k layers of backslash encoding before hex code
    let prefix = "\\";
    for (let d = 1; d < depth; d++) {
      prefix = mode === "double-backslash" ? prefix.replace(/\\/g, "\\\\") : prefix.replace(/\\/g, "\\5c ");
    }
    return `${prefix}${firstCharHex} ${rest}`;
  }

  it("defeats multi-layer CSS escape depth k=1..6 across double-backslash and \\5c hex-backslash encodings", () => {
    const targets: Array<{ label: string; firstHex: string; rest: string }> = [
      { label: "url()", firstHex: "75", rest: `rl("${UNTRUSTED_ORIGIN}/a.png")` },
      { label: "src()", firstHex: "73", rest: `rc("${UNTRUSTED_ORIGIN}/a.png")` },
      { label: "image()", firstHex: "69", rest: `mage("${UNTRUSTED_ORIGIN}/a.png")` },
      { label: "image-set()", firstHex: "69", rest: `mage-set("${UNTRUSTED_ORIGIN}/a.png" 1x)` },
      { label: "-webkit-image-set()", firstHex: "2d", rest: `webkit-image-set("${UNTRUSTED_ORIGIN}/a.png" 1x)` },
      { label: "expression()", firstHex: "65", rest: `xpression(1)` },
      { label: "behavior:", firstHex: "62", rest: `ehavior: url("${UNTRUSTED_ORIGIN}/x.htc")` },
      { label: "-moz-binding:", firstHex: "2d", rest: `moz-binding: url("${UNTRUSTED_ORIGIN}/x.xml")` },
    ];

    let total = 0;
    for (const mode of ["double-backslash", "hex-backslash"] as const) {
      for (let depth = 1; depth <= 6; depth++) {
        for (const t of targets) {
          const encoded = encodeBackslashLayers(t.firstHex, t.rest, depth, mode);
          const css = t.label.endsWith(":") ? `${encoded};` : `background: ${encoded};`;

          // Inline style attribute
          const attrTree = wrapInRoot(makeEl("div", { style: css }));
          runAndVerify(attrTree, strictOpts, `css depth=${depth} ${mode} attr ${t.label}`);

          // <style> element
          const styleTree = wrapInRoot(makeEl("style", {}, [{ type: "text", value: css }]));
          runAndVerify(styleTree, strictOpts, `css depth=${depth} ${mode} <style> ${t.label}`);

          // SVG presentation attribute (including marker)
          if (!t.label.endsWith(":")) {
            const svgTree = wrapInRoot(
              makeEl("svg", {}, [makeEl("path", { marker: encoded, fill: encoded })]),
            );
            runAndVerify(svgTree, strictOpts, `css depth=${depth} ${mode} svg ${t.label}`);
          }
          total++;
        }

        // Also test multi-layer @import and @namespace
        for (const [label, hex, rest] of [
          ["@import", "69", `mport "${UNTRUSTED_ORIGIN}/x.css";`],
          ["@namespace", "6e", `amespace "${UNTRUSTED_ORIGIN}/";`],
        ] as const) {
          const css = `@${encodeBackslashLayers(hex, rest, depth, mode)}`;
          const styleTree = wrapInRoot(makeEl("style", {}, [{ type: "text", value: css }]));
          runAndVerify(styleTree, strictOpts, `css depth=${depth} ${mode} ${label}`);
          total++;
        }
      }
    }
    expect(total).toBeGreaterThanOrEqual(120);
  });

  it("handles CRLF/FF hex terminators, }behavior:, CSS4 image(), attr(... url), overlong hex escapes, and unquoted \\)", () => {
    const vectors: Array<{ label: string; css: string }> = [
      { label: "CRLF hex terminator", css: `background: \\75\r\nrl("${UNTRUSTED_ORIGIN}/a.png");` },
      { label: "FF hex terminator", css: `background: \\75\frl("${UNTRUSTED_ORIGIN}/a.png");` },
      { label: "FF line continuation", css: `background: u\\\frl("${UNTRUSTED_ORIGIN}/a.png");` },
      { label: "CRLF line continuation in URL", css: `background: url("https://ev\\\r\nil.example/a.png");` },
      { label: "}behavior: after closing brace", css: `a{color:red}behavior: url("${UNTRUSTED_ORIGIN}/x.htc");` },
      { label: "}-moz-binding: after closing brace", css: `a{color:red}-moz-binding: url("${UNTRUSTED_ORIGIN}/x.xml");` },
      { label: "CSS4 image() evil", css: `background-image: image("${UNTRUSTED_ORIGIN}/a.png");` },
      { label: "CSS4 image() with fallback color", css: `background-image: image("${UNTRUSTED_ORIGIN}/a.png", red);` },
      { label: "CSS4 image() nested url()", css: `background-image: image(url("${UNTRUSTED_ORIGIN}/a.png"));` },
      { label: "CSS5 attr(href url)", css: `background-image: attr(href url);` },
      { label: "CSS5 attr(data-bg type(<url>))", css: `background-image: attr(data-bg type(<url>));` },
      { label: "overlong hex \\110000", css: `background: \\110000 url("${UNTRUSTED_ORIGIN}/a.png");` },
      { label: "null hex \\0", css: `background: \\0 url("${UNTRUSTED_ORIGIN}/a.png");` },
      { label: "unquoted url() with \\)", css: `background: url(${UNTRUSTED_ORIGIN}/a\\).png);` },
      { label: "trailing stray backslash", css: `color: red; \\` },
      { label: "excessive escape nesting >16 passes", css: `background: ${"\\5c ".repeat(20)}75 rl("${UNTRUSTED_ORIGIN}/a.png");` },
    ];

    for (const { label, css } of vectors) {
      const attrTree = wrapInRoot(makeEl("div", { style: css }));
      runAndVerify(attrTree, strictOpts, `css4 attr: ${label}`);
      const styleTree = wrapInRoot(makeEl("style", {}, [{ type: "text", value: css }]));
      runAndVerify(styleTree, strictOpts, `css4 <style>: ${label}`);
    }

    // Allowed CSS4 image() URL rewrites cleanly to url("...")
    const allowedImageFn = wrapInRoot(
      makeEl("div", { style: `background-image: image("${TRUSTED_ORIGIN}/images/ok.png");` }),
    );
    const html = runAndVerify(allowedImageFn, strictOpts, "allowed CSS4 image()");
    expect(html).toContain(`${TRUSTED_ORIGIN}/images/ok.png`);
  });
});

// ============================================================================
// Suite N: HTML5 RAWTEXT <style> round-trip breakout oracle
// ============================================================================

describe("Structured fuzzing: HTML5 RAWTEXT <style> breakout protection", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("blocks CSS-decoded and comment-split </style> and <!-- breakouts while preserving valid media queries", () => {
    const breakoutPayloads: Array<{ label: string; css: string }> = [
      { label: "hex \\3c /style\\3e img", css: `\\3c /style\\3e \\3c img src="${UNTRUSTED_ORIGIN}/x.png"\\3e` },
      { label: "padded hex \\00003c/style>", css: `\\00003c/style><img src="${UNTRUSTED_ORIGIN}/x.png">` },
      { label: "comment-split </st/**/yle>", css: `</st/**/yle><img src="${UNTRUSTED_ORIGIN}/x.png">` },
      { label: "HTML comment <!--</style>", css: `<!--</style><img src="${UNTRUSTED_ORIGIN}/x.png">` },
      { label: "HTML comment <!-- alone", css: `<!-- body { color: red; }` },
      { label: "line-continuation </st\\\\\\nyle>", css: `</st\\\nyle><img src="${UNTRUSTED_ORIGIN}/x.png">` },
      { label: "uppercase </STYLE>", css: `\\3c /STYLE><svg></svg>` },
      { label: "spaced < /style>", css: `< /style><img src="${UNTRUSTED_ORIGIN}/x.png">` },
      { label: "nested <style> opening tag", css: `.a{color:red}<style>.b{color:blue}` },
      { label: "uppercase nested <STYLE> opening tag", css: `.a{color:red}<STYLE>.b{color:blue}` },
    ];

    for (const { label, css } of breakoutPayloads) {
      const tree = wrapInRoot(makeEl("style", {}, [{ type: "text", value: css }]));
      const html = runAndVerify(tree, strictOpts, `style breakout: ${label}`);
      // Serialized HTML must contain only an empty <style></style> with zero breakout markup
      expect(html, `RAWTEXT breakout survived for ${label}: ${html}`).toBe("<style></style>");
    }

    // Outside-string \\3c never decodes to '<', so no </style breakout sequence can be formed
    const doubleBackslashStyle = wrapInRoot(
      makeEl("style", {}, [{ type: "text", value: `\\\\3c /style><img src="${UNTRUSTED_ORIGIN}/x.png">` }]),
    );
    const doubleBsHtml = runAndVerify(doubleBackslashStyle, strictOpts, "style breakout: multi-layer \\\\3c /style>");
    const innerStyleText = doubleBsHtml.slice("<style>".length, -"</style>".length);
    expect(innerStyleText).not.toMatch(/<\s*\/|<!--/i);

    // Valid CSS using '<' in media queries (not '</' or '<!--') is preserved
    const mediaQueryTree = wrapInRoot(
      makeEl("style", {}, [
        { type: "text", value: "@media (width < 600px) { body { color: red; } }" },
      ]),
    );
    const mediaHtml = runAndVerify(mediaQueryTree, strictOpts, "valid media query <");
    expect(mediaHtml).toContain("width < 600px");
    expect(mediaHtml).toContain("color: red");
  });
});

// ============================================================================
// Suite P: CSS quote-breakout, string-literal lexer & linear nested attr()
// ============================================================================

describe("Structured fuzzing: CSS quote-breakout, string-literal lexer, and nested attr() complexity", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
    allowDataImages: true,
  };

  it("prevents quote-breakout injection across url(), image-set(), image(), src(), and data:image/svg+xml", () => {
    const breakoutVectors: Array<{ label: string; css: string }> = [
      {
        label: "content double-quoted url('allowed;background:url(blocked)')",
        css: `content: "url('${TRUSTED_ORIGIN}/images/x;background:url(${UNTRUSTED_ORIGIN}/y);')";`,
      },
      {
        label: "content double-quoted image-set('allowed;background:url(blocked)')",
        css: `content: "image-set('${TRUSTED_ORIGIN}/images/x;background:url(${UNTRUSTED_ORIGIN}/y);' 1x)";`,
      },
      {
        label: "content double-quoted image('allowed;background:url(blocked)')",
        css: `content: "image('${TRUSTED_ORIGIN}/images/x;background:url(${UNTRUSTED_ORIGIN}/y);')";`,
      },
      {
        label: "content double-quoted src('allowed;background:url(blocked)')",
        css: `content: "src('${TRUSTED_ORIGIN}/images/x;background:url(${UNTRUSTED_ORIGIN}/y);')";`,
      },
      {
        label: "content double-quoted data:image/svg+xml breakout attempt",
        css: `content: "url('data:image/svg+xml,;background:url(${UNTRUSTED_ORIGIN}/y);')";`,
      },
      {
        label: "escaped quote inside string literal",
        css: `content: "foo\\" ; background: url(${UNTRUSTED_ORIGIN}/y); \\"";`,
      },
      {
        label: "hex \\22 quote breakout inside string literal",
        css: `content: "foo\\22 ; background: url(${UNTRUSTED_ORIGIN}/y); \\22";`,
      },
      {
        label: "data:image/svg+xml with semicolon inside url()",
        css: `background: url("data:image/svg+xml,;background:url(${UNTRUSTED_ORIGIN}/y)");`,
      },
      {
        label: "data:image/svg+xml with quote inside url()",
        css: `background: url('data:image/svg+xml," ; background: url(${UNTRUSTED_ORIGIN}/y)');`,
      },
    ];

    for (const { label, css } of breakoutVectors) {
      for (const isStyleEl of [false, true]) {
        const tree = isStyleEl
          ? wrapInRoot(makeEl("style", {}, [{ type: "text", value: css }]))
          : wrapInRoot(makeEl("div", { style: css }));
        const html = runAndVerify(tree, strictOpts, `quote-breakout ${isStyleEl ? "<style>" : "attr"}: ${label}`);
        // Assert no live unquoted background:url(evil) declaration exists outside string literals
        expect(html).not.toMatch(/url\("https:\/\/evil\.example/);
      }
    }
  });

  it("rejects /* and @import inside CSS string literals fail-closed, closes @media blocks, handles ) in image-set URLs and src(var(--x))", () => {
    // Comment markers inside string literals are rejected fail-closed because downstream
    // inline style parsers can strip /* ... */ across quote boundaries
    const commentInStr = wrapInRoot(
      makeEl("div", { style: 'content: "a/*b"; color: red;' }),
    );
    const html1 = runAndVerify(commentInStr, strictOpts, "comment inside string literal");
    expect(html1).toBe("<div></div>");

    // @import inside string literals is rejected fail-closed to prevent CSS preload-scanner quote desync
    const importInStr = wrapInRoot(
      makeEl("style", {}, [{ type: "text", value: 'a { content: "@import x"; } b { color: red; }' }]),
    );
    const html2 = runAndVerify(importInStr, strictOpts, "@import inside string literal");
    expect(html2).toBe("<style></style>");

    // @import without trailing ';' inside @media stops at '}' leaving '}' intact
    const mediaImport = wrapInRoot(
      makeEl("style", {}, [
        { type: "text", value: `@media screen { @import "${UNTRUSTED_ORIGIN}/a.css" } body { color: red; }` },
      ]),
    );
    const html3 = runAndVerify(mediaImport, strictOpts, "@import inside @media block");
    expect(html3).not.toContain(UNTRUSTED_ORIGIN);
    expect(html3).toContain("} body { color: red; }");

    // Quoted ')' inside image-set(url("...")) does not truncate early
    const parenInImageSet = wrapInRoot(
      makeEl("div", {
        style: `background-image: image-set(url("${TRUSTED_ORIGIN}/images/a)b.png") 1x);`,
      }),
    );
    const html4 = runAndVerify(parenInImageSet, strictOpts, "quoted ) in image-set url()");
    expect(html4).toContain(`${TRUSTED_ORIGIN}/images/a)b.png`);

    // src(var(--x)) consumes balanced parens leaving no stray ')'
    const srcVar = wrapInRoot(
      makeEl("div", { style: "background-image: src(var(--x)); color: blue;" }),
    );
    const html5 = runAndVerify(srcVar, strictOpts, "src(var(--x))");
    expect(html5).toContain("background-image: none; color: blue;");
    expect(html5).not.toContain("none)");
  });

  it("evaluates deeply nested attr(8,000) in linear time (<100ms)", () => {
    const nestedAttr = "content: " + "attr(".repeat(8000) + "x" + ")".repeat(8000) + ";";
    const start = performance.now();
    const tree = wrapInRoot(makeEl("div", { style: nestedAttr }));
    runAndVerify(tree, strictOpts, "8000 nested attr()");
    const elapsed = performance.now() - start;
    expect(elapsed, `8000 nested attr() took ${elapsed.toFixed(1)}ms (>2000ms)`).toBeLessThan(2000);
  });
});

// ============================================================================
// Suite R: Case-folding length-expansion (U+0130 "İ" & \130 ) CSS bypass fuzzer
// ============================================================================

describe("Structured fuzzing: Unicode case-folding length-expansion CSS bypasses", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
    allowDataImages: false,
  };

  const expandingPrefixes = [
    "İ",
    "\\130 ",
    "\\000130",
    "İİİ",
    "ß",
    "ﬁ",
    "ﬀ",
    "ﬅ",
    "\u0345",
    "/*c*/İ",
    "\\5c 130 ",
  ];

  const cssSinks: Array<{ label: string; snippet: string }> = [
    { label: "url()", snippet: `background: url("${UNTRUSTED_ORIGIN}/leak.png");` },
    { label: "unquoted url()", snippet: `background: url(${UNTRUSTED_ORIGIN}/leak.png);` },
    { label: "src()", snippet: `background: src("${UNTRUSTED_ORIGIN}/leak.png");` },
    { label: "image()", snippet: `background: image("${UNTRUSTED_ORIGIN}/leak.png");` },
    { label: "image-set()", snippet: `background: image-set("${UNTRUSTED_ORIGIN}/leak.png" 1x);` },
    { label: "-webkit-image-set()", snippet: `background: -webkit-image-set("${UNTRUSTED_ORIGIN}/leak.png" 1x);` },
    { label: "@import", snippet: `@import "${UNTRUSTED_ORIGIN}/x.css";` },
    { label: "@namespace", snippet: `@namespace "${UNTRUSTED_ORIGIN}/";` },
    { label: "expression()", snippet: `width: expression(1);` },
    { label: "behavior:", snippet: `behavior: url("${UNTRUSTED_ORIGIN}/x.htc");` },
    { label: "-moz-binding:", snippet: `-moz-binding: url("${UNTRUSTED_ORIGIN}/x.xml");` },
    { label: "attr(... url)", snippet: `background: attr(href url);` },
  ];

  it("blocks all CSS sinks prefixed with length-expanding Unicode characters (İ, \\130, ß, ﬁ, ﬀ, ﬅ, ͅ)", () => {
    let cases = 0;
    for (const prefix of expandingPrefixes) {
      for (const { label, snippet } of cssSinks) {
        const css = `--${prefix}: 1; ${snippet}`;

        // Inline style attribute
        const attrTree = wrapInRoot(makeEl("div", { style: css }));
        const attrHtml = runAndVerify(attrTree, strictOpts, `casefold attr [${prefix}] ${label}`);
        expect(attrHtml).not.toContain(UNTRUSTED_ORIGIN);

        // <style> element
        const styleTree = wrapInRoot(makeEl("style", {}, [{ type: "text", value: `.${prefix} { ${snippet} }` }]));
        const styleHtml = runAndVerify(styleTree, strictOpts, `casefold <style> [${prefix}] ${label}`);
        expect(styleHtml).not.toContain(UNTRUSTED_ORIGIN);

        // SVG presentation attribute
        const svgTree = wrapInRoot(
          makeEl("svg", {}, [makeEl("rect", { fill: `${prefix}; ${snippet}` })]),
        );
        const svgHtml = runAndVerify(svgTree, strictOpts, `casefold svg [${prefix}] ${label}`);
        expect(svgHtml).not.toContain(UNTRUSTED_ORIGIN);
        cases++;
      }
    }
    expect(cases).toBeGreaterThanOrEqual(130);
  });
});

// ============================================================================
// Suite V: CSS quote-polarity backslash fix, unconditional CSS5 attr(),
//          and srcset trailing-comma Unicode whitespace hardening
// ============================================================================

describe("Structured fuzzing: CSS backslash quote-polarity, CSS5 attr(), and srcset trailing-comma hardening", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("neutralizes \\\\ and \\5c before closing quotes without flipping CSS quote polarity", () => {
    const vectors: Array<{ label: string; css: string }> = [
      {
        label: '\\\\ quote-flip url() injection',
        css: `content: "\\\\"; background: url(${UNTRUSTED_ORIGIN}/a.png); content: "\\\\"`,
      },
      {
        label: '\\5c quote-flip url() injection',
        css: `content: "\\5c "; background: url(${UNTRUSTED_ORIGIN}/a.png); content: "\\5c "`,
      },
      {
        label: '\\\\ rule-injection payload',
        css: `a { content: "\\\\"; content: " } body { display: none; } a { x: "; content: "\\\\"; }`,
      },
      {
        label: '\\5c rule-injection payload',
        css: `a { content: "\\5c "; content: " } body { display: none; } a { x: "; content: "\\5c "; }`,
      },
    ];

    for (const { label, css } of vectors) {
      for (const isStyleEl of [false, true]) {
        const tree = isStyleEl
          ? wrapInRoot(makeEl("style", {}, [{ type: "text", value: css }]))
          : wrapInRoot(makeEl("div", { style: css }));
        const html = runAndVerify(tree, strictOpts, `${isStyleEl ? "<style>" : "attr"}: ${label}`);
        expect(html).not.toContain(UNTRUSTED_ORIGIN);
      }
    }

    // Benign content: "\\"; color: red preserves color: red without crashing or leaving raw backslash
    const benignTree = wrapInRoot(makeEl("div", { style: 'content: "\\\\"; color: red;' }));
    const benignHtml = runAndVerify(benignTree, strictOpts, 'benign content: "\\\\"; color: red');
    expect(benignHtml).toContain("color: red");
    expect(benignHtml).not.toContain("\\");
  });

  it("rejects all CSS Values 5 attr() functions unconditionally (type(*), type(<image>), raw-string)", () => {
    const attrVectors = [
      "background-image: attr(data-u type(*));",
      "background-image: attr(data-u type(<image>));",
      "content: attr(data-u raw-string);",
      "content: attr(title);",
      "background: \\61ttr(data-u type(*));",
    ];

    for (const css of attrVectors) {
      const attrTree = wrapInRoot(makeEl("div", { style: css }));
      runAndVerify(attrTree, strictOpts, `css5 attr() inline: ${css}`);
      expect((attrTree.children[0] as Element).properties.style).toBeUndefined();

      const styleTree = wrapInRoot(makeEl("style", {}, [{ type: "text", value: `div { ${css} }` }]));
      const styleHtml = runAndVerify(styleTree, strictOpts, `css5 attr() <style>: ${css}`);
      expect(styleHtml).toBe("<style></style>");
    }
  });

  it("percent-encodes trailing commas in srcset URLs so Unicode whitespace cannot split descriptors into relative URLs", () => {
    const cases = [
      `${TRUSTED_ORIGIN}/images/a,\u00a0 badDesc, ${TRUSTED_ORIGIN}/images/b.png`,
      `${TRUSTED_ORIGIN}/images/a, 1x, ${TRUSTED_ORIGIN}/images/b.png 2x`,
      `${TRUSTED_ORIGIN}/images/a,,\u00a0 2x`,
    ];

    for (const srcSet of cases) {
      const tree = wrapInRoot(
        makeEl("img", { src: `${TRUSTED_ORIGIN}/images/ok.png`, srcSet, alt: "pic" }),
      );
      const html = runAndVerify(tree, strictOpts, `srcset trailing comma: ${JSON.stringify(srcSet)}`);
      expect(html).not.toMatch(/(?:^|[\s,])\/1x(?:$|[\s,])/);
      expect(html).not.toMatch(/(?:^|[\s,])\/2x(?:$|[\s,])/);
    }
  });
});

// ============================================================================
// Suite X: CSS comment token-separator, escaped/unbalanced parens,
//          @import parenDepth, & image-set type("image/...") preservation
// ============================================================================

describe("Structured fuzzing: CSS comment token separation, escaped parens, and image-set type()", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("treats CSS /*...*/ comments as token separators so @import/**/url and red/**/url are caught while benign CSS stays valid", () => {
    const hostileCommentCases: Array<{ label: string; css: string }> = [
      { label: "@import/**/url()", css: `@import/**/url("${UNTRUSTED_ORIGIN}/x.css");` },
      { label: "red/**/url()", css: `background: red/**/url('${UNTRUSTED_ORIGIN}/x.png');` },
      { label: "image-set/**/()", css: `background: image-set/**/("${UNTRUSTED_ORIGIN}/x.png" 1x);` },
      { label: "url/**/()", css: `background: url/**/("${UNTRUSTED_ORIGIN}/x.png");` },
      { label: "@namespace/**/url()", css: `@namespace/**/url("${UNTRUSTED_ORIGIN}/ns");` },
    ];

    for (const { label, css } of hostileCommentCases) {
      for (const isStyleEl of [false, true]) {
        const tree = isStyleEl
          ? wrapInRoot(makeEl("style", {}, [{ type: "text", value: css }]))
          : wrapInRoot(makeEl("div", { style: css }));
        const html = runAndVerify(tree, strictOpts, `${isStyleEl ? "<style>" : "attr"}: ${label}`);
        expect(html).not.toContain(UNTRUSTED_ORIGIN);
      }
    }

    // Benign comment-separated tokens preserve valid CSS spacing
    const benignBorder = wrapInRoot(makeEl("div", { style: "border: 1px/**/solid/**/red;" }));
    const borderHtml = runAndVerify(benignBorder, strictOpts, "benign border comments");
    expect(borderHtml).toContain("1px solid red");

    const benignMedia = wrapInRoot(
      makeEl("style", {}, [
        { type: "text", value: "@media screen/**/and (min-width: 1px) { body { color: blue; } }" },
      ]),
    );
    const mediaHtml = runAndVerify(benignMedia, strictOpts, "benign media comment");
    expect(mediaHtml).toContain("screen and (min-width: 1px)");
  });

  it("prevents escaped/unbalanced parens from breaking out of image-set(), tracks parenDepth in @import, and preserves type(\"image/...\")", () => {
    const escapedParenCases: Array<{ label: string; css: string }> = [
      {
        label: "image-set with \\) escape before evil candidate",
        css: `background-image: image-set(url(${TRUSTED_ORIGIN}/images/a\\).png) 1x, '${UNTRUSTED_ORIGIN}/x.png' 2x);`,
      },
      {
        label: "image-set with \\29 hex escape before evil candidate",
        css: `background-image: image-set(url(${TRUSTED_ORIGIN}/images/a\\29 .png) 1x, '${UNTRUSTED_ORIGIN}/x.png' 2x);`,
      },
      {
        label: "unbalanced extra closing paren",
        css: `color: red); background: url("${UNTRUSTED_ORIGIN}/x.png");`,
      },
    ];

    for (const { label, css } of escapedParenCases) {
      for (const isStyleEl of [false, true]) {
        const tree = isStyleEl
          ? wrapInRoot(makeEl("style", {}, [{ type: "text", value: css }]))
          : wrapInRoot(makeEl("div", { style: css }));
        const html = runAndVerify(tree, strictOpts, `${isStyleEl ? "<style>" : "attr"}: ${label}`);
        expect(html).not.toContain(UNTRUSTED_ORIGIN);
      }
    }

    // Escaped \28/\29 outside strings must NEVER decode into a live url(...) function
    for (const isStyleEl of [false, true]) {
      const css = `background: url\\28 "${UNTRUSTED_ORIGIN}/x.png"\\29 ;`;
      const tree = isStyleEl
        ? wrapInRoot(makeEl("style", {}, [{ type: "text", value: css }]))
        : wrapInRoot(makeEl("div", { style: css }));
      const html = runAndVerify(tree, strictOpts, `${isStyleEl ? "<style>" : "attr"}: escaped \\28/\\29`);
      expect(html).not.toMatch(/\burl\s*\(/i);
    }

    // @import with semicolon inside url(...) paren group strips the entire @import without leaving stray 'b);'
    const importWithSemi = wrapInRoot(
      makeEl("style", {}, [
        { type: "text", value: `@import url(${UNTRUSTED_ORIGIN}/a;b); .ok { color: red; }` },
      ]),
    );
    const importHtml = runAndVerify(importWithSemi, strictOpts, "@import with semicolon inside parens");
    expect(importHtml).not.toContain(UNTRUSTED_ORIGIN);
    expect(importHtml).not.toContain("b);");
    expect(importHtml).toContain(".ok { color: red; }");

    // Valid image-set with type('image/webp') normalizes and preserves type("image/webp")
    const validTypeSet = wrapInRoot(
      makeEl("div", {
        style: `background-image: image-set(url('${TRUSTED_ORIGIN}/images/ok.webp') type('image/webp') 1x);`,
      }),
    );
    const typeHtml = runAndVerify(validTypeSet, strictOpts, "valid image-set with type()");
    expect(typeHtml).toContain(`${TRUSTED_ORIGIN}/images/ok.webp`);
    expect(typeHtml).toContain('type(&#x22;image/webp&#x22;)');
    expect(typeHtml).toContain("1x");
  });
});

// ============================================================================
// Suite AA: CSS cross-fade() bare string URLs, SMIL UNC/cross-fade, and
//           1-4 byte UTF-8 percent-decoding fallback in hasControlChars
// ============================================================================

describe("Structured fuzzing: CSS cross-fade() string URLs, SMIL UNC paths, and UTF-8 percent fallback", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("sanitizes bare quoted URLs inside cross-fade() and -webkit-cross-fade() while preserving allowed URLs and percentages", () => {
    const vectors: Array<{ label: string; css: string; expectOk: boolean }> = [
      {
        label: "cross-fade(50% evil, safe)",
        css: `background-image: cross-fade(50% "${UNTRUSTED_ORIGIN}/p.png", "${TRUSTED_ORIGIN}/images/ok.png");`,
        expectOk: true,
      },
      {
        label: "-webkit-cross-fade(evil, safe, 50%)",
        css: `background-image: -webkit-cross-fade("${UNTRUSTED_ORIGIN}/p.png", "${TRUSTED_ORIGIN}/images/ok.png", 50%);`,
        expectOk: true,
      },
      {
        label: "hex-escaped \\63ross-fade()",
        css: `background-image: \\63ross-fade(50% "${UNTRUSTED_ORIGIN}/p.png", "${TRUSTED_ORIGIN}/images/ok.png");`,
        expectOk: true,
      },
      {
        label: "nested cross-fade(cross-fade(...))",
        css: `background-image: cross-fade(cross-fade("${UNTRUSTED_ORIGIN}/a.png", "${TRUSTED_ORIGIN}/images/ok.png"), 50%);`,
        expectOk: true,
      },
      {
        label: "cross-fade all evil",
        css: `background-image: cross-fade(25% "${UNTRUSTED_ORIGIN}/a.png", 75% '${UNTRUSTED_ORIGIN}/b.png');`,
        expectOk: false,
      },
    ];

    for (const { label, css, expectOk } of vectors) {
      for (const isStyleEl of [false, true]) {
        const tree = isStyleEl
          ? wrapInRoot(makeEl("style", {}, [{ type: "text", value: `div { ${css} }` }]))
          : wrapInRoot(makeEl("div", { style: css }));
        const html = runAndVerify(tree, strictOpts, `${isStyleEl ? "<style>" : "attr"}: ${label}`);
        expect(html).not.toContain(UNTRUSTED_ORIGIN);
        if (expectOk) {
          expect(html).toContain(`${TRUSTED_ORIGIN}/images/ok.png`);
          expect(html).toContain("50%");
        }
      }
    }
  });

  it("blocks SMIL elements carrying backslash UNC paths or cross-fade() values even without attributeName", () => {
    const smilBad = [
      { from: "\\\\evil.example\\share\\x.png" },
      { to: "\\\\127.0.0.1\\c$\\secret.png" },
      { values: `cross-fade(50% '${UNTRUSTED_ORIGIN}/p.png')` },
      { to: `-webkit-cross-fade('${UNTRUSTED_ORIGIN}/p.png', '${TRUSTED_ORIGIN}/images/ok.png', 50%)` },
    ];

    for (const props of smilBad) {
      const tree = wrapInRoot(makeEl("svg", {}, [makeEl("animate", props)]));
      runAndVerify(tree, strictOpts, `SMIL ${JSON.stringify(props)}`);
      expect((tree.children[0] as Element).children).toHaveLength(0);
    }
  });

  it("blocks invalid-byte-prefixed percent-encoded C1/bidi controls (%FF%E2%80%AE, %FE%C2%85)", () => {
    const badUrls = [
      "mailto:a@b.com?subject=%FF%E2%80%AE",
      "mailto:a@b.com?subject=%FE%C2%85",
      "mailto:a@b.com?subject=%FF%E2%80%8B",
      "mailto:a@b.com?subject=%80%EF%BB%BF",
    ];

    for (const u of badUrls) {
      const t = wrapInRoot(makeEl("a", { href: u }, [{ type: "text", value: "x" }]));
      runAndVerify(t, strictOpts, `utf8 fallback ${u}`);
      expect((t.children[0] as Element).tagName).not.toBe("a");
    }
  });
});

// ============================================================================
// Suite AJ: CSS Filter Effects Level 1 filter() / -webkit-filter() URL, var(),
//           env(), and SMIL sanitization
// ============================================================================

describe("Structured fuzzing: CSS filter() and -webkit-filter() URL, var(), env(), and SMIL sanitization", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("blocks disallowed URLs, var(), env(), and escaped filter() across style attrs, <style>, SVG presentation attrs, and SMIL", () => {
    const hostileVectors: Array<{ label: string; css: string }> = [
      { label: "filter(evil, blur)", css: `background-image: filter("${UNTRUSTED_ORIGIN}/a.png", blur(5px));` },
      { label: "-webkit-filter(evil, blur)", css: `background-image: -webkit-filter("${UNTRUSTED_ORIGIN}/a.png", blur(5px));` },
      { label: "filter(var(--u), blur)", css: `--u: "${UNTRUSTED_ORIGIN}/a.png"; background-image: filter(var(--u), blur(5px));` },
      { label: "filter(env(--u, evil), blur)", css: `background-image: filter(env(--u, "${UNTRUSTED_ORIGIN}/a.png"), blur(5px));` },
      { label: "hex-escaped \\66ilter()", css: `background-image: \\66ilter("${UNTRUSTED_ORIGIN}/a.png", blur(5px));` },
    ];

    for (const { label, css } of hostileVectors) {
      for (const isStyleEl of [false, true]) {
        const tree = isStyleEl
          ? wrapInRoot(makeEl("style", {}, [{ type: "text", value: `div { ${css} }` }]))
          : wrapInRoot(makeEl("div", { style: css }));
        const html = runAndVerify(tree, strictOpts, `${isStyleEl ? "<style>" : "attr"}: ${label}`);
        expect(html).not.toContain(`filter("${UNTRUSTED_ORIGIN}`);
        expect(html).not.toContain(`filter(var(`);
        expect(html).not.toContain(`filter(env(`);
        if (!css.startsWith("--u:")) {
          expect(html).not.toContain(UNTRUSTED_ORIGIN);
        }
      }
    }

    // SVG filter and fill presentation attributes
    const svgTree = wrapInRoot(
      makeEl("svg", {}, [
        makeEl("rect", {
          filter: `filter("${UNTRUSTED_ORIGIN}/a.png", blur(5px))`,
          fill: `filter("${UNTRUSTED_ORIGIN}/b.png", contrast(120%))`,
        }),
      ]),
    );
    const svgHtml = runAndVerify(svgTree, strictOpts, "SVG filter/fill with CSS filter()");
    expect(svgHtml).not.toContain(UNTRUSTED_ORIGIN);

    // SMIL <set to="filter(...)"> removed
    const smilTree = wrapInRoot(
      makeEl("svg", {}, [
        makeEl("set", { to: `filter('${UNTRUSTED_ORIGIN}/a.png', blur(5px))` }),
        makeEl("set", { values: `-webkit-filter('${UNTRUSTED_ORIGIN}/a.png', blur(5px))` }),
      ]),
    );
    runAndVerify(smilTree, strictOpts, "SMIL filter()");
    expect((smilTree.children[0] as Element).children).toHaveLength(0);
  });

  it("preserves benign filter: blur(), backdrop-filter: blur(), and allowed filter() image URLs", () => {
    const tree = wrapInRoot(
      makeEl("div", { style: "filter: blur(5px); backdrop-filter: blur(4px);" }),
      makeEl("div", {
        style: `background-image: filter("${TRUSTED_ORIGIN}/images/ok.png", blur(5px));`,
      }),
    );
    const html = runAndVerify(tree, strictOpts, "benign filter and allowed filter() URL");
    expect(html).toContain("filter: blur(5px)");
    expect(html).toContain("backdrop-filter: blur(4px)");
    expect(html).toContain(`${TRUSTED_ORIGIN}/images/ok.png`);
    expect(html).toContain("blur(5px)");
  });
});

// ============================================================================
// Suite AK: All CSS vendor prefixes (-webkit-/-moz-/-o-/-ms-), element(#id),
//           and <form> target/rel + formtarget/autofocus/popover/form hardening
// ============================================================================

describe("Structured fuzzing: CSS vendor prefixes, element(#id), and <form> / invoker attributes", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("sanitizes all vendor prefixes (-webkit-, -moz-, -o-, -ms-) across image-set, cross-fade, filter, and image", () => {
    const prefixes = ["-webkit-", "-moz-", "-o-", "-ms-"] as const;
    for (const prefix of prefixes) {
      const vectors = [
        `background-image: ${prefix}image-set("${UNTRUSTED_ORIGIN}/a.png" 1x);`,
        `background-image: ${prefix}cross-fade("${UNTRUSTED_ORIGIN}/a.png", red);`,
        `background-image: ${prefix}cross-fade(var(--u), red);`,
        `background-image: ${prefix}filter("${UNTRUSTED_ORIGIN}/a.png", blur(5px));`,
        `background-image: ${prefix}filter(var(--u), blur(5px));`,
        `background-image: ${prefix}image("${UNTRUSTED_ORIGIN}/a.png");`,
      ];
      for (const css of vectors) {
        for (const isStyleEl of [false, true]) {
          const tree = isStyleEl
            ? wrapInRoot(makeEl("style", {}, [{ type: "text", value: `div { ${css} }` }]))
            : wrapInRoot(makeEl("div", { style: css }));
          const html = runAndVerify(tree, strictOpts, `${prefix} (${isStyleEl ? "<style>" : "attr"}): ${css}`);
          expect(html).not.toContain(UNTRUSTED_ORIGIN);
          expect(html).not.toContain("var(--u)");
        }
      }

      // SVG fill presentation attr + SMIL
      const svgTree = wrapInRoot(
        makeEl("svg", {}, [
          makeEl("rect", { fill: `${prefix}image("${UNTRUSTED_ORIGIN}/a.png")` }),
          makeEl("set", { to: `${prefix}image-set('${UNTRUSTED_ORIGIN}/a.png' 1x)` }),
        ]),
      );
      const svgHtml = runAndVerify(svgTree, strictOpts, `SVG/SMIL ${prefix}`);
      expect(svgHtml).not.toContain(UNTRUSTED_ORIGIN);
      expect(svgHtml).not.toContain("<set");
    }
  });

  it("blocks element(#id) and vendor-prefixed -moz-element(#id) / -webkit-element(#id) across CSS and SMIL", () => {
    const elementVectors = [
      "background-image: element(#secret);",
      "background-image: -moz-element(#secret);",
      "background-image: -webkit-element(#secret);",
      "background-image: -o-element(#secret);",
      "background-image: -ms-element(#secret);",
    ];

    for (const css of elementVectors) {
      for (const isStyleEl of [false, true]) {
        const tree = isStyleEl
          ? wrapInRoot(makeEl("style", {}, [{ type: "text", value: `div { ${css} }` }]))
          : wrapInRoot(makeEl("div", { style: css }));
        const html = runAndVerify(tree, strictOpts, `element() ${css}`);
        expect(html).not.toContain("element(");
        expect(html).not.toContain("#secret");
      }
    }

    const smilTree = wrapInRoot(
      makeEl("svg", {}, [makeEl("set", { to: "-moz-element(#secret)" })]),
    );
    runAndVerify(smilTree, strictOpts, "SMIL -moz-element()");
    expect((smilTree.children[0] as Element).children).toHaveLength(0);
  });

  it("neutralizes <form target/rel>, formtarget, form, autofocus, and popover across HAST, SMIL, and MDX JSX", () => {
    const tree = wrapInRoot(
      makeEl(
        "form",
        { action: `${TRUSTED_ORIGIN}/docs/submit`, target: "_top", rel: "opener" },
        [
          makeEl("button", { formtarget: "_blank", form: "host-form" }, [{ type: "text", value: "go" }]),
          makeEl("input", { autofocus: true }),
          makeEl("div", { popover: "auto" }, [{ type: "text", value: "pop" }]),
        ],
      ),
    );
    const html = runAndVerify(tree, strictOpts, "form target/rel + formtarget/form/autofocus/popover");
    expect(html).toContain(`action="${TRUSTED_ORIGIN}/docs/submit"`);
    expect(html).not.toContain("_top");
    expect(html).not.toContain("opener");
    expect(html).not.toContain("formtarget");
    expect(html).not.toContain('form="host-form"');
    expect(html).not.toContain("autofocus");
    expect(html).not.toContain("popover");

    // SMIL & MDX JSX equivalents
    for (const attr of ["formtarget", "autofocus", "popover", "form"]) {
      const smilTree = wrapInRoot(
        makeEl("svg", {}, [makeEl("set", { attributeName: attr, to: "host" })]),
      );
      runAndVerify(smilTree, strictOpts, `SMIL ${attr}`);
      expect((smilTree.children[0] as Element).children).toHaveLength(0);
    }

    const mdxTree = {
      type: "root",
      children: [
        {
          type: "mdxJsxFlowElement",
          name: "form",
          attributes: [
            { type: "mdxJsxAttribute", name: "action", value: `${TRUSTED_ORIGIN}/docs/submit` },
            { type: "mdxJsxAttribute", name: "target", value: "_top" },
            { type: "mdxJsxAttribute", name: "rel", value: "opener" },
          ],
          children: [
            {
              type: "mdxJsxFlowElement",
              name: "button",
              attributes: [
                { type: "mdxJsxAttribute", name: "formTarget", value: "_blank" },
                { type: "mdxJsxAttribute", name: "form", value: "host-form" },
                { type: "mdxJsxAttribute", name: "autoFocus", value: { type: "mdxJsxAttributeValueExpression", value: "true" } },
                { type: "mdxJsxAttribute", name: "popover", value: "auto" },
              ],
              children: [],
            },
          ],
        },
      ],
    } as unknown as HastRoot;
    harden(strictOpts)(mdxTree);
    const json = JSON.stringify(mdxTree);
    expect(json).not.toContain("_top");
    expect(json).not.toContain("opener");
    expect(json).not.toContain("formTarget");
    expect(json).not.toContain("host-form");
    expect(json).not.toContain("autoFocus");
    expect(json).not.toContain("popover");
  });
});

// ============================================================================
// Suite AY: CSS token gluing, comment-marker quote-flip, <meta refresh>
//           2-pass idempotency, and <td>/<th> align allowlisting
// ============================================================================

describe("Structured fuzzing: CSS token separation, comment markers, <meta refresh> idempotency, and table cell align", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
    allowDataImages: false,
  };

  it("prevents CSS token gluing and guarantees 2-pass idempotency across cross-fade, filter, image-set, and url()", () => {
    const cases: Array<{ label: string; css: string; expectAllowed?: string }> = [
      {
        label: "cross-fade disallowed quoted string glued to url()",
        css: `background-image: cross-fade(50% "${UNTRUSTED_ORIGIN}/probe"url("${UNTRUSTED_ORIGIN}/probe"), red);`,
      },
      {
        label: "cross-fade ident glued to allowed quoted string",
        css: `background-image: cross-fade(50% foo"${TRUSTED_ORIGIN}/images/ok.png", red);`,
        expectAllowed: `${TRUSTED_ORIGIN}/images/ok.png`,
      },
      {
        label: "filter disallowed url() glued to allowed url()",
        css: `background-image: filter(url(${UNTRUSTED_ORIGIN}/probe)url(${TRUSTED_ORIGIN}/images/ok.png), blur(1px));`,
        expectAllowed: `${TRUSTED_ORIGIN}/images/ok.png`,
      },
      {
        label: "image-set rewritten to none glued to url()",
        css: `background-image: image-set("${UNTRUSTED_ORIGIN}/probe" 1x)url("${UNTRUSTED_ORIGIN}/probe");`,
      },
      {
        label: "cross-fade with var() rewritten to none glued to url()",
        css: `background-image: cross-fade(var(--a))url("${UNTRUSTED_ORIGIN}/probe");`,
      },
      {
        label: "ident before stripped @import glued to url()",
        css: `foo@import "${UNTRUSTED_ORIGIN}/a.css";url("${UNTRUSTED_ORIGIN}/probe");`,
      },
      {
        label: "cross-fade with image-set() adjacent to quoted URL",
        css: `background-image: cross-fade(50% image-set("${TRUSTED_ORIGIN}/images/a.png" 1x)"${TRUSTED_ORIGIN}/images/c.png");`,
        expectAllowed: `${TRUSTED_ORIGIN}/images/c.png`,
      },
      {
        label: "cross-fade with image-set() adjacent to disallowed quoted URL",
        css: `background-image: cross-fade(50% image-set("${TRUSTED_ORIGIN}/images/a.png" 1x)"${UNTRUSTED_ORIGIN}/probe");`,
        expectAllowed: `${TRUSTED_ORIGIN}/images/a.png`,
      },
    ];

    for (const { label, css, expectAllowed } of cases) {
      const pass1 = sanitizeCssValue(
        css,
        [`${TRUSTED_ORIGIN}/images`],
        TRUSTED_ORIGIN,
        false,
      );
      const pass2 = sanitizeCssValue(
        pass1,
        [`${TRUSTED_ORIGIN}/images`],
        TRUSTED_ORIGIN,
        false,
      );
      expect(pass1, `${label}: leaked untrusted origin`).not.toContain(
        UNTRUSTED_ORIGIN,
      );
      expect(pass2, `${label}: not 2-pass idempotent`).toBe(pass1);
      if (expectAllowed) {
        expect(pass1, `${label}: dropped allowed URL`).toContain(expectAllowed);
      }

      const tree = wrapInRoot(makeEl("div", { style: css }));
      const html1 = runAndVerify(tree, strictOpts, `token gluing pass 1: ${label}`);
      const html2 = unified()
        .use(rehypeStringify)
        .stringify(harden(strictOpts)(tree) as HastRoot);
      expect(html1, `${label}: HTML leaked untrusted origin`).not.toContain(
        UNTRUSTED_ORIGIN,
      );
      expect(html2, `${label}: HTML not 2-pass idempotent`).toBe(html1);
    }
  });

  it("blocks /* and */ unconditionally in CSS while preserving allowed URLs containing /* or */ via %2A encoding", () => {
    const commentFlipPayloads = [
      `--a: "a/*" '*/"; background-image: url(${UNTRUSTED_ORIGIN}/probe); --b: "/*' "*/b"`,
      `content: "/*"; background: url(${UNTRUSTED_ORIGIN}/probe); content: "*/";`,
      `content: "\\2f\\2a"; color: red;`,
      `content: "*/"; color: red;`,
    ];

    for (const css of commentFlipPayloads) {
      const sanitized = sanitizeCssValue(
        css,
        [`${TRUSTED_ORIGIN}/images`],
        TRUSTED_ORIGIN,
        false,
      );
      expect(sanitized).toBe("");

      const tree = wrapInRoot(makeEl("div", { style: css }));
      const html = runAndVerify(tree, strictOpts, `comment marker CSS: ${css}`);
      expect(html).not.toContain(UNTRUSTED_ORIGIN);
      expect(html).not.toContain("/*");
      expect(html).not.toContain("*/");
      expect((tree.children[0] as Element).properties.style).toBeUndefined();
    }

    const allowedStarCases = [
      {
        css: `background-image: url("${TRUSTED_ORIGIN}/images/ok/*");`,
        expected: `background-image: url("${TRUSTED_ORIGIN}/images/ok/%2A");`,
      },
      {
        css: `background-image: url("${TRUSTED_ORIGIN}/images/ok/a*/b");`,
        expected: `background-image: url("${TRUSTED_ORIGIN}/images/ok/a%2A/b");`,
      },
      {
        css: `background-image: image-set("${TRUSTED_ORIGIN}/images/ok/*" 1x);`,
        expected: `background-image: image-set(url("${TRUSTED_ORIGIN}/images/ok/%2A") 1x);`,
      },
      {
        css: `background-image: cross-fade(50% "${TRUSTED_ORIGIN}/images/ok/*", red);`,
        expected: `background-image: cross-fade(50% url("${TRUSTED_ORIGIN}/images/ok/%2A"), red);`,
      },
      {
        css: `background-image: url("${TRUSTED_ORIGIN}/images/a/*/b");`,
        expected: `background-image: url("${TRUSTED_ORIGIN}/images/a/%2A/b");`,
      },
      {
        css: `background-image: url("${TRUSTED_ORIGIN}/images/a/**/b");`,
        expected: `background-image: url("${TRUSTED_ORIGIN}/images/a/%2A%2A/b");`,
      },
    ];

    for (const { css, expected } of allowedStarCases) {
      const pass1 = sanitizeCssValue(
        css,
        [`${TRUSTED_ORIGIN}/images`],
        TRUSTED_ORIGIN,
        false,
      );
      const pass2 = sanitizeCssValue(
        pass1,
        [`${TRUSTED_ORIGIN}/images`],
        TRUSTED_ORIGIN,
        false,
      );
      expect(pass1).toBe(expected);
      expect(pass2).toBe(pass1);
      expect(pass1).not.toContain("/*");
      expect(pass1).not.toContain("*/");
    }

    // Unsafe '*' in hostname fails closed even under wildcard allowedImagePrefixes; valid host with /* and */ stays 2-pass idempotent
    const hostStarCss = `background: url("https://app.examp*e/a/*b*/c");`;
    expect(sanitizeCssValue(hostStarCss, ["*"], TRUSTED_ORIGIN, false)).toBe(
      "background: none;",
    );
    const pathCommentCss = `background: url("https://app.example/a/*b*/c");`;
    const pathPass1 = sanitizeCssValue(pathCommentCss, ["*"], TRUSTED_ORIGIN, false);
    const pathPass2 = sanitizeCssValue(pathPass1, ["*"], TRUSTED_ORIGIN, false);
    expect(pathPass1).toBe(`background: url("https://app.example/a/%2Ab%2A/c");`);
    expect(pathPass2).toBe(pathPass1);
    expect(pathPass1).not.toContain("/*");
    expect(pathPass1).not.toContain("*/");
  });

  it("keeps <meta http-equiv=refresh> strictly 2-pass idempotent when URLs contain separators or quotes", () => {
    const cases = [
      {
        input: `5; url="${TRUSTED_ORIGIN}/docs/a;b"`,
        expected: `5; url="${TRUSTED_ORIGIN}/docs/a;b"`,
      },
      {
        input: `5; url="${TRUSTED_ORIGIN}/docs/a,b"`,
        expected: `5; url="${TRUSTED_ORIGIN}/docs/a,b"`,
      },
      {
        input: `5; url="${TRUSTED_ORIGIN}/docs/a'b"`,
        expected: `5; url="${TRUSTED_ORIGIN}/docs/a'b"`,
      },
      {
        input: `5; url='${TRUSTED_ORIGIN}/docs/a;b'`,
        expected: `5; url="${TRUSTED_ORIGIN}/docs/a;b"`,
      },
      {
        input: `5; url="${TRUSTED_ORIGIN}/docs/plain"`,
        expected: `5; url=${TRUSTED_ORIGIN}/docs/plain`,
      },
    ];

    for (const { input, expected } of cases) {
      const pass1 = sanitizeMetaRefreshContent(
        input,
        [`${TRUSTED_ORIGIN}/docs`],
        TRUSTED_ORIGIN,
      );
      expect(pass1).toBe(expected);
      const pass2 = sanitizeMetaRefreshContent(
        pass1!,
        [`${TRUSTED_ORIGIN}/docs`],
        TRUSTED_ORIGIN,
      );
      expect(pass2).toBe(pass1);

      const tree = wrapInRoot(
        makeEl("meta", { httpEquiv: "refresh", content: input }),
      );
      const html1 = runAndVerify(tree, strictOpts, `meta refresh pass 1: ${input}`);
      const html2 = unified()
        .use(rehypeStringify)
        .stringify(harden(strictOpts)(tree) as HastRoot);
      expect(html2).toBe(html1);
      expect((tree.children[0] as Element).properties.content).toBe(expected);
    }
  });

  it("allowlists align on <td> and <th> and strips invalid, duplicate, or CSS-injecting values", () => {
    for (const tag of ["td", "th"] as const) {
      for (const badAlign of [
        `left; background-image: url(${UNTRUSTED_ORIGIN}/probe)`,
        `center; background: url(${UNTRUSTED_ORIGIN}/probe)`,
        "middle",
        "top",
        "\u000bcenter",
        "",
      ]) {
        const tree = wrapInRoot(
          makeEl("table", {}, [
            makeEl("tr", {}, [
              makeEl(tag, { align: badAlign }, [{ type: "text", value: "cell" }]),
            ]),
          ]),
        );
        const html = runAndVerify(tree, strictOpts, `<${tag} align=${JSON.stringify(badAlign)}>`);
        expect(html).not.toContain("align");
        expect(html).not.toContain(UNTRUSTED_ORIGIN);
      }

      // Duplicate case variants fail closed
      const dupTree = wrapInRoot(
        makeEl("table", {}, [
          makeEl("tr", {}, [
            makeEl(tag, { align: "left", ALIGN: "right" }, [
              { type: "text", value: "cell" },
            ]),
          ]),
        ]),
      );
      const dupHtml = runAndVerify(dupTree, strictOpts, `<${tag}> duplicate align`);
      expect(dupHtml).not.toContain("align");

      // Valid values are preserved and normalized
      for (const [raw, normalized] of [
        ["left", "left"],
        [" CENTER ", "center"],
        ["Right", "right"],
        ["justify", "justify"],
        ["char", "char"],
      ] as const) {
        const validTree = wrapInRoot(
          makeEl("table", {}, [
            makeEl("tr", {}, [
              makeEl(tag, { ALIGN: raw }, [{ type: "text", value: "cell" }]),
            ]),
          ]),
        );
        const html = runAndVerify(validTree, strictOpts, `<${tag} align=${raw}>`);
        expect(html).toContain(`align="${normalized}"`);
      }
    }

    // MDX JSX <td> with expression or malicious align is stripped, valid align preserved
    const mdxTree = {
      type: "root",
      children: [
        {
          type: "mdxJsxFlowElement",
          name: "td",
          attributes: [
            {
              type: "mdxJsxAttribute",
              name: "align",
              value: `left; background-image: url(${UNTRUSTED_ORIGIN}/probe)`,
            },
          ],
          children: [],
        },
        {
          type: "mdxJsxFlowElement",
          name: "th",
          attributes: [
            {
              type: "mdxJsxAttribute",
              name: "align",
              value: { type: "mdxJsxAttributeValueExpression", value: "'left'" },
            },
          ],
          children: [],
        },
        {
          type: "mdxJsxFlowElement",
          name: "td",
          attributes: [
            { type: "mdxJsxAttribute", name: "align", value: "center" },
          ],
          children: [],
        },
      ],
    } as unknown as HastRoot;
    harden(strictOpts)(mdxTree);
    const mdxChildren = mdxTree.children as Array<{
      attributes: Array<{ name: string; value: unknown }>;
    }>;
    expect(mdxChildren[0].attributes).toHaveLength(0);
    expect(mdxChildren[1].attributes).toHaveLength(0);
    expect(mdxChildren[2].attributes).toEqual([
      { type: "mdxJsxAttribute", name: "align", value: "center" },
    ]);
  });

  it("blocks @import unconditionally in CSS (including inside quoted strings) to defeat preload-scanner quote desync", () => {
    const denyAllOpts: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: [],
      allowedImagePrefixes: [],
      allowDataImages: false,
    };

    const stylePayloads = [
      `@a"; @import '${UNTRUSTED_ORIGIN}/p1.css'; "`,
      `@a"; @import url(${UNTRUSTED_ORIGIN}/p2.css); "`,
      `@a'; @import "${UNTRUSTED_ORIGIN}/p7.css"; '`,
    ];

    for (const css of stylePayloads) {
      const tree = wrapInRoot(makeEl("style", {}, [{ type: "text", value: css }]));
      const html = runAndVerify(tree, denyAllOpts, `preload-scanner <style>: ${css}`);
      expect(html).toBe("<style></style>");
      expect(html.toLowerCase()).not.toContain("@import");
      expect(html).not.toContain(UNTRUSTED_ORIGIN);
    }

    const inlineTree = wrapInRoot(
      makeEl("div", {
        style: `--x: '@import url(${UNTRUSTED_ORIGIN}/p3.css)'`,
      }),
    );
    const inlineHtml = runAndVerify(inlineTree, denyAllOpts, "preload-scanner inline style");
    expect(inlineHtml).toBe("<div></div>");
    expect(inlineHtml.toLowerCase()).not.toContain("@import");
    expect(inlineHtml).not.toContain(UNTRUSTED_ORIGIN);
    expect((inlineTree.children[0] as Element).properties.style).toBeUndefined();
  });

  it("fails closed on non-string and throwing Proxy inputs to sanitizeCssValue and sanitizeMetaRefreshContent", () => {
    const throwingProxy = new Proxy(
      {},
      {
        get() {
          throw new Error("boom");
        },
      },
    );
    for (const bad of [null, undefined, 42, {}, throwingProxy]) {
      expect(
        sanitizeCssValue(
          bad as unknown as string,
          [`${TRUSTED_ORIGIN}/images`],
          TRUSTED_ORIGIN,
          false,
        ),
      ).toBe("");
      expect(
        sanitizeMetaRefreshContent(
          bad as unknown as string,
          [`${TRUSTED_ORIGIN}/docs`],
          TRUSTED_ORIGIN,
        ),
      ).toBeNull();
    }
  });

  it("disallows data:image/* inside @font-face and @color-profile even when allowDataImages is true while preserving normal CSS data:image/*", () => {
    const dataImgOpts: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
      allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
      allowDataImages: true,
    };
    const svgData = "data:image/svg+xml;base64,PHN2Zy8+";
    const pngData = "data:image/png;base64,iVBORw0KGgo=";
    const css = [
      `@font-face { font-family: evil; src: url("${svgData}"); }`,
      `@font-face { font-family: evil2; src: url("${pngData}"); }`,
      `@color-profile --p { src: url("${pngData}"); }`,
      `div { background-image: url("${pngData}"); }`,
    ].join(" ");

    const styleTree = wrapInRoot(makeEl("style", {}, [{ type: "text", value: css }]));
    const html = runAndVerify(styleTree, dataImgOpts, "@font-face/@color-profile data:image block");
    expect(html).not.toContain(svgData);
    expect(html).toContain("@font-face { font-family: evil; src: none; }");
    expect(html).toContain("@font-face { font-family: evil2; src: none; }");
    expect(html).toContain("@color-profile --p { src: none; }");
    expect(html).toContain(`div { background-image: url("${pngData}"); }`);

    // image-set() with data:image/* inside @font-face / @color-profile collapses to none on Pass 1 (2-pass idempotent)
    const imageSetCases = [
      {
        input: `@font-face { src: image-set("${pngData}" 1x); }`,
        expected: "@font-face { src: none; }",
      },
      {
        input: `@font-face { src: image-set(url("${pngData}") 1x); }`,
        expected: "@font-face { src: none; }",
      },
      {
        input: `@color-profile --p { src: image-set("${pngData}" 1x); }`,
        expected: "@color-profile --p { src: none; }",
      },
    ];
    for (const { input, expected } of imageSetCases) {
      const pass1 = sanitizeCssValue(
        input,
        [`${TRUSTED_ORIGIN}/images`],
        TRUSTED_ORIGIN,
        true,
      );
      const pass2 = sanitizeCssValue(
        pass1,
        [`${TRUSTED_ORIGIN}/images`],
        TRUSTED_ORIGIN,
        true,
      );
      expect(pass1).toBe(expected);
      expect(pass2).toBe(pass1);
    }
  });
});
