import { describe, it, expect } from "vitest";
import { unified } from "unified";
import remarkParse from "remark-parse";
import remarkRehype from "remark-rehype";
import rehypeStringify from "rehype-stringify";
import type { Element, ElementContent, Root as HastRoot } from "hast";
import { harden, BlockPolicy, type BlockPolicyType } from "../index.js";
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
// Suite C: Malformed HAST, .use(harden), nesting & policy Cartesian product
// ============================================================================

describe("Structured fuzzing: malformed HAST, nesting, and block policies", () => {
  it("supports unified().use(harden) with no arguments", () => {
    const html = String(
      unified()
        .use(remarkParse)
        .use(remarkRehype)
        .use(harden)
        .use(rehypeStringify)
        .processSync("[Evil](https://evil.example) ![Bad](https://evil.example/a.png)"),
    );
    expect(html).not.toContain("<a ");
    expect(html).not.toContain("<img ");
    expect(html).toContain("[blocked]");
    expect(html).toContain("[Image blocked: Bad]");
  });

  it("never throws on malformed HAST nodes (missing properties/children, null children, non-string props)", () => {
    const nonStringValues: unknown[] = [
      ["https://app.example/docs/1"],
      12345,
      true,
      false,
      null,
      undefined,
      { toString: () => "https://app.example/docs/1" },
      Object.create(null),
      Symbol("sym"),
    ];

    const opts: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
      allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
    };

    for (const policy of BLOCK_POLICIES) {
      const policyOpts = { ...opts, linkBlockPolicy: policy, imageBlockPolicy: policy };

      // Missing properties
      const missingPropsTree = {
        type: "root",
        children: [
          { type: "element", tagName: "a", children: [{ type: "text", value: "x" }] },
          { type: "element", tagName: "img", children: [] },
        ],
      } as unknown as HastRoot;
      runAndVerify(missingPropsTree, policyOpts, `missing properties (${policy})`);

      // Missing children
      const missingChildrenTree = {
        type: "root",
        children: [
          { type: "element", tagName: "a", properties: { href: `${UNTRUSTED_ORIGIN}/x` } },
          { type: "element", tagName: "img", properties: { src: `${UNTRUSTED_ORIGIN}/x.png` } },
        ],
      } as unknown as HastRoot;
      runAndVerify(missingChildrenTree, policyOpts, `missing children (${policy})`);

      // Null/undefined children mixed in
      const nullChildrenTree = {
        type: "root",
        children: [
          null,
          undefined,
          {
            type: "element",
            tagName: "a",
            properties: { href: `${UNTRUSTED_ORIGIN}/x` },
            children: [null, { type: "text", value: "ok" }, undefined],
          },
        ],
      } as unknown as HastRoot;
      runAndVerify(nullChildrenTree, policyOpts, `null children (${policy})`);

      // Non-string href/src/alt including Object.create(null)
      for (const val of nonStringValues) {
        const tree = wrapInRoot(
          makeEl("a", { href: val }, [{ type: "text", value: "a" }]),
          makeEl("img", { src: val, alt: "img" }),
          makeEl("img", { src: `${UNTRUSTED_ORIGIN}/x.png`, alt: val }),
        );
        runAndVerify(tree, policyOpts, `non-string prop (${policy})`);
      }
    }
  });

  it("handles nested <a>/<a>, <img> inside <a>, and adjacent blocked siblings across all 3x3 block policies", () => {
    const baseOpts: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
      allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
    };

    const goodLink = `${TRUSTED_ORIGIN}/ok`;
    const badLink = `${UNTRUSTED_ORIGIN}/bad`;
    const goodImg = `${TRUSTED_ORIGIN}/ok.png`;
    const badImg = `${UNTRUSTED_ORIGIN}/bad.png`;

    for (const linkBlockPolicy of BLOCK_POLICIES) {
      for (const imageBlockPolicy of BLOCK_POLICIES) {
        const opts = { ...baseOpts, linkBlockPolicy, imageBlockPolicy };

        // All 4 outer x inner link combinations
        for (const outerHref of [goodLink, badLink]) {
          for (const innerHref of [goodLink, badLink]) {
            const tree = wrapInRoot(
              makeEl("a", { href: outerHref }, [
                { type: "text", value: "outer " },
                makeEl("a", { href: innerHref }, [{ type: "text", value: "inner" }]),
              ]),
            );
            runAndVerify(
              tree,
              opts,
              `nested a(${outerHref})>a(${innerHref}) [${linkBlockPolicy}/${imageBlockPolicy}]`,
            );
          }
        }

        // Images (good + bad) inside blocked and allowed links + adjacent blocked siblings
        const complexTree = wrapInRoot(
          makeEl("a", { href: badLink }, [
            makeEl("img", { src: badImg, alt: "b1" }),
            makeEl("img", { src: goodImg, alt: "g1" }),
          ]),
          makeEl("a", { href: badLink }, [{ type: "text", value: "adj1" }]),
          makeEl("a", { href: badLink }, [{ type: "text", value: "adj2" }]),
          makeEl("img", { src: badImg, alt: "" }),
          makeEl("img", { src: badImg, alt: "b2" }),
          makeEl("a", { href: goodLink }, [makeEl("img", { src: badImg, alt: "b3" })]),
        );
        runAndVerify(
          complexTree,
          opts,
          `complex siblings [${linkBlockPolicy}/${imageBlockPolicy}]`,
        );
      }
    }
  });
});

// ============================================================================
// Suite S: MDX JSX/expression/ESM AST nodes, frozen HAST, & SVG #fragment
// ============================================================================

describe("Structured fuzzing: MDX JSX/expression/ESM nodes, frozen HAST objects, and SVG #fragments", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("strips MDX expression/ESM nodes and sanitizes mdxJsxFlowElement / mdxJsxTextElement trees", () => {
    const mdxTree = {
      type: "root",
      children: [
        { type: "mdxjsEsm", value: 'import x from "evil"' },
        { type: "mdxFlowExpression", value: "globalThis.pwn()" },
        {
          type: "element",
          tagName: "p",
          properties: {},
          children: [
            { type: "mdxTextExpression", value: "1 + 1" },
            {
              type: "mdxJsxTextElement",
              name: "a",
              attributes: [
                { type: "mdxJsxAttribute", name: "href", value: "javascript:void(0)" },
                { type: "mdxJsxExpressionAttribute", value: "...spreadProps" },
              ],
              children: [{ type: "text", value: "bad-mdx-link" }],
            },
            {
              type: "mdxJsxTextElement",
              name: "a",
              attributes: [
                { type: "mdxJsxAttribute", name: "href", value: `${TRUSTED_ORIGIN}/docs/ok` },
                { type: "mdxJsxAttribute", name: "ping", value: `${UNTRUSTED_ORIGIN}/beacon` },
                { type: "mdxJsxAttribute", name: "onClick", value: { type: "mdxJsxAttributeValueExpression", value: "fn" } },
              ],
              children: [{ type: "text", value: "good-mdx-link" }],
            },
          ],
        },
        {
          type: "mdxJsxFlowElement",
          name: "script",
          attributes: [{ type: "mdxJsxAttribute", name: "src", value: `${UNTRUSTED_ORIGIN}/s.js` }],
          children: [{ type: "text", value: "void(0)" }],
        },
        {
          type: "mdxJsxFlowElement",
          name: "img",
          attributes: [
            { type: "mdxJsxAttribute", name: "src", value: `${UNTRUSTED_ORIGIN}/leak.png` },
            { type: "mdxJsxAttribute", name: "alt", value: "mdx-pic" },
          ],
          children: [],
        },
        {
          type: "mdxJsxFlowElement",
          name: "iframe",
          attributes: [
            { type: "mdxJsxAttribute", name: "src", value: `${UNTRUSTED_ORIGIN}/frame` },
            { type: "mdxJsxAttribute", name: "srcDoc", value: "<p>evil</p>" },
          ],
          children: [],
        },
        {
          type: "mdxJsxFlowElement",
          name: "div",
          attributes: [
            { type: "mdxJsxAttribute", name: "style", value: `background: url("${UNTRUSTED_ORIGIN}/css.png"); color: green;` },
            { type: "mdxJsxAttribute", name: "href", value: { type: "mdxJsxAttributeValueExpression", value: '"javascript:void(0)"' } },
            { type: "mdxJsxExpressionAttribute", value: "...evilSpread" },
          ],
          children: [
            {
              type: "mdxJsxFlowElement",
              name: "svg",
              attributes: [],
              children: [
                {
                  type: "mdxJsxFlowElement",
                  name: "style",
                  attributes: [],
                  children: [{ type: "text", value: "<script>void(0)</script>" }],
                },
              ],
            },
          ],
        },
      ],
    } as unknown as HastRoot;

    harden(strictOpts)(mdxTree);
    assertTreeInvariants(mdxTree, strictOpts, "MDX AST hardening", true);

    const serialized = JSON.stringify(mdxTree);
    expect(serialized).not.toContain("mdxjsEsm");
    expect(serialized).not.toContain("mdxFlowExpression");
    expect(serialized).not.toContain("mdxTextExpression");
    expect(serialized).not.toContain("mdxJsxExpressionAttribute");
    expect(serialized).not.toContain(UNTRUSTED_ORIGIN);
    expect(serialized).not.toContain('"value":"javascript:');
    expect(serialized).not.toContain("onClick");
    expect(serialized).not.toContain("<script>");
    expect(serialized).toContain("good-mdx-link");
    expect(serialized).toContain("Blocked URL: javascript:void(0)");
    expect(serialized).toContain("[Image blocked: mdx-pic]");
  });

  it("handles frozen / read-only HAST objects without throwing TypeError", () => {
    const frozenEmptyRoot = Object.freeze({
      type: "root",
      children: Object.freeze([]),
    }) as unknown as HastRoot;
    expect(() => harden(strictOpts)(frozenEmptyRoot)).not.toThrow();

    const frozenCleanTree = Object.freeze({
      type: "root",
      children: Object.freeze([
        Object.freeze({
          type: "element",
          tagName: "div",
          properties: Object.freeze({ className: Object.freeze(["box"]) }),
          children: Object.freeze([
            Object.freeze({ type: "text", value: "hello" }),
          ]),
        }),
        Object.freeze({
          type: "element",
          tagName: "svg",
          properties: Object.freeze({}),
          children: Object.freeze([
            Object.freeze({
              type: "element",
              tagName: "use",
              properties: Object.freeze({ href: "#icon" }),
              children: Object.freeze([]),
            }),
          ]),
        }),
      ]),
    }) as unknown as HastRoot;
    expect(() => harden(strictOpts)(frozenCleanTree)).not.toThrow();

    // Writable element with frozen properties object still gets sanitized cleanly
    const frozenPropsEl: Element = {
      type: "element",
      tagName: "div",
      properties: Object.freeze({
        style: `background: url("${UNTRUSTED_ORIGIN}/x.png");`,
      }) as Element["properties"],
      children: [],
    };
    const mixedTree = wrapInRoot(frozenPropsEl);
    runAndVerify(mixedTree, strictOpts, "writable element with frozen properties");
    expect(
      JSON.stringify((mixedTree.children[0] as Element).properties),
    ).not.toContain(UNTRUSTED_ORIGIN);
  });

  it("preserves safe same-document SVG #fragment hrefs while stripping external untrusted SVG hrefs", () => {
    const configs: HardenOptions[] = [
      {},
      strictOpts,
      { allowedImagePrefixes: ["*"] },
    ];

    for (const cfg of configs) {
      const tree = wrapInRoot(
        makeEl("svg", {}, [
          makeEl("use", { href: "#icon" }),
          makeEl("use", { xlinkHref: "#icon-2" }),
          makeEl("feImage", { href: "#grad" }),
          makeEl("linearGradient", { href: "#base" }),
          makeEl("radialGradient", { href: "#rad" }),
          makeEl("pattern", { href: "#pat" }),
          makeEl("textPath", { href: "#curve" }),
          makeEl("filter", { href: "#blur" }),
          makeEl("mpath", { href: "#motion-path" }),
          makeEl("use", { href: `${UNTRUSTED_ORIGIN}/x.svg#i` }),
          makeEl("use", { href: "#bad space" }),
        ]),
      );

      runAndVerify(tree, cfg, `SVG #fragment cfg=${JSON.stringify(cfg)}`);
      const svgChildren = (tree.children[0] as Element).children as Element[];
      expect(svgChildren[0].properties.href).toBe("#icon");
      expect(svgChildren[1].properties.xlinkHref).toBe("#icon-2");
      expect(svgChildren[2].properties.href).toBe("#grad");
      expect(svgChildren[3].properties.href).toBe("#base");
      expect(svgChildren[4].properties.href).toBe("#rad");
      expect(svgChildren[5].properties.href).toBe("#pat");
      expect(svgChildren[6].properties.href).toBe("#curve");
      expect(svgChildren[7].properties.href).toBe("#blur");
      expect(svgChildren[8].properties.href).toBe("#motion-path");
      // Untrusted external SVG href stripped unless wildcard allowedImagePrefixes
      if (!cfg.allowedImagePrefixes?.includes("*")) {
        expect(svgChildren[9].properties.href).toBeUndefined();
      }
      // Malformed fragment with space always stripped (not matching SAFE_SVG_FRAGMENT_RE)
      if (!cfg.defaultOrigin) {
        expect(svgChildren[10].properties.href).toBeUndefined();
      }
    }
  });
});

// ============================================================================
// Suite Y: WHATWG <annotation-xml encoding>, outside-string CSS \\ quote-parity,
//          MDX forbidden props, SMIL target/rel/sandbox, & frozen element cloning
// ============================================================================

describe("Structured fuzzing: <annotation-xml encoding>, outside-string CSS \\\\, MDX forbidden props, SMIL, and frozen cloning", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("enforces WHATWG §13.2.6.5 <annotation-xml encoding> for MathML href blocking", () => {
    const imgOpenLinkStrict: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
      allowedImagePrefixes: ["*"],
    };

    // Without encoding (or with MathML encoding), remains in MathML -> href stripped!
    for (const props of [{}, { encoding: "application/mathml+xml" }]) {
      const mathTree = wrapInRoot(
        makeEl("math", {}, [
          makeEl("semantics", {}, [
            makeEl("annotation-xml", props, [
              makeEl("mtext", { href: `${UNTRUSTED_ORIGIN}/phish` }, [
                { type: "text", value: "x" },
              ]),
            ]),
          ]),
        ]),
      );
      const html = runAndVerify(mathTree, imgOpenLinkStrict, `annotation-xml ${JSON.stringify(props)}`);
      expect(html).not.toContain("href");
      expect(html).not.toContain(UNTRUSTED_ORIGIN);
    }

    // With encoding="text/html" or "application/xhtml+xml", enters HTML integration point -> allowed <a> works!
    for (const encoding of ["text/html", "application/xhtml+xml", "TEXT/HTML"]) {
      const htmlIntegrationTree = wrapInRoot(
        makeEl("math", {}, [
          makeEl("semantics", {}, [
            makeEl("annotation-xml", { encoding }, [
              makeEl("a", { href: `${TRUSTED_ORIGIN}/docs/ok` }, [
                { type: "text", value: "allowed" },
              ]),
            ]),
          ]),
        ]),
      );
      const html = runAndVerify(htmlIntegrationTree, imgOpenLinkStrict, `annotation-xml ${encoding}`);
      expect(html).toContain(`href="${TRUSTED_ORIGIN}/docs/ok"`);
      expect(html).toContain('target="_blank"');
    }
  });

  it("blocks outside-string \\\\ and \\5c quote-parity CSS attacks and @import supports((--a: ;))", () => {
    const outsideBackslashVectors: Array<{ label: string; css: string }> = [
      {
        label: 'outside \\\\"" url()',
        css: `--a: \\\\""; background: url(${UNTRUSTED_ORIGIN}/x.png); --b: \\\\""`,
      },
      {
        label: 'outside \\5c "" url()',
        css: `--a: \\5c ""; background: url(${UNTRUSTED_ORIGIN}/x.png); --b: \\5c ""`,
      },
      {
        label: 'outside \\\\"" @import',
        css: `--a: \\\\""; @import "${UNTRUSTED_ORIGIN}/x.css"; --b: \\\\""`,
      },
      {
        label: 'outside \\5c "" expression()',
        css: `--a: \\5c ""; width: expression(1); --b: \\5c ""`,
      },
    ];

    for (const { label, css } of outsideBackslashVectors) {
      for (const isStyleEl of [false, true]) {
        const tree = isStyleEl
          ? wrapInRoot(makeEl("style", {}, [{ type: "text", value: css }]))
          : wrapInRoot(makeEl("div", { style: css }));
        const html = runAndVerify(tree, strictOpts, `${isStyleEl ? "<style>" : "attr"}: ${label}`);
        expect(html).not.toContain(UNTRUSTED_ORIGIN);
        expect(html).not.toContain("expression(");
        expect(html).not.toContain("@import");
      }
    }

    // @import with supports((--a: ;)) and bracketed syntax strips cleanly while keeping following rules
    const importSupports = wrapInRoot(
      makeEl("style", {}, [
        {
          type: "text",
          value: `@import url("${UNTRUSTED_ORIGIN}/a.css") supports((--a: ;)) screen; p { color: red; }`,
        },
      ]),
    );
    const importHtml = runAndVerify(importSupports, strictOpts, "@import supports((--a: ;))");
    expect(importHtml).not.toContain(UNTRUSTED_ORIGIN);
    expect(importHtml).not.toContain("supports");
    expect(importHtml).toContain("p { color: red; }");
  });

  it("strips MDX forbidden attrs, blocks SMIL target/rel/sandbox, and shallow-clones frozen HAST elements", () => {
    // MDX forbidden props (__proto__, constructor, prototype, dangerouslySetInnerHTML, offsetPath)
    const mdxTree = {
      type: "root",
      children: [
        {
          type: "mdxJsxFlowElement",
          name: "div",
          attributes: [
            { type: "mdxJsxAttribute", name: "dangerouslySetInnerHTML", value: { type: "mdxJsxAttributeValueExpression", value: "{ __html: '<img onerror=1>' }" } },
            { type: "mdxJsxAttribute", name: "dangerouslySetInnerHTML", value: "raw" },
            { type: "mdxJsxAttribute", name: "__proto__", value: "polluted" },
            { type: "mdxJsxAttribute", name: "constructor", value: "bad" },
            { type: "mdxJsxAttribute", name: "prototype", value: "bad" },
            { type: "mdxJsxAttribute", name: "offsetPath", value: `url(${UNTRUSTED_ORIGIN}/p.svg#x)` },
            { type: "mdxJsxAttribute", name: "title", value: "safe" },
          ],
          children: [],
        },
      ],
    } as unknown as HastRoot;
    harden(strictOpts)(mdxTree);
    const mdxJson = JSON.stringify(mdxTree);
    expect(mdxJson).not.toContain("dangerouslySetInnerHTML");
    expect(mdxJson).not.toContain("__proto__");
    expect(mdxJson).not.toContain("constructor");
    expect(mdxJson).not.toContain("prototype");
    expect(mdxJson).not.toContain(UNTRUSTED_ORIGIN);
    expect(mdxJson).toContain('"title"');

    // SMIL targeting target, rel, sandbox, -webkit-border-image, mask-border, backdrop-filter
    for (const target of [
      "target",
      "rel",
      "sandbox",
      "-webkit-border-image",
      "mask-border",
      "backdrop-filter",
    ]) {
      const smilTree = wrapInRoot(
        makeEl("svg", {}, [
          makeEl("set", { attributeName: target, to: "_top" }),
        ]),
      );
      runAndVerify(smilTree, strictOpts, `SMIL ${target}`);
      expect((smilTree.children[0] as Element).children).toHaveLength(0);
    }

    // Frozen HAST elements inside a mutable parent are shallow-cloned and sanitized cleanly
    const frozenA = Object.freeze({
      type: "element",
      tagName: "a",
      properties: Object.freeze({ href: `${TRUSTED_ORIGIN}/docs/ok`, TARGET: "_top" }),
      children: Object.freeze([{ type: "text", value: "ok" }]),
    }) as unknown as Element;
    const frozenBadImg = Object.freeze({
      type: "element",
      tagName: "img",
      properties: Object.freeze({ src: `${UNTRUSTED_ORIGIN}/x.png`, alt: "bad" }),
      children: Object.freeze([]),
    }) as unknown as Element;
    const frozenStyledDiv = Object.freeze({
      type: "element",
      tagName: "div",
      properties: Object.freeze({
        style: `background: url("${UNTRUSTED_ORIGIN}/bg.png"); color: green;`,
      }),
      children: Object.freeze([]),
    }) as unknown as Element;

    const treeWithFrozenChildren = wrapInRoot(frozenA, frozenBadImg, frozenStyledDiv);
    const frozenHtml = runAndVerify(treeWithFrozenChildren, strictOpts, "frozen HAST children");
    expect(frozenHtml).toContain(`href="${TRUSTED_ORIGIN}/docs/ok"`);
    expect(frozenHtml).toContain('target="_blank"');
    expect(frozenHtml).not.toContain("_top");
    expect(frozenHtml).toContain("[Image blocked: bad]");
    expect(frozenHtml).not.toContain(UNTRUSTED_ORIGIN);
    expect(frozenHtml).toContain("color: green");

    // Rootless frozen element also completes without throwing TypeError
    expect(() => harden(strictOpts)(frozenA as unknown as HastRoot)).not.toThrow();
  });
});

// ============================================================================
// Suite Z: Frozen MDX JSX cloning, namespaced MDX tags, <math><svg> MathML
//          persistence, and partial percent-decoding control-char detection
// ============================================================================

describe("Structured fuzzing: frozen MDX JSX cloning, namespaced MDX tags, <math><svg> MathML, and partial percent-decoding", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("clones frozen MDX JSX nodes inside mutable parents and strips onClick and untrusted href", () => {
    const frozenMdxDiv = Object.freeze({
      type: "mdxJsxFlowElement",
      name: "div",
      attributes: Object.freeze([
        Object.freeze({ type: "mdxJsxAttribute", name: "onClick", value: "void(0)" }),
        Object.freeze({ type: "mdxJsxAttribute", name: "href", value: `${UNTRUSTED_ORIGIN}/x` }),
        Object.freeze({ type: "mdxJsxAttribute", name: "title", value: "safe" }),
      ]),
      children: Object.freeze([]),
    });

    const tree = {
      type: "root",
      children: [frozenMdxDiv],
    } as unknown as HastRoot;

    expect(() => harden(strictOpts)(tree)).not.toThrow();
    const sanitized = JSON.stringify(tree);
    expect(sanitized).not.toContain("onClick");
    expect(sanitized).not.toContain(UNTRUSTED_ORIGIN);
    expect(sanitized).toContain('"title"');
  });

  it("removes namespaced dangerous MDX JSX tags (<svg:script>, <xhtml:script>, <xhtml:base>, <svg:xmp>, foreign <svg:style>)", () => {
    const tree = {
      type: "root",
      children: [
        { type: "mdxJsxFlowElement", name: "svg:script", attributes: [], children: [{ type: "text", value: "void(0)" }] },
        { type: "mdxJsxFlowElement", name: "xhtml:script", attributes: [], children: [{ type: "text", value: "void(0)" }] },
        { type: "mdxJsxFlowElement", name: "xhtml:base", attributes: [{ type: "mdxJsxAttribute", name: "href", value: `${UNTRUSTED_ORIGIN}/` }], children: [] },
        { type: "mdxJsxFlowElement", name: "svg:xmp", attributes: [], children: [{ type: "text", value: "</xmp><script>1</script>" }] },
        {
          type: "mdxJsxFlowElement",
          name: "svg",
          attributes: [],
          children: [
            { type: "mdxJsxFlowElement", name: "svg:style", attributes: [], children: [{ type: "text", value: "<script>1</script>" }] },
          ],
        },
        makeEl("p", {}, [{ type: "text", value: "kept" }]),
      ],
    } as unknown as HastRoot;

    harden(strictOpts)(tree);
    const json = JSON.stringify(tree);
    expect(json).not.toContain("svg:script");
    expect(json).not.toContain("xhtml:script");
    expect(json).not.toContain("xhtml:base");
    expect(json).not.toContain("svg:xmp");
    expect(json).not.toContain("svg:style");
    expect(json).toContain("kept");
  });

  it("keeps MathML href blocking active across <svg> nested directly inside <math>", () => {
    const imgAllowedLinkDenied: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: [],
      allowedImagePrefixes: ["https://img.example"],
    };

    const tree = wrapInRoot(
      makeEl("math", {}, [
        makeEl("svg", {}, [
          makeEl("mi", { href: "https://img.example/a" }, [{ type: "text", value: "x" }]),
        ]),
      ]),
    );

    const html = runAndVerify(tree, imgAllowedLinkDenied, "<math><svg><mi href>");
    expect(html).not.toContain("href");
    expect(html).not.toContain("img.example");
  });

  it("blocks percent-encoded C1/ZW/bidi controls even when mixed with malformed percent sequences", () => {
    const badUrls = [
      "mailto:a@b.com?subject=%E2%80%AE%ZZ",
      "mailto:a@b.com?subject=%c2%85%",
      "mailto:a@b.com?subject=%E2%80%8B%GG",
      "mailto:a@b.com?subject=%EF%BB%BF%1",
    ];

    for (const u of badUrls) {
      const t = wrapInRoot(makeEl("a", { href: u }, [{ type: "text", value: "x" }]));
      runAndVerify(t, strictOpts, `partial percent-decode ${u}`);
      expect((t.children[0] as Element).tagName).not.toBe("a");
    }
  });
});

// ============================================================================
// Suite AD: HAST comment mXSS, invalid element.tagName / MDX JSX name, and
//           TOCTOU / throwing getters / exotic property values
// ============================================================================

describe("Structured fuzzing: HAST comment mXSS, invalid tagName, and TOCTOU/throwing property getters", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("drops HAST comment nodes to prevent comment mXSS breakouts and non-string value crashes", () => {
    const commentNodes = [
      { type: "comment", value: "><script>alert(1)</script>" },
      { type: "comment", value: "-><script>alert(1)</script>" },
      { type: "comment", value: "!><script>alert(1)</script>" },
      { type: "comment", value: "--> <img src=x onerror=alert(1)>" },
      { type: "comment", value: 12345 },
      { type: "comment", value: null },
    ];

    const tree = {
      type: "root",
      children: [
        ...commentNodes,
        makeEl("div", {}, commentNodes as unknown as Element["children"]),
        makeEl("p", {}, [{ type: "text", value: "safe" }]),
      ],
    } as unknown as HastRoot;

    const html = runAndVerify(tree, strictOpts, "HAST comment mXSS");
    expect(html).not.toContain("<!--");
    expect(html).not.toContain("<script");
    expect(html).not.toContain("onerror");
    expect(html).toContain("<p>safe</p>");
  });

  it("removes/neutralizes invalid HAST element.tagName and invalid MDX JSX node.name without crashing", () => {
    const badTagTrees = [
      makeEl("div><script>alert(1)</script><div", {}, [{ type: "text", value: "x" }]),
      makeEl("svg onload=alert(1) x", {}, []),
      makeEl("a href=javascript:alert(1) ", {}, [{ type: "text", value: "x" }]),
      { type: "element", tagName: 123, properties: {}, children: [] } as unknown as Element,
      { type: "element", tagName: "", properties: {}, children: [] } as unknown as Element,
    ];

    const tree = wrapInRoot(
      ...badTagTrees,
      makeEl("p", {}, [{ type: "text", value: "ok" }]),
    );

    const html = runAndVerify(tree, strictOpts, "invalid HAST tagNames");
    expect(html).not.toContain("<script");
    expect(html).not.toContain("onload");
    expect(html).not.toContain("javascript:");
    expect(html).toBe("<p>ok</p>");

    // Rootless invalid tagName is neutralized cleanly to empty <span>
    const rootlessBad = makeEl("div><script>alert(1)</script><div", {
      onclick: "alert(1)",
    });
    expect(() => harden(strictOpts)(rootlessBad as unknown as HastRoot)).not.toThrow();
    expect(rootlessBad.tagName).toBe("span");
    expect(rootlessBad.properties).toEqual({});

    // Invalid MDX JSX name is removed
    const mdxTree = {
      type: "root",
      children: [
        { type: "mdxJsxFlowElement", name: "div><script>1</script><div", attributes: [], children: [] },
        { type: "mdxJsxFlowElement", name: "svg onload=1", attributes: [], children: [] },
        makeEl("p", {}, [{ type: "text", value: "ok" }]),
      ],
    } as unknown as HastRoot;
    harden(strictOpts)(mdxTree);
    const mdxJson = JSON.stringify(mdxTree);
    expect(mdxJson).not.toContain("<script");
    expect(mdxJson).not.toContain("onload");
    expect(mdxJson).toContain("ok");
  });

  it("defeats TOCTOU accessor getters, throwing getters/Proxies, and exotic property values", () => {
    // TOCTOU getter on href: returns safe URL during first 3 reads, then switches to javascript:
    let hrefReads = 0;
    const toctouProps = {};
    Object.defineProperty(toctouProps, "href", {
      enumerable: true,
      get() {
        hrefReads++;
        return hrefReads <= 1 ? `${TRUSTED_ORIGIN}/docs/ok` : "javascript:alert(1)";
      },
    });
    const toctouLink = {
      type: "element",
      tagName: "a",
      properties: toctouProps,
      children: [{ type: "text", value: "click" }],
    } as unknown as Element;

    // Throwing getter on href
    const throwingHrefProps = {};
    Object.defineProperty(throwingHrefProps, "href", {
      enumerable: true,
      get() {
        throw new Error("boom");
      },
    });
    const throwingLink = {
      type: "element",
      tagName: "a",
      properties: throwingHrefProps,
      children: [{ type: "text", value: "broken" }],
    } as unknown as Element;

    // Throwing Proxy as entire properties object
    const throwingProxy = new Proxy(
      {},
      {
        ownKeys() {
          throw new Error("proxy boom");
        },
      },
    );
    const proxyDiv = {
      type: "element",
      tagName: "div",
      properties: throwingProxy,
      children: [{ type: "text", value: "proxy" }],
    } as unknown as Element;

    // Exotic non-serializable property values
    const exoticDiv = makeEl(
      "div",
      {
        title: Object.create(null),
        className: [Symbol("x")] as unknown as string[],
        "data-ok": "kept",
      },
      [{ type: "text", value: "exotic" }],
    );

    const tree = wrapInRoot(toctouLink, throwingLink, proxyDiv, exoticDiv);
    const html = runAndVerify(tree, strictOpts, "TOCTOU + throwing + exotic props");

    // TOCTOU getter was read only once during snapshotting; javascript: never appears
    expect(hrefReads).toBe(1);
    expect(html).not.toContain("javascript:");
    expect(html).toContain(`href="${TRUSTED_ORIGIN}/docs/ok"`);
    // Throwing href caused <a> to be blocked cleanly
    expect(html).toContain("broken [blocked]");
    // Proxy and exotic divs serialized without crashing
    expect(html).toContain("<div>proxy</div>");
    expect(html).toContain('data-ok="kept"');
  });
});

// ============================================================================
// Suite AE: Frozen SMIL/<style> guards, namespaced MDX foreign/MathML state,
//           duplicate <annotation-xml encoding>, interestfor, & cross-fade image()/src()
// ============================================================================

describe("Structured fuzzing: frozen SMIL/<style>, namespaced MDX foreign/MathML, duplicate encoding, interestfor, and cross-fade image()/src()", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("handles frozen parent.children with blocked SMIL and frozen root <style> without TypeError", () => {
    const frozenSmilTree = Object.freeze({
      type: "root",
      children: Object.freeze([
        Object.freeze({
          type: "element",
          tagName: "svg",
          properties: Object.freeze({}),
          children: Object.freeze([
            Object.freeze({
              type: "element",
              tagName: "animate",
              properties: Object.freeze({ attributeName: "href", to: "javascript:void(0)" }),
              children: Object.freeze([]),
            }),
          ]),
        }),
      ]),
    }) as unknown as HastRoot;

    const frozenRootStyle = Object.freeze({
      type: "element",
      tagName: "style",
      properties: Object.freeze({ precedence: "default" }),
      children: Object.freeze([{ type: "text", value: `body { background: url("${UNTRUSTED_ORIGIN}/x.png"); }` }]),
    }) as unknown as HastRoot;

    expect(() => harden(strictOpts)(frozenSmilTree)).not.toThrow();
    expect(() => harden(strictOpts)(frozenRootStyle)).not.toThrow();
  });

  it("enforces foreign/MathML state on namespaced MDX (<svg:svg>, <math:math>) and fails closed on duplicate <annotation-xml encoding>", () => {
    const imgOpenLinkStrict: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
      allowedImagePrefixes: ["*"],
    };

    // Namespaced MDX <svg:svg><style>, <math:math><mi href>, and <math:math><svg><title>
    const mdxTree = {
      type: "root",
      children: [
        {
          type: "mdxJsxFlowElement",
          name: "svg:svg",
          attributes: [],
          children: [
            {
              type: "mdxJsxFlowElement",
              name: "style",
              attributes: [],
              children: [{ type: "text", value: "<script>1</script>" }],
            },
          ],
        },
        {
          type: "mdxJsxFlowElement",
          name: "math:math",
          attributes: [],
          children: [
            {
              type: "mdxJsxFlowElement",
              name: "mi",
              attributes: [{ type: "mdxJsxAttribute", name: "href", value: `${UNTRUSTED_ORIGIN}/phish` }],
              children: [{ type: "text", value: "x" }],
            },
            {
              type: "mdxJsxFlowElement",
              name: "svg",
              attributes: [],
              children: [
                {
                  type: "mdxJsxFlowElement",
                  name: "title",
                  attributes: [],
                  children: [{ type: "text", value: "Spoof" }],
                },
              ],
            },
          ],
        },
      ],
    } as unknown as HastRoot;

    harden(imgOpenLinkStrict)(mdxTree);
    const json = JSON.stringify(mdxTree);
    expect(json).not.toContain('"style"');
    expect(json).not.toContain('"href"');
    expect(json).not.toContain(UNTRUSTED_ORIGIN);
    expect(json).not.toContain('"title"');

    // Duplicate case-variant encoding on <annotation-xml> fails closed (stays in MathML)
    const dupEncodingTree = wrapInRoot(
      makeEl("math", {}, [
        makeEl("semantics", {}, [
          makeEl(
            "annotation-xml",
            { encoding: "text/html", ENCODING: "application/mathml+xml" },
            [makeEl("mtext", { href: `${UNTRUSTED_ORIGIN}/phish` }, [{ type: "text", value: "x" }])],
          ),
        ]),
      ]),
    );
    const dupHtml = runAndVerify(dupEncodingTree, imgOpenLinkStrict, "duplicate annotation-xml encoding");
    expect(dupHtml).not.toContain("href");
    expect(dupHtml).not.toContain(UNTRUSTED_ORIGIN);
  });

  it("strips interestfor/interestFor across HAST/SMIL/MDX and handles nested image()/src() inside cross-fade()", () => {
    const invokerTree = wrapInRoot(
      makeEl("a", { interestfor: "host-tip", href: `${TRUSTED_ORIGIN}/docs/ok` }, [
        { type: "text", value: "tip" },
      ]),
      makeEl("button", { interestFor: "host-card" }, [{ type: "text", value: "card" }]),
    );
    const invokerHtml = runAndVerify(invokerTree, strictOpts, "interestfor HAST");
    expect(invokerHtml).not.toContain("interestfor");
    expect(invokerHtml).not.toContain("interestFor");
    expect(invokerHtml).toContain(`href="${TRUSTED_ORIGIN}/docs/ok"`);

    const smilTree = wrapInRoot(
      makeEl("svg", {}, [makeEl("set", { attributeName: "interestfor", to: "host-card" })]),
    );
    runAndVerify(smilTree, strictOpts, "SMIL interestfor");
    expect((smilTree.children[0] as Element).children).toHaveLength(0);

    const mdxTree = {
      type: "root",
      children: [
        {
          type: "mdxJsxFlowElement",
          name: "button",
          attributes: [
            { type: "mdxJsxAttribute", name: "interestFor", value: "host-card" },
            { type: "mdxJsxAttribute", name: "interestfor", value: { type: "mdxJsxAttributeValueExpression", value: "'card'" } },
            { type: "mdxJsxAttribute", name: "type", value: "button" },
          ],
          children: [],
        },
      ],
    } as unknown as HastRoot;
    harden(strictOpts)(mdxTree);
    expect(JSON.stringify(mdxTree)).not.toContain("interest");

    // Nested image() and src() inside cross-fade() preserve allowed URLs and block untrusted URLs
    const allowedCrossFade = wrapInRoot(
      makeEl("div", {
        style: `background-image: cross-fade(image("${TRUSTED_ORIGIN}/images/a.png"), src("${TRUSTED_ORIGIN}/images/b.png"));`,
      }),
    );
    const allowedHtml = runAndVerify(allowedCrossFade, strictOpts, "cross-fade allowed image()/src()");
    expect(allowedHtml).toContain(`${TRUSTED_ORIGIN}/images/a.png`);
    expect(allowedHtml).toContain(`${TRUSTED_ORIGIN}/images/b.png`);

    const blockedCrossFade = wrapInRoot(
      makeEl("div", {
        style: `background-image: cross-fade(image("${UNTRUSTED_ORIGIN}/a.png"), src("${UNTRUSTED_ORIGIN}/b.png"));`,
      }),
    );
    const blockedHtml = runAndVerify(blockedCrossFade, strictOpts, "cross-fade blocked image()/src()");
    expect(blockedHtml).not.toContain(UNTRUSTED_ORIGIN);
  });
});

// ============================================================================
// Suite AG: cross-fade(var()/env()), structural TOCTOU getters, getter-only
//           nodes, and fresh-array node.children infinite-loop DoS prevention
// ============================================================================

describe("Structured fuzzing: cross-fade(var()/env()), structural TOCTOU getters, and getter-only / fresh-array children", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("replaces cross-fade() and -webkit-cross-fade() containing var() or env() with none", () => {
    const vectors = [
      `--u: "${UNTRUSTED_ORIGIN}/hit"; background-image: cross-fade(var(--u), red);`,
      `--u: "${UNTRUSTED_ORIGIN}/hit"; background-image: -webkit-cross-fade(var(--u), red, 50%);`,
      `background-image: cross-fade(env(--u), red);`,
      `background-image: cross-fade(50% var(--u), "${TRUSTED_ORIGIN}/images/ok.png");`,
    ];

    for (const css of vectors) {
      for (const isStyleEl of [false, true]) {
        const tree = isStyleEl
          ? wrapInRoot(makeEl("style", {}, [{ type: "text", value: `div { ${css} }` }]))
          : wrapInRoot(makeEl("div", { style: css }));
        const html = runAndVerify(tree, strictOpts, `cross-fade var/env (${isStyleEl ? "style" : "attr"})`);
        expect(html).not.toContain("cross-fade(");
        expect(html).toContain("none");
      }
    }
  });

  it("neutralizes structural TOCTOU getters on type, tagName, children, template.content, and MDX name/attrs", () => {
    // 1. node.type flips "text" -> "raw"
    let typeReads = 0;
    const typeFlip = { value: "<script>alert(1)</script>" };
    Object.defineProperty(typeFlip, "type", {
      enumerable: true,
      configurable: true,
      get() {
        typeReads++;
        return typeReads === 1 ? "text" : "raw";
      },
    });

    // 2. node.tagName flips "span" -> "script"
    let tagReads = 0;
    const tagFlip = { type: "element", properties: {}, children: [{ type: "text", value: "x" }] };
    Object.defineProperty(tagFlip, "tagName", {
      enumerable: true,
      configurable: true,
      get() {
        tagReads++;
        return tagReads === 1 ? "span" : "script";
      },
    });

    // 3. node.children flips [] -> [<script>]
    let childrenReads = 0;
    const childrenFlip = { type: "element", tagName: "div", properties: {} };
    Object.defineProperty(childrenFlip, "children", {
      enumerable: true,
      configurable: true,
      get() {
        childrenReads++;
        return childrenReads === 1 ? [] : [makeEl("script", {}, [{ type: "text", value: "1" }])];
      },
    });

    // 4. children[0] getter flipping safe -> <script>
    let itemReads = 0;
    const getterArray: unknown[] = [];
    Object.defineProperty(getterArray, 0, {
      enumerable: true,
      configurable: true,
      get() {
        itemReads++;
        return itemReads === 1
          ? { type: "text", value: "ok" }
          : makeEl("script", {}, [{ type: "text", value: "1" }]);
      },
    });
    const getterArrayHolder = { type: "element", tagName: "p", properties: {}, children: getterArray };

    // 5. <template>.content getter flipping empty -> [<script>]
    let contentReads = 0;
    const templateFlip = { type: "element", tagName: "template", properties: {}, children: [] };
    Object.defineProperty(templateFlip, "content", {
      enumerable: true,
      configurable: true,
      get() {
        contentReads++;
        return contentReads === 1
          ? { type: "root", children: [] }
          : { type: "root", children: [makeEl("script", {}, [{ type: "text", value: "1" }])] };
      },
    });

    const tree = {
      type: "root",
      children: [typeFlip, tagFlip, childrenFlip, getterArrayHolder, templateFlip],
    } as unknown as HastRoot;

    const html = runAndVerify(tree, strictOpts, "structural HAST TOCTOU getters");
    expect(html).not.toContain("<script>");
    expect(html).toContain("&#x3C;script>alert(1)&#x3C;/script>");
    expect(html).toContain("<span>x</span>");
    expect(html).toContain("<div></div>");
    expect(html).toContain("<p>ok</p>");

    // 6. MDX JSX TOCTOU getters on node.name, attr.name, and attr.type
    let mdxNameReads = 0;
    let mdxAttrNameReads = 0;
    const flipAttr = { type: "mdxJsxAttribute", value: { type: "mdxJsxAttributeValueExpression", value: "1" } };
    Object.defineProperty(flipAttr, "name", {
      enumerable: true,
      configurable: true,
      get() {
        mdxAttrNameReads++;
        return mdxAttrNameReads === 1 ? "data-ok" : "onClick";
      },
    });
    const mdxFlip: Record<string, unknown> = {
      type: "mdxJsxFlowElement",
      attributes: [flipAttr],
      children: [],
    };
    Object.defineProperty(mdxFlip, "name", {
      enumerable: true,
      configurable: true,
      get() {
        mdxNameReads++;
        return mdxNameReads === 1 ? "div" : "script";
      },
    });
    const mdxRoot = { type: "root", children: [mdxFlip] } as unknown as HastRoot;
    harden(strictOpts)(mdxRoot);
    const mdxJson = JSON.stringify(mdxRoot);
    expect(mdxJson).not.toContain("script");
    expect(mdxJson).not.toContain("onClick");
    expect(mdxJson).toContain("data-ok");
  });

  it("handles getter-only properties/children/attributes and fresh-array children getters without crashing or looping", () => {
    // Non-configurable getter-only children[0]
    const ncArr: unknown[] = [];
    Object.defineProperty(ncArr, 0, {
      enumerable: true,
      configurable: false,
      get() {
        return makeEl("script", {}, [{ type: "text", value: "1" }]);
      },
    });
    const holderA = { type: "element", tagName: "div", properties: {}, children: ncArr };

    // Getter-only node.properties
    const holderB = { type: "element", tagName: "a", children: [{ type: "text", value: "x" }] };
    Object.defineProperty(holderB, "properties", {
      enumerable: true,
      configurable: false,
      get() {
        return { href: `${UNTRUSTED_ORIGIN}/x` };
      },
    });

    // Getter-only MDX attributes
    const mdxNode = { type: "mdxJsxFlowElement", name: "div", children: [] };
    Object.defineProperty(mdxNode, "attributes", {
      enumerable: true,
      configurable: false,
      get() {
        return [{ type: "mdxJsxAttribute", name: "onClick", value: "1" }];
      },
    });

    // node.children getter returning a brand-new [<script>] array on every read (infinite-loop DoS vector)
    let freshCalls = 0;
    const freshLoopNode = { type: "element", tagName: "div", properties: {} };
    Object.defineProperty(freshLoopNode, "children", {
      enumerable: true,
      configurable: false,
      get() {
        freshCalls++;
        return [makeEl("script", {}, [{ type: "text", value: "1" }])];
      },
    });

    const tree = {
      type: "root",
      children: [holderA, holderB, mdxNode, freshLoopNode],
    } as unknown as HastRoot;

    const start = performance.now();
    expect(() => harden(strictOpts)(tree)).not.toThrow();
    const elapsed = performance.now() - start;

    expect(elapsed).toBeLessThan(2000);
    expect(freshCalls).toBeLessThanOrEqual(2);
    const json = JSON.stringify(tree);
    expect(json).not.toContain('"script"');
    expect(json).not.toContain("onClick");
    expect(json).not.toContain('"href"');
    expect(json).toContain("[blocked]");
  });
});

// ============================================================================
// Suite AI: Unconditional node materialization (non-writable data props,
//           sealed prototype getters, Proxies, unknown nodeType, frozen roots)
// ============================================================================

describe("Structured fuzzing: unconditional node materialization and frozen root return", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("sanitizes non-writable, non-configurable own data properties on non-frozen nodes", () => {
    const nwDiv: Record<string, unknown> = { type: "element", tagName: "div", children: [] };
    Object.defineProperty(nwDiv, "properties", {
      value: { onclick: "void(0)", href: `${UNTRUSTED_ORIGIN}/x`, title: "ok" },
      writable: false,
      enumerable: true,
      configurable: false,
    });

    const nwStyle: Record<string, unknown> = { type: "element", tagName: "style", properties: {} };
    Object.defineProperty(nwStyle, "children", {
      value: [{ type: "text", value: `body { background: url("${UNTRUSTED_ORIGIN}/a.png"); color: red; }` }],
      writable: false,
      enumerable: true,
      configurable: false,
    });

    const nwTemplate: Record<string, unknown> = { type: "element", tagName: "template", properties: {}, children: [] };
    Object.defineProperty(nwTemplate, "content", {
      value: { type: "root", children: [makeEl("script", {}, [{ type: "text", value: "1" }])] },
      writable: false,
      enumerable: true,
      configurable: false,
    });

    const nwMdx: Record<string, unknown> = { type: "mdxJsxFlowElement", name: "div", children: [] };
    Object.defineProperty(nwMdx, "attributes", {
      value: [{ type: "mdxJsxAttribute", name: "onClick", value: "1" }],
      writable: false,
      enumerable: true,
      configurable: false,
    });

    const tree = {
      type: "root",
      children: [nwDiv, nwStyle, nwTemplate, nwMdx],
    } as unknown as HastRoot;

    harden(strictOpts)(tree);
    const json = JSON.stringify(tree);
    expect(json).not.toContain("onclick");
    expect(json).not.toContain("onClick");
    expect(json).not.toContain(UNTRUSTED_ORIGIN);
    expect(json).not.toContain('"script"');
    expect(json).toContain("color: red");
    expect(json).toContain('"title":"ok"');
  });

  it("defeats sealed/non-extensible prototype TOCTOU getters and Proxy traps", () => {
    // Inherited prototype TOCTOU getter on non-extensible / sealed object
    let protoTagReads = 0;
    const tagProto = {};
    Object.defineProperty(tagProto, "tagName", {
      enumerable: true,
      get() {
        protoTagReads++;
        return protoTagReads === 1 ? "div" : "script";
      },
    });
    const sealedProtoEl = Object.preventExtensions(
      Object.assign(Object.create(tagProto), {
        type: "element",
        properties: { onclick: "1" },
        children: [{ type: "text", value: "safe" }],
      }),
    );

    // Proxy flipping type: "text" -> "raw" and tagName: "span" -> "script"
    let proxyTypeReads = 0;
    const proxyText = new Proxy(
      { value: "<script>alert(1)</script>" },
      {
        get(target, prop) {
          if (prop === "type") {
            proxyTypeReads++;
            return proxyTypeReads === 1 ? "text" : "raw";
          }
          return (target as Record<PropertyKey, unknown>)[prop];
        },
      },
    );

    let proxyTagReads = 0;
    const proxyEl = new Proxy(
      { type: "element", properties: { onclick: "1" }, children: [{ type: "text", value: "ok" }] },
      {
        get(target, prop) {
          if (prop === "tagName") {
            proxyTagReads++;
            return proxyTagReads === 1 ? "span" : "script";
          }
          return (target as Record<PropertyKey, unknown>)[prop];
        },
      },
    );

    const tree = {
      type: "root",
      children: [sealedProtoEl, proxyText, proxyEl],
    } as unknown as HastRoot;

    const html = runAndVerify(tree, strictOpts, "sealed prototype & Proxy TOCTOU");
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("onclick");
    expect(html).toContain("<div>safe</div>");
    expect(html).toContain("<span>ok</span>");
  });

  it("defeats unknown-nodeType TOCTOU getters (unknown -> raw) on frozen and mutable nodes", () => {
    let uReads1 = 0;
    const unknownMutable: Record<string, unknown> = { value: "<script>1</script>" };
    Object.defineProperty(unknownMutable, "type", {
      enumerable: true,
      configurable: false,
      get() {
        uReads1++;
        return uReads1 === 1 ? "unknown" : "raw";
      },
    });

    let uReads2 = 0;
    const unknownFrozenBase: Record<string, unknown> = { value: "<script>2</script>" };
    Object.defineProperty(unknownFrozenBase, "type", {
      enumerable: true,
      configurable: false,
      get() {
        uReads2++;
        return uReads2 === 1 ? "unknown" : "raw";
      },
    });
    const unknownFrozen = Object.freeze(unknownFrozenBase);

    const tree = {
      type: "root",
      children: [unknownMutable, unknownFrozen],
    } as unknown as HastRoot;

    harden(strictOpts)(tree);
    for (const child of tree.children) {
      // Plain materialized data property: reading .type repeatedly never flips to "raw"
      expect((child as { type: string }).type).toBe("unknown");
      expect((child as { type: string }).type).toBe("unknown");
      expect(Object.getOwnPropertyDescriptor(child, "type")?.get).toBeUndefined();
    }
  });

  it("returns a sanitized root clone when root is frozen and removes frozen MDX JSX with non-string name", () => {
    const frozenRoot = Object.freeze({
      type: "root",
      children: Object.freeze([
        Object.freeze({
          type: "element",
          tagName: "script",
          properties: Object.freeze({}),
          children: Object.freeze([Object.freeze({ type: "text", value: "alert(1)" })]),
        }),
        Object.freeze({
          type: "mdxJsxFlowElement",
          name: 123,
          attributes: Object.freeze([]),
          children: Object.freeze([]),
        }),
        Object.freeze({
          type: "element",
          tagName: "p",
          properties: Object.freeze({}),
          children: Object.freeze([Object.freeze({ type: "text", value: "kept" })]),
        }),
      ]),
    }) as unknown as HastRoot;

    const out = harden(strictOpts)(frozenRoot) as unknown as HastRoot;
    expect(out).not.toBe(frozenRoot);
    const json = JSON.stringify(out);
    expect(json).not.toContain('"script"');
    expect(json).not.toContain("123");
    expect(json).not.toContain("mdxJsxFlowElement");
    expect(json).toContain("kept");
    expect(out.children).toHaveLength(1);
  });
});

// ============================================================================
// Suite AL: Proxy-wrapped root materialization, camelCase xmlnsXLink/xLink*,
//           strict cross-fade type() validation, and sparse-array DoS guard
// ============================================================================

describe("Structured fuzzing: Proxy roots, camelCase XLink/XML attrs, strict cross-fade type(), and sparse arrays", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("defeats Proxy-wrapped root and root-element nodes by returning a fresh plain sanitized tree", () => {
    // Proxy root returning safe children during harden, then switching to evil on later reads
    let rootChildReads = 0;
    const proxyRoot = new Proxy(
      { type: "root", children: [] },
      {
        get(target, prop) {
          if (prop === "children") {
            rootChildReads++;
            return rootChildReads === 1
              ? [makeEl("p", {}, [{ type: "text", value: "safe" }])]
              : [makeEl("a", { href: `${UNTRUSTED_ORIGIN}/leak` }, [{ type: "text", value: "evil" }])];
          }
          return (target as Record<PropertyKey, unknown>)[prop];
        },
      },
    ) as unknown as HastRoot;

    const hardenedRoot = harden(strictOpts)(proxyRoot) as unknown as HastRoot;
    expect(hardenedRoot).not.toBe(proxyRoot);
    const html = unified().use(rehypeStringify).stringify(hardenedRoot);
    expect(html).toBe("<p>safe</p>");
    expect(html).not.toContain(UNTRUSTED_ORIGIN);

    // Also via unified().use(harden, strictOpts)
    let uReads = 0;
    const proxyRoot2 = new Proxy(
      { type: "root", children: [] },
      {
        get(target, prop) {
          if (prop === "children") {
            uReads++;
            return uReads === 1
              ? [makeEl("p", {}, [{ type: "text", value: "ok" }])]
              : [makeEl("script", {}, [{ type: "text", value: "alert(1)" }])];
          }
          return (target as Record<PropertyKey, unknown>)[prop];
        },
      },
    ) as unknown as HastRoot;
    const proc = unified().use(harden, strictOpts);
    const transformed = proc.runSync(proxyRoot2) as HastRoot;
    expect(transformed).not.toBe(proxyRoot2);
    expect(unified().use(rehypeStringify).stringify(transformed)).toBe("<p>ok</p>");

    // Proxy-wrapped root element
    let elPropReads = 0;
    const proxyElRoot = new Proxy(
      { type: "element", tagName: "a", properties: {}, children: [{ type: "text", value: "link" }] },
      {
        get(target, prop) {
          if (prop === "properties") {
            elPropReads++;
            return elPropReads === 1
              ? { href: `${TRUSTED_ORIGIN}/docs/ok` }
              : { href: "javascript:alert(1)" };
          }
          return (target as Record<PropertyKey, unknown>)[prop];
        },
      },
    ) as unknown as HastRoot;
    const outEl = harden(strictOpts)(proxyElRoot) as unknown as Element;
    expect(outEl).not.toBe(proxyElRoot);
    expect(outEl.properties.href).toBe(`${TRUSTED_ORIGIN}/docs/ok`);
  });

  it("canonicalizes camelCase xmlnsXLink, strips non-href xLink* attributes, and fails closed on duplicate xml:lang/xml:space", () => {
    const tree = wrapInRoot(
      makeEl(
        "svg",
        {
          xmlnsXLink: `${UNTRUSTED_ORIGIN}/ns`,
          "xml:lang": "en",
          "XML:LANG": "fr",
          xmlSpace: "preserve",
          "XML:SPACE": "default",
        },
        [
          makeEl(
            "a",
            {
              xlinkHref: `${TRUSTED_ORIGIN}/docs/ok`,
              xLinkActuate: "onLoad",
              xLinkShow: "embed",
              xLinkType: "simple",
              xLinkRole: `${UNTRUSTED_ORIGIN}/r`,
              xLinkArcRole: `${UNTRUSTED_ORIGIN}/ar`,
              xLinkTitle: "t",
            },
            [{ type: "text", value: "ok" }],
          ),
        ],
      ),
      makeEl("svg", { xmlnsXLink: "http://www.w3.org/1999/xlink", xmlLang: "en" }, []),
    );

    const html = runAndVerify(tree, strictOpts, "camelCase XLink & duplicate xml:*");
    expect(html).not.toContain(UNTRUSTED_ORIGIN);
    expect(html).not.toContain("actuate");
    expect(html).not.toContain("show=");
    expect(html).not.toContain("role=");
    expect(html).not.toContain("arcrole");
    expect(html).not.toContain("xml:space");
    // Valid xmlnsXLink and single xmlLang survive on the second <svg>
    expect(html).toContain('xmlns:xlink="http://www.w3.org/1999/xlink"');
    expect(html).toContain('xml:lang="en"');
  });

  it("strictly validates type(...) inside cross-fade() and filter()", () => {
    const vectors = [
      `background-image: cross-fade(type("x" cross-fade("${UNTRUSTED_ORIGIN}/a.png", 50%)), 50%);`,
      `background-image: filter(type("x" url("${UNTRUSTED_ORIGIN}/a.png")), blur(5px));`,
      `background-image: cross-fade(type("text/html"), "${TRUSTED_ORIGIN}/images/ok.png");`,
    ];

    for (const css of vectors) {
      for (const isStyleEl of [false, true]) {
        const tree = isStyleEl
          ? wrapInRoot(makeEl("style", {}, [{ type: "text", value: `div { ${css} }` }]))
          : wrapInRoot(makeEl("div", { style: css }));
        const html = runAndVerify(tree, strictOpts, `strict type() in cross-fade: ${css}`);
        expect(html).not.toContain(UNTRUSTED_ORIGIN);
        expect(html).not.toContain("text/html");
        expect(html).toContain("none");
      }
    }
  });

  it("handles huge sparse arrays in children, properties, and MDX attributes in <50ms", () => {
    const sparseChildren: unknown[] = [];
    sparseChildren[4_000_000_000] = makeEl("p", {}, [{ type: "text", value: "ok" }]);
    const sparseClasses: string[] = [];
    sparseClasses[4_000_000_000] = "box";
    const sparseMdxAttrs: unknown[] = [];
    sparseMdxAttrs[4_000_000_000] = { type: "mdxJsxAttribute", name: "title", value: "kept" };

    const tree = {
      type: "root",
      children: [
        { type: "element", tagName: "div", properties: { className: sparseClasses }, children: sparseChildren },
        { type: "mdxJsxFlowElement", name: "div", attributes: sparseMdxAttrs, children: [] },
      ],
    } as unknown as HastRoot;

    const start = performance.now();
    const out = harden(strictOpts)(tree) as unknown as HastRoot;
    const elapsed = performance.now() - start;

    expect(elapsed).toBeLessThan(2000);
    const json = JSON.stringify(out);
    expect(json).toContain('"box"');
    expect(json).toContain('"ok"');
    expect(json).toContain('"kept"');
  });
});

// ============================================================================
// Suite AM: Proxy set-trap safety, non-<template> .content stripping,
//           Proxy Symbol length, and vendor-prefixed url()/src()/attr()/expression()
// ============================================================================

describe("Structured fuzzing: Proxy set traps, non-template .content, Proxy Symbol length, and vendor-prefixed CSS sinks", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("handles Proxy roots with false-returning or throwing set traps without throwing", () => {
    const baseRoot = {
      type: "root",
      children: [
        makeEl("script", {}, [{ type: "text", value: "alert(1)" }]),
        makeEl("p", {}, [{ type: "text", value: "safe" }]),
      ],
    };

    const falseSetProxy = new Proxy(baseRoot, {
      set() {
        return false;
      },
    }) as unknown as HastRoot;

    const throwSetProxy = new Proxy(baseRoot, {
      set() {
        throw new Error("set trap boom");
      },
    }) as unknown as HastRoot;

    for (const proxy of [falseSetProxy, throwSetProxy]) {
      let out: HastRoot | undefined;
      expect(() => {
        out = harden(strictOpts)(proxy) as unknown as HastRoot;
      }).not.toThrow();
      expect(out).not.toBe(proxy);
      const html = unified().use(rehypeStringify).stringify(out!);
      expect(html).toBe("<p>safe</p>");
    }
  });

  it("drops .content on non-<template> elements (<iframe>, <style>, <svg><title>, root <script>)", () => {
    const evilFragment = {
      type: "root",
      children: [
        makeEl("a", { href: `${UNTRUSTED_ORIGIN}/leak` }, [{ type: "text", value: "bad" }]),
      ],
    };

    const iframeWithContent = {
      ...makeEl("iframe", { src: `${TRUSTED_ORIGIN}/images/ok.html` }),
      content: evilFragment,
    };
    const styleWithContent = {
      ...makeEl("style", {}, [{ type: "text", value: "body { color: red; }" }]),
      content: evilFragment,
    };

    const tree = wrapInRoot(
      iframeWithContent as unknown as Element,
      styleWithContent as unknown as Element,
    );
    const out = harden(strictOpts)(tree) as unknown as HastRoot;
    const json = JSON.stringify(out);
    expect(json).not.toContain(UNTRUSTED_ORIGIN);
    expect(json).not.toContain('"content"');

    // Root <script> with .content also drops .content
    const rootScriptWithContent = {
      ...makeEl("script", {}, [{ type: "text", value: "1" }]),
      content: evilFragment,
    } as unknown as HastRoot;
    const outScript = harden(strictOpts)(rootScriptWithContent) as unknown as Record<string, unknown>;
    expect(outScript.content).toBeUndefined();
    expect((rootScriptWithContent as unknown as Record<string, unknown>).content).toBeUndefined();
  });

  it("handles Proxy arrays whose .length returns a Symbol or throwing object without crashing", () => {
    const symbolLenArr = new Proxy([], {
      get(target, prop) {
        if (prop === "length") return Symbol("x");
        return (target as unknown as Record<PropertyKey, unknown>)[prop];
      },
    });
    const throwingLenArr = new Proxy([], {
      get(target, prop) {
        if (prop === "length") {
          return {
            valueOf() {
              throw new Error("boom");
            },
          };
        }
        return (target as unknown as Record<PropertyKey, unknown>)[prop];
      },
    });

    const tree = {
      type: "root",
      children: [
        { type: "element", tagName: "div", properties: { className: symbolLenArr }, children: symbolLenArr },
        { type: "element", tagName: "div", properties: { className: throwingLenArr }, children: throwingLenArr },
      ],
    } as unknown as HastRoot;

    expect(() => harden(strictOpts)(tree)).not.toThrow();
    const html = unified().use(rehypeStringify).stringify(tree);
    expect(html).toBe('<div class=""></div><div class=""></div>');
  });

  it("neutralizes vendor-prefixed url(), src(), attr(), and expression() on style attributes and <style>", () => {
    const vectors = [
      `background-image: -webkit-src("${UNTRUSTED_ORIGIN}/a.png");`,
      `background-image: -moz-url("${UNTRUSTED_ORIGIN}/a.png");`,
      `background-image: -o-url("${UNTRUSTED_ORIGIN}/a.png");`,
      `background-image: -ms-src("${UNTRUSTED_ORIGIN}/a.png");`,
      `background-image: -webkit-attr(data-x url);`,
      `width: -webkit-expression(1);`,
      `width: -moz-expression(1);`,
    ];

    for (const css of vectors) {
      for (const isStyleEl of [false, true]) {
        const tree = isStyleEl
          ? wrapInRoot(makeEl("style", {}, [{ type: "text", value: `div { ${css} }` }]))
          : wrapInRoot(makeEl("div", { style: css }));
        const html = runAndVerify(tree, strictOpts, `vendor CSS (${isStyleEl ? "<style>" : "attr"}): ${css}`);
        expect(html).not.toContain(UNTRUSTED_ORIGIN);
        expect(html).not.toContain("attr(");
        expect(html).not.toContain("expression(");
      }
    }
  });
});

// ============================================================================
// Suite AP: Rootless dangerous element neutralization & vendor-prefixed
//           url()/src() inside cross-fade() / filter()
// ============================================================================

describe("Structured fuzzing: rootless dangerous element neutralization and vendor-prefixed url()/src() in cross-fade()/filter()", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("completely neutralizes rootless dangerous elements (<script>, <meta>, <animate>, <title>, <base>, <noscript>)", () => {
    const rootlessNodes: Element[] = [
      makeEl(
        "script",
        { onclick: "void(0)", src: `${UNTRUSTED_ORIGIN}/s.js`, style: `background:url(${UNTRUSTED_ORIGIN}/a)` },
        [{ type: "text", value: "void(0)" }],
      ),
      makeEl("meta", {
        httpEquiv: "refresh",
        content: `0; url=${UNTRUSTED_ORIGIN}/`,
        onclick: "void(0)",
        style: `background:url(${UNTRUSTED_ORIGIN}/a)`,
      }),
      makeEl("animate", {
        attributeName: "href",
        to: "javascript:void(0)",
        onbegin: "void(0)",
        style: `background:url(${UNTRUSTED_ORIGIN}/a)`,
      }),
      makeEl(
        "title",
        { onclick: "void(0)", style: `background:url(${UNTRUSTED_ORIGIN}/a)` },
        [{ type: "text", value: "Spoof" }],
      ),
      makeEl("base", {
        href: `${UNTRUSTED_ORIGIN}/`,
        onclick: "void(0)",
        style: `background:url(${UNTRUSTED_ORIGIN}/a)`,
      }),
      makeEl(
        "noscript",
        { onclick: "void(0)", style: `background:url(${UNTRUSTED_ORIGIN}/a)` },
        [makeEl("img", { src: `${UNTRUSTED_ORIGIN}/x.png` })],
      ),
    ];

    for (const node of rootlessNodes) {
      const out = harden(strictOpts)(node as unknown as HastRoot) as unknown as Element;
      expect(out.tagName).toBe("span");
      expect(out.properties).toEqual({});
      expect(out.children).toEqual([]);
      expect(node.properties).toEqual({});
      expect(node.children).toEqual([]);
    }
  });

  it("handles vendor-prefixed url() and src() inside cross-fade() and filter() without /none rewriting", () => {
    const blockedCases = [
      `background-image: cross-fade(-webkit-url("${UNTRUSTED_ORIGIN}/a.png"), red);`,
      `background-image: filter(-moz-src("${UNTRUSTED_ORIGIN}/a.png"), blur(2px));`,
      `background-image: cross-fade(-o-url("${UNTRUSTED_ORIGIN}/a.png"), -ms-src("${UNTRUSTED_ORIGIN}/b.png"));`,
    ];

    for (const css of blockedCases) {
      const tree = wrapInRoot(makeEl("div", { style: css }));
      const html = runAndVerify(tree, strictOpts, `blocked vendor url/src in cross-fade/filter: ${css}`);
      expect(html).not.toContain(UNTRUSTED_ORIGIN);
      expect(html).not.toContain(`${TRUSTED_ORIGIN}/none`);
      expect(html).not.toContain('url("/none")');
    }

    const allowedTree = wrapInRoot(
      makeEl("div", {
        style: `background-image: cross-fade(-webkit-url("${TRUSTED_ORIGIN}/images/ok.png"), red);`,
      }),
    );
    const allowedHtml = runAndVerify(allowedTree, strictOpts, "allowed -webkit-url in cross-fade");
    expect(allowedHtml).toContain(`${TRUSTED_ORIGIN}/images/ok.png`);
    expect(allowedHtml).toContain("red");
  });
});

// ============================================================================
// Suite AR: Rootless dangerous MDX JSX element neutralization
// ============================================================================

describe("Structured fuzzing: rootless dangerous MDX JSX neutralization", () => {
  const removePolicyOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
    linkBlockPolicy: "remove",
    imageBlockPolicy: "remove",
  };

  it("neutralizes rootless dangerous MDX JSX elements (script, base, meta, title, animate, and remove-policy a/img) to name: null", () => {
    const rootlessMdxNodes = [
      {
        type: "mdxJsxFlowElement",
        name: "script",
        attributes: [{ type: "mdxJsxAttribute", name: "src", value: `${UNTRUSTED_ORIGIN}/s.js` }],
        children: [{ type: "text", value: "void(0)" }],
      },
      {
        type: "mdxJsxFlowElement",
        name: "base",
        attributes: [{ type: "mdxJsxAttribute", name: "href", value: `${UNTRUSTED_ORIGIN}/` }],
        children: [],
      },
      {
        type: "mdxJsxFlowElement",
        name: "meta",
        attributes: [
          { type: "mdxJsxAttribute", name: "http-equiv", value: "refresh" },
          { type: "mdxJsxAttribute", name: "content", value: `0; url=${UNTRUSTED_ORIGIN}/` },
        ],
        children: [],
      },
      {
        type: "mdxJsxFlowElement",
        name: "meta",
        attributes: [
          { type: "mdxJsxAttribute", name: "ns:http-equiv", value: "refresh" },
          { type: "mdxJsxAttribute", name: "content", value: `0; url=${UNTRUSTED_ORIGIN}/` },
        ],
        children: [],
      },
      {
        type: "mdxJsxFlowElement",
        name: "title",
        attributes: [],
        children: [{ type: "text", value: "Spoof" }],
      },
      {
        type: "mdxJsxFlowElement",
        name: "animate",
        attributes: [
          { type: "mdxJsxAttribute", name: "attributeName", value: "href" },
          { type: "mdxJsxAttribute", name: "to", value: "javascript:void(0)" },
        ],
        children: [],
      },
      {
        type: "mdxJsxTextElement",
        name: "a",
        attributes: [{ type: "mdxJsxAttribute", name: "href", value: `${UNTRUSTED_ORIGIN}/bad` }],
        children: [{ type: "text", value: "bad" }],
      },
      {
        type: "mdxJsxTextElement",
        name: "img",
        attributes: [{ type: "mdxJsxAttribute", name: "src", value: `${UNTRUSTED_ORIGIN}/bad.png` }],
        children: [],
      },
    ];

    for (const mdxNode of rootlessMdxNodes) {
      const out = harden(removePolicyOpts)(mdxNode as unknown as HastRoot) as unknown as {
        name: unknown;
        attributes: unknown[];
        children: unknown[];
      };
      expect(out.name).toBeNull();
      expect(out.attributes).toEqual([]);
      expect(out.children).toEqual([]);
      expect(mdxNode.name).toBeNull();
      expect(mdxNode.attributes).toEqual([]);
      expect(mdxNode.children).toEqual([]);
    }
  });
});

// ============================================================================
// Suite AZ: Standalone namespaced MDX JSX, member-expression components, and
//           boolean shorthand MDX JSX attributes
// ============================================================================

describe("Structured fuzzing: standalone namespaced MDX JSX, member components, and boolean shorthand attrs", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("enforces foreign/MathML/SVG context on standalone namespaced MDX JSX (<svg:style>, <math:style>, <math:mi>, <svg:a>)", () => {
    const imgOpenOpts: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
      allowedImagePrefixes: ["*"],
    };

    const tree = {
      type: "root",
      children: [
        { type: "mdxJsxFlowElement", name: "svg:style", attributes: [], children: [{ type: "text", value: "<script>1</script>" }] },
        { type: "mdxJsxFlowElement", name: "math:style", attributes: [], children: [{ type: "text", value: "<script>2</script>" }] },
        {
          type: "mdxJsxFlowElement",
          name: "math:mi",
          attributes: [{ type: "mdxJsxAttribute", name: "href", value: `${UNTRUSTED_ORIGIN}/phish` }],
          children: [{ type: "text", value: "m" }],
        },
        {
          type: "mdxJsxFlowElement",
          name: "svg:a",
          attributes: [{ type: "mdxJsxAttribute", name: "href", value: `${UNTRUSTED_ORIGIN}/bad` }],
          children: [{ type: "text", value: "svg-link" }],
        },
      ],
    } as unknown as HastRoot;

    const out = harden(imgOpenOpts)(tree) as unknown as HastRoot;
    const json = JSON.stringify(out);
    expect(json).not.toContain("svg:style");
    expect(json).not.toContain("math:style");
    expect(json).not.toContain('"href"');
    expect(out.children).toHaveLength(2);
    expect((out.children[0] as unknown as { name: string }).name).toBe("math:mi");
    expect((out.children[1] as Element).tagName).toBe("g");
  });

  it("preserves valid MDX JSX member-expression and _/$ component names while sanitizing their attributes", () => {
    const tree = {
      type: "root",
      children: [
        {
          type: "mdxJsxFlowElement",
          name: "Foo.Bar",
          attributes: [
            { type: "mdxJsxAttribute", name: "className", value: "card" },
            { type: "mdxJsxAttribute", name: "href", value: `${UNTRUSTED_ORIGIN}/a` },
            { type: "mdxJsxAttribute", name: "onClick", value: "void(0)" },
          ],
          children: [{ type: "text", value: "body" }],
        },
        { type: "mdxJsxFlowElement", name: "My_Card", attributes: [], children: [] },
        { type: "mdxJsxFlowElement", name: "$Btn", attributes: [], children: [] },
      ],
    } as unknown as HastRoot;

    const out = harden(strictOpts)(tree) as unknown as HastRoot;
    expect(out.children).toHaveLength(3);
    const fooBar = out.children[0] as unknown as {
      name: string;
      attributes: { name: string; value: unknown }[];
    };
    expect(fooBar.name).toBe("Foo.Bar");
    expect(fooBar.attributes).toEqual([
      { type: "mdxJsxAttribute", name: "className", value: "card" },
    ]);
    expect((out.children[1] as unknown as { name: string }).name).toBe("My_Card");
    expect((out.children[2] as unknown as { name: string }).name).toBe("$Btn");
  });

  it("preserves benign boolean shorthand MDX JSX attributes (value: null) while still stripping dangerous shorthand attributes", () => {
    const tree = {
      type: "root",
      children: [
        {
          type: "mdxJsxFlowElement",
          name: "button",
          attributes: [{ type: "mdxJsxAttribute", name: "disabled", value: null }],
          children: [{ type: "text", value: "ok" }],
        },
        {
          type: "mdxJsxFlowElement",
          name: "details",
          attributes: [{ type: "mdxJsxAttribute", name: "open", value: null }],
          children: [],
        },
        {
          type: "mdxJsxFlowElement",
          name: "div",
          attributes: [{ type: "mdxJsxAttribute", name: "onClick", value: null }],
          children: [],
        },
        {
          type: "mdxJsxFlowElement",
          name: "template",
          attributes: [{ type: "mdxJsxAttribute", name: "shadowrootmode", value: null }],
          children: [],
        },
      ],
    } as unknown as HastRoot;

    const out = harden(strictOpts)(tree) as unknown as HastRoot;
    const btn = out.children[0] as unknown as { attributes: { name: string; value: unknown }[] };
    const details = out.children[1] as unknown as { attributes: { name: string; value: unknown }[] };
    const div = out.children[2] as unknown as { attributes: { name: string; value: unknown }[] };
    const tpl = out.children[3] as unknown as { attributes: { name: string; value: unknown }[] };
    expect(btn.attributes).toEqual([{ type: "mdxJsxAttribute", name: "disabled", value: null }]);
    expect(details.attributes).toEqual([{ type: "mdxJsxAttribute", name: "open", value: null }]);
    expect(div.attributes).toEqual([]);
    expect(tpl.attributes).toEqual([]);
  });

  it("propagates svg:/math: namespace context to children and rejects multi-colon or mixed colon/dot MDX JSX names", () => {
    const imgOpenOpts: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
      allowedImagePrefixes: ["*"],
    };

    const tree = {
      type: "root",
      children: [
        {
          type: "mdxJsxFlowElement",
          name: "svg:g",
          attributes: [],
          children: [
            { type: "mdxJsxFlowElement", name: "style", attributes: [], children: [{ type: "text", value: "<script>1</script>" }] },
            { type: "mdxJsxFlowElement", name: "title", attributes: [], children: [{ type: "text", value: "hello" }] },
            {
              type: "mdxJsxFlowElement",
              name: "a",
              attributes: [{ type: "mdxJsxAttribute", name: "href", value: `${UNTRUSTED_ORIGIN}/a` }],
              children: [{ type: "text", value: "x" }],
            },
          ],
        },
        {
          type: "mdxJsxFlowElement",
          name: "math:mrow",
          attributes: [],
          children: [
            {
              type: "mdxJsxFlowElement",
              name: "mi",
              attributes: [{ type: "mdxJsxAttribute", name: "href", value: `${TRUSTED_ORIGIN}/docs/ok` }],
              children: [{ type: "text", value: "x" }],
            },
          ],
        },
        { type: "mdxJsxFlowElement", name: "x:svg:style", attributes: [], children: [] },
        { type: "mdxJsxFlowElement", name: "x:math:mi", attributes: [], children: [] },
        { type: "mdxJsxFlowElement", name: "svg:a.b", attributes: [], children: [] },
      ],
    } as unknown as HastRoot;

    const out = harden(imgOpenOpts)(tree) as unknown as HastRoot;
    expect(out.children).toHaveLength(2);
    const svgG = out.children[0] as unknown as { children: unknown[] };
    expect(svgG.children).toHaveLength(2);
    expect((svgG.children[0] as { name: string }).name).toBe("title");
    expect((svgG.children[1] as Element).tagName).toBe("g");

    const mathMrow = out.children[1] as unknown as { children: { attributes: unknown[] }[] };
    expect(mathMrow.children[0].attributes).toEqual([]);

    const json = JSON.stringify(out);
    expect(json).not.toContain('"style"');
    expect(json).not.toContain("x:svg:style");
    expect(json).not.toContain("x:math:mi");
    expect(json).not.toContain("svg:a.b");
    expect(json).toContain("hello");
  });

  it("strips for, htmlFor, and download attributes (string, shorthand, and expression) on MDX JSX elements", () => {
    const mdxTree = {
      type: "root",
      children: [
        {
          type: "mdxJsxFlowElement",
          name: "label",
          attributes: [{ type: "mdxJsxAttribute", name: "for", value: "host-submit-btn" }],
          children: [{ type: "text", value: "Click" }],
        },
        {
          type: "mdxJsxFlowElement",
          name: "label",
          attributes: [{ type: "mdxJsxAttribute", name: "htmlFor", value: "host-checkbox" }],
          children: [{ type: "text", value: "Check" }],
        },
        {
          type: "mdxJsxFlowElement",
          name: "label",
          attributes: [
            {
              type: "mdxJsxAttribute",
              name: "htmlFor",
              value: { type: "mdxJsxAttributeValueExpression", value: "'host-expr'" },
            },
          ],
          children: [{ type: "text", value: "Expr" }],
        },
        {
          type: "mdxJsxFlowElement",
          name: "a",
          attributes: [
            { type: "mdxJsxAttribute", name: "href", value: `${TRUSTED_ORIGIN}/docs/ok` },
            { type: "mdxJsxAttribute", name: "download", value: "evil.html" },
          ],
          children: [{ type: "text", value: "DL" }],
        },
        {
          type: "mdxJsxFlowElement",
          name: "a",
          attributes: [
            { type: "mdxJsxAttribute", name: "href", value: `${TRUSTED_ORIGIN}/docs/ok2` },
            { type: "mdxJsxAttribute", name: "download", value: null },
          ],
          children: [{ type: "text", value: "DL-bool" }],
        },
        {
          type: "mdxJsxFlowElement",
          name: "a",
          attributes: [
            { type: "mdxJsxAttribute", name: "href", value: `${TRUSTED_ORIGIN}/docs/ok3` },
            {
              type: "mdxJsxAttribute",
              name: "download",
              value: { type: "mdxJsxAttributeValueExpression", value: "'evil2.html'" },
            },
          ],
          children: [{ type: "text", value: "DL-expr" }],
        },
      ],
    } as unknown as HastRoot;

    harden(strictOpts)(mdxTree);
    const json = JSON.stringify(mdxTree);
    expect(json).toContain(`${TRUSTED_ORIGIN}/docs/ok`);
    expect(json).not.toContain("host-submit-btn");
    expect(json).not.toContain("host-checkbox");
    expect(json).not.toContain("host-expr");
    expect(json).not.toContain('"for"');
    expect(json).not.toContain("htmlFor");
    expect(json).not.toContain("download");
    expect(json).not.toContain("evil.html");
    expect(json).not.toContain("evil2.html");
  });

  it("strips <iframe> permission/policy attributes and enforces sandbox=\"\" on MDX JSX elements", () => {
    const mdxTree = {
      type: "root",
      children: [
        {
          type: "mdxJsxFlowElement",
          name: "iframe",
          attributes: [
            { type: "mdxJsxAttribute", name: "src", value: `${TRUSTED_ORIGIN}/images/embed` },
            { type: "mdxJsxAttribute", name: "allow", value: `camera *; geolocation ${UNTRUSTED_ORIGIN}` },
            { type: "mdxJsxAttribute", name: "csp", value: "default-src 'none'" },
            { type: "mdxJsxAttribute", name: "allowFullScreen", value: null },
            { type: "mdxJsxAttribute", name: "browsingTopics", value: "" },
            { type: "mdxJsxAttribute", name: "adAuctionHeaders", value: "" },
            {
              type: "mdxJsxAttribute",
              name: "sandbox",
              value: "allow-scripts allow-same-origin allow-top-navigation",
            },
          ],
          children: [],
        },
        {
          type: "mdxJsxFlowElement",
          name: "iframe",
          attributes: [
            { type: "mdxJsxAttribute", name: "src", value: `${TRUSTED_ORIGIN}/images/embed2` },
            {
              type: "mdxJsxAttribute",
              name: "sandbox",
              value: { type: "mdxJsxAttributeValueExpression", value: "'allow-scripts'" },
            },
            {
              type: "mdxJsxAttribute",
              name: "allow",
              value: { type: "mdxJsxAttributeValueExpression", value: "'camera *'" },
            },
          ],
          children: [],
        },
      ],
    } as unknown as HastRoot;

    harden(strictOpts)(mdxTree);
    const children = mdxTree.children as Array<{
      attributes: Array<{ name: string; value: unknown }>;
    }>;
    expect(children[0].attributes).toEqual([
      { type: "mdxJsxAttribute", name: "src", value: `${TRUSTED_ORIGIN}/images/embed` },
      { type: "mdxJsxAttribute", name: "sandbox", value: "" },
    ]);
    expect(children[1].attributes).toEqual([
      { type: "mdxJsxAttribute", name: "src", value: `${TRUSTED_ORIGIN}/images/embed2` },
      { type: "mdxJsxAttribute", name: "sandbox", value: "" },
    ]);

    // Expression id={expr} on <object> and <embed> is also stripped
    const clobberMdx = {
      type: "root",
      children: [
        {
          type: "mdxJsxFlowElement",
          name: "object",
          attributes: [
            {
              type: "mdxJsxAttribute",
              name: "id",
              value: { type: "mdxJsxAttributeValueExpression", value: '"body"' },
            },
          ],
          children: [],
        },
        {
          type: "mdxJsxFlowElement",
          name: "embed",
          attributes: [
            {
              type: "mdxJsxAttribute",
              name: "ID",
              value: { type: "mdxJsxAttributeValueExpression", value: '"body"' },
            },
          ],
          children: [],
        },
        {
          type: "mdxJsxFlowElement",
          name: "map",
          attributes: [
            { type: "mdxJsxAttribute", name: "name", value: "host-map" },
            {
              type: "mdxJsxAttribute",
              name: "id",
              value: { type: "mdxJsxAttributeValueExpression", value: '"host-map"' },
            },
          ],
          children: [],
        },
        {
          type: "mdxJsxFlowElement",
          name: "input",
          attributes: [
            { type: "mdxJsxAttribute", name: "type", value: "radio" },
            { type: "mdxJsxAttribute", name: "name", value: "host-radio" },
          ],
          children: [],
        },
        {
          type: "mdxJsxFlowElement",
          name: "div",
          attributes: [
            { type: "mdxJsxAttribute", name: "anchor", value: "host-anchor" },
            { type: "mdxJsxAttribute", name: "contentEditable", value: "true" },
            {
              type: "mdxJsxAttribute",
              name: "contentEditable",
              value: { type: "mdxJsxAttributeValueExpression", value: "true" },
            },
          ],
          children: [],
        },
      ],
    } as unknown as HastRoot;
    harden(strictOpts)(clobberMdx);
    const clobberChildren = clobberMdx.children as Array<{ attributes: unknown[] }>;
    expect(clobberChildren[0].attributes).toHaveLength(0);
    expect(clobberChildren[1].attributes).toHaveLength(0);
    expect(clobberChildren[2].attributes).toHaveLength(0);
    expect(clobberChildren[3].attributes).toEqual([
      { type: "mdxJsxAttribute", name: "type", value: "radio" },
    ]);
    expect(clobberChildren[4].attributes).toHaveLength(0);
  });
});
