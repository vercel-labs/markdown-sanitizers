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
// Suite F: Foreign content (SVG/MathML), SMIL animations, <template>, <noscript>
// ============================================================================

describe("Structured fuzzing: SVG/MathML foreign content, SMIL animations, and <template>/<noscript>", () => {
  const configs: Array<{ name: string; opts: HardenOptions }> = [
    { name: "default deny", opts: {} },
    {
      name: "strict path prefixes",
      opts: {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
        allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
      },
    },
    {
      name: "deny links + wildcard images (catches MathML link/image confusion)",
      opts: {
        allowedLinkPrefixes: [],
        allowedImagePrefixes: ["*"],
      },
    },
    {
      name: "wildcard links + deny images (catches SVG image/link confusion)",
      opts: {
        allowedLinkPrefixes: ["*"],
        allowedImagePrefixes: [],
      },
    },
  ];

  it("blocks SMIL animations targeting URL, style, or event attributes", () => {
    const smilTrees: Array<{ label: string; tree: () => HastRoot }> = [
      {
        label: "svg a > animate href -> javascript:",
        tree: () =>
          wrapInRoot(
            makeEl("svg", {}, [
              makeEl("a", { href: `${TRUSTED_ORIGIN}/docs/ok` }, [
                makeEl("animate", { attributeName: "href", to: "javascript:void(0)" }),
              ]),
            ]),
          ),
      },
      {
        label: "svg a > set href -> evil",
        tree: () =>
          wrapInRoot(
            makeEl("svg", {}, [
              makeEl("a", { href: `${TRUSTED_ORIGIN}/docs/ok` }, [
                makeEl("set", { attributeName: "href", to: `${UNTRUSTED_ORIGIN}/phish` }),
              ]),
            ]),
          ),
      },
      {
        label: "svg a > animate xlink:href values -> evil",
        tree: () =>
          wrapInRoot(
            makeEl("svg", {}, [
              makeEl("a", { href: `${TRUSTED_ORIGIN}/docs/ok` }, [
                makeEl("animate", {
                  attributeName: "xlink:href",
                  values: `${UNTRUSTED_ORIGIN}/1;javascript:void(0)`,
                }),
              ]),
            ]),
          ),
      },
      {
        label: "svg image > set href -> evil",
        tree: () =>
          wrapInRoot(
            makeEl("svg", {}, [
              makeEl("image", { href: `${TRUSTED_ORIGIN}/images/ok.png` }, [
                makeEl("set", { attributeName: "href", to: `${UNTRUSTED_ORIGIN}/leak.png` }),
              ]),
            ]),
          ),
      },
      {
        label: "uppercase ANIMATE with ATTRIBUTENAME=HREF",
        tree: () =>
          wrapInRoot(
            makeEl("svg", {}, [
              makeEl("ANIMATE", { ATTRIBUTENAME: "HREF", to: "javascript:void(0)" }),
            ]),
          ),
      },
      {
        label: "set targeting style attribute",
        tree: () =>
          wrapInRoot(
            makeEl("svg", {}, [
              makeEl("set", {
                attributeName: "style",
                to: `background: url("${UNTRUSTED_ORIGIN}/leak.png")`,
              }),
            ]),
          ),
      },
      {
        label: "animate targeting onclick event",
        tree: () =>
          wrapInRoot(
            makeEl("svg", {}, [
              makeEl("animate", { attributeName: "onclick", to: "void(0)" }),
            ]),
          ),
      },
      {
        label: "animateTransform targeting href",
        tree: () =>
          wrapInRoot(
            makeEl("svg", {}, [
              makeEl("animateTransform", { attributeName: "href", to: `${UNTRUSTED_ORIGIN}/x` }),
            ]),
          ),
      },
      {
        label: "mpath with evil xlinkHref",
        tree: () =>
          wrapInRoot(
            makeEl("svg", {}, [
              makeEl("animateMotion", {}, [
                makeEl("mpath", { xlinkHref: `${UNTRUSTED_ORIGIN}/path.svg#p` }),
              ]),
            ]),
          ),
      },
    ];

    for (const cfg of configs) {
      for (const { label, tree } of smilTrees) {
        runAndVerify(tree(), cfg.opts, `[${cfg.name}] ${label}`);
      }
    }
  });

  it("sanitizes MathML href, SVG foreignObject, <noscript>, and <template> DocumentFragment content", () => {
    const foreignTrees: Array<{ label: string; tree: () => HastRoot }> = [
      {
        label: "math[href] evil",
        tree: () => wrapInRoot(makeEl("math", { href: `${UNTRUSTED_ORIGIN}/x` })),
      },
      {
        label: "math > maction[href] evil",
        tree: () =>
          wrapInRoot(
            makeEl("math", {}, [
              makeEl("maction", { actiontype: "statusline", href: `${UNTRUSTED_ORIGIN}/x` }, [
                makeEl("mtext", {}, [{ type: "text", value: "click" }]),
              ]),
            ]),
          ),
      },
      {
        label: "math > mrow[xlinkHref] javascript:",
        tree: () =>
          wrapInRoot(
            makeEl("math", {}, [
              makeEl("mrow", { xlinkHref: "javascript:void(0)" }),
            ]),
          ),
      },
      {
        label: "svg > foreignObject > iframe[src]",
        tree: () =>
          wrapInRoot(
            makeEl("svg", {}, [
              makeEl("foreignObject", {}, [
                makeEl("iframe", { src: `${UNTRUSTED_ORIGIN}/frame`, srcDoc: "<p>x</p>" }),
                makeEl("img", { src: `${UNTRUSTED_ORIGIN}/leak.png`, alt: "x" }),
                makeEl("a", { href: "javascript:void(0)" }, [{ type: "text", value: "x" }]),
              ]),
            ]),
          ),
      },
      {
        label: "noscript with evil img, a, base, script",
        tree: () =>
          wrapInRoot(
            makeEl("noscript", {}, [
              makeEl("img", { src: `${UNTRUSTED_ORIGIN}/leak.png`, alt: "ns" }),
              makeEl("a", { href: `${UNTRUSTED_ORIGIN}/phish` }, [{ type: "text", value: "ns" }]),
              makeEl("base", { href: `${UNTRUSTED_ORIGIN}/` }),
              makeEl("script", { src: `${UNTRUSTED_ORIGIN}/s.js` }),
            ]),
          ),
      },
      {
        label: "template with HAST content DocumentFragment (including nested template)",
        tree: () =>
          wrapInRoot({
            type: "element",
            tagName: "template",
            properties: {},
            children: [],
            content: {
              type: "root",
              children: [
                null,
                makeEl("img", { src: `${UNTRUSTED_ORIGIN}/leak.png`, alt: "tpl" }),
                makeEl("a", { href: "javascript:void(0)" }, [{ type: "text", value: "tpl" }]),
                makeEl("script", { src: `${UNTRUSTED_ORIGIN}/s.js` }),
                makeEl("base", { href: `${UNTRUSTED_ORIGIN}/` }),
                {
                  type: "element",
                  tagName: "template",
                  properties: {},
                  children: [],
                  content: {
                    type: "root",
                    children: [
                      makeEl("iframe", { src: `${UNTRUSTED_ORIGIN}/nested`, srcDoc: "<p>y</p>" }),
                      makeEl("svg", {}, [
                        makeEl("animate", { attributeName: "href", to: "javascript:void(0)" }),
                      ]),
                    ],
                  },
                },
              ],
            },
          } as unknown as Element),
      },
    ];

    for (const cfg of configs) {
      for (const { label, tree } of foreignTrees) {
        runAndVerify(tree(), cfg.opts, `[${cfg.name}] ${label}`);
      }
    }
  });
});

// ============================================================================
// Suite I: Prototype tags, WHATWG <meta refresh>, SVG presentation attrs,
//          SMIL non-string attributeName, and rootless elements
// ============================================================================

describe("Structured fuzzing: prototype tags, <meta refresh>, SVG presentation attrs, and rootless nodes", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
    allowDataImages: true,
  };

  it("never crashes on Object.prototype tag names (<constructor>, <__proto__>, <toString>, <valueOf>)", () => {
    const protoTags = ["constructor", "__proto__", "toString", "valueOf", "hasOwnProperty"];
    for (const tag of protoTags) {
      const tree = wrapInRoot(
        makeEl(tag, {
          src: `${UNTRUSTED_ORIGIN}/x.png`,
          href: `${UNTRUSTED_ORIGIN}/y`,
          srcSet: `${UNTRUSTED_ORIGIN}/z.png 1x`,
          style: `background: url("${UNTRUSTED_ORIGIN}/s.png");`,
        }),
      );
      runAndVerify(tree, strictOpts, `prototype tag <${tag}>`);
      if (tag === "__proto__") {
        // Invalid HTML tag name starting with '_' is removed cleanly
        expect(tree.children).toHaveLength(0);
      } else {
        const el = tree.children[0] as Element;
        expect(el.properties.src).toBeUndefined();
        expect(el.properties.href).toBeUndefined();
        expect(el.properties.srcSet).toBeUndefined();
      }
    }
  });

  it("blocks all WHATWG <meta http-equiv=refresh> bypass variants and reconstructs valid redirects cleanly", () => {
    const blockedRefreshCases: Array<{ label: string; props: Record<string, unknown> }> = [
      { label: "implicit URL without url=", props: { httpEquiv: "refresh", content: `0; ${UNTRUSTED_ORIGIN}/` } },
      { label: "comma separator without url=", props: { httpEquiv: "refresh", content: `0, ${UNTRUSTED_ORIGIN}/` } },
      {
        label: "two url= with evil first",
        props: {
          httpEquiv: "refresh",
          content: `0; url=${UNTRUSTED_ORIGIN}/; url=${TRUSTED_ORIGIN}/docs/1`,
        },
      },
      {
        label: "two url= with allowed first",
        props: {
          httpEquiv: "refresh",
          content: `0; url=${TRUSTED_ORIGIN}/docs/1; url=${UNTRUSTED_ORIGIN}/`,
        },
      },
      {
        label: "quoted allowed followed by second url=",
        props: {
          httpEquiv: "refresh",
          content: `0; url="${TRUSTED_ORIGIN}/docs/1"; url=${UNTRUSTED_ORIGIN}/`,
        },
      },
      {
        label: "unclosed quote",
        props: {
          httpEquiv: "refresh",
          content: `0; url="${TRUSTED_ORIGIN}/docs/1`,
        },
      },
      {
        label: "httpEquiv as array",
        props: {
          httpEquiv: ["refresh"],
          content: `0; url=${UNTRUSTED_ORIGIN}/`,
        },
      },
      {
        label: "javascript: refresh",
        props: {
          httpEquiv: "refresh",
          content: "0; url=javascript:void(0)",
        },
      },
      {
        label: "non-numeric delay",
        props: {
          httpEquiv: "refresh",
          content: `abc; url=${TRUSTED_ORIGIN}/docs/1`,
        },
      },
    ];

    for (const { label, props } of blockedRefreshCases) {
      const tree = wrapInRoot(makeEl("meta", props));
      runAndVerify(tree, strictOpts, `blocked meta refresh: ${label}`);
      expect(tree.children, `Expected <meta> to be removed for ${label}`).toHaveLength(0);
    }

    // Valid redirect is reconstructed cleanly
    const validRedirect = wrapInRoot(
      makeEl("meta", {
        httpEquiv: "refresh",
        content: `5; url="${TRUSTED_ORIGIN}/docs/guide"`,
      }),
    );
    runAndVerify(validRedirect, strictOpts, "valid meta refresh redirect");
    expect(validRedirect.children).toHaveLength(1);
    expect((validRedirect.children[0] as Element).properties.content).toBe(
      `5; url=${TRUSTED_ORIGIN}/docs/guide`,
    );

    // URL-less self-refresh (e.g. content="0" or "10") is removed to prevent reload DoS
    const selfRefresh = wrapInRoot(makeEl("meta", { httpEquiv: "refresh", content: "10" }));
    runAndVerify(selfRefresh, strictOpts, "self meta refresh");
    expect(selfRefresh.children).toHaveLength(0);
  });

  it("sanitizes SVG presentation attributes url(...) while allowing same-document #id references, and blocks SMIL non-string attributeName", () => {
    const svgAttrs = [
      "fill",
      "stroke",
      "filter",
      "clipPath",
      "clip-path",
      "mask",
      "markerStart",
      "marker-start",
      "markerMid",
      "marker-mid",
      "markerEnd",
      "marker-end",
      "cursor",
    ];

    for (const attr of svgAttrs) {
      // External untrusted URL must be neutralized
      const evilTree = wrapInRoot(
        makeEl("svg", {}, [
          makeEl("rect", { [attr]: `url(${UNTRUSTED_ORIGIN}/defs.svg#g)` }),
        ]),
      );
      runAndVerify(evilTree, strictOpts, `svg attr ${attr} external`);
      const rect = (evilTree.children[0] as Element).children[0] as Element;
      expect(JSON.stringify(rect.properties)).not.toContain(UNTRUSTED_ORIGIN);

      // Hex-escaped external URL must also be neutralized
      const escapedTree = wrapInRoot(
        makeEl("svg", {}, [
          makeEl("rect", { [attr]: `\\75rl(${UNTRUSTED_ORIGIN}/defs.svg#g)` }),
        ]),
      );
      runAndVerify(escapedTree, strictOpts, `svg attr ${attr} escaped`);
      const rect2 = (escapedTree.children[0] as Element).children[0] as Element;
      expect(JSON.stringify(rect2.properties)).not.toContain(UNTRUSTED_ORIGIN);

      // Same-document fragment url(#localGrad) is preserved
      const localTree = wrapInRoot(
        makeEl("svg", {}, [
          makeEl("rect", { [attr]: "url(#localGrad)" }),
        ]),
      );
      runAndVerify(localTree, strictOpts, `svg attr ${attr} local fragment`);
      const rect3 = (localTree.children[0] as Element).children[0] as Element;
      expect(Object.values(rect3.properties)).toContain("url(#localGrad)");
    }

    // SMIL with non-string attributeName (array / object) or targeting SVG presentation attrs must be removed
    const smilBadCases: Array<{ label: string; props: Record<string, unknown> }> = [
      { label: "array attributeName ['href']", props: { attributeName: ["href"], to: "javascript:void(0)" } },
      { label: "object attributeName", props: { attributeName: { toString: () => "href" }, to: `${UNTRUSTED_ORIGIN}/x` } },
      { label: "SMIL targeting fill", props: { attributeName: "fill", to: `url(${UNTRUSTED_ORIGIN}/x.svg#g)` } },
      { label: "SMIL targeting filter", props: { attributeName: "filter", to: `url(${UNTRUSTED_ORIGIN}/x.svg#f)` } },
      { label: "SMIL targeting clip-path", props: { attributeName: "clip-path", to: `url(${UNTRUSTED_ORIGIN}/x.svg#c)` } },
      { label: "SMIL targeting mask", props: { attributeName: "mask", to: `url(${UNTRUSTED_ORIGIN}/x.svg#m)` } },
      { label: "SMIL targeting marker-end", props: { attributeName: "marker-end", to: `url(${UNTRUSTED_ORIGIN}/x.svg#e)` } },
      { label: "SMIL targeting cursor", props: { attributeName: "cursor", to: `url(${UNTRUSTED_ORIGIN}/c.cur)` } },
    ];

    for (const { label, props } of smilBadCases) {
      const tree = wrapInRoot(makeEl("svg", {}, [makeEl("set", props)]));
      runAndVerify(tree, strictOpts, label);
      expect((tree.children[0] as Element).children, `Expected SMIL removed for ${label}`).toHaveLength(0);
    }
  });

  it("strips URLs from standalone rootless <a> and <img> elements and handles non-string style props", () => {
    // Rootless blocked <a> with nested evil <img>
    const rootlessA = makeEl("a", { href: "javascript:void(0)", ping: `${UNTRUSTED_ORIGIN}/p` }, [
      makeEl("img", { src: `${UNTRUSTED_ORIGIN}/inner.png`, alt: "inner" }),
    ]);
    harden(strictOpts)(rootlessA as unknown as HastRoot);
    assertTreeInvariants(rootlessA, strictOpts, "rootless blocked <a>", true);
    expect(rootlessA.properties.href).toBeUndefined();
    expect(rootlessA.properties.ping).toBeUndefined();

    // Rootless blocked <img>
    const rootlessImg = makeEl("img", {
      src: `${UNTRUSTED_ORIGIN}/x.png`,
      srcSet: `${UNTRUSTED_ORIGIN}/y.png 1x`,
      alt: "x",
    });
    harden(strictOpts)(rootlessImg as unknown as HastRoot);
    assertTreeInvariants(rootlessImg, strictOpts, "rootless blocked <img>", true);
    expect(rootlessImg.properties.src).toBeUndefined();
    expect(rootlessImg.properties.srcSet).toBeUndefined();

    // Non-string style values (array, object, number, null-proto object)
    for (const badStyle of [
      [`background: url("${UNTRUSTED_ORIGIN}/a.png")`],
      { background: `url("${UNTRUSTED_ORIGIN}/a.png")` },
      123,
      Object.create(null),
    ]) {
      const tree = wrapInRoot(makeEl("div", { style: badStyle }));
      runAndVerify(tree, strictOpts, "non-string style");
      expect((tree.children[0] as Element).properties.style).toBeUndefined();
    }
  });
});

// ============================================================================
// Suite M: HAST raw nodes, SVG marker/mask-image/shape-outside & dangerous <meta>
// ============================================================================

describe("Structured fuzzing: HAST raw nodes, SVG marker/SMIL completeness, and dangerous <meta>", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("drops unparsed HAST raw nodes at root, inside elements, inside <style>, and inside <template>.content", () => {
    const rawTree = {
      type: "root",
      children: [
        { type: "raw", value: `<script src="${UNTRUSTED_ORIGIN}/s.js"></script>` },
        makeEl("div", {}, [
          { type: "raw", value: `<img src="${UNTRUSTED_ORIGIN}/leak.png">` } as unknown as ElementContent,
          { type: "text", value: "safe" },
        ]),
        {
          type: "element",
          tagName: "style",
          properties: {},
          children: [
            { type: "raw", value: `body { background: url("${UNTRUSTED_ORIGIN}/s.png"); }` },
          ],
        },
        {
          type: "element",
          tagName: "template",
          properties: {},
          children: [],
          content: {
            type: "root",
            children: [
              { type: "raw", value: `<iframe src="${UNTRUSTED_ORIGIN}/f"></iframe>` },
            ],
          },
        },
      ],
    } as unknown as HastRoot;

    const html = runAndVerify(rawTree, strictOpts, "HAST raw nodes");
    expect(html).not.toContain(UNTRUSTED_ORIGIN);
    expect(html).not.toContain("<script");
    expect(html).toContain("safe");
  });

  it("sanitizes SVG marker/mask-image/shape-outside and blocks SMIL targeting marker/mask-image/shape-outside/content", () => {
    for (const attr of ["marker", "maskImage", "mask-image", "shapeOutside", "shape-outside"]) {
      const evilTree = wrapInRoot(
        makeEl("svg", {}, [makeEl("path", { [attr]: `url(${UNTRUSTED_ORIGIN}/m.svg#x)` })]),
      );
      runAndVerify(evilTree, strictOpts, `svg ${attr} evil`);
      const path = (evilTree.children[0] as Element).children[0] as Element;
      expect(JSON.stringify(path.properties)).not.toContain(UNTRUSTED_ORIGIN);

      const localTree = wrapInRoot(
        makeEl("svg", {}, [makeEl("path", { [attr]: "url(#ok)" })]),
      );
      runAndVerify(localTree, strictOpts, `svg ${attr} local`);
      const pathLocal = (localTree.children[0] as Element).children[0] as Element;
      expect(Object.values(pathLocal.properties)).toContain("url(#ok)");
    }

    for (const smilTarget of ["marker", "mask-image", "maskImage", "shape-outside", "shapeOutside", "content"]) {
      const smilTree = wrapInRoot(
        makeEl("svg", {}, [
          makeEl("set", { attributeName: smilTarget, to: `url(${UNTRUSTED_ORIGIN}/x.svg#m)` }),
        ]),
      );
      runAndVerify(smilTree, strictOpts, `SMIL ${smilTarget}`);
      expect((smilTree.children[0] as Element).children).toHaveLength(0);
    }
  });

  it("removes dangerous <meta> tags (referrer, Content-Security-Policy, Set-Cookie)", () => {
    const dangerousMetas: Array<{ label: string; props: Record<string, unknown> }> = [
      { label: "meta name=referrer", props: { name: "referrer", content: "unsafe-url" } },
      { label: "meta NAME=REFERRER", props: { NAME: "REFERRER", content: "no-referrer-when-downgrade" } },
      {
        label: "meta httpEquiv=Content-Security-Policy",
        props: { httpEquiv: "Content-Security-Policy", content: "default-src *" },
      },
      {
        label: "meta http-equiv=content-security-policy",
        props: { "http-equiv": "content-security-policy", content: "script-src 'unsafe-inline'" },
      },
      {
        label: "meta httpEquiv=Set-Cookie",
        props: { httpEquiv: "Set-Cookie", content: "session=evil" },
      },
      {
        label: "meta http-equiv=SET-COOKIE",
        props: { "http-equiv": "SET-COOKIE", content: "a=b" },
      },
    ];

    for (const { label, props } of dangerousMetas) {
      const tree = wrapInRoot(makeEl("meta", props));
      runAndVerify(tree, strictOpts, label);
      expect(tree.children, `Expected ${label} removed`).toHaveLength(0);
    }

    // Benign meta tags (e.g. description) are preserved
    const benignMeta = wrapInRoot(makeEl("meta", { name: "description", content: "Hello" }));
    runAndVerify(benignMeta, strictOpts, "benign meta description");
    expect(benignMeta.children).toHaveLength(1);
  });
});

// ============================================================================
// Suite O: Exhaustive SVG2/SMIL href matrix, legacy attributes & blob:null/
// ============================================================================

describe("Structured fuzzing: SVG2/SMIL href fail-closed, legacy attributes, and blob:null/ hardening", () => {
  const svg2ExternalResourceTags = [
    "linearGradient",
    "radialGradient",
    "pattern",
    "textPath",
    "filter",
    "tref",
    "cursor",
    "color-profile",
    "altGlyph",
    "glyphRef",
    "mpath",
    "font-face-uri",
    "animate",
    "animateMotion",
    "animateTransform",
    "set",
    "discard",
  ] as const;

  it("enforces image-http-only allowlist on all 17 SVG2/SMIL href & xlink:href elements across asymmetric policies", () => {
    const linkOpenImageDeny: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: ["*"],
      allowedImagePrefixes: [],
      allowedProtocols: ["*"],
      allowDataImages: true,
    };
    const linkDenyImageStrict: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: [],
      allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
      allowedProtocols: ["*"],
      allowDataImages: true,
    };

    const hostileUrls = [
      `${UNTRUSTED_ORIGIN}/defs.svg#g`,
      "mailto:victim@evil.example",
      "tel:+1234567890",
      "blob:https://app.example/550e8400-e29b-41d4-a716-446655440000",
      "data:image/png;base64,iVBORw0KGgoAAAANS",
      "javascript:void(0)",
    ];

    for (const tag of svg2ExternalResourceTags) {
      for (const attr of ["href", "xlinkHref", "xlink:href"] as const) {
        // Under allowedLinkPrefixes: ["*"] + allowedImagePrefixes: [], ALL external/protocol hrefs MUST be blocked
        for (const u of [`${TRUSTED_ORIGIN}/images/ok.svg#g`, ...hostileUrls]) {
          const tree = wrapInRoot(makeEl("svg", {}, [makeEl(tag, { [attr]: u })]));
          runAndVerify(tree, linkOpenImageDeny, `svg2 ${tag}[${attr}]=${u} (img-deny)`);
          const el = (tree.children[0] as Element).children[0] as Element | undefined;
          if (el) {
            expect(el.properties.href).toBeUndefined();
            expect(el.properties.xlinkHref).toBeUndefined();
          }
        }

        // Under allowedImagePrefixes: ["/images"], allowed image URL succeeds while evil/mailto/blob/data fail
        const okTree = wrapInRoot(
          makeEl("svg", {}, [makeEl(tag, { [attr]: `${TRUSTED_ORIGIN}/images/defs.svg#g` })]),
        );
        runAndVerify(okTree, linkDenyImageStrict, `svg2 ${tag}[${attr}] allowed`);
        const okEl = (okTree.children[0] as Element).children[0] as Element;
        expect(okEl.properties.href ?? okEl.properties.xlinkHref).toBe(
          `${TRUSTED_ORIGIN}/images/defs.svg#g`,
        );

        for (const bad of hostileUrls) {
          const badTree = wrapInRoot(makeEl("svg", {}, [makeEl(tag, { [attr]: bad })]));
          runAndVerify(badTree, linkDenyImageStrict, `svg2 ${tag}[${attr}]=${bad} (img-strict)`);
          const badEl = (badTree.children[0] as Element).children[0] as Element | undefined;
          if (badEl) {
            expect(badEl.properties.href).toBeUndefined();
            expect(badEl.properties.xlinkHref).toBeUndefined();
          }
        }
      }
    }
  });

  it("strips legacy/XML base & network-sink attributes, sanitizes archive, and blocks SMIL targeting them", () => {
    const strictOpts: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
      allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
    };

    const strippedAttrs = [
      "xml:base",
      "xmlBase",
      "XML:BASE",
      "manifest",
      "MANIFEST",
      "dynsrc",
      "lowsrc",
      "classid",
      "classId",
      "profile",
      "referrerpolicy",
      "referrerPolicy",
    ];

    for (const attr of strippedAttrs) {
      const tree = wrapInRoot(
        makeEl("div", { [attr]: `${UNTRUSTED_ORIGIN}/x` }, [{ type: "text", value: "ok" }]),
      );
      runAndVerify(tree, strictOpts, `strip legacy attr ${attr}`);
      const div = tree.children[0] as Element;
      expect(Object.keys(div.properties)).toHaveLength(0);
    }

    // archive attribute: strips untrusted URLs, preserves allowed http(s) subresource URLs
    const archiveBad = wrapInRoot(
      makeEl("object", { archive: `${UNTRUSTED_ORIGIN}/a.jar, ${UNTRUSTED_ORIGIN}/b.jar` }),
    );
    runAndVerify(archiveBad, strictOpts, "archive all evil");
    expect((archiveBad.children[0] as Element).properties.archive).toBeUndefined();

    const archiveMixed = wrapInRoot(
      makeEl("object", {
        archive: `${UNTRUSTED_ORIGIN}/evil.jar, ${TRUSTED_ORIGIN}/images/ok.jar javascript:void(0)`,
      }),
    );
    runAndVerify(archiveMixed, strictOpts, "archive mixed");
    expect((archiveMixed.children[0] as Element).properties.archive).toBe(
      `${TRUSTED_ORIGIN}/images/ok.jar`,
    );

    // SMIL targeting any legacy/base/archive attribute must be removed
    for (const target of [
      "xml:base",
      "xmlBase",
      "manifest",
      "dynsrc",
      "lowsrc",
      "classid",
      "profile",
      "referrerpolicy",
      "archive",
    ]) {
      const smilTree = wrapInRoot(
        makeEl("svg", {}, [
          makeEl("set", { attributeName: target, to: `${UNTRUSTED_ORIGIN}/x` }),
        ]),
      );
      runAndVerify(smilTree, strictOpts, `SMIL targeting ${target}`);
      expect((smilTree.children[0] as Element).children).toHaveLength(0);
    }
  });

  it("strictly validates blob:null/ paths against traversal, spaces, queries, and fragments", () => {
    const opts: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: ["*"],
      allowedImagePrefixes: ["*"],
    };

    const badNullBlobs = [
      "blob:null/../../etc/passwd",
      "blob:null/../secret",
      "blob:null/a/b",
      "blob:null/a b",
      "blob:null/id?x=1",
      "blob:null/id#y",
      "blob:null/id?x=1#y",
      "blob:null/..id",
    ];

    for (const u of badNullBlobs) {
      for (const tag of ["a", "img"] as const) {
        const el =
          tag === "a"
            ? makeEl("a", { href: u }, [{ type: "text", value: "x" }])
            : makeEl("img", { src: u, alt: "x" });
        const t = wrapInRoot(el);
        runAndVerify(t, opts, `bad blob:null ${tag} ${JSON.stringify(u)}`);
        expect((t.children[0] as Element).tagName).not.toBe(tag);
      }
    }

    const validNullBlob = "blob:null/550e8400-e29b-41d4-a716-446655440000";
    for (const tag of ["a", "img"] as const) {
      const el =
        tag === "a"
          ? makeEl("a", { href: validNullBlob }, [{ type: "text", value: "x" }])
          : makeEl("img", { src: validNullBlob, alt: "x" });
      const t = wrapInRoot(el);
      runAndVerify(t, opts, `valid blob:null ${tag}`);
      expect((t.children[0] as Element).tagName).toBe(tag);
    }
  });
});

// ============================================================================
// Suite Q: Foreign-content <style>, <noscript> mXSS, SMIL --*/CSS props,
//          attributionsrc, cyclic HAST, rootless <script> & defaultOrigin query
// ============================================================================

describe("Structured fuzzing: foreign-content <style>, <noscript>, SMIL --*/CSS props, attributionsrc, cycles, and defaultOrigin query", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("removes <style> inside <svg> and <math> foreign content", () => {
    const svgStyle = wrapInRoot(
      makeEl("svg", {}, [
        makeEl("style", {}, [{ type: "text", value: '<script>void(0)</script><img src="x">' }]),
        makeEl("rect", { width: "10", height: "10" }),
      ]),
    );
    const htmlSvg = runAndVerify(svgStyle, strictOpts, "<svg><style>");
    expect(htmlSvg).not.toContain("<style");
    expect(htmlSvg).toContain("<rect");

    const mathStyle = wrapInRoot(
      makeEl("math", {}, [
        makeEl("style", {}, [{ type: "text", value: '<img src="x">' }]),
        makeEl("mi", {}, [{ type: "text", value: "x" }]),
      ]),
    );
    const htmlMath = runAndVerify(mathStyle, strictOpts, "<math><style>");
    expect(htmlMath).not.toContain("<style");
    expect(htmlMath).toContain("<mi>x</mi>");
  });

  it("removes <noscript>, <noembed>, and <noframes> elements", () => {
    const tree = wrapInRoot(
      makeEl("noscript", {}, [
        makeEl("a", { href: `${UNTRUSTED_ORIGIN}/</noscript><script>void(0)</script>` }, [
          { type: "text", value: "ns" },
        ]),
      ]),
      makeEl("noembed", {}, [{ type: "text", value: "<img src=x>" }]),
      makeEl("noframes", {}, [{ type: "text", value: "<img src=x>" }]),
      makeEl("p", {}, [{ type: "text", value: "kept" }]),
    );
    const html = runAndVerify(tree, strictOpts, "scripting-mode mXSS tags");
    expect(html).not.toContain("noscript");
    expect(html).not.toContain("noembed");
    expect(html).not.toContain("noframes");
    expect(html).toContain("<p>kept</p>");
  });

  it("blocks SMIL animations targeting CSS image properties, --* custom properties, and dangerous payload values", () => {
    const smilCases: Array<{ label: string; props: Record<string, unknown> }> = [
      { label: "SMIL background-image", props: { attributeName: "background-image", to: `url(${UNTRUSTED_ORIGIN}/x.png)` } },
      { label: "SMIL --bg custom prop", props: { attributeName: "--bg", to: `url(${UNTRUSTED_ORIGIN}/x.png)` } },
      { label: "SMIL list-style-image", props: { attributeName: "list-style-image", values: `url(${UNTRUSTED_ORIGIN}/x.png)` } },
      { label: "SMIL border-image-source", props: { attributeName: "border-image-source", to: `url(${UNTRUSTED_ORIGIN}/x.png)` } },
      { label: "SMIL -webkit-mask-image", props: { attributeName: "-webkit-mask-image", to: `url(${UNTRUSTED_ORIGIN}/x.png)` } },
      { label: "SMIL offset-path", props: { attributeName: "offset-path", to: `url(${UNTRUSTED_ORIGIN}/x.svg#p)` } },
      { label: "SMIL attributionsrc", props: { attributeName: "attributionsrc", to: `${UNTRUSTED_ORIGIN}/exfil` } },
      { label: "SMIL benign attrName with evil url() value", props: { attributeName: "data-x", to: `url(${UNTRUSTED_ORIGIN}/x.png)` } },
      { label: "SMIL benign attrName with escaped \\75rl() value", props: { attributeName: "data-x", to: `\\75rl(${UNTRUSTED_ORIGIN}/x.png)` } },
    ];

    for (const { label, props } of smilCases) {
      const tree = wrapInRoot(makeEl("svg", {}, [makeEl("rect", {}, [makeEl("set", props)])]));
      runAndVerify(tree, strictOpts, label);
      const rect = (tree.children[0] as Element).children[0] as Element;
      expect(rect.children, `Expected SMIL removed for ${label}`).toHaveLength(0);
    }
  });

  it("sanitizes attributionsrc on links and images", () => {
    const tree = wrapInRoot(
      makeEl(
        "a",
        {
          href: `${TRUSTED_ORIGIN}/docs/1`,
          attributionsrc: `${UNTRUSTED_ORIGIN}/exfil ${TRUSTED_ORIGIN}/docs/ok`,
        },
        [{ type: "text", value: "click" }],
      ),
      makeEl("img", {
        src: `${TRUSTED_ORIGIN}/images/1.png`,
        attributionsrc: `${UNTRUSTED_ORIGIN}/exfil`,
        alt: "pic",
      }),
    );
    runAndVerify(tree, strictOpts, "attributionsrc");
    const a = tree.children[0] as Element;
    const img = tree.children[1] as Element;
    expect(a.properties.attributionsrc).toBe(`${TRUSTED_ORIGIN}/docs/ok`);
    expect(img.properties.attributionsrc).toBeUndefined();
  });

  it("terminates on cyclic HAST, clears rootless <script> children, strips defaultOrigin query/hash, and trims relative URLs", () => {
    // Cyclic HAST must terminate cleanly
    const cyclicDiv = makeEl("div", {}, [
      makeEl("a", { href: `${UNTRUSTED_ORIGIN}/x` }, [{ type: "text", value: "bad" }]),
    ]);
    cyclicDiv.children.push(cyclicDiv);
    const cyclicTree = wrapInRoot(cyclicDiv);
    expect(() => harden(strictOpts)(cyclicTree)).not.toThrow();
    assertTreeInvariants(cyclicTree, strictOpts, "cyclic HAST", true);

    // Rootless <script> clears inline children
    const rootlessScript = makeEl("script", { src: `${UNTRUSTED_ORIGIN}/s.js` }, [
      { type: "text", value: "void(0);" },
    ]);
    harden(strictOpts)(rootlessScript as unknown as HastRoot);
    expect(rootlessScript.properties.src).toBeUndefined();
    expect(rootlessScript.children).toHaveLength(0);

    // defaultOrigin query/hash stripped so secret params never leak into resolved URLs
    const originQueryOpts: HardenOptions = {
      defaultOrigin: `${TRUSTED_ORIGIN}/app/v1?secret=tok#top`,
      allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/app/`],
      allowedImagePrefixes: [`${TRUSTED_ORIGIN}/app/`],
    };
    const imgFrag = wrapInRoot(makeEl("img", { src: "#frag", alt: "x" }));
    harden(originQueryOpts)(imgFrag);
    const htmlFrag = unified().use(rehypeStringify).stringify(imgFrag);
    expect(htmlFrag).not.toContain("secret=tok");

    // Leading-whitespace relative URLs resolve consistently as path-relative
    const wsRel = wrapInRoot(
      makeEl("a", { href: " /docs/guide" }, [{ type: "text", value: "g" }]),
    );
    runAndVerify(wsRel, strictOpts, "leading-ws relative");
    expect((wsRel.children[0] as Element).properties.href).toBe("/docs/guide");
  });
});

// ============================================================================
// Suite T: HTML5 RAWTEXT/PLAINTEXT breakout (<xmp>, <plaintext>, <iframe>),
//          blob: traversal/backslash, non-HTTP(S) controls, & data: MIME params
// ============================================================================

describe("Structured fuzzing: HTML5 RAWTEXT/PLAINTEXT containers, blob traversal, non-HTTP controls, and data MIME params", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
    allowDataImages: true,
    allowedProtocols: ["tel:"],
  };

  it("removes <xmp> and <plaintext> and clears <iframe> children across top-level, <template>, SVG, and MathML contexts", () => {
    const rawtextNodes = () => [
      makeEl("xmp", {}, [{ type: "text", value: "</xmp><script>void(0)</script>" }]),
      makeEl("iframe", { src: `${TRUSTED_ORIGIN}/images/ok` }, [
        { type: "text", value: "</iframe><script>void(0)</script>" },
      ]),
      makeEl("plaintext", {}, [{ type: "text", value: "swallow" }]),
      makeEl("div", {}, [{ type: "text", value: "after" }]),
    ];

    const contexts: Array<{ label: string; tree: HastRoot }> = [
      { label: "top-level", tree: wrapInRoot(...rawtextNodes()) },
      {
        label: "<template>.content",
        tree: wrapInRoot({
          type: "element",
          tagName: "template",
          properties: {},
          children: [],
          content: { type: "root", children: rawtextNodes() },
        } as unknown as Element),
      },
      {
        label: "<svg><foreignObject>",
        tree: wrapInRoot(makeEl("svg", {}, [makeEl("foreignObject", {}, rawtextNodes())])),
      },
      {
        label: "<svg><desc>",
        tree: wrapInRoot(makeEl("svg", {}, [makeEl("desc", {}, rawtextNodes())])),
      },
      {
        label: "<math><mtext>",
        tree: wrapInRoot(makeEl("math", {}, [makeEl("mtext", {}, rawtextNodes())])),
      },
      {
        label: '<math><annotation-xml encoding="text/html">',
        tree: wrapInRoot(
          makeEl("math", {}, [
            makeEl("annotation-xml", { encoding: "text/html" }, rawtextNodes()),
          ]),
        ),
      },
    ];

    for (const { label, tree } of contexts) {
      const html = runAndVerify(tree, strictOpts, `rawtext ${label}`);
      expect(html).not.toContain("<xmp");
      expect(html).not.toContain("<plaintext");
      expect(html).not.toContain("<script");
      expect(html).not.toContain("</iframe><script>");
      expect(html).toContain("<div>after</div>");
    }

    // MDX JSX <xmp>, <plaintext>, and <iframe> children
    const mdxRawtext = {
      type: "root",
      children: [
        {
          type: "mdxJsxFlowElement",
          name: "xmp",
          attributes: [],
          children: [{ type: "text", value: "</xmp><script>void(0)</script>" }],
        },
        {
          type: "mdxJsxFlowElement",
          name: "plaintext",
          attributes: [],
          children: [{ type: "text", value: "swallow" }],
        },
        {
          type: "mdxJsxFlowElement",
          name: "iframe",
          attributes: [],
          children: [{ type: "text", value: "</iframe><script>void(0)</script>" }],
        },
      ],
    } as unknown as HastRoot;
    harden(strictOpts)(mdxRawtext);
    assertTreeInvariants(mdxRawtext, strictOpts, "MDX rawtext", true);
    const mdxJson = JSON.stringify(mdxRawtext);
    expect(mdxJson).not.toContain("xmp");
    expect(mdxJson).not.toContain("plaintext");
    expect(mdxJson).not.toContain("<script>");
  });

  it("blocks blob: path traversal and backslashes, non-HTTP(S) control/bidi chars, and malformed data: MIME params", () => {
    // blob: traversal & backslash rejected before URL normalization
    for (const badBlob of [
      "blob:https://evil.example/a/../secret",
      "blob:https://evil.example/%2e%2e%2fsecret",
      "blob:https://evil.example\\uuid-1",
      "blob:https://app.example/a\\b",
    ]) {
      for (const tag of ["a", "img"] as const) {
        const el =
          tag === "a"
            ? makeEl("a", { href: badBlob }, [{ type: "text", value: "x" }])
            : makeEl("img", { src: badBlob, alt: "x" });
        const t = wrapInRoot(el);
        runAndVerify(t, strictOpts, `bad blob ${tag} ${JSON.stringify(badBlob)}`);
        expect((t.children[0] as Element).tagName).not.toBe(tag);
      }
    }

    // Non-HTTP(S) protocols with C0/C1/zero-width/bidi control characters blocked
    for (const badProto of [
      "mailto:a\u0000b@example.com",
      "tel:+123\u0000456",
      "mailto:a\u202eb@example.com",
      "mailto:a\u200bb@example.com",
      "irc://chat.example.com/\u0080room",
      "xmpp:user\ufeff@example.com",
    ]) {
      const t = wrapInRoot(makeEl("a", { href: badProto }, [{ type: "text", value: "x" }]));
      runAndVerify(t, strictOpts, `bad non-http control ${JSON.stringify(badProto)}`);
      expect((t.children[0] as Element).tagName).not.toBe("a");
    }

    // Malformed data: MIME parameter values (spaces, quotes, parens) blocked; valid RFC 2045 params allowed
    for (const badData of [
      "data:image/png;x=a b;base64,iVBORw0KGgo=",
      'data:image/png;x="a";base64,iVBORw0KGgo=',
      "data:image/png;x=a(b);base64,iVBORw0KGgo=",
    ]) {
      const t = wrapInRoot(makeEl("img", { src: badData, alt: "x" }));
      runAndVerify(t, strictOpts, `bad data param ${JSON.stringify(badData)}`);
      expect((t.children[0] as Element).tagName).not.toBe("img");
    }

    const goodData = "data:image/png;charset=utf-8;base64,iVBORw0KGgo=";
    const okTree = wrapInRoot(makeEl("img", { src: goodData, alt: "ok" }));
    runAndVerify(okTree, strictOpts, "valid data charset param");
    expect((okTree.children[0] as Element).tagName).toBe("img");
    expect((okTree.children[0] as Element).properties.src).toBe(goodData);
  });
});

// ============================================================================
// Suite W: Inline on* event handlers, MathML href blocking, <meta Link>,
//          <applet>, offset-path, SMIL hardening, encoded controls, blob:NULL/
// ============================================================================

describe("Structured fuzzing: inline on* handlers, MathML href, <meta Link>, <applet>, offset-path, and encoded controls", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
    allowedProtocols: ["tel:"],
  };

  it("strips all inline on* event handler attributes across standard and custom elements", () => {
    const tree = wrapInRoot(
      makeEl("img", {
        src: `${TRUSTED_ORIGIN}/images/ok.png`,
        alt: "ok",
        onerror: "void(0)",
        onLoad: "void(0)",
      }),
      makeEl(
        "a",
        {
          href: `${TRUSTED_ORIGIN}/docs/ok`,
          onclick: "void(0)",
          ONMOUSEOVER: "void(0)",
        },
        [{ type: "text", value: "link" }],
      ),
      makeEl("x-custom", {
        onfocus: "void(0)",
        onClick: "void(0)",
        onAnimationStart: "void(0)",
        title: "keep",
      }),
    );

    const html = runAndVerify(tree, strictOpts, "inline on* handlers");
    expect(html).not.toMatch(/\bon[a-z]+\s*=/i);
    expect(html).toContain('title="keep"');
    expect(html).toContain(`${TRUSTED_ORIGIN}/images/ok.png`);
    expect(html).toContain(`${TRUSTED_ORIGIN}/docs/ok`);
  });

  it("blocks MathML clickable href, <meta http-equiv=Link>, <applet>, SVG offset-path, and SMIL attributeName/value payloads", () => {
    // MathML clickable href must be stripped even when allowedImagePrefixes allows the host
    const imgOpenLinkDeny: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: [],
      allowedImagePrefixes: ["*"],
    };
    const mathTree = wrapInRoot(
      makeEl("math", { href: `${UNTRUSTED_ORIGIN}/phish` }, [
        makeEl("mtext", { href: `${UNTRUSTED_ORIGIN}/phish2` }, [{ type: "text", value: "x" }]),
        makeEl("mrow", { xlinkHref: `${UNTRUSTED_ORIGIN}/phish3` }),
      ]),
    );
    const mathHtml = runAndVerify(mathTree, imgOpenLinkDeny, "MathML href blocked under wildcard images");
    expect(mathHtml).not.toContain("href");
    expect(mathHtml).not.toContain(UNTRUSTED_ORIGIN);

    // <meta http-equiv="Link"> and <applet> removed
    const metaAppletTree = wrapInRoot(
      makeEl("meta", {
        httpEquiv: "Link",
        content: `<${UNTRUSTED_ORIGIN}/a.css>; rel=stylesheet`,
      }),
      makeEl("meta", {
        "http-equiv": "LINK",
        content: `<${UNTRUSTED_ORIGIN}/b.css>; rel=preload`,
      }),
      makeEl("applet", { code: "Evil.class", codebase: `${UNTRUSTED_ORIGIN}/` }),
      makeEl("p", {}, [{ type: "text", value: "kept" }]),
    );
    const metaAppletHtml = runAndVerify(metaAppletTree, strictOpts, "<meta Link> and <applet>");
    expect(metaAppletHtml).not.toContain("<meta");
    expect(metaAppletHtml).not.toContain("<applet");
    expect(metaAppletHtml).toContain("<p>kept</p>");

    // SVG offset-path sanitized (external blocked, #local preserved)
    const offsetTree = wrapInRoot(
      makeEl("svg", {}, [
        makeEl("rect", { "offset-path": `url(${UNTRUSTED_ORIGIN}/p.svg#x)` }),
        makeEl("rect", { offsetPath: "url(#localPath)" }),
      ]),
    );
    const offsetHtml = runAndVerify(offsetTree, strictOpts, "SVG offset-path");
    expect(offsetHtml).not.toContain(UNTRUSTED_ORIGIN);
    expect(offsetHtml).toContain("url(#localPath)");

    // SMIL targeting attributeName or carrying blob:/expression()/behavior:/attr() values removed
    const smilBad = [
      { attributeName: "attributeName", to: "href" },
      { attributeName: "data-x", to: "blob:https://app.example/550e8400-e29b-41d4-a716-446655440000" },
      { attributeName: "data-x", to: "expression(1)" },
      { attributeName: "data-x", to: "behavior: url(x)" },
      { attributeName: "data-x", to: "attr(data-u type(*))" },
    ];
    for (const props of smilBad) {
      const t = wrapInRoot(makeEl("svg", {}, [makeEl("set", props)]));
      runAndVerify(t, strictOpts, `SMIL hardened ${JSON.stringify(props)}`);
      expect((t.children[0] as Element).children).toHaveLength(0);
    }
  });

  it("blocks percent-encoded control/CRLF chars in non-HTTP(S) URLs and normalizes blob:NULL/", () => {
    const badNonHttp = [
      "mailto:a@b.com?subject=hi%0d%0aBcc:evil@b.com",
      "mailto:a@b.com?subject=hi%0aBcc:evil@b.com",
      "mailto:a@b.com?subject=hi%00evil",
      "mailto:a@b.com?subject=hi%7fevil",
      "mailto:a@b.com?subject=hi%E2%80%AEevil",
      "tel:+123%0d%0a456",
    ];

    for (const u of badNonHttp) {
      const t = wrapInRoot(makeEl("a", { href: u }, [{ type: "text", value: "x" }]));
      runAndVerify(t, strictOpts, `encoded control non-http ${u}`);
      expect((t.children[0] as Element).tagName).not.toBe("a");
    }

    // blob:NULL/<uuid> normalizes cleanly to blob:null/<uuid>
    const upperNullBlob = "blob:NULL/550e8400-e29b-41d4-a716-446655440000";
    const t = wrapInRoot(makeEl("img", { src: upperNullBlob, alt: "blob" }));
    runAndVerify(t, strictOpts, "blob:NULL/ normalization");
    expect((t.children[0] as Element).tagName).toBe("img");
    expect((t.children[0] as Element).properties.src).toBe(
      "blob:null/550e8400-e29b-41d4-a716-446655440000",
    );
  });
});

// ============================================================================
// Suite AB: <param>, legacy icon, <meta name="msapplication-*">, and
//           HTML Invoker / Popover / Customized Built-in (`is`) hardening
// ============================================================================

describe("Structured fuzzing: <param>, icon, msapplication meta, and invoker/popover/is attributes", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("removes <param>, strips legacy icon attribute, and removes <meta name='msapplication-*'>", () => {
    const tree = wrapInRoot(
      makeEl("object", {}, [
        makeEl("param", { name: "movie", value: `${UNTRUSTED_ORIGIN}/x.swf` }),
        makeEl("param", { name: "url", value: "javascript:void(0)" }),
      ]),
      makeEl("command", { icon: `${UNTRUSTED_ORIGIN}/i.png`, label: "run" }),
      makeEl("meta", { name: "msapplication-config", content: `${UNTRUSTED_ORIGIN}/c.xml` }),
      makeEl("meta", { name: "msapplication-TileImage", content: `${UNTRUSTED_ORIGIN}/tile.png` }),
      makeEl("meta", { name: "description", content: "safe" }),
    );

    const html = runAndVerify(tree, strictOpts, "param + icon + msapplication");
    expect(html).not.toContain("<param");
    expect(html).not.toContain("icon=");
    expect(html).not.toContain("msapplication-");
    expect(html).not.toContain(UNTRUSTED_ORIGIN);
    expect(html).toContain('name="description"');
  });

  it("strips invoker, popover, interesttarget, and customized built-in (is) attributes across HAST, SMIL, and MDX JSX", () => {
    const tree = wrapInRoot(
      makeEl("button", { commandfor: "host-dialog", command: "close" }, [
        { type: "text", value: "x" },
      ]),
      makeEl(
        "button",
        { popovertarget: "host-popover", popovertargetaction: "toggle" },
        [{ type: "text", value: "x" }],
      ),
      makeEl(
        "a",
        { interesttarget: "host-card", href: `${TRUSTED_ORIGIN}/docs/ok` },
        [{ type: "text", value: "x" }],
      ),
      makeEl("div", { is: "x-host" }, [{ type: "text", value: "x" }]),
    );

    const html = runAndVerify(tree, strictOpts, "invoker/popover/is HAST");
    expect(html).not.toContain("commandfor");
    expect(html).not.toContain("command=");
    expect(html).not.toContain("popovertarget");
    expect(html).not.toContain("interesttarget");
    expect(html).not.toContain(' is="');
    expect(html).toContain(`href="${TRUSTED_ORIGIN}/docs/ok"`);

    // SMIL targeting any of these attributes is removed
    for (const target of [
      "icon",
      "popovertarget",
      "popovertargetaction",
      "commandfor",
      "command",
      "interesttarget",
      "is",
    ]) {
      const smilTree = wrapInRoot(
        makeEl("svg", {}, [makeEl("set", { attributeName: target, to: "host-dialog" })]),
      );
      runAndVerify(smilTree, strictOpts, `SMIL ${target}`);
      expect((smilTree.children[0] as Element).children).toHaveLength(0);
    }

    // MDX JSX equivalents (string and expression values + <param> + <meta msapplication-*>)
    const mdxTree = {
      type: "root",
      children: [
        {
          type: "mdxJsxFlowElement",
          name: "param",
          attributes: [{ type: "mdxJsxAttribute", name: "value", value: `${UNTRUSTED_ORIGIN}/x.swf` }],
          children: [],
        },
        {
          type: "mdxJsxFlowElement",
          name: "meta",
          attributes: [
            { type: "mdxJsxAttribute", name: "name", value: "msapplication-config" },
            { type: "mdxJsxAttribute", name: "content", value: `${UNTRUSTED_ORIGIN}/c.xml` },
          ],
          children: [],
        },
        {
          type: "mdxJsxFlowElement",
          name: "button",
          attributes: [
            { type: "mdxJsxAttribute", name: "commandFor", value: "host-dialog" },
            { type: "mdxJsxAttribute", name: "command", value: "close" },
            { type: "mdxJsxAttribute", name: "popoverTarget", value: { type: "mdxJsxAttributeValueExpression", value: "'host'" } },
            { type: "mdxJsxAttribute", name: "interestTarget", value: "host-card" },
            { type: "mdxJsxAttribute", name: "is", value: "x-host" },
            { type: "mdxJsxAttribute", name: "icon", value: `${UNTRUSTED_ORIGIN}/i.png` },
            { type: "mdxJsxAttribute", name: "type", value: "button" },
          ],
          children: [],
        },
      ],
    } as unknown as HastRoot;
    harden(strictOpts)(mdxTree);
    const json = JSON.stringify(mdxTree);
    expect(json).not.toContain('"param"');
    expect(json).not.toContain("msapplication-config");
    expect(json).not.toContain("commandFor");
    expect(json).not.toContain('"command"');
    expect(json).not.toContain("popoverTarget");
    expect(json).not.toContain("interestTarget");
    expect(json).not.toContain('"is"');
    expect(json).not.toContain('"icon"');
    expect(json).toContain('"type"');
  });
});

// ============================================================================
// Suite AC: React 19 <head>-hoisting defenses (<style>/<link> precedence,
//           HTML vs SVG <title>, and hardened <meta> metadata filtering)
// ============================================================================

describe("Structured fuzzing: <head>-hoisting defenses (<style>/<link> precedence, <title>, and <meta>)", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("strips precedence and href on <style> and precedence on <link> (HAST and MDX JSX)", () => {
    const tree = wrapInRoot(
      makeEl(
        "style",
        { precedence: "default", href: "foo" },
        [{ type: "text", value: "body { color: red; }" }],
      ),
      makeEl("link", {
        rel: "stylesheet",
        precedence: "default",
        href: `${UNTRUSTED_ORIGIN}/a.css`,
      }),
      makeEl("link", {
        rel: "stylesheet",
        PRECEDENCE: "high",
        href: `${TRUSTED_ORIGIN}/images/theme.css`,
      }),
    );

    const html = runAndVerify(tree, strictOpts, "<style>/<link> precedence");
    expect(html).not.toContain("precedence");
    expect(html).not.toContain("PRECEDENCE");
    expect(html).not.toContain('href="foo"');
    expect(html).not.toContain(UNTRUSTED_ORIGIN);
    expect(html).toContain("body { color: red; }");
    expect(html).toContain(`${TRUSTED_ORIGIN}/images/theme.css`);

    // MDX JSX equivalents
    const mdxTree = {
      type: "root",
      children: [
        {
          type: "mdxJsxFlowElement",
          name: "style",
          attributes: [
            { type: "mdxJsxAttribute", name: "precedence", value: "default" },
            { type: "mdxJsxAttribute", name: "href", value: "foo" },
          ],
          children: [{ type: "text", value: "p { color: blue; }" }],
        },
        {
          type: "mdxJsxFlowElement",
          name: "link",
          attributes: [
            { type: "mdxJsxAttribute", name: "rel", value: "stylesheet" },
            { type: "mdxJsxAttribute", name: "precedence", value: { type: "mdxJsxAttributeValueExpression", value: "'default'" } },
            { type: "mdxJsxAttribute", name: "href", value: `${UNTRUSTED_ORIGIN}/a.css` },
          ],
          children: [],
        },
      ],
    } as unknown as HastRoot;
    harden(strictOpts)(mdxTree);
    const json = JSON.stringify(mdxTree);
    expect(json).not.toContain("precedence");
    expect(json).not.toContain('"foo"');
    expect(json).not.toContain(UNTRUSTED_ORIGIN);
  });

  it("removes HTML, MathML, foreignObject, desc, and non-text <title> while preserving plain-text <svg><title>", () => {
    const removedTitleTrees: Array<{ label: string; tree: HastRoot }> = [
      { label: "top-level <title>", tree: wrapInRoot(makeEl("title", {}, [{ type: "text", value: "Spoof" }])) },
      { label: "<div><title>", tree: wrapInRoot(makeEl("div", {}, [makeEl("title", {}, [{ type: "text", value: "Spoof" }])])) },
      { label: "<svg><foreignObject><title>", tree: wrapInRoot(makeEl("svg", {}, [makeEl("foreignObject", {}, [makeEl("title", {}, [{ type: "text", value: "Spoof" }])])])) },
      { label: "<svg><desc><title>", tree: wrapInRoot(makeEl("svg", {}, [makeEl("desc", {}, [makeEl("title", {}, [{ type: "text", value: "Spoof" }])])])) },
      { label: "<math><title>", tree: wrapInRoot(makeEl("math", {}, [makeEl("title", {}, [{ type: "text", value: "Spoof" }])])) },
      { label: "<math><svg><title>", tree: wrapInRoot(makeEl("math", {}, [makeEl("svg", {}, [makeEl("title", {}, [{ type: "text", value: "Spoof" }])])])) },
      { label: "<svg><title><b>x</b></title>", tree: wrapInRoot(makeEl("svg", {}, [makeEl("title", {}, [makeEl("b", {}, [{ type: "text", value: "x" }])])])) },
    ];

    for (const { label, tree } of removedTitleTrees) {
      const html = runAndVerify(tree, strictOpts, label);
      expect(html, `<title> survived for ${label}`).not.toContain("<title");
    }

    // Accessible plain-text <svg><title> is preserved
    const validSvgTitle = wrapInRoot(
      makeEl("svg", {}, [makeEl("title", {}, [{ type: "text", value: "Accessible Chart" }])]),
    );
    const svgHtml = runAndVerify(validSvgTitle, strictOpts, "valid <svg><title>");
    expect(svgHtml).toContain("<title>Accessible Chart</title>");
  });

  it("removes dangerous <meta> tags (charset, content-type, x-ua-compatible, URL-less refresh, itemprop, property, robots, viewport, csrf-token)", () => {
    const blockedMetas: Array<{ label: string; props: Record<string, unknown> }> = [
      { label: "charset=utf-7", props: { charset: "utf-7" } },
      { label: "http-equiv=content-type", props: { httpEquiv: "content-type", content: "text/html; charset=utf-7" } },
      { label: "http-equiv=x-ua-compatible", props: { httpEquiv: "X-UA-Compatible", content: "IE=edge" } },
      { label: "URL-less refresh content=0", props: { httpEquiv: "refresh", content: "0" } },
      { label: "itemprop=url", props: { itemProp: "url", content: UNTRUSTED_ORIGIN } },
      { label: "property=og:image", props: { property: "og:image", content: `${UNTRUSTED_ORIGIN}/og.png` } },
      { label: "name=csrf-token", props: { name: "csrf-token", content: "forged" } },
      { label: "name=robots", props: { name: "robots", content: "noindex" } },
      { label: "name=viewport", props: { name: "viewport", content: "width=1" } },
    ];

    for (const { label, props } of blockedMetas) {
      const tree = wrapInRoot(makeEl("meta", props));
      runAndVerify(tree, strictOpts, `blocked meta ${label}`);
      expect(tree.children, `<meta ${label}> survived`).toHaveLength(0);
    }

    // Benign <meta name="description"> and allowed-URL <meta http-equiv="refresh"> are preserved
    const allowedTree = wrapInRoot(
      makeEl("meta", { name: "description", content: "ok" }),
      makeEl("meta", { httpEquiv: "refresh", content: `0; url=${TRUSTED_ORIGIN}/docs/ok` }),
    );
    const html = runAndVerify(allowedTree, strictOpts, "benign meta + allowed refresh");
    expect(html).toContain('name="description"');
    expect(html).toContain(`0; url=${TRUSTED_ORIGIN}/docs/ok`);
  });
});

// ============================================================================
// Suite AF: SMIL XML-prefixed attributeName, control/whitespace-split schemes,
//           vendor CSS URL targets, and SVG Tiny <handler> / <listener> / ev:event
// ============================================================================

describe("Structured fuzzing: SMIL XML-prefixed attributeName, split schemes, vendor CSS targets, and <handler>/<listener>", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("blocks SMIL XML-prefixed attributeName, control/whitespace-split schemes, and vendor CSS URL targets", () => {
    const smilCases: Array<{ label: string; props: Record<string, unknown> }> = [
      { label: "a:href + tab-split javascript:", props: { attributeName: "a:href", to: "java\tscript:void(0)" } },
      { label: "x + tab-split data:", props: { attributeName: "x", to: "da\tta:image/svg+xml,<svg/>" } },
      { label: "x + newline-split javascript:", props: { attributeName: "x", values: "java\nscript:void(0)" } },
      { label: "a:onclick", props: { attributeName: "a:onclick", to: "void(0)" } },
      { label: "-webkit-filter", props: { attributeName: "-webkit-filter", to: "none" } },
      { label: "-webkit-clip-path", props: { attributeName: "-webkit-clip-path", to: "none" } },
      { label: "-webkit-mask-box-image", props: { attributeName: "-webkit-mask-box-image", to: "none" } },
      { label: "-webkit-mask-box-image-source", props: { attributeName: "-webkit-mask-box-image-source", to: "none" } },
      { label: "-webkit-shape-outside", props: { attributeName: "-webkit-shape-outside", to: "none" } },
      { label: "-webkit-border-image-source", props: { attributeName: "-webkit-border-image-source", to: "none" } },
    ];

    for (const { label, props } of smilCases) {
      const tree = wrapInRoot(
        makeEl("svg", {}, [
          makeEl("a", { href: `${TRUSTED_ORIGIN}/docs/ok`, "xmlns:a": "http://www.w3.org/1999/xlink" }, [
            makeEl("set", props),
          ]),
        ]),
      );
      const html = runAndVerify(tree, strictOpts, `SMIL ${label}`);
      expect(html, `SMIL <set> survived for ${label}`).not.toContain("<set");
    }
  });

  it("removes SVG Tiny <handler> and XML Events <listener> and strips ev:event across HAST and MDX JSX", () => {
    const tree = wrapInRoot(
      makeEl("svg", {}, [
        makeEl("handler", { "ev:event": "load" }, [{ type: "text", value: "void(0)" }]),
        makeEl("listener", { event: "load", handler: "#h" }),
        makeEl("rect", { "ev:event": "load", width: "10", height: "10" }),
      ]),
    );
    const html = runAndVerify(tree, strictOpts, "<handler>/<listener>/ev:event HAST");
    expect(html).not.toContain("<handler");
    expect(html).not.toContain("<listener");
    expect(html).not.toContain("ev:event");
    expect(html).toContain("<rect");

    const mdxTree = {
      type: "root",
      children: [
        {
          type: "mdxJsxFlowElement",
          name: "svg",
          attributes: [],
          children: [
            { type: "mdxJsxFlowElement", name: "handler", attributes: [{ type: "mdxJsxAttribute", name: "ev:event", value: "load" }], children: [{ type: "text", value: "void(0)" }] },
            { type: "mdxJsxFlowElement", name: "ev:listener", attributes: [{ type: "mdxJsxAttribute", name: "event", value: "load" }], children: [] },
            { type: "mdxJsxFlowElement", name: "rect", attributes: [{ type: "mdxJsxAttribute", name: "ev:event", value: "load" }, { type: "mdxJsxAttribute", name: "width", value: "10" }], children: [] },
          ],
        },
      ],
    } as unknown as HastRoot;
    harden(strictOpts)(mdxTree);
    const json = JSON.stringify(mdxTree);
    expect(json).not.toContain("handler");
    expect(json).not.toContain("listener");
    expect(json).not.toContain("ev:event");
    expect(json).toContain('"width"');
  });
});

// ============================================================================
// Suite AH: XML namespace-prefixed attributes, LRM/RLM/LS/PS controls & strict
//           base64 whitespace, and non-string/control/colon-prefixed <meta>
// ============================================================================

describe("Structured fuzzing: XML namespace-prefixed attributes, expanded control chars, and hardened <meta>", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
    allowDataImages: true,
  };

  it("strips arbitrary XML namespace-prefixed attributes and custom xmlns:* bindings while preserving xml:lang and valid xlink:href", () => {
    const tree = wrapInRoot(
      makeEl(
        "svg",
        {
          "xmlns:x": "http://www.w3.org/1999/xlink",
          "xmlns:xlink": "http://www.w3.org/1999/xlink",
          "xml:lang": "en",
        },
        [
          makeEl("use", { "x:href": `${UNTRUSTED_ORIGIN}/x.svg#a` }),
          makeEl("use", { "xlink:href": `${TRUSTED_ORIGIN}/images/icon.svg#a` }),
        ],
      ),
      makeEl(
        "a",
        { href: `${TRUSTED_ORIGIN}/docs/ok`, "x:href": "javascript:void(0)" },
        [{ type: "text", value: "ok" }],
      ),
      makeEl("div", {
        "x:onclick": "void(0)",
        "ns:style": `background:url(${UNTRUSTED_ORIGIN}/a)`,
        "ns:srcdoc": "<script>1</script>",
      }),
      makeEl("img", {
        src: `${TRUSTED_ORIGIN}/images/ok.png`,
        "xlink:src": `${UNTRUSTED_ORIGIN}/a.png`,
      }),
      makeEl("math", {}, [
        makeEl("mi", { "x:href": `${TRUSTED_ORIGIN}/images/ok.png` }, [
          { type: "text", value: "m" },
        ]),
      ]),
    );

    const html = runAndVerify(tree, strictOpts, "XML namespace-prefixed attributes");
    expect(html).not.toContain("xmlns:x=");
    expect(html).not.toContain("x:href");
    expect(html).not.toContain("x:onclick");
    expect(html).not.toContain("ns:style");
    expect(html).not.toContain("ns:srcdoc");
    expect(html).not.toContain("xlink:src");
    expect(html).not.toContain("javascript:");
    expect(html).not.toContain(UNTRUSTED_ORIGIN);
    expect(html).toContain('xml:lang="en"');
    expect(html).toContain('xmlns:xlink="http://www.w3.org/1999/xlink"');
    expect(html).toContain(`${TRUSTED_ORIGIN}/images/icon.svg#a`);

    // MDX JSX namespace-prefixed string and expression attributes
    const mdxTree = {
      type: "root",
      children: [
        {
          type: "mdxJsxFlowElement",
          name: "div",
          attributes: [
            { type: "mdxJsxAttribute", name: "a:href", value: `${UNTRUSTED_ORIGIN}/x` },
            { type: "mdxJsxAttribute", name: "x:onClick", value: { type: "mdxJsxAttributeValueExpression", value: "fn" } },
            { type: "mdxJsxAttribute", name: "ns:style", value: `background:url(${UNTRUSTED_ORIGIN}/a)` },
            { type: "mdxJsxAttribute", name: "ns:dangerouslySetInnerHTML", value: { type: "mdxJsxAttributeValueExpression", value: "{__html:'x'}" } },
            { type: "mdxJsxAttribute", name: "xml:lang", value: "en" },
          ],
          children: [],
        },
      ],
    } as unknown as HastRoot;
    harden(strictOpts)(mdxTree);
    const json = JSON.stringify(mdxTree);
    expect(json).not.toContain("a:href");
    expect(json).not.toContain("x:onClick");
    expect(json).not.toContain("ns:style");
    expect(json).not.toContain("dangerouslySetInnerHTML");
    expect(json).not.toContain(UNTRUSTED_ORIGIN);
    expect(json).toContain("xml:lang");
  });

  it("blocks U+200E/U+200F/U+2028/U+2029 in mailto:, blob:null/, and data:image;base64 plus non-ASCII whitespace in base64", () => {
    for (const ch of ["\u200e", "\u200f", "\u2028", "\u2029"]) {
      const mailtoTree = wrapInRoot(
        makeEl("a", { href: `mailto:a${ch}b@example.com` }, [{ type: "text", value: "m" }]),
      );
      runAndVerify(mailtoTree, strictOpts, `mailto control U+${ch.charCodeAt(0).toString(16)}`);
      expect((mailtoTree.children[0] as Element).tagName).not.toBe("a");

      const blobTree = wrapInRoot(
        makeEl("img", { src: `blob:null/uuid-${ch}1`, alt: "b" }),
      );
      runAndVerify(blobTree, strictOpts, `blob control U+${ch.charCodeAt(0).toString(16)}`);
      expect((blobTree.children[0] as Element).tagName).not.toBe("img");
    }

    for (const badData of [
      "data:image/png;base64,\u2028iVBORw0KGgo=",
      "data:image/png;base64,\u2029iVBORw0KGgo=",
      "data:image/png;base64,\u00a0iVBORw0KGgo=",
      "data:image/png;base64,\u200eiVBORw0KGgo=",
    ]) {
      const dataTree = wrapInRoot(makeEl("img", { src: badData, alt: "d" }));
      runAndVerify(dataTree, strictOpts, `data base64 bad whitespace`);
      expect((dataTree.children[0] as Element).tagName).not.toBe("img");
    }
  });

  it("removes <meta> elements with control-char, non-string, or colon-prefixed http-equiv/name attributes", () => {
    const badMetas: Array<{ label: string; props: Record<string, unknown> }> = [
      { label: "NUL http-equiv=link", props: { httpEquiv: "\x00link", content: "<https://evil.example/a.css>; rel=stylesheet" } },
      { label: "NUL name=referrer", props: { name: "\x00referrer", content: "unsafe-url" } },
      { label: "array httpEquiv", props: { httpEquiv: ["x", "link"], content: "bad" } },
      { label: "array name", props: { name: ["x", "referrer"], content: "unsafe-url" } },
      { label: "colon-prefixed ns:http-equiv", props: { "ns:http-equiv": "refresh", content: `0; url=${UNTRUSTED_ORIGIN}/` } },
      { label: "colon-prefixed ns:name", props: { "ns:name": "referrer", content: "unsafe-url" } },
    ];

    for (const { label, props } of badMetas) {
      const tree = wrapInRoot(makeEl("meta", props));
      runAndVerify(tree, strictOpts, `hardened meta ${label}`);
      expect(tree.children, `<meta ${label}> survived`).toHaveLength(0);
    }

    // MDX <meta ns:http-equiv="refresh" /> is also removed
    const mdxMeta = {
      type: "root",
      children: [
        {
          type: "mdxJsxFlowElement",
          name: "meta",
          attributes: [
            { type: "mdxJsxAttribute", name: "ns:http-equiv", value: "refresh" },
            { type: "mdxJsxAttribute", name: "content", value: `0; url=${UNTRUSTED_ORIGIN}/` },
          ],
          children: [],
        },
      ],
    } as unknown as HastRoot;
    harden(strictOpts)(mdxMeta);
    expect(mdxMeta.children).toHaveLength(0);
  });
});

// ============================================================================
// Suite AN: Full Unicode \p{Cc}/\p{Cf} hardening across <meta>, URLs, SMIL,
//           and HAST/MDX attribute names
// ============================================================================

describe("Structured fuzzing: full Unicode Cc/Cf control & format char hardening", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
    allowedProtocols: ["tel:"],
  };

  it("removes <meta> elements obfuscated with Unicode format chars (U+061C, U+00AD, U+180E)", () => {
    const metas = [
      { httpEquiv: "\u061clink", content: `<${UNTRUSTED_ORIGIN}/a.css>; rel=stylesheet` },
      { name: "\u00adreferrer", content: "unsafe-url" },
      { httpEquiv: "\u180econtent-type", content: "text/html; charset=utf-7" },
    ];

    for (const props of metas) {
      const tree = wrapInRoot(makeEl("meta", props));
      runAndVerify(tree, strictOpts, `meta Cf ${JSON.stringify(props)}`);
      expect(tree.children).toHaveLength(0);
    }
  });

  it("blocks Unicode format chars in tel:, mailto:, and blob:null/ URLs", () => {
    const badUrls = [
      { tag: "a" as const, attr: "href", url: "tel:\u2060+1234567890" },
      { tag: "a" as const, attr: "href", url: "mailto:\u00aduser@example.com" },
      { tag: "img" as const, attr: "src", url: "blob:null/a\u2060b" },
      { tag: "img" as const, attr: "src", url: "blob:null/a\u00adb" },
    ];

    for (const { tag, attr, url } of badUrls) {
      const tree = wrapInRoot(
        tag === "a"
          ? makeEl("a", { [attr]: url }, [{ type: "text", value: "x" }])
          : makeEl("img", { [attr]: url, alt: "x" }),
      );
      runAndVerify(tree, strictOpts, `URL Cf ${tag} ${url}`);
      expect((tree.children[0] as Element).tagName).not.toBe(tag);
    }
  });

  it("blocks SMIL attributeName and payload values obfuscated with control/format chars", () => {
    const smilCases = [
      { attributeName: "\u00adhref", to: "java\u200bscript:void(0)" },
      { attributeName: "\u2060href", to: `${UNTRUSTED_ORIGIN}/x` },
      { attributeName: "\u0000onload", to: "0" },
      { attributeName: "h\rref", to: "/x" },
      { attributeName: "sty\fle", to: "color:red" },
      { attributeName: "x", to: "da\u00adta:text/html,hi" },
      { attributeName: "x", values: "java\u200bscript:void(0)" },
    ];

    for (const props of smilCases) {
      const tree = wrapInRoot(makeEl("svg", {}, [makeEl("set", props)]));
      runAndVerify(tree, strictOpts, `SMIL Cf ${JSON.stringify(props)}`);
      expect((tree.children[0] as Element).children).toHaveLength(0);
    }
  });

  it("strips control/format/whitespace-obfuscated attribute names across HAST and MDX JSX", () => {
    const tree = wrapInRoot(
      makeEl(
        "div",
        {
          "on\u0000click": "void(0)",
          "\u0000onclick": "void(0)",
          "on\u200bclick": "void(0)",
          "on\u00adclick": "void(0)",
          "href ": "javascript:void(0)",
          title: "ok",
        },
        [{ type: "text", value: "hi" }],
      ),
    );
    const out = harden(strictOpts)(tree) as unknown as HastRoot;
    const props = (out.children[0] as Element).properties;
    expect(Object.keys(props)).toEqual(["title"]);

    const mdxTree = {
      type: "root",
      children: [
        {
          type: "mdxJsxFlowElement",
          name: "div",
          attributes: [
            { type: "mdxJsxAttribute", name: "on\u0000click", value: "void(0)" },
            { type: "mdxJsxAttribute", name: "\u0000onclick", value: "void(0)" },
            { type: "mdxJsxAttribute", name: "on\u200bclick", value: "void(0)" },
            { type: "mdxJsxAttribute", name: "on\u00adclick", value: "void(0)" },
            { type: "mdxJsxAttribute", name: "href ", value: "javascript:void(0)" },
            { type: "mdxJsxAttribute", name: "title", value: "ok" },
          ],
          children: [],
        },
      ],
    } as unknown as HastRoot;
    const mdxOut = harden(strictOpts)(mdxTree) as unknown as HastRoot;
    const mdxJson = JSON.stringify(mdxOut);
    expect(mdxJson).not.toContain("click");
    expect(mdxJson).not.toContain("javascript:");
    expect(mdxJson).toContain('"title"');
  });
});

// ============================================================================
// Suite AO: Object.prototype property keys, strict VALID_ATTR_NAME_RE, and
//           innerHTML / outerHTML stripping
// ============================================================================

describe("Structured fuzzing: Object.prototype property keys, strict VALID_ATTR_NAME_RE, and innerHTML/outerHTML", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("strips all Object.prototype property keys case-insensitively across HAST and MDX JSX", () => {
    const protoKeys = [
      "hasOwnProperty",
      "HASOWNPROPERTY",
      "toString",
      "valueOf",
      "toLocaleString",
      "isPrototypeOf",
      "propertyIsEnumerable",
      "__defineGetter__",
      "__defineSetter__",
      "__lookupGetter__",
      "__lookupSetter__",
      "constructor",
      "prototype",
    ];

    const rawProps: Record<string, unknown> = { title: "safe" };
    for (const k of protoKeys) {
      rawProps[k] = "bad";
    }
    const tree = wrapInRoot(makeEl("div", rawProps, [{ type: "text", value: "ok" }]));
    const out = harden(strictOpts)(tree) as unknown as HastRoot;
    expect(Object.keys((out.children[0] as Element).properties)).toEqual(["title"]);

    const mdxTree = {
      type: "root",
      children: [
        {
          type: "mdxJsxFlowElement",
          name: "div",
          attributes: [
            ...protoKeys.map((name) => ({ type: "mdxJsxAttribute", name, value: "bad" })),
            { type: "mdxJsxAttribute", name: "title", value: "safe" },
          ],
          children: [],
        },
      ],
    } as unknown as HastRoot;
    const mdxOut = harden(strictOpts)(mdxTree) as unknown as HastRoot;
    const mdxAttrs = (mdxOut.children[0] as unknown as { attributes: { name: string }[] }).attributes;
    expect(mdxAttrs.map((a) => a.name)).toEqual(["title"]);
  });

  it("enforces strict VALID_ATTR_NAME_RE on HAST and MDX attribute names while preserving valid names", () => {
    const badNames = [
      "",
      "a><script>",
      "a/onclick=void(0)",
      "123",
      "-a",
      "style ",
      "foo=bar",
      "a\"b",
    ];

    const rawProps: Record<string, unknown> = {
      className: ["box"],
      "data-x": "1",
      "aria-label": "lbl",
      "xml:lang": "en",
    };
    for (const k of badNames) {
      rawProps[k] = "evil";
    }
    const tree = wrapInRoot(makeEl("div", rawProps, [{ type: "text", value: "ok" }]));
    const out = harden(strictOpts)(tree) as unknown as HastRoot;
    const outKeys = Object.keys((out.children[0] as Element).properties).sort();
    expect(outKeys).toEqual(["aria-label", "className", "data-x", "xml:lang"]);

    const mdxTree = {
      type: "root",
      children: [
        {
          type: "mdxJsxFlowElement",
          name: "div",
          attributes: [
            ...badNames.map((name) => ({ type: "mdxJsxAttribute", name, value: "evil" })),
            { type: "mdxJsxAttribute", name: "className", value: "box" },
            { type: "mdxJsxAttribute", name: "data-x", value: "1" },
            { type: "mdxJsxAttribute", name: "aria-label", value: "lbl" },
            { type: "mdxJsxAttribute", name: "xml:lang", value: "en" },
          ],
          children: [],
        },
      ],
    } as unknown as HastRoot;
    const mdxOut = harden(strictOpts)(mdxTree) as unknown as HastRoot;
    const mdxNames = (mdxOut.children[0] as unknown as { attributes: { name: string }[] }).attributes
      .map((a) => a.name)
      .sort();
    expect(mdxNames).toEqual(["aria-label", "className", "data-x", "xml:lang"]);
  });

  it("strips innerHTML and outerHTML case-insensitively across HAST and MDX JSX", () => {
    const tree = wrapInRoot(
      makeEl(
        "div",
        {
          innerHTML: "<img src=x onerror=1>",
          innerhtml: "<script>1</script>",
          outerHTML: "<svg onload=1>",
          OUTERHTML: "<svg onload=2>",
          title: "ok",
        },
        [{ type: "text", value: "hi" }],
      ),
    );
    const out = harden(strictOpts)(tree) as unknown as HastRoot;
    expect(Object.keys((out.children[0] as Element).properties)).toEqual(["title"]);

    const mdxTree = {
      type: "root",
      children: [
        {
          type: "mdxJsxFlowElement",
          name: "div",
          attributes: [
            { type: "mdxJsxAttribute", name: "innerHTML", value: "<img onerror=1>" },
            { type: "mdxJsxAttribute", name: "innerhtml", value: { type: "mdxJsxAttributeValueExpression", value: "'x'" } },
            { type: "mdxJsxAttribute", name: "outerHTML", value: "<svg>" },
            { type: "mdxJsxAttribute", name: "title", value: "ok" },
          ],
          children: [],
        },
      ],
    } as unknown as HastRoot;
    const mdxOut = harden(strictOpts)(mdxTree) as unknown as HastRoot;
    const mdxAttrs = (mdxOut.children[0] as unknown as { attributes: { name: string }[] }).attributes;
    expect(mdxAttrs.map((a) => a.name)).toEqual(["title"]);
  });
});

// ============================================================================
// Suite AQ: Kebab/lowercase attribute canonicalization, strict SVG #fragment
//           rejection, and <svg>/<math> blocked <a> wrappers
// ============================================================================

describe("Structured fuzzing: kebab/lowercase attribute serialization, strict SVG #fragment rejection, and foreign blocked <a>", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("canonicalizes non-property-information attributes to valid kebab-case / lowercase HTML names", () => {
    const tree = wrapInRoot(
      makeEl("svg", {}, [
        makeEl("rect", {
          maskImage: "url(#m)",
          shapeOutside: "url(#s)",
          offsetPath: "url(#o)",
        }),
      ]),
      makeEl(
        "a",
        {
          href: `${TRUSTED_ORIGIN}/docs/ok`,
          attributionSrc: `${TRUSTED_ORIGIN}/docs/ping`,
        },
        [{ type: "text", value: "ok" }],
      ),
      makeEl("img", {
        src: `${TRUSTED_ORIGIN}/images/ok.png`,
        longDesc: `${TRUSTED_ORIGIN}/docs/desc`,
      }),
      makeEl("object", {
        data: `${TRUSTED_ORIGIN}/images/ok.svg`,
        codeBase: `${TRUSTED_ORIGIN}/images/base`,
      }),
    );

    const html = runAndVerify(tree, strictOpts, "kebab/lowercase canonicalization");
    expect(html).toContain('mask-image="url(#m)"');
    expect(html).toContain('shape-outside="url(#s)"');
    expect(html).toContain('offset-path="url(#o)"');
    expect(html).toContain(`attributionsrc="${TRUSTED_ORIGIN}/docs/ping"`);
    expect(html).toContain(`longdesc="${TRUSTED_ORIGIN}/docs/desc"`);
    expect(html).toContain(`codebase="${TRUSTED_ORIGIN}/images/base"`);
    expect(html).not.toContain("maskImage");
    expect(html).not.toContain("shapeOutside");
    expect(html).not.toContain("offsetPath");
    expect(html).not.toContain("attributionSrc");
    expect(html).not.toContain("longDesc");
    expect(html).not.toContain("codeBase");
  });

  it("fails closed on malformed #-prefixed SVG fragments even when defaultOrigin is allowed", () => {
    const originAllowedOpts: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
      allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
    };

    const badFragments = [
      `#//${UNTRUSTED_ORIGIN.replace("https://", "")}/a`,
      "#javascript:void(0)",
      "#a/b",
      "#a)b",
      "#id?q=1",
    ];

    for (const frag of badFragments) {
      const useTree = wrapInRoot(makeEl("svg", {}, [makeEl("use", { href: frag })]));
      const useHtml = runAndVerify(useTree, originAllowedOpts, `malformed use href ${frag}`);
      expect(useHtml).not.toContain("href");
      expect(useHtml).not.toContain(TRUSTED_ORIGIN);

      const fillTree = wrapInRoot(
        makeEl("svg", {}, [makeEl("rect", { fill: `url("${frag}")` })]),
      );
      const fillHtml = runAndVerify(fillTree, originAllowedOpts, `malformed rect fill ${frag}`);
      expect(fillHtml).not.toContain(TRUSTED_ORIGIN);
      expect(fillHtml).toContain('fill="none"');
    }

    // Valid safe SVG #fragment survives
    const okTree = wrapInRoot(
      makeEl("svg", {}, [
        makeEl("use", { href: "#icon-1" }),
        makeEl("rect", { fill: 'url("#grad-1")' }),
      ]),
    );
    const okHtml = runAndVerify(okTree, originAllowedOpts, "valid SVG #fragment");
    expect(okHtml).toContain('href="#icon-1"');
    expect(okHtml).toContain('fill="url(#grad-1)"');
  });

  it("replaces blocked <a> inside <svg> with <g> and inside <math> with <mrow> while preserving originalHref in title", () => {
    const tree = wrapInRoot(
      makeEl("svg", {}, [
        makeEl("a", { href: `${UNTRUSTED_ORIGIN}/svg-link` }, [
          makeEl("text", {}, [{ type: "text", value: "svg" }]),
        ]),
      ]),
      makeEl("math", {}, [
        makeEl("a", { href: `${UNTRUSTED_ORIGIN}/math-link` }, [
          makeEl("mtext", {}, [{ type: "text", value: "math" }]),
        ]),
      ]),
    );

    const html = runAndVerify(tree, strictOpts, "foreign blocked <a> wrappers");
    expect(html).not.toContain("<a ");
    expect(html).not.toContain("<span");
    expect(html).not.toContain("Blocked URL: undefined");
    expect(html).toContain(`<svg><g title="Blocked URL: ${UNTRUSTED_ORIGIN}/svg-link"`);
    expect(html).toContain(`<math><mrow title="Blocked URL: ${UNTRUSTED_ORIGIN}/math-link"`);
  });
});

// ============================================================================
// Suite AT: Foreign-content blocked <img> wrapper & C0-prefixed SVG #fragment
//           and HTTP(S) URL rejection
// ============================================================================

describe("Structured fuzzing: foreign-content blocked <img> wrappers and C0-prefixed URL rejection", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("replaces blocked <img> inside <svg> with <g> and inside <math> with <mrow>", () => {
    const tree = wrapInRoot(
      makeEl("svg", {}, [makeEl("img", { src: `${UNTRUSTED_ORIGIN}/a.png`, alt: "pic" })]),
      makeEl("math", {}, [makeEl("img", { src: `${UNTRUSTED_ORIGIN}/b.png`, alt: "pic2" })]),
    );

    const html = runAndVerify(tree, strictOpts, "foreign blocked <img> wrappers");
    expect(html).not.toContain("<img");
    expect(html).not.toContain("<span");
    expect(html).toContain("<svg><g ");
    expect(html).toContain(">[Image blocked: pic]</g></svg>");
    expect(html).toContain("<math><mrow ");
    expect(html).toContain(">[Image blocked: pic2]</mrow></math>");
  });

  it("rejects C0-prefixed SVG #fragments and C0-prefixed http(s) URLs before WHATWG URL strips them", () => {
    const originAllowedOpts: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
      allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
    };

    const badUses = [
      `\u0000#//${UNTRUSTED_ORIGIN.replace("https://", "")}/a`,
      "\u0001#bad/frag",
      "\u0000#icon-1",
    ];
    for (const href of badUses) {
      const tree = wrapInRoot(makeEl("svg", {}, [makeEl("use", { href })]));
      const html = runAndVerify(tree, originAllowedOpts, `C0-prefixed use href`);
      expect(html).not.toContain("href");
      expect(html).not.toContain(TRUSTED_ORIGIN);
    }

    const c0Links = [
      `\u0000${TRUSTED_ORIGIN}/ok`,
      `\u0001${TRUSTED_ORIGIN}/ok`,
      `${TRUSTED_ORIGIN}/ok\u0000`,
    ];
    for (const href of c0Links) {
      const tree = wrapInRoot(makeEl("a", { href }, [{ type: "text", value: "x" }]));
      runAndVerify(tree, originAllowedOpts, "C0-prefixed http link");
      expect((tree.children[0] as Element).tagName).not.toBe("a");
    }
  });
});

// ============================================================================
// Suite AY: Declarative Shadow DOM attribute stripping (HAST, SMIL, MDX JSX)
// ============================================================================

describe("Structured fuzzing: Declarative Shadow DOM attribute stripping", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("strips all Declarative Shadow DOM attributes across HAST (lowercase & camelCase), SMIL, and MDX JSX", () => {
    const dsdAttrsLower = {
      shadowrootmode: "open",
      shadowrootclonable: true,
      shadowrootdelegatesfocus: true,
      shadowrootserializable: true,
      shadowrootcustomelementregistry: true,
    };
    const dsdAttrsCamel = {
      shadowRootMode: "closed",
      shadowRootClonable: true,
      shadowRootDelegatesFocus: true,
      shadowRootSerializable: true,
      shadowRootCustomElementRegistry: true,
    };

    const tree = wrapInRoot(
      {
        ...makeEl("template", dsdAttrsLower, []),
        content: wrapInRoot(makeEl("p", {}, [{ type: "text", value: "kept1" }])),
      } as unknown as Element,
      {
        ...makeEl("template", dsdAttrsCamel, []),
        content: wrapInRoot(makeEl("p", {}, [{ type: "text", value: "kept2" }])),
      } as unknown as Element,
    );
    const html = runAndVerify(tree, strictOpts, "Declarative Shadow DOM HAST");
    expect(html.toLowerCase()).not.toContain("shadowroot");
    expect(html).toContain("<p>kept1</p>");
    expect(html).toContain("<p>kept2</p>");

    // SMIL targeting any Declarative Shadow DOM attribute is removed
    for (const target of [
      "shadowrootmode",
      "shadowrootclonable",
      "shadowrootdelegatesfocus",
      "shadowrootserializable",
      "shadowrootcustomelementregistry",
    ]) {
      const smilTree = wrapInRoot(
        makeEl("svg", {}, [makeEl("set", { attributeName: target, to: "open" })]),
      );
      runAndVerify(smilTree, strictOpts, `SMIL ${target}`);
      expect((smilTree.children[0] as Element).children).toHaveLength(0);
    }

    // MDX JSX equivalents (string, boolean null, and expression values)
    const mdxTree = {
      type: "root",
      children: [
        {
          type: "mdxJsxFlowElement",
          name: "template",
          attributes: [
            { type: "mdxJsxAttribute", name: "shadowrootmode", value: "open" },
            { type: "mdxJsxAttribute", name: "shadowRootClonable", value: null },
            { type: "mdxJsxAttribute", name: "shadowRootDelegatesFocus", value: { type: "mdxJsxAttributeValueExpression", value: "true" } },
            { type: "mdxJsxAttribute", name: "shadowrootserializable", value: null },
            { type: "mdxJsxAttribute", name: "shadowRootCustomElementRegistry", value: null },
            { type: "mdxJsxAttribute", name: "id", value: "tpl" },
          ],
          children: [makeEl("p", {}, [{ type: "text", value: "mdx-kept" }])],
        },
      ],
    } as unknown as HastRoot;
    const mdxOut = harden(strictOpts)(mdxTree) as unknown as HastRoot;
    const json = JSON.stringify(mdxOut);
    expect(json.toLowerCase()).not.toContain("shadowroot");
    expect(json).toContain('"id"');
    expect(json).toContain("mdx-kept");
  });
});

// ============================================================================
// Suite BA: HTML5 §13.2.6.5 <svg> foreign-content breakout tags & SMIL
//           non-slash URI schemes (about:, livescript:, file:/, ms-msdt:)
// ============================================================================

describe("Structured fuzzing: HTML5 <svg> breakout tags and SMIL non-slash URI schemes", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("removes <title> inside or after HTML5 foreign-content breakout tags inside <svg> while preserving valid <svg><g><title>", () => {
    const breakoutTrees: Array<{ label: string; tree: HastRoot }> = [
      {
        label: "<svg><div></div><title>Spoofed</title></svg>",
        tree: wrapInRoot(
          makeEl("svg", {}, [
            makeEl("div", {}),
            makeEl("title", {}, [{ type: "text", value: "Spoofed" }]),
          ]),
        ),
      },
      {
        label: "<svg><div><title>Spoofed</title></div></svg>",
        tree: wrapInRoot(
          makeEl("svg", {}, [
            makeEl("div", {}, [
              makeEl("title", {}, [{ type: "text", value: "Spoofed" }]),
            ]),
          ]),
        ),
      },
      {
        label: "<svg><p></p><g><title>Spoofed</title></g></svg>",
        tree: wrapInRoot(
          makeEl("svg", {}, [
            makeEl("p", {}),
            makeEl("g", {}, [
              makeEl("title", {}, [{ type: "text", value: "Spoofed" }]),
            ]),
          ]),
        ),
      },
      {
        label: "<svg><img src=evil><title>Spoofed</title></svg>",
        tree: wrapInRoot(
          makeEl("svg", {}, [
            makeEl("img", { src: `${UNTRUSTED_ORIGIN}/x.png`, alt: "x" }),
            makeEl("title", {}, [{ type: "text", value: "Spoofed" }]),
          ]),
        ),
      },
    ];

    for (const { label, tree } of breakoutTrees) {
      const html = runAndVerify(tree, strictOpts, label);
      expect(html, `<title> survived breakout for ${label}: ${html}`).not.toContain("<title");
    }

    // Valid SVG without breakout tags preserves plain-text <title>
    const validSvg = wrapInRoot(
      makeEl("svg", {}, [
        makeEl("g", {}, [makeEl("title", {}, [{ type: "text", value: "Accessible" }])]),
      ]),
    );
    const validHtml = runAndVerify(validSvg, strictOpts, "valid <svg><g><title>");
    expect(validHtml).toContain("<title>Accessible</title>");
  });

  it("blocks SMIL non-slash blocked URI schemes while preserving numeric SMIL clock values", () => {
    const blockedValues = [
      { to: "about:blank" },
      { to: "livescript:void(0)" },
      { from: "file:/disallowed/item" },
      { values: "0; ms-msdt:void(0)" },
      { by: "vbscript:msgbox(1)" },
    ];

    for (const props of blockedValues) {
      const tree = wrapInRoot(makeEl("svg", {}, [makeEl("animate", props)]));
      runAndVerify(tree, strictOpts, `SMIL scheme ${JSON.stringify(props)}`);
      expect((tree.children[0] as Element).children).toHaveLength(0);
    }

    // Benign numeric SMIL clock/value attributes remain preserved
    const benignTree = wrapInRoot(
      makeEl("svg", {}, [
        makeEl("animate", {
          attributeName: "opacity",
          from: "0",
          to: "1",
          dur: "00:01:02",
        }),
      ]),
    );
    const html = runAndVerify(benignTree, strictOpts, "benign SMIL clock values");
    expect(html).toContain("<animate");
    expect(html).toContain('dur="00:01:02"');
  });
});
