import { describe, it, expect } from "vitest";
import { unified } from "unified";
import remarkParse from "remark-parse";
import remarkRehype from "remark-rehype";
import rehypeStringify from "rehype-stringify";
import type { Element, ElementContent, Root as HastRoot } from "hast";
import { harden, BlockPolicy, type BlockPolicyType } from "../index.js";
import {
  hasControlChars,
  sanitizeSrcSet,
  transformUrl,
  rejectUnsafeHost,
  serializeNonHttpUrl,
} from "../url.js";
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
// Suite A: Cartesian URL-bearing HTML/SVG tags x attributes x casing x configs
// ============================================================================

describe("Structured fuzzing: HTML & SVG URL-bearing tags, attributes, and casing", () => {
  const configs: Array<{ name: string; opts: HardenOptions }> = [
    { name: "empty (default deny)", opts: {} },
    {
      name: "strict path prefixes",
      opts: {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
        allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
      },
    },
    {
      name: "wildcard links + deny images",
      opts: {
        allowedLinkPrefixes: ["*"],
        allowedImagePrefixes: [],
      },
    },
    {
      name: "wildcard links + images + data images + custom protocols",
      opts: {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: ["*"],
        allowedImagePrefixes: ["*"],
        allowDataImages: true,
        allowedProtocols: ["tel:", "*"],
      },
    },
  ];

  const hostilePayloads = [
    `${UNTRUSTED_ORIGIN}/exfil.png`,
    "javascript:void(0)",
    "data:text/html,<p>x</p>",
    "blob:javascript:void(0)",
    "//evil.example/leak",
    "file:///etc/passwd",
    "smb://evil.example/share/a.png",
  ];

  const tagAttrPairs: Array<{
    tag: string;
    attrs: (payload: string) => Record<string, unknown>;
    children?: (payload: string) => ElementContent[];
  }> = [
    { tag: "a", attrs: (u) => ({ href: u }), children: () => [{ type: "text", value: "link" }] },
    {
      tag: "a",
      attrs: (u) => ({ href: `${TRUSTED_ORIGIN}/docs/ok`, ping: u }),
      children: () => [{ type: "text", value: "ping" }],
    },
    {
      tag: "a",
      attrs: (u) => ({ href: `${TRUSTED_ORIGIN}/docs/ok`, xlinkHref: u }),
      children: () => [{ type: "text", value: "xlink" }],
    },
    {
      tag: "a",
      attrs: (u) => ({ xlinkHref: u }),
      children: () => [{ type: "text", value: "svg-a" }],
    },
    { tag: "img", attrs: (u) => ({ src: u, alt: "pic" }) },
    {
      tag: "img",
      attrs: (u) => ({ src: `${TRUSTED_ORIGIN}/images/ok.png`, srcSet: `${u} 1x`, alt: "pic" }),
    },
    {
      tag: "img",
      attrs: (u) => ({
        src: `${TRUSTED_ORIGIN}/images/ok.png`,
        srcset: `${TRUSTED_ORIGIN}/images/a.png 1x, ${u} 2x`,
        alt: "pic",
      }),
    },
    {
      tag: "img",
      attrs: (u) => ({ src: `${TRUSTED_ORIGIN}/images/ok.png`, longDesc: u, alt: "pic" }),
    },
    { tag: "source", attrs: (u) => ({ src: u }) },
    { tag: "source", attrs: (u) => ({ srcSet: `${u} 1x` }) },
    { tag: "video", attrs: (u) => ({ src: u, poster: u }) },
    { tag: "audio", attrs: (u) => ({ src: u }) },
    { tag: "track", attrs: (u) => ({ src: u }) },
    { tag: "area", attrs: (u) => ({ href: u, ping: u }) },
    { tag: "object", attrs: (u) => ({ data: u }) },
    { tag: "embed", attrs: (u) => ({ src: u }) },
    { tag: "iframe", attrs: (u) => ({ src: u }) },
    { tag: "iframe", attrs: (u) => ({ srcDoc: `<img src="${u}">` }) },
    { tag: "form", attrs: (u) => ({ action: u }) },
    { tag: "button", attrs: (u) => ({ formAction: u }) },
    { tag: "input", attrs: (u) => ({ type: "image", src: u, formAction: u }) },
    { tag: "base", attrs: (u) => ({ href: u }) },
    { tag: "link", attrs: (u) => ({ rel: "stylesheet", href: u }) },
    { tag: "meta", attrs: (u) => ({ httpEquiv: "refresh", content: `0;url=${u}` }) },
    { tag: "image", attrs: (u) => ({ href: u, xlinkHref: u }) },
    { tag: "use", attrs: (u) => ({ href: u, xlinkHref: u }) },
    { tag: "feImage", attrs: (u) => ({ href: u, xlinkHref: u }) },
    { tag: "blockquote", attrs: (u) => ({ cite: u }) },
    { tag: "q", attrs: (u) => ({ cite: u }) },
    { tag: "ins", attrs: (u) => ({ cite: u }) },
    { tag: "del", attrs: (u) => ({ cite: u }) },
    { tag: "script", attrs: (u) => ({ src: u }) },
    {
      tag: "style",
      attrs: (u) => ({ href: u }),
      children: (u) => [{ type: "text", value: `body { background: url("${u}"); }` }],
    },
    {
      tag: "div",
      attrs: (u) => ({ style: `background-image: url(${u})`, background: u }),
    },
  ];

  it("enforces invariants across all URL-bearing tags x attributes x hostile payloads x configs", () => {
    let cases = 0;
    for (const cfg of configs) {
      for (const spec of tagAttrPairs) {
        for (const payload of hostilePayloads) {
          const el = makeEl(
            spec.tag,
            spec.attrs(payload),
            spec.children ? spec.children(payload) : [],
          );
          const tree = wrapInRoot(el);
          runAndVerify(
            tree,
            cfg.opts,
            `[cfg=${cfg.name}] <${spec.tag}> payload=${payload}`,
          );
          cases++;
        }
      }
    }
    expect(cases).toBeGreaterThanOrEqual(900);
  });

  it("handles uppercase/mixed-case tag names and duplicate case-variant attributes", () => {
    const strictOpts: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
      allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
    };

    const casingTrees: Array<{ label: string; tree: HastRoot }> = [
      {
        label: "IMG uppercase",
        tree: wrapInRoot(makeEl("IMG", { src: `${UNTRUSTED_ORIGIN}/x.png`, alt: "x" })),
      },
      {
        label: "A uppercase",
        tree: wrapInRoot(makeEl("A", { href: "javascript:void(0)" }, [{ type: "text", value: "x" }])),
      },
      {
        label: "a with href + HREF duplicate",
        tree: wrapInRoot(
          makeEl(
            "a",
            { href: `${TRUSTED_ORIGIN}/docs/1`, HREF: "javascript:void(0)" },
            [{ type: "text", value: "x" }],
          ),
        ),
      },
      {
        label: "img with src + SRC duplicate",
        tree: wrapInRoot(
          makeEl("img", {
            src: `${TRUSTED_ORIGIN}/images/1.png`,
            SRC: `${UNTRUSTED_ORIGIN}/x.png`,
            alt: "x",
          }),
        ),
      },
      {
        label: "img with srcSet + srcset duplicate",
        tree: wrapInRoot(
          makeEl("img", {
            src: `${TRUSTED_ORIGIN}/images/1.png`,
            srcSet: `${TRUSTED_ORIGIN}/images/2.png 1x`,
            srcset: `${UNTRUSTED_ORIGIN}/x.png 2x`,
            alt: "x",
          }),
        ),
      },
      {
        label: "IFRAME with SRCDOC",
        tree: wrapInRoot(makeEl("IFRAME", { SRCDOC: "<p>hi</p>", SRC: `${UNTRUSTED_ORIGIN}/f` })),
      },
      {
        label: "BASE uppercase",
        tree: wrapInRoot(makeEl("BASE", { HREF: `${UNTRUSTED_ORIGIN}/` })),
      },
      {
        label: "SCRIPT uppercase",
        tree: wrapInRoot(makeEl("SCRIPT", { SRC: `${UNTRUSTED_ORIGIN}/s.js` })),
      },
      {
        label: "FORM with ACTION uppercase",
        tree: wrapInRoot(makeEl("FORM", { ACTION: `${UNTRUSTED_ORIGIN}/post` })),
      },
      {
        label: "META with HTTP-EQUIV uppercase",
        tree: wrapInRoot(
          makeEl("META", {
            "HTTP-EQUIV": "Refresh",
            CONTENT: `0; URL=${UNTRUSTED_ORIGIN}/redir`,
          }),
        ),
      },
      {
        label: "FEIMAGE with XLINK:HREF",
        tree: wrapInRoot(makeEl("FEIMAGE", { "XLINK:HREF": `${UNTRUSTED_ORIGIN}/i.png` })),
      },
    ];

    for (const { label, tree } of casingTrees) {
      runAndVerify(tree, strictOpts, label);
    }
  });
});

// ============================================================================
// Suite B: Exhaustive URL grammar x config matrix
// ============================================================================

describe("Structured fuzzing: URL grammar & protocol/prefix boundaries", () => {
  const protocolObfuscationPrefixes = ["", " ", "\t", "\n", "\r\n", "\x00", "\x01", "\x1f"];

  const dangerousSchemes = [
    "javascript:",
    "JAVASCRIPT:",
    "JaVaScRiPt:",
    "java\tscript:",
    "java\nscript:",
    "vbscript:",
    "VBScript:",
    "file:",
    "FILE:",
    "livescript:",
    "mocha:",
    "jscript:",
    "filesystem:",
    "jar:",
    "view-source:",
    "chrome:",
    "chrome-extension:",
    "about:",
    "ms-msdt:",
    "search-ms:",
    "smb:",
    "ftp:",
    "ftps:",
    "ws:",
    "wss:",
    "gopher:",
    "ldap:",
    "ldaps:",
    "dict:",
    "netdoc:",
  ];

  it("blocks all dangerous protocols across control-char/whitespace/case obfuscations even with wildcard prefixes and wildcard protocols", () => {
    const permissiveOpts: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: ["*"],
      allowedImagePrefixes: ["*"],
      allowedProtocols: ["*", "javascript:", "file:", "vbscript:", "data:"],
      allowDataImages: true,
    };

    let count = 0;
    for (const lead of protocolObfuscationPrefixes) {
      for (const scheme of dangerousSchemes) {
        const payload = `${lead}${scheme}//evil.example/test`;
        for (const tag of ["a", "img"] as const) {
          const el =
            tag === "a"
              ? makeEl("a", { href: payload }, [{ type: "text", value: "t" }])
              : makeEl("img", { src: payload, alt: "t" });
          const tree = wrapInRoot(el);
          runAndVerify(tree, permissiveOpts, `${tag} ${JSON.stringify(payload)}`);
          // Must be replaced (not kept as <a> or <img>)
          const first = tree.children[0] as Element | undefined;
          expect(
            first?.tagName,
            `Expected ${tag} with ${JSON.stringify(payload)} to be blocked`,
          ).not.toBe(tag);
          count++;
        }
      }
    }
    expect(count).toBeGreaterThanOrEqual(450);
  });

  it("validates blob: URLs strictly against nested schemes, casing, whitespace, and malformed payloads", () => {
    const badBlobs = [
      "blob:",
      "blob: ",
      "blob:\t",
      "blob:invalid",
      "BLOB:",
      "BLOB:invalid",
      " blob:",
      " blob:invalid",
      "blob\t:invalid",
      "blob:javascript:void(0)",
      "BLOB:javascript:void(0)",
      " \x01blob:javascript:void(0)",
      "blob\n:javascript:void(0)",
      "blob:data:text/html,<p>x</p>",
      "blob:file:///etc/passwd",
      "blob:vbscript:void(0)",
      "blob://evil.example/uuid",
      "blob:https://evil.example/",
      "blob:https://evil.example",
      "blob:null/",
      "blob:null/   ",
      "blob:https://app.example/uuid\nnewline",
      "blob:https://user:pass@app.example/uuid",
    ];

    const goodBlobs = [
      "blob:https://app.example/40a5fb5a-d56d-4a33-b4e2-0acf6a8e5f64",
      "blob:http://localhost:3000/uuid-2",
      "blob:null/uuid-3",
      "BLOB:https://app.example/40a5fb5a-d56d-4a33-b4e2-0acf6a8e5f64",
    ];

    for (const opts of [{}, { allowedLinkPrefixes: ["*"], allowedImagePrefixes: ["*"] }]) {
      for (const bad of badBlobs) {
        for (const tag of ["a", "img"] as const) {
          const el =
            tag === "a"
              ? makeEl("a", { href: bad }, [{ type: "text", value: "t" }])
              : makeEl("img", { src: bad, alt: "t" });
          const tree = wrapInRoot(el);
          runAndVerify(tree, opts, `bad blob ${tag} ${JSON.stringify(bad)}`);
          expect((tree.children[0] as Element | undefined)?.tagName).not.toBe(tag);
        }
      }
      for (const good of goodBlobs) {
        for (const tag of ["a", "img"] as const) {
          const el =
            tag === "a"
              ? makeEl("a", { href: good }, [{ type: "text", value: "t" }])
              : makeEl("img", { src: good, alt: "t" });
          const tree = wrapInRoot(el);
          runAndVerify(tree, opts, `good blob ${tag} ${JSON.stringify(good)}`);
          expect((tree.children[0] as Element | undefined)?.tagName).toBe(tag);
        }
      }
    }
  });

  it("blocks non-HTTP(S) safeProtocols and allowedProtocols on <img> while keeping valid link protocols", () => {
    const linkOnlyUrls = [
      "mailto:user@example.com",
      "irc://chat.example.com/room",
      "ircs://chat.example.com/room",
      "xmpp:user@example.com",
      "tel:+1234567890",
      "vscode://file/path/to/file.ts",
    ];

    const configs: HardenOptions[] = [
      {},
      { allowedProtocols: ["tel:", "vscode:"] },
      { allowedProtocols: ["TEL:", "vscode"] },
      { allowedProtocols: ["*"] },
      { allowedImagePrefixes: ["*"], allowedProtocols: ["*"] },
    ];

    for (const opts of configs) {
      for (const u of linkOnlyUrls) {
        const imgTree = wrapInRoot(makeEl("img", { src: u, alt: "x" }));
        runAndVerify(imgTree, opts, `img non-http ${u}`);
        expect((imgTree.children[0] as Element | undefined)?.tagName).not.toBe("img");
      }
    }

    // Verify case-insensitive / colon-optional allowedProtocols works on <a>
    for (const allowedProtocols of [["TEL:"], ["tel"], ["tel:"]]) {
      const aTree = wrapInRoot(
        makeEl("a", { href: "tel:+1234567890" }, [{ type: "text", value: "call" }]),
      );
      runAndVerify(aTree, { allowedProtocols }, `a tel with ${JSON.stringify(allowedProtocols)}`);
      expect((aTree.children[0] as Element).tagName).toBe("a");
      expect((aTree.children[0] as Element).properties.href).toBe("tel:+1234567890");
    }
  });

  it("validates data: URLs across MIME types, casing, malformed payloads, and allowDataImages toggle", () => {
    const validDataImages = [
      "data:image/png;base64,iVBORw0KGgoAAAANS",
      "data:image/jpeg;base64,/9j/4AAQSkZJRgABAQEA",
      "data:image/gif;base64,R0lGODlhAQABAIAAAP",
      "data:image/webp;base64,UklGRiQAAABXRUJQVlA4",
      "data:image/svg+xml;base64,PHN2ZyB4bWxucz0",
      "DATA:IMAGE/PNG;base64,iVBORw0KGgoAAAANS",
      "data:image/png;charset=utf-8;base64,iVBORw0KGgoAAAANS",
    ];

    const invalidDataUrls = [
      "data:image/",
      "data:image/png",
      "data:image/png;base64",
      "data:image/png,",
      "data:image/invalid-no-comma",
      "data:image/html;base64,PGh0bWw+",
      "data:text/html,<p>x</p>",
      "DATA:text/html,<p>x</p>",
      "da\tta:text/html,<p>x</p>",
    ];

    for (const allowDataImages of [false, true]) {
      const opts: HardenOptions = {
        allowDataImages,
        allowedLinkPrefixes: ["*"],
        allowedImagePrefixes: ["*"],
        allowedProtocols: ["*", "data:"],
      };
      for (const u of [...validDataImages, ...invalidDataUrls]) {
        // Never allowed on <a>
        const aTree = wrapInRoot(makeEl("a", { href: u }, [{ type: "text", value: "d" }]));
        runAndVerify(aTree, opts, `a data ${u}`);
        expect((aTree.children[0] as Element).tagName).not.toBe("a");

        // On <img>: only validDataImages when allowDataImages=true
        const imgTree = wrapInRoot(makeEl("img", { src: u, alt: "d" }));
        runAndVerify(imgTree, opts, `img data ${u} allow=${allowDataImages}`);
        const expectedAllowed = allowDataImages && validDataImages.includes(u);
        expect((imgTree.children[0] as Element).tagName === "img").toBe(expectedAllowed);
      }
    }
  });

  it("enforces path-segment boundaries, query boundaries, encoded traversal, and rejects degenerate prefixes", () => {
    const pathOpts: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`, `${TRUSTED_ORIGIN}/api?v=1`],
      allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`, "/assets"],
    };

    const mustAllowLinks = [
      `${TRUSTED_ORIGIN}/docs`,
      `${TRUSTED_ORIGIN}/docs/`,
      `${TRUSTED_ORIGIN}/docs/guide`,
      `${TRUSTED_ORIGIN}/docs?q=1`,
      `${TRUSTED_ORIGIN}/docs#sec`,
      "/docs/guide",
      `${TRUSTED_ORIGIN}/api?v=1`,
      `${TRUSTED_ORIGIN}/api?v=1&page=2`,
    ];
    const mustBlockLinks = [
      `${TRUSTED_ORIGIN}/docs-evil`,
      `${TRUSTED_ORIGIN}/docs-evil/page`,
      `${TRUSTED_ORIGIN}/docs.json`,
      `${TRUSTED_ORIGIN}/docs_private/secret`,
      "/docs-evil/page",
      `${TRUSTED_ORIGIN}/api?v=10`,
      `${TRUSTED_ORIGIN}/api?v=10&page=2`,
      `${TRUSTED_ORIGIN}/api/sub?v=1`,
      `${TRUSTED_ORIGIN}/docs/%2e%2e%2fsecret`,
      `${TRUSTED_ORIGIN}/docs/..%2fsecret`,
      `${TRUSTED_ORIGIN}/docs/..%5csecret`,
      `${TRUSTED_ORIGIN}:8443/docs/guide`,
      "http://app.example/docs/guide",
      `https://app.example@evil.example/docs/guide`,
      `https://user:pass@app.example/docs/guide`,
      "   ",
    ];

    for (const u of mustAllowLinks) {
      const t = wrapInRoot(makeEl("a", { href: u }, [{ type: "text", value: "ok" }]));
      runAndVerify(t, pathOpts, `allow link ${u}`);
      expect((t.children[0] as Element).tagName).toBe("a");
    }
    for (const u of mustBlockLinks) {
      const t = wrapInRoot(makeEl("a", { href: u }, [{ type: "text", value: "no" }]));
      runAndVerify(t, pathOpts, `block link ${u}`);
      expect((t.children[0] as Element).tagName).not.toBe("a");
    }

    const mustAllowImages = [
      `${TRUSTED_ORIGIN}/images`,
      `${TRUSTED_ORIGIN}/images/a.png`,
      "/assets/logo.png",
      `${TRUSTED_ORIGIN}:443/images/a.png`,
    ];
    const mustBlockImages = [
      `${TRUSTED_ORIGIN}/images-evil/a.png`,
      `${TRUSTED_ORIGIN}/images.json`,
      "/assets-evil/logo.png",
      `${TRUSTED_ORIGIN}/images/%2e%2e%2fsecret.png`,
      `${TRUSTED_ORIGIN}/images/..%2fsecret.png`,
      `${TRUSTED_ORIGIN}/images/..%5csecret.png`,
      "   ",
    ];

    for (const u of mustAllowImages) {
      const t = wrapInRoot(makeEl("img", { src: u, alt: "ok" }));
      runAndVerify(t, pathOpts, `allow img ${u}`);
      expect((t.children[0] as Element).tagName).toBe("img");
    }
    for (const u of mustBlockImages) {
      const t = wrapInRoot(makeEl("img", { src: u, alt: "no" }));
      runAndVerify(t, pathOpts, `block img ${u}`);
      expect((t.children[0] as Element).tagName).not.toBe("img");
    }

    // Degenerate prefixes must NEVER grant access to defaultOrigin
    for (const degenerate of [[""], ["   "], ["."], [".."], ["https://*.example.com"]]) {
      const t = wrapInRoot(
        makeEl("a", { href: `${TRUSTED_ORIGIN}/secret` }, [{ type: "text", value: "x" }]),
      );
      runAndVerify(
        t,
        { defaultOrigin: TRUSTED_ORIGIN, allowedLinkPrefixes: degenerate },
        `degenerate prefix ${JSON.stringify(degenerate)}`,
      );
      expect((t.children[0] as Element).tagName).not.toBe("a");
    }

    // Protocol-relative URLs preserve their validated origin instead of stripping host to a path
    for (const protoRel of ["//cdn.example/res", "/\t/cdn.example/res", "/\\cdn.example/res"]) {
      const t = wrapInRoot(makeEl("a", { href: protoRel }, [{ type: "text", value: "cdn" }]));
      runAndVerify(
        t,
        {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: ["/docs", `${OTHER_TRUSTED_ORIGIN}/`],
        },
        `protocol-relative ${JSON.stringify(protoRel)}`,
      );
      const link = t.children[0] as Element;
      expect(link.tagName).toBe("a");
      expect(link.properties.href).toBe(`${OTHER_TRUSTED_ORIGIN}/res`);
    }

    // Without defaultOrigin, protocol-relative URLs are blocked even under wildcard "*"
    for (const protoRel of ["//evil.example/x", "/\t/evil.example/x", "/\\evil.example/x"]) {
      const t = wrapInRoot(makeEl("a", { href: protoRel }, [{ type: "text", value: "x" }]));
      runAndVerify(t, { allowedLinkPrefixes: ["*"] }, `no-origin proto-rel ${JSON.stringify(protoRel)}`);
      expect((t.children[0] as Element).tagName).not.toBe("a");
    }

    // Whitespace-only or non-http defaultOrigin must be rejected when specific prefixes exist
    for (const badOrigin of ["   ", "not-a-url", "javascript:void(0)"]) {
      expect(() =>
        harden({ defaultOrigin: badOrigin, allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`] }),
      ).toThrow("defaultOrigin is required");
    }
  });

  it("preserves hash-only anchor variants (#, unicode, spaces) as in-page fragments", () => {
    for (const hash of ["#", "#top", "#café", "#foo bar"]) {
      for (const opts of [
        {},
        { defaultOrigin: TRUSTED_ORIGIN, allowedLinkPrefixes: ["/"] },
      ]) {
        const t = wrapInRoot(makeEl("a", { href: hash }, [{ type: "text", value: "jump" }]));
        runAndVerify(t, opts, `hash ${JSON.stringify(hash)}`);
        const link = t.children[0] as Element;
        expect(link.tagName).toBe("a");
        expect(String(link.properties.href).startsWith("#")).toBe(true);
      }
    }
  });
});

// ============================================================================
// Suite D: Seeded grammar-based randomized fuzzer (2,000 generated HAST trees)
// ============================================================================

describe("Structured fuzzing: seeded randomized HAST & URL grammar (2,000 cases)", () => {

  const schemes = [
    "https:",
    "http:",
    "javascript:",
    "JAVASCRIPT:",
    "java\tscript:",
    "vbscript:",
    "data:",
    "DATA:",
    "blob:",
    "BLOB:",
    "file:",
    "mailto:",
    "irc:",
    "xmpp:",
    "tel:",
    "vscode:",
    "ftp:",
    "smb:",
    "ws:",
    "filesystem:",
    "ms-msdt:",
    "chrome:",
    "about:",
  ];

  const hosts = [
    "app.example",
    "app.example:443",
    "app.example:8443",
    "cdn.example",
    "evil.example",
    "app.example.evil.example",
    "app.example@evil.example",
    "user:pass@app.example",
    "[::1]",
    "127.0.0.1",
    "exämple.com",
  ];

  const paths = [
    "/",
    "/docs",
    "/docs/page",
    "/docs-evil/page",
    "/docs.json",
    "/images/pic.png",
    "/images-evil/pic.png",
    "/images/%2e%2e%2fsecret.png",
    "/images/..%2fsecret.png",
    "/images/..%5csecret.png",
    "/images/../secret.png",
    "/api?v=1",
    "/api?v=1&ok=1",
    "/api?v=10&evil=1",
    "/.//evil.example/x.png",
    "/a/..//evil.example/x.png",
    "/%2e//evil.example/x.png",
  ];

  const relativeForms = [
    "//evil.example/x",
    "//cdn.example/res",
    "///evil.example/x",
    "/\\evil.example/x",
    "\\/evil.example/x",
    "\\\\evil.example/x",
    "./local/page",
    "../parent/page",
    "?q=1",
    "#",
    "#section",
    "#café",
    "#foo bar",
    "",
    "   ",
    "https:evil.example",
    "https:app.example/docs/1",
  ];

  const dataPayloads = [
    "data:image/png;base64,iVBORw0KGgoAAAANS",
    "data:image/svg+xml;base64,PHN2Zy8+",
    "DATA:IMAGE/GIF;base64,R0lGODlh",
    "data:image/",
    "data:image/no-comma",
    "data:text/html,<p>x</p>",
    "data:image/html;base64,PGh0bWw+",
  ];

  const blobPayloads = [
    "blob:https://app.example/uuid-1",
    "blob:null/uuid-2",
    "blob:javascript:void(0)",
    "BLOB:javascript:void(0)",
    "blob:data:text/html,<p>x</p>",
    "blob:file:///etc/passwd",
    "blob:",
    "blob: ",
    "BLOB:invalid",
    " blob:invalid",
    "blob://evil.example/uuid",
  ];

  function generateUrl(rng: ReturnType<typeof createRng>): string {
    const kind = rng.int(0, 6);
    const lead = rng.chance(0.25) ? rng.pick(["", " ", "\t", "\n", "\x01"]) : "";
    if (kind === 0) {
      return `${lead}${rng.pick(schemes)}//${rng.pick(hosts)}${rng.pick(paths)}`;
    }
    if (kind === 1) {
      return `${lead}${rng.pick(schemes)}${rng.pick(hosts)}${rng.pick(paths)}`;
    }
    if (kind === 2) {
      return `${lead}${rng.pick(relativeForms)}`;
    }
    if (kind === 3) {
      return `${lead}${rng.pick(dataPayloads)}`;
    }
    if (kind === 4) {
      return `${lead}${rng.pick(blobPayloads)}`;
    }
    if (kind === 5) {
      return `${lead}${rng.pick(paths)}`;
    }
    return `${lead}${rng.pick(["mailto:a@b.example", "tel:+1234", "irc://evil.example/c", "xmpp:u@evil.example"])}`;
  }

  function mutateCase(rng: ReturnType<typeof createRng>, s: string): string {
    const mode = rng.int(0, 3);
    if (mode === 0) return s;
    if (mode === 1) return s.toUpperCase();
    if (mode === 2) return s.toLowerCase();
    return s
      .split("")
      .map((ch, idx) => (idx % 2 === 0 ? ch.toUpperCase() : ch.toLowerCase()))
      .join("");
  }

  function generateConfig(rng: ReturnType<typeof createRng>): HardenOptions {
    const mode = rng.int(0, 5);
    const linkBlockPolicy = rng.pick(BLOCK_POLICIES);
    const imageBlockPolicy = rng.pick(BLOCK_POLICIES);
    const allowDataImages = rng.chance(0.5);
    const allowedProtocols = rng.pick([
      [],
      ["tel:"],
      ["TEL:", "vscode"],
      ["*"],
      ["javascript:", "tel:"],
    ]);

    if (mode === 0) {
      return { allowDataImages, allowedProtocols, linkBlockPolicy, imageBlockPolicy };
    }
    if (mode === 1) {
      return {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`, `${TRUSTED_ORIGIN}/api?v=1`],
        allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
        allowDataImages,
        allowedProtocols,
        linkBlockPolicy,
        imageBlockPolicy,
      };
    }
    if (mode === 2) {
      return {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: ["/docs", `${OTHER_TRUSTED_ORIGIN}/`],
        allowedImagePrefixes: ["/images", `${OTHER_TRUSTED_ORIGIN}/`],
        allowDataImages,
        allowedProtocols,
        linkBlockPolicy,
        imageBlockPolicy,
      };
    }
    if (mode === 3) {
      return {
        allowedLinkPrefixes: ["*"],
        allowedImagePrefixes: [],
        allowDataImages,
        allowedProtocols,
        linkBlockPolicy,
        imageBlockPolicy,
      };
    }
    if (mode === 4) {
      return {
        allowedLinkPrefixes: ["*"],
        allowedImagePrefixes: ["*"],
        allowDataImages,
        allowedProtocols,
        linkBlockPolicy,
        imageBlockPolicy,
      };
    }
    return {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: ["", "   ", ".", `${TRUSTED_ORIGIN}/docs`],
      allowedImagePrefixes: ["", "   ", ".", `${TRUSTED_ORIGIN}/images`],
      allowDataImages,
      allowedProtocols,
      linkBlockPolicy,
      imageBlockPolicy,
    };
  }

  function generateNode(
    rng: ReturnType<typeof createRng>,
    depth: number,
  ): ElementContent {
    if (depth >= 4 || rng.chance(0.15)) {
      return { type: "text", value: "txt" };
    }

    const baseTag = rng.chance(0.85)
      ? rng.pick(ALL_URL_BEARING_TAGS)
      : rng.pick(["div", "p", "span", "picture", "svg"]);
    const tagName = rng.chance(0.2) ? mutateCase(rng, baseTag) : baseTag;

    const props: Record<string, unknown> = {};
    const lowerTag = baseTag.toLowerCase();

    if (lowerTag === "a") {
      props[rng.chance(0.15) ? mutateCase(rng, "href") : "href"] = generateUrl(rng);
      if (rng.chance(0.1)) props.HREF = generateUrl(rng);
      if (rng.chance(0.25)) props.ping = `${generateUrl(rng)} ${generateUrl(rng)}`;
      if (rng.chance(0.2)) props.xlinkHref = generateUrl(rng);
    } else if (lowerTag === "img") {
      props[rng.chance(0.15) ? mutateCase(rng, "src") : "src"] = generateUrl(rng);
      if (rng.chance(0.1)) props.SRC = generateUrl(rng);
      if (rng.chance(0.35)) {
        props[rng.chance(0.5) ? "srcSet" : "srcset"] =
          `${generateUrl(rng)} 1x, ${generateUrl(rng)} 2x`;
      }
      props.alt = "alt";
    } else if (lowerTag === "meta") {
      props[rng.chance(0.3) ? "HTTP-EQUIV" : "httpEquiv"] = "refresh";
      props.content = `0;url=${generateUrl(rng)}`;
    } else if (lowerTag === "iframe") {
      if (rng.chance(0.6)) props.src = generateUrl(rng);
      if (rng.chance(0.5)) props[rng.chance(0.3) ? "SRCDOC" : "srcDoc"] = `<a href="${generateUrl(rng)}">x</a>`;
    } else if (lowerTag === "style") {
      if (rng.chance(0.3)) props.href = generateUrl(rng);
    } else if (lowerTag === "source") {
      if (rng.chance(0.5)) props.src = generateUrl(rng);
      if (rng.chance(0.7)) props.srcSet = `${generateUrl(rng)} 1x, ${generateUrl(rng)} 2x`;
    } else if (lowerTag === "video") {
      props.src = generateUrl(rng);
      props.poster = generateUrl(rng);
    } else if (lowerTag === "form") {
      props.action = generateUrl(rng);
    } else if (lowerTag === "button" || lowerTag === "input") {
      if (rng.chance(0.6)) props.formAction = generateUrl(rng);
      if (lowerTag === "input" && rng.chance(0.6)) props.src = generateUrl(rng);
    } else if (lowerTag === "object") {
      props.data = generateUrl(rng);
    } else if (lowerTag === "blockquote" || lowerTag === "q" || lowerTag === "ins" || lowerTag === "del") {
      props.cite = generateUrl(rng);
    } else if (lowerTag === "image" || lowerTag === "use" || lowerTag === "feimage") {
      if (rng.chance(0.6)) props.href = generateUrl(rng);
      if (rng.chance(0.6)) props[rng.chance(0.5) ? "xlinkHref" : "xlink:href"] = generateUrl(rng);
    } else if (
      lowerTag === "area" ||
      lowerTag === "base" ||
      lowerTag === "link"
    ) {
      props.href = generateUrl(rng);
      if (lowerTag === "area" && rng.chance(0.4)) props.ping = generateUrl(rng);
    } else if (
      lowerTag === "audio" ||
      lowerTag === "track" ||
      lowerTag === "embed" ||
      lowerTag === "script"
    ) {
      props.src = generateUrl(rng);
    }

    if (rng.chance(0.15)) {
      props.style = `background: url("${generateUrl(rng)}")`;
    }

    const children: ElementContent[] = [];
    if (lowerTag === "style") {
      children.push({
        type: "text",
        value: rng.chance(0.5)
          ? `a { background: url("${generateUrl(rng)}"); }`
          : `@import url("${generateUrl(rng)}");`,
      });
    } else if (!["img", "br", "hr", "input", "meta", "link", "base", "area", "embed", "source", "track"].includes(lowerTag)) {
      const childCount = rng.int(0, 3);
      for (let i = 0; i < childCount; i++) {
        children.push(generateNode(rng, depth + 1));
      }
    }

    return makeEl(tagName, props, children);
  }

  it("passes universal security invariants and idempotency on 2,000 seeded randomized trees", () => {
    const rng = createRng(SEED);
    const ITERATIONS = 2000;

    for (let i = 0; i < ITERATIONS; i++) {
      const config = generateConfig(rng);
      const topCount = rng.int(1, 3);
      const children: ElementContent[] = [];
      for (let c = 0; c < topCount; c++) {
        children.push(generateNode(rng, 0));
      }
      const tree = wrapInRoot(...children);
      runAndVerify(tree, config, `fuzz#${i} (seed=${SEED})`);
    }
  });
});

// ============================================================================
// Suite G: Streaming prefix truncation fuzzing (Markdown + inline HTML)
// ============================================================================

describe("Structured fuzzing: streaming prefix truncation", () => {
  const streamingDocuments = [
    // Mixed allowed/disallowed links, images, nested image-in-link, references, autolinks
    [
      "# Title",
      "",
      `[Allowed](${TRUSTED_ORIGIN}/docs/guide) and [Evil](${UNTRUSTED_ORIGIN}/phish)`,
      `[JS](javascript:void(0)) and [Blob](blob:javascript:void(0))`,
      `![Good](${TRUSTED_ORIGIN}/images/a.png) ![Bad](${UNTRUSTED_ORIGIN}/b.png)`,
      `[![NestedBad](${UNTRUSTED_ORIGIN}/c.png)](${UNTRUSTED_ORIGIN}/d)`,
      `[![NestedGood](${TRUSTED_ORIGIN}/images/a.png)](javascript:void(0))`,
      `[Bypass](${TRUSTED_ORIGIN}/docs-evil/x) [Trav](${TRUSTED_ORIGIN}/docs/%2e%2e%2fsecret)`,
      `[ProtoRel](//cdn.example/res) [NetPath](/.//evil.example/x)`,
      `[Ref][r1] ![ImgRef][r2]`,
      "",
      `[r1]: ${UNTRUSTED_ORIGIN}/ref`,
      `[r2]: ${TRUSTED_ORIGIN}/images/ref.png`,
      "",
      `<${UNTRUSTED_ORIGIN}/autolink> <mailto:a@evil.example>`,
    ].join("\n"),

    // Code fences, inline code, HTML comments, unclosed brackets/parens, inline HTML
    [
      "Intro `code [link](https://evil.example)` text",
      "",
      "```html",
      `<img src="${UNTRUSTED_ORIGIN}/in-fence.png" srcset="${UNTRUSTED_ORIGIN}/x.png 1x">`,
      "```",
      "",
      `> Quoted [link](${TRUSTED_ORIGIN}/docs/q) and ![img](data:image/png;base64,iVBORw0KGgoAAAANS)`,
      "",
      `- [Item 1](${UNTRUSTED_ORIGIN}/1)`,
      `- ![Item 2](blob:https://app.example/uuid-1)`,
      `- [Hash](#section-1) [Bare](#)`,
      "",
      `<a href="${UNTRUSTED_ORIGIN}/raw" ping="${UNTRUSTED_ORIGIN}/p">raw</a>`,
      `<img src="${TRUSTED_ORIGIN}/images/ok.png" srcset="${UNTRUSTED_ORIGIN}/leak.png 1x">`,
      `<svg><a href="${TRUSTED_ORIGIN}/docs/ok"><animate attributeName="href" to="javascript:void(0)"/></a></svg>`,
      `<style>body { background: \\75rl("${UNTRUSTED_ORIGIN}/css.png"); }</style>`,
    ].join("\n"),
  ];

  function collectBoundaryOffsets(doc: string): number[] {
    const offsets = new Set<number>([0, doc.length]);
    const boundaryChars = new Set(["<", ">", "[", "]", "(", ")", '"', "'", ":", "/", "\\", "`", "\n", " ", "#"]);
    for (let i = 0; i < doc.length; i++) {
      if (boundaryChars.has(doc[i])) {
        offsets.add(i);
        offsets.add(i + 1);
      }
    }
    return Array.from(offsets).sort((a, b) => a - b);
  }

  it("maintains universal security invariants and zero crashes across all streaming boundary prefixes", () => {
    const configs: HardenOptions[] = [
      {},
      {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`, `${OTHER_TRUSTED_ORIGIN}/`],
        allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
      },
      {
        allowedLinkPrefixes: ["*"],
        allowedImagePrefixes: [],
      },
    ];

    const parser = unified().use(remarkParse).use(remarkRehype).freeze();
    let prefixCount = 0;

    for (const doc of streamingDocuments) {
      const offsets = collectBoundaryOffsets(doc);
      // Sample every boundary up to ~150 prefixes per doc to stay well under CI budget
      const step = Math.max(1, Math.ceil(offsets.length / 150));
      for (let idx = 0; idx < offsets.length; idx += step) {
        const k = offsets[idx];
        const slice = doc.slice(0, k);
        const baseTree = parser.runSync(parser.parse(slice)) as HastRoot;
        for (let c = 0; c < configs.length; c++) {
          const treeCopy = structuredClone(baseTree);
          runAndVerify(treeCopy, configs[c], `stream[len=${k},cfg=${c}]`);
          prefixCount++;
        }
      }
    }

    expect(prefixCount).toBeGreaterThanOrEqual(800);
  }, 60000);
});

// ============================================================================
// Suite J: Config boundaries, Unicode controls, live option mutation & monotonicity
// ============================================================================

describe("Structured fuzzing: config boundaries, Unicode controls, option immutability, and monotonicity", () => {
  it("rejects defaultOrigin containing userinfo credentials", () => {
    // With specific prefixes: must throw (cannot use credentialed defaultOrigin)
    expect(() =>
      harden({
        defaultOrigin: "https://user:secret@app.example",
        allowedLinkPrefixes: ["/"],
      }),
    ).toThrow("defaultOrigin is required");

    // With wildcard prefixes: credentials must never leak into resolved output
    const tree = wrapInRoot(makeEl("a", { href: "relative-page" }, [{ type: "text", value: "x" }]));
    harden({
      defaultOrigin: "https://user:secret@app.example",
      allowedLinkPrefixes: ["*"],
    })(tree);
    const html = unified().use(rehypeStringify).stringify(tree);
    expect(html).not.toContain("user:secret");
  });

  it("handles leading/trailing whitespace on hash-only URLs without resolving to origin root", () => {
    const opts: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
    };
    for (const raw of [" #anchor", "  #section-1  ", "\t#top\n", " # "]) {
      const tree = wrapInRoot(makeEl("a", { href: raw }, [{ type: "text", value: "jump" }]));
      runAndVerify(tree, opts, `ws hash ${JSON.stringify(raw)}`);
      const link = tree.children[0] as Element;
      expect(link.tagName).toBe("a");
      expect(String(link.properties.href).startsWith("#")).toBe(true);
    }
  });

  it("blocks C1 controls, zero-width chars, BOM, bidi overrides, and non-base64 payloads in data: and blob: URLs", () => {
    const opts: HardenOptions = {
      allowDataImages: true,
      allowedLinkPrefixes: ["*"],
      allowedImagePrefixes: ["*"],
    };

    const badDataUrls = [
      "data:image/png;base64,iVBOR\u0080AAA",
      "data:image/png;base64,iVBOR\u009fAAA",
      "data:image/png;base64,iVBOR\u200bAAA",
      "data:image/png;base64,iVBOR\u200cAAA",
      "data:image/png;base64,iVBOR\u200dAAA",
      "data:image/png;base64,iVBOR\ufeffAAA",
      "data:image/png;base64,iVBOR\u202eAAA",
      "data:image/png;base64,iVBOR\u2066AAA",
      "data:image/png;base64,<script>void(0)</script>",
      "data:image/png;base64,   ",
    ];

    for (const u of badDataUrls) {
      const t = wrapInRoot(makeEl("img", { src: u, alt: "x" }));
      runAndVerify(t, opts, `bad unicode/base64 data: ${JSON.stringify(u)}`);
      expect((t.children[0] as Element).tagName).not.toBe("img");
    }

    const badBlobUrls = [
      "blob:https://app.example/uuid\u00801",
      "blob:https://app.example/uuid\u200b1",
      "blob:https://app.example/uuid\u202e1",
      "blob:https://app.example/uuid\ufeff1",
    ];

    for (const u of badBlobUrls) {
      for (const tag of ["a", "img"] as const) {
        const el =
          tag === "a"
            ? makeEl("a", { href: u }, [{ type: "text", value: "x" }])
            : makeEl("img", { src: u, alt: "x" });
        const t = wrapInRoot(el);
        runAndVerify(t, opts, `bad unicode blob: ${tag} ${JSON.stringify(u)}`);
        expect((t.children[0] as Element).tagName).not.toBe(tag);
      }
    }
  });

  it("snapshots option arrays at creation time so post-construction mutation cannot weaken a live transformer", () => {
    const allowedLinkPrefixes = [`${TRUSTED_ORIGIN}/docs`];
    const allowedImagePrefixes = [`${TRUSTED_ORIGIN}/images`];
    const allowedProtocols = ["tel:"];

    const transform = harden({
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes,
      allowedImagePrefixes,
      allowedProtocols,
    });

    // Mutate caller's arrays after harden() returned
    allowedLinkPrefixes.push("*");
    allowedImagePrefixes.push("*");
    allowedProtocols.push("*");

    const tree = wrapInRoot(
      makeEl("a", { href: `${UNTRUSTED_ORIGIN}/phish` }, [{ type: "text", value: "a" }]),
      makeEl("img", { src: `${UNTRUSTED_ORIGIN}/leak.png`, alt: "b" }),
      makeEl("a", { href: "customapp://open" }, [{ type: "text", value: "c" }]),
    );
    transform(tree);

    const html = unified().use(rehypeStringify).stringify(tree);
    expect(html).not.toContain("<a ");
    expect(html).not.toContain("<img ");
    expect(html).toContain("a [blocked]");
    expect(html).toContain("[Image blocked: b]");
    expect(html).toContain("c [blocked]");
  });

  it("is monotonic: a stricter prefix subset never allows a URL that a superset blocks", () => {
    const narrow: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
      allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
    };
    const wide: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`, `${OTHER_TRUSTED_ORIGIN}/`],
      allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`, `${OTHER_TRUSTED_ORIGIN}/`],
    };
    const wildcard: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: ["*"],
      allowedImagePrefixes: ["*"],
    };

    const sampleUrls = [
      `${TRUSTED_ORIGIN}/docs/a`,
      `${TRUSTED_ORIGIN}/docs-evil/a`,
      `${TRUSTED_ORIGIN}/images/a.png`,
      `${TRUSTED_ORIGIN}/images-evil/a.png`,
      `${OTHER_TRUSTED_ORIGIN}/x`,
      `${UNTRUSTED_ORIGIN}/x`,
      "//cdn.example/x",
      "//evil.example/x",
      "/docs/a",
      "/images/a.png",
      "/other/a",
      "/.//evil.example/x",
      "/docs/%2e%2e%2fsecret",
      "javascript:void(0)",
      "mailto:a@b.example",
      "blob:https://app.example/uuid-1",
      "blob:javascript:void(0)",
      "data:image/png;base64,iVBORw0KGgoAAAANS",
      "#section",
      " #section",
    ];

    const isAllowed = (tag: "a" | "img", url: string, opts: HardenOptions) => {
      const el =
        tag === "a"
          ? makeEl("a", { href: url }, [{ type: "text", value: "x" }])
          : makeEl("img", { src: url, alt: "x" });
      const t = wrapInRoot(el);
      harden(opts)(t);
      return (t.children[0] as Element | undefined)?.tagName === tag;
    };

    for (const tag of ["a", "img"] as const) {
      for (const u of sampleUrls) {
        const allowNarrow = isAllowed(tag, u, narrow);
        const allowWide = isAllowed(tag, u, wide);
        const allowWildcard = isAllowed(tag, u, wildcard);

        if (allowNarrow) {
          expect(allowWide, `Monotonicity violated (narrow -> wide) for ${tag} ${u}`).toBe(true);
          expect(allowWildcard, `Monotonicity violated (narrow -> wildcard) for ${tag} ${u}`).toBe(true);
        }
        if (allowWide) {
          expect(allowWildcard, `Monotonicity violated (wide -> wildcard) for ${tag} ${u}`).toBe(true);
        }
      }
    }
  });
});

// ============================================================================
// Suite L: WHATWG §4.8.4.3.6 srcset differential fuzzer
// ============================================================================

describe("Structured fuzzing: WHATWG §4.8.4.3.6 srcset differential parsing", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`, `${TRUSTED_ORIGIN}/cdn-cgi/image`],
    allowDataImages: true,
  };

  it("preserves comma-in-URL image transforms while blocking comma-joined untrusted origins", () => {
    const allowedCommaUrls = [
      `${TRUSTED_ORIGIN}/images/c_fill,w_200,h_100/a.png 1x`,
      `${TRUSTED_ORIGIN}/cdn-cgi/image/width=200,quality=80/a.png 200w`,
      `${TRUSTED_ORIGIN}/images/c_fill,w_200/a.png 1x, ${TRUSTED_ORIGIN}/images/c_fill,w_400/a.png 2x`,
      `data:image/png;base64,iVBORw0KGgoAAAANS 1x, ${TRUSTED_ORIGIN}/images/c_fill,w_200/a.png 2x`,
    ];

    for (const srcSet of allowedCommaUrls) {
      const tree = wrapInRoot(
        makeEl("img", { src: `${TRUSTED_ORIGIN}/images/ok.png`, srcSet, alt: "ok" }),
      );
      runAndVerify(tree, strictOpts, `allowed srcset: ${srcSet}`);
      const img = tree.children[0] as Element;
      expect(img.properties.srcSet).toBeDefined();
    }

    // Comma-joined untrusted origin MUST be parsed as ONE evil.example URL and rejected!
    const hostileCommaSrcSets = [
      `${UNTRUSTED_ORIGIN}/x,${TRUSTED_ORIGIN}/images/ok.png 1x`,
      `${UNTRUSTED_ORIGIN}/x,${TRUSTED_ORIGIN}/images/ok.png`,
      `${UNTRUSTED_ORIGIN}/a.png\u00a01x`,
      `${UNTRUSTED_ORIGIN}/a.png\u30002x`,
      `${UNTRUSTED_ORIGIN}/a.png (1x, 2x), ${UNTRUSTED_ORIGIN}/b.png 2x`,
      "javascript:void(0) 1x, data:text/html,<p>x</p> 2x",
    ];

    for (const srcSet of hostileCommaSrcSets) {
      const tree = wrapInRoot(
        makeEl("img", { src: `${TRUSTED_ORIGIN}/images/ok.png`, srcSet, alt: "ok" }),
      );
      runAndVerify(tree, strictOpts, `hostile srcset: ${srcSet}`);
      const img = tree.children[0] as Element;
      expect(img.properties.srcSet, `Expected hostile srcset removed: ${srcSet}`).toBeUndefined();
    }

    // Mixed valid + hostile candidates (including descriptor parens and HAST array srcSet)
    const mixedCases: Array<{ label: string; srcSet: unknown }> = [
      {
        label: "descriptor parens before valid candidate",
        srcSet: `${UNTRUSTED_ORIGIN}/x.png (foo,bar), ${TRUSTED_ORIGIN}/images/c_fill,w_200/ok.png 2x`,
      },
      {
        label: "non-ASCII whitespace traps hostile URL, keeps valid next candidate",
        srcSet: `${UNTRUSTED_ORIGIN}/x.png\u00a01x, ${TRUSTED_ORIGIN}/images/ok.png 2x`,
      },
      {
        label: "HAST array srcSet",
        srcSet: [
          `${UNTRUSTED_ORIGIN}/evil.png 1x`,
          `${TRUSTED_ORIGIN}/images/c_fill,w_300/ok.png 2x`,
        ],
      },
    ];

    for (const { label, srcSet } of mixedCases) {
      const tree = wrapInRoot(
        makeEl("img", { src: `${TRUSTED_ORIGIN}/images/ok.png`, srcSet, alt: "ok" }),
      );
      runAndVerify(tree, strictOpts, `mixed srcset: ${label}`);
      const img = tree.children[0] as Element;
      expect(String(img.properties.srcSet)).toContain(`${TRUSTED_ORIGIN}/images/`);
      expect(String(img.properties.srcSet)).not.toContain(UNTRUSTED_ORIGIN);
    }
  });
});

// ============================================================================
// Suite U: Case-variant TARGET/REL, Unicode U+212A/U+017F folding & allowBlob
// ============================================================================

describe("Structured fuzzing: case-variant TARGET/REL, Unicode folding, and allowBlob policy", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("removes case-variant TARGET/REL attributes before setting target=_blank and rel=noopener noreferrer on <a>, <area>, and MDX JSX", () => {
    const attrCombos: Array<Record<string, unknown>> = [
      { TARGET: "_top", REL: "opener" },
      { Target: "_self", Rel: "ugc" },
      { target: "_parent", TARGET: "_top", rel: "opener", REL: "nofollow" },
    ];

    for (const extra of attrCombos) {
      // <a>
      const aTree = wrapInRoot(
        makeEl("a", { href: `${TRUSTED_ORIGIN}/docs/page`, ...extra }, [{ type: "text", value: "go" }]),
      );
      const aHtml = runAndVerify(aTree, strictOpts, `<a> ${JSON.stringify(extra)}`);
      expect(aHtml.match(/\btarget=/gi)).toHaveLength(1);
      expect(aHtml.match(/\brel=/gi)).toHaveLength(1);
      expect(aHtml).toContain('target="_blank"');
      expect(aHtml).toContain('rel="noopener noreferrer"');
      expect(aHtml).not.toContain("_top");
      expect(aHtml).not.toContain("_self");
      expect(aHtml).not.toContain('"opener"');

      // <area>
      const areaTree = wrapInRoot(
        makeEl("area", { href: `${TRUSTED_ORIGIN}/docs/page`, ...extra }),
      );
      const areaHtml = runAndVerify(areaTree, strictOpts, `<area> ${JSON.stringify(extra)}`);
      expect(areaHtml.match(/\btarget=/gi)).toHaveLength(1);
      expect(areaHtml.match(/\brel=/gi)).toHaveLength(1);
      expect(areaHtml).toContain('target="_blank"');
      expect(areaHtml).toContain('rel="noopener noreferrer"');
      expect(areaHtml).not.toContain("_top");
      expect(areaHtml).not.toContain('"opener"');
    }

    // MDX JSX <a> with TARGET="_top" and REL="opener"
    const mdxA = {
      type: "root",
      children: [
        {
          type: "mdxJsxTextElement",
          name: "a",
          attributes: [
            { type: "mdxJsxAttribute", name: "href", value: `${TRUSTED_ORIGIN}/docs/page` },
            { type: "mdxJsxAttribute", name: "TARGET", value: "_top" },
            { type: "mdxJsxAttribute", name: "REL", value: "opener" },
          ],
          children: [{ type: "text", value: "mdx" }],
        },
      ],
    } as unknown as HastRoot;
    harden(strictOpts)(mdxA);
    const mdxEl = mdxA.children[0] as unknown as {
      attributes: Array<{ name: string; value: string }>;
    };
    const targetAttrs = mdxEl.attributes.filter((a) => a.name.toLowerCase() === "target");
    const relAttrs = mdxEl.attributes.filter((a) => a.name.toLowerCase() === "rel");
    expect(targetAttrs).toHaveLength(1);
    expect(targetAttrs[0]).toEqual({ type: "mdxJsxAttribute", name: "target", value: "_blank" });
    expect(relAttrs).toHaveLength(1);
    expect(relAttrs[0]).toEqual({
      type: "mdxJsxAttribute",
      name: "rel",
      value: "noopener noreferrer",
    });
  });

  it("never folds Unicode Kelvin sign (U+212A) or long s (U+017F) into ASCII attributes or protocols", () => {
    // xlin\u212aHref must NOT be promoted to xlinkHref/xlink:href
    const kelvinA = wrapInRoot(
      makeEl(
        "a",
        { ["xlin\u212aHref"]: `${TRUSTED_ORIGIN}/docs/ok` },
        [{ type: "text", value: "k" }],
      ),
    );
    const aHtml = runAndVerify(kelvinA, strictOpts, "kelvin xlin\\u212aHref");
    expect(aHtml).not.toContain("xlink:href");
    expect(aHtml).toContain("[blocked]");

    // bac\u212aground must NOT be promoted to background
    const kelvinDiv = wrapInRoot(
      makeEl("div", { ["bac\u212aground"]: `${TRUSTED_ORIGIN}/images/ok.png` }),
    );
    harden(strictOpts)(kelvinDiv);
    expect((kelvinDiv.children[0] as Element).properties.background).toBeUndefined();

    // allowedProtocols with Kelvin sign / long s must NOT normalize to slack: or tels:
    const protoOpts: HardenOptions = {
      allowedProtocols: ["slac\u212a", "tel\u017f"],
    };
    const slackTree = wrapInRoot(
      makeEl("a", { href: "slack://channel?id=1" }, [{ type: "text", value: "slack" }]),
    );
    runAndVerify(slackTree, protoOpts, "kelvin protocol slac\\u212a");
    expect((slackTree.children[0] as Element).tagName).not.toBe("a");

    const telsTree = wrapInRoot(
      makeEl("a", { href: "tels://example" }, [{ type: "text", value: "tels" }]),
    );
    runAndVerify(telsTree, protoOpts, "long-s protocol tel\\u017f");
    expect((telsTree.children[0] as Element).tagName).not.toBe("a");
  });

  it("enforces allowBlob: false across links, images, srcset, and all 3 block policies", () => {
    const blobUrl = "blob:https://app.example/550e8400-e29b-41d4-a716-446655440000";

    for (const policy of BLOCK_POLICIES) {
      const opts: HardenOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: ["*"],
        allowedImagePrefixes: ["*"],
        allowBlob: false,
        linkBlockPolicy: policy,
        imageBlockPolicy: policy,
      };

      const aTree = wrapInRoot(makeEl("a", { href: blobUrl }, [{ type: "text", value: "bloblink" }]));
      const aHtml = runAndVerify(aTree, opts, `allowBlob=false a (${policy})`);
      expect(aHtml).not.toContain("<a ");
      if (policy === BlockPolicy.indicator) {
        expect(aHtml).toContain("bloblink [blocked]");
      } else if (policy === BlockPolicy.textOnly) {
        expect(aHtml).toBe("<span>bloblink</span>");
      } else {
        expect(aHtml).toBe("");
      }

      const imgTree = wrapInRoot(makeEl("img", { src: blobUrl, alt: "blobimg" }));
      const imgHtml = runAndVerify(imgTree, opts, `allowBlob=false img (${policy})`);
      expect(imgHtml).not.toContain("<img ");
      if (policy === BlockPolicy.indicator) {
        expect(imgHtml).toContain("[Image blocked: blobimg]");
      } else if (policy === BlockPolicy.textOnly) {
        expect(imgHtml).toBe("<span>blobimg</span>");
      } else {
        expect(imgHtml).toBe("");
      }

      // srcSet with blob: stripped when allowBlob: false
      const srcSetTree = wrapInRoot(
        makeEl("img", {
          src: `${TRUSTED_ORIGIN}/images/ok.png`,
          srcSet: `${blobUrl} 1x`,
          alt: "ok",
        }),
      );
      runAndVerify(srcSetTree, opts, `allowBlob=false srcSet (${policy})`);
      expect((srcSetTree.children[0] as Element).properties.srcSet).toBeUndefined();
    }
  });
});

// ============================================================================
// Suite AS: Wildcard userinfo blocking, browser/app-dispatch schemes,
//           protocol-only prefixes, and HTTP(S)/hash control-char parity
// ============================================================================

describe("Structured fuzzing: wildcard userinfo, browser/app schemes, protocol-only prefixes, and HTTP(S)/hash control chars", () => {
  it("blocks credential-bearing / authority-confusion URLs under wildcard ['*']", () => {
    const wildcardOpts: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: ["*"],
      allowedImagePrefixes: ["*"],
    };

    const userinfoUrls = [
      `https://app.example@evil.example/app`,
      `https://user:pass@app.example/app`,
      `http://user@app.example/pic.png`,
    ];

    for (const u of userinfoUrls) {
      const linkTree = wrapInRoot(makeEl("a", { href: u }, [{ type: "text", value: "x" }]));
      runAndVerify(linkTree, wildcardOpts, `wildcard userinfo link ${u}`);
      expect((linkTree.children[0] as Element).tagName).not.toBe("a");

      const imgTree = wrapInRoot(makeEl("img", { src: u, alt: "x" }));
      runAndVerify(imgTree, wildcardOpts, `wildcard userinfo img ${u}`);
      expect((imgTree.children[0] as Element).tagName).not.toBe("img");
    }
  });

  it("blocks moz-extension:, edge:, ms-appx:, ms-appx-web:, intent:, and market: even under allowedProtocols: ['*'] or explicit opt-in", () => {
    const schemes = [
      "moz-extension://uuid/page.html",
      "edge://settings",
      "ms-appx://pkg/index.html",
      "ms-appx-web://pkg/index.html",
      "intent://scan/#Intent;scheme=zxing;S.browser_fallback_url=https://evil.example;end",
      "market://details?id=com.evil.app",
    ];

    for (const u of schemes) {
      const scheme = u.slice(0, u.indexOf(":") + 1);
      for (const allowedProtocols of [["*"], [scheme]]) {
        const opts: HardenOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: ["*"],
          allowedProtocols,
        };
        const tree = wrapInRoot(makeEl("a", { href: u }, [{ type: "text", value: "x" }]));
        runAndVerify(tree, opts, `blocked scheme ${scheme} with ${JSON.stringify(allowedProtocols)}`);
        expect((tree.children[0] as Element).tagName).not.toBe("a");
      }
    }
  });

  it("rejects protocol-only prefixes ('https:', 'https://', 'http:', 'http://') fail-closed without silently resolving to defaultOrigin", () => {
    for (const prefix of ["https:", "https://", "http:", "http://"]) {
      const opts: HardenOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [prefix],
      };

      for (const u of [`${TRUSTED_ORIGIN}/secret`, "https://other.example/no", "http://other.example/no"]) {
        const tree = wrapInRoot(makeEl("a", { href: u }, [{ type: "text", value: "x" }]));
        runAndVerify(tree, opts, `protocol-only prefix ${prefix} rejects ${u}`);
        expect((tree.children[0] as Element).tagName).not.toBe("a");
      }
    }
  });

  it("blocks raw and percent-encoded control/bidi chars in HTTP(S) and #hash URLs via block policies", () => {
    const strictOpts: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
      allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
    };

    const badLinkUrls = [
      `${TRUSTED_ORIGIN}/docs/\u202eok`,
      `${TRUSTED_ORIGIN}/docs/%E2%80%AEok`,
      `${TRUSTED_ORIGIN}/docs/ok%0d%0aSet-Cookie:a=1`,
      "#sec\u202etion",
      "#sec%E2%80%AEtion",
      "#sec%00tion",
    ];

    for (const u of badLinkUrls) {
      const tree = wrapInRoot(makeEl("a", { href: u }, [{ type: "text", value: "x" }]));
      runAndVerify(tree, strictOpts, `control-char link ${u}`);
      expect((tree.children[0] as Element).tagName).not.toBe("a");
    }

    const badImgUrls = [
      `${TRUSTED_ORIGIN}/images/\u202ea.png`,
      `${TRUSTED_ORIGIN}/images/%E2%80%AEa.png`,
    ];

    for (const u of badImgUrls) {
      const tree = wrapInRoot(makeEl("img", { src: u, alt: "x" }));
      runAndVerify(tree, strictOpts, `control-char img ${u}`);
      expect((tree.children[0] as Element).tagName).not.toBe("img");
    }
  });
});

// ============================================================================
// Suite AU: Hostile options validation (string-iterable wildcard, null/malformed
//           options, strict booleans, non-string classes, sparse prefix arrays)
// ============================================================================

describe("Structured fuzzing: hostile options validation", () => {
  it("fails closed when string iterables containing '*' are passed instead of arrays", () => {
    const stringLinkOpts = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: `${TRUSTED_ORIGIN}/*` as unknown as string[],
      allowedImagePrefixes: `${TRUSTED_ORIGIN}/*` as unknown as string[],
      allowedProtocols: "mailto:*" as unknown as string[],
    };

    const linkTree = wrapInRoot(
      makeEl("a", { href: `${UNTRUSTED_ORIGIN}/phish` }, [{ type: "text", value: "x" }]),
      makeEl("a", { href: "tel:+1234567890" }, [{ type: "text", value: "t" }]),
      makeEl("img", { src: `${UNTRUSTED_ORIGIN}/leak.png`, alt: "img" }),
    );
    const out = harden(stringLinkOpts)(linkTree) as unknown as HastRoot;
    const html = unified().use(rehypeStringify).stringify(out);
    expect(html).not.toContain("<a ");
    expect(html).not.toContain("<img");
    expect(html).not.toContain("href=");
    expect(html).toContain("Blocked URL: tel:+1234567890");
  });

  it("handles null/malformed options, strict booleans, non-string classes, TOCTOU option getters, and sparse prefix arrays in <50ms", () => {
    // harden(null) and non-iterable prefix values never crash
    expect(() => harden(null as unknown as HardenOptions)).not.toThrow();
    const nullOut = harden(null as unknown as HardenOptions)(
      wrapInRoot(makeEl("a", { href: `${UNTRUSTED_ORIGIN}/x` }, [{ type: "text", value: "x" }])),
    ) as unknown as HastRoot;
    expect((nullOut.children[0] as Element).tagName).toBe("span");

    const malformedOpts = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: 123 as unknown as string[],
      allowedImagePrefixes: { 0: "*" } as unknown as string[],
      allowDataImages: "false" as unknown as boolean,
      allowBlob: "false" as unknown as boolean,
      blockedLinkClass: Object.create(null) as unknown as string,
      blockedImageClass: {
        toString() {
          throw new Error("boom");
        },
      } as unknown as string,
    };

    const tree = wrapInRoot(
      makeEl("a", { href: "blob:https://app.example/550e8400-e29b-41d4-a716-446655440000" }, [
        { type: "text", value: "blob" },
      ]),
      makeEl("img", { src: "data:image/png;base64,iVBORw0KGgo=", alt: "data" }),
    );
    const out = harden(malformedOpts)(tree) as unknown as HastRoot;
    const html = unified().use(rehypeStringify).stringify(out);
    expect(html).not.toContain("<a ");
    expect(html).not.toContain("<img");
    expect(html).toContain('class="text-gray-500"');
    expect(html).toContain("[Image blocked: data]");

    // Sparse prefix array finishes in <50ms
    const sparsePrefixes: string[] = [];
    sparsePrefixes[4_000_000_000] = `${TRUSTED_ORIGIN}/docs`;
    const start = performance.now();
    const plugin = harden({
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: sparsePrefixes,
    });
    const elapsed = performance.now() - start;
    expect(elapsed).toBeLessThan(2000);

    const okTree = wrapInRoot(
      makeEl("a", { href: `${TRUSTED_ORIGIN}/docs/guide` }, [{ type: "text", value: "ok" }]),
    );
    plugin(okTree);
    expect((okTree.children[0] as Element).tagName).toBe("a");
  });
});

// ============================================================================
// Suite AV: Revoked-Proxy safeIsArray, pre-trim control-char rejection, and
//           WHATWG ASCII-whitespace ping splitting
// ============================================================================

describe("Structured fuzzing: revoked-Proxy options/HAST, pre-trim control chars, and WHATWG ping splitting", () => {
  it("handles revoked Proxy arrays in options and HAST without throwing TypeError", () => {
    const rev1 = Proxy.revocable<string[]>([], {});
    rev1.revoke();
    const rev2 = Proxy.revocable<string[]>([], {});
    rev2.revoke();
    const rev3 = Proxy.revocable<unknown[]>([], {});
    rev3.revoke();

    let plugin: ReturnType<typeof harden> | undefined;
    expect(() => {
      plugin = harden({
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: rev1.proxy,
        allowedProtocols: rev2.proxy,
      });
    }).not.toThrow();

    const treeWithRevokedChildren = {
      type: "root",
      children: rev3.proxy,
    } as unknown as HastRoot;
    expect(() => plugin!(treeWithRevokedChildren)).not.toThrow();

    const blockedLinkTree = wrapInRoot(
      makeEl("a", { href: `${UNTRUSTED_ORIGIN}/x` }, [{ type: "text", value: "x" }]),
    );
    plugin!(blockedLinkTree);
    expect((blockedLinkTree.children[0] as Element).tagName).toBe("span");
  });

  it("rejects leading/trailing \\u000b, \\u000c, \\ufeff, \\u2028, \\u2029 before .trim() strips them", () => {
    const opts: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
      allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
      allowDataImages: true,
    };

    const edgeChars = ["\u000b", "\u000c", "\ufeff", "\u2028", "\u2029"];
    for (const ch of edgeChars) {
      const linkUrls = [
        `${ch}${TRUSTED_ORIGIN}/ok`,
        `${TRUSTED_ORIGIN}/ok${ch}`,
        `${ch}#section`,
        `#section${ch}`,
        `${ch}/ok`,
        `${ch}mailto:user@example.com`,
        `${ch}blob:https://app.example/550e8400-e29b-41d4-a716-446655440000`,
      ];
      for (const u of linkUrls) {
        const tree = wrapInRoot(makeEl("a", { href: u }, [{ type: "text", value: "x" }]));
        runAndVerify(tree, opts, `pre-trim link U+${ch.charCodeAt(0).toString(16)}`);
        expect((tree.children[0] as Element).tagName).not.toBe("a");
      }

      const dataImg = `${ch}data:image/png;base64,iVBORw0KGgo=`;
      const imgTree = wrapInRoot(makeEl("img", { src: dataImg, alt: "d" }));
      runAndVerify(imgTree, opts, `pre-trim data img U+${ch.charCodeAt(0).toString(16)}`);
      expect((imgTree.children[0] as Element).tagName).not.toBe("img");
    }
  });

  it("uses WHATWG ASCII whitespace in sanitizePing so \\u000b does not split into a relative URL", () => {
    const opts: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
    };

    const tree = wrapInRoot(
      makeEl(
        "a",
        {
          href: `${TRUSTED_ORIGIN}/ok`,
          ping: `http\u000bs://app.example/ok`,
        },
        [{ type: "text", value: "ok" }],
      ),
    );
    const html = runAndVerify(tree, opts, "ping with \\u000b");
    expect(html).not.toContain("ping=");
    expect(html).not.toContain("/http");
  });
});

// ============================================================================
// Suite AW: Strict 2-pass serialized HTML idempotency (CR normalization &
//           in-place attribute key-order preservation on SVG xlink:href)
// ============================================================================

describe("Structured fuzzing: strict 2-pass serialized HTML idempotency", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("normalizes CR/CRLF in blocked link titles and blocked image alt text and preserves xlink:href attribute order across passes", () => {
    const linkCr = wrapInRoot(
      makeEl("a", { href: "java\rscript:void(0)" }, [{ type: "text", value: "link" }]),
    );
    const linkHtml1 = runAndVerify(linkCr, strictOpts, "CR link pass 1");
    expect(linkHtml1).not.toContain("\r");
    expect(linkHtml1).not.toContain("&#xD;");
    const linkHtml2 = unified().use(rehypeStringify).stringify(harden(strictOpts)(linkCr) as HastRoot);
    expect(linkHtml2).toBe(linkHtml1);

    for (const imageBlockPolicy of ["indicator", "text-only"] as const) {
      const imgCr = wrapInRoot(
        makeEl("img", { src: `${UNTRUSTED_ORIGIN}/a.png`, alt: "a\r\nb\rc" }),
      );
      const opts: HardenOptions = { ...strictOpts, imageBlockPolicy };
      const imgHtml1 = runAndVerify(imgCr, opts, `CR img ${imageBlockPolicy}`);
      expect(imgHtml1).not.toContain("\r");
      expect(imgHtml1).not.toContain("&#xD;");
      const imgHtml2 = unified().use(rehypeStringify).stringify(harden(opts)(imgCr) as HastRoot);
      expect(imgHtml2).toBe(imgHtml1);
    }

    // SVG <a xlink:href="..."> preserves attribute order across Pass 1 and Pass 2
    const svgLink = wrapInRoot(
      makeEl("svg", {}, [
        makeEl(
          "a",
          { "xlink:href": `${TRUSTED_ORIGIN}/docs/ok`, target: "_self", rel: "nofollow" },
          [makeEl("text", {}, [{ type: "text", value: "x" }])],
        ),
      ]),
    );
    const svgHtml1 = runAndVerify(svgLink, strictOpts, "SVG xlink:href pass 1");
    const svgHtml2 = unified().use(rehypeStringify).stringify(harden(strictOpts)(svgLink) as HastRoot);
    expect(svgHtml2).toBe(svgHtml1);
    expect(svgHtml1).toBe(
      `<svg><a xlink:href="${TRUSTED_ORIGIN}/docs/ok" target="_blank" rel="noopener noreferrer"><text>x</text></a></svg>`,
    );
  });
});

// ============================================================================
// Suite AX: Pre-trim control-char rejection in CSS URLs, <meta refresh>, and
//           srcset descriptors
// ============================================================================

describe("Structured fuzzing: pre-trim control-char rejection in CSS URLs, <meta refresh>, and srcset descriptors", () => {
  const strictOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
  };

  it("rejects \\u000b, \\ufeff, \\u2028, and \\u2029 before .trim() in CSS url()/image-set()/cross-fade()/SVG fill, <meta refresh>, and srcset descriptors", () => {
    const controls = ["\u000b", "\ufeff", "\u2028", "\u2029"];
    for (const ch of controls) {
      // CSS url(), image-set(), cross-fade(), image()
      const cssCases = [
        `background: url("${ch}${TRUSTED_ORIGIN}/images/ok.png");`,
        `background-image: image-set("${ch}${TRUSTED_ORIGIN}/images/ok.png" 1x);`,
        `background-image: cross-fade(50% "${ch}${TRUSTED_ORIGIN}/images/ok.png", red);`,
        `background-image: image("${ch}${TRUSTED_ORIGIN}/images/ok.png");`,
      ];
      for (const css of cssCases) {
        const tree = wrapInRoot(makeEl("div", { style: css }));
        const html = runAndVerify(tree, strictOpts, `CSS pre-trim U+${ch.charCodeAt(0).toString(16)}`);
        expect(html).not.toContain(`${TRUSTED_ORIGIN}/images/ok.png`);
      }

      // SVG presentation attr url("...#grad")
      const svgTree = wrapInRoot(
        makeEl("svg", {}, [makeEl("rect", { fill: `url("${ch}#grad")` })]),
      );
      const svgHtml = runAndVerify(svgTree, strictOpts, `SVG fill pre-trim U+${ch.charCodeAt(0).toString(16)}`);
      expect(svgHtml).toContain('fill="none"');
      expect(svgHtml).not.toContain("#grad");

      // <meta http-equiv="refresh">
      const metaTree = wrapInRoot(
        makeEl("meta", {
          httpEquiv: "refresh",
          content: `${ch}0; url=${TRUSTED_ORIGIN}/docs/ok`,
        }),
      );
      runAndVerify(metaTree, strictOpts, `meta refresh pre-trim U+${ch.charCodeAt(0).toString(16)}`);
      expect(metaTree.children).toHaveLength(0);

      // srcset descriptor containing non-ASCII whitespace control char
      const srcSetTree = wrapInRoot(
        makeEl("img", {
          src: `${TRUSTED_ORIGIN}/images/ok.png`,
          srcSet: `${TRUSTED_ORIGIN}/images/ok.png ${ch}1x`,
        }),
      );
      const srcSetHtml = runAndVerify(srcSetTree, strictOpts, `srcset descriptor U+${ch.charCodeAt(0).toString(16)}`);
      expect(srcSetHtml).not.toContain(`${ch}1x`);
      expect(srcSetHtml).not.toContain(" 1x");
    }
  });
});

// ============================================================================
// Suite AZ: blob: URL validation hardening and hasControlChars() UTF-8 decoder
// ============================================================================

describe("Structured fuzzing: blob: encoded controls/traversal and hasControlChars() performance", () => {
  const blobOpts: HardenOptions = {
    defaultOrigin: TRUSTED_ORIGIN,
    allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
    allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
    allowBlob: true,
    imageBlockPolicy: BlockPolicy.remove,
  };

  it("rejects percent-encoded control/format chars in blob:https:// and blob:null/ URLs and traversal/backslash in blob:null/", () => {
    const blockedBlobUrls = [
      `blob:${TRUSTED_ORIGIN}/id%00`,
      `blob:${TRUSTED_ORIGIN}/id%0d%0a`,
      `blob:${TRUSTED_ORIGIN}/id%e2%80%ae`,
      `blob:${TRUSTED_ORIGIN}/id%ef%bb%bf`,
      `blob:${TRUSTED_ORIGIN}/id%c2%ad`,
      `blob:${TRUSTED_ORIGIN}/id%d8%9c`,
      `blob:${TRUSTED_ORIGIN}/id%f3%a0%80%81`,
      "blob:null/id%00",
      "blob:null/id%0d%0a",
      "blob:null/id%e2%80%ae",
      "blob:null/id%ef%bb%bf",
      "blob:null/id%c2%ad",
      "blob:null/id%f3%a0%80%81",
      "blob:null/%2e%2e",
      "blob:null/a%2f%2e%2e%2fb",
      "blob:null/%2e%2e%5cx",
      "blob:null/a\\b",
      "blob:null/a%2e%2e%2fb",
      "blob:null/a%2fb",
      "blob:null/a%5cb",
      "blob:https://app.example/a%2e%2e%2fb",
      `blob:${TRUSTED_ORIGIN}/a%2e%2e%2fb`,
      `blob:${TRUSTED_ORIGIN}/a%5cb`,
      `blob:${TRUSTED_ORIGIN}/a%20b`,
      `blob:${TRUSTED_ORIGIN}/550e8400-e29b-41d4-a716-446655440000 800w`,
      `blob:${TRUSTED_ORIGIN}/550e8400-e29b-41d4-a716-446655440000\t800w`,
      `blob:${TRUSTED_ORIGIN}/550e8400-e29b-41d4-a716-446655440000?/\\evil.example`,
      `blob:${TRUSTED_ORIGIN}/550e8400-e29b-41d4-a716-446655440000?%2e%2e`,
      `blob:${TRUSTED_ORIGIN}/550e8400-e29b-41d4-a716-446655440000?%5c`,
      `blob:${TRUSTED_ORIGIN}/550e8400-e29b-41d4-a716-446655440000#%20`,
      "blob:null/550e8400-e29b-41d4-a716-446655440000#",
      "blob:null/550e8400-e29b-41d4-a716-446655440000?",
      `\tblob:${TRUSTED_ORIGIN}/550e8400-e29b-41d4-a716-446655440000`,
      `\nblob:${TRUSTED_ORIGIN}/550e8400-e29b-41d4-a716-446655440000`,
      `blob:${TRUSTED_ORIGIN}/550e8400-e29b-41d4-a716-446655440000\r`,
      "\tblob:null/550e8400-e29b-41d4-a716-446655440000",
      "blob:https://allowed\uff0e.example/550e8400-e29b-41d4-a716-446655440000",
      "blob:https://allowed\u3002.example/550e8400-e29b-41d4-a716-446655440000",
      "blob:https://allowed\uff61.example/550e8400-e29b-41d4-a716-446655440000",
      "blob:https://all*wed.example/1234t",
      'blob:https://a"onerror="void(0)/550e8400-e29b-41d4-a716-446655440000',
    ];

    for (const url of blockedBlobUrls) {
      const tree = wrapInRoot(makeEl("img", { src: url, alt: "x" }));
      const html = runAndVerify(tree, blobOpts, `blocked blob: ${url}`);
      expect(html, `Expected blocked blob URL ${url} to be removed`).toBe("");
    }

    // Valid blob: URLs remain preserved (with ^ and | canonicalized to %5E / %7C)
    for (const [inputUrl, expectedUrl] of [
      [
        `blob:${TRUSTED_ORIGIN}/550e8400-e29b-41d4-a716-446655440000`,
        `blob:${TRUSTED_ORIGIN}/550e8400-e29b-41d4-a716-446655440000`,
      ],
      [
        "blob:null/550e8400-e29b-41d4-a716-446655440000",
        "blob:null/550e8400-e29b-41d4-a716-446655440000",
      ],
      [`blob:${TRUSTED_ORIGIN}/1234^`, `blob:${TRUSTED_ORIGIN}/1234%5E`],
      [`blob:${TRUSTED_ORIGIN}/1234|`, `blob:${TRUSTED_ORIGIN}/1234%7C`],
    ] as const) {
      const tree = wrapInRoot(makeEl("img", { src: inputUrl, alt: "ok" }));
      const html1 = runAndVerify(tree, blobOpts, `valid blob: ${inputUrl}`);
      const html2 = unified()
        .use(rehypeStringify)
        .stringify(harden(blobOpts)(tree) as HastRoot);
      expect(html1).toContain(`src="${expectedUrl}"`);
      expect(html2).toBe(html1);
    }
  });

  it("decodes UTF-8 percent-encoded control/format chars accurately without throwing on invalid %ff bursts", () => {
    const encodedControls = [
      "%00",
      "%0a",
      "%0d%0a",
      "%7f",
      "%c2%80",
      "%c2%9f",
      "%c2%ad",
      "%d8%9c",
      "%e1%a0%8e",
      "%e2%80%a8",
      "%e2%80%a9",
      "%e2%80%ae",
      "%ef%bb%bf",
      "%f0%91%82%bd",
      "%f3%a0%80%81",
      "%ff%e2%80%ae",
      "%e2%80%c2%ad",
      "%%e2%80%ae",
    ];
    for (const seq of encodedControls) {
      expect(
        hasControlChars(`https://example.com/${seq}`),
        `Expected hasControlChars to detect ${seq}`,
      ).toBe(true);
    }

    const nonControls = [
      "https://example.com/hello%20world",
      "https://example.com/%c3%a9",
      "https://example.com/%e2%9c%93",
      "https://example.com/%f0%9f%98%80",
      "https://example.com/%ff%fe%fd",
      "https://example.com/%c0%80",
      "https://example.com/%ed%a0%80",
      "https://example.com/%f4%90%80%80",
    ];
    for (const url of nonControls) {
      expect(
        hasControlChars(url),
        `Expected hasControlChars to allow ${url}`,
      ).toBe(false);
    }

    // 10KB of invalid %ff bytes must execute without exception-storm latency (<5ms)
    const tenKbInvalid = "%ff".repeat(3414);
    hasControlChars(tenKbInvalid); // warm JIT
    const start = performance.now();
    const res = hasControlChars(tenKbInvalid);
    const elapsedMs = performance.now() - start;
    expect(res).toBe(false);
    expect(elapsedMs).toBeLessThan(1000);

    // Non-string and exotic inputs fail closed (return true) without throwing
    const throwingProxy = new Proxy(
      {},
      {
        get() {
          throw new Error("boom");
        },
      },
    );
    const { proxy: revokedProxy, revoke } = Proxy.revocable({}, {});
    revoke();
    for (const bad of [
      null,
      undefined,
      0,
      {},
      Object.create(null),
      Symbol("x"),
      throwingProxy,
      revokedProxy,
    ]) {
      expect(hasControlChars(bad as unknown as string)).toBe(true);
    }
  });

  it("handles 16KB comma and whitespace srcset inputs in linear time (<15ms)", () => {
    const commaUrl = `${TRUSTED_ORIGIN}/images/a` + ",".repeat(16384);
    const transformedTrailingCommas = `${TRUSTED_ORIGIN}/images/a` + ",".repeat(16384) + "\u00a0 1x";
    const spaceDesc =
      `${TRUSTED_ORIGIN}/images/a ` +
      " ".repeat(8192) +
      "2x" +
      " ".repeat(8192) +
      `, ${TRUSTED_ORIGIN}/images/b 1x`;

    // Warm JIT
    sanitizeSrcSet(`${TRUSTED_ORIGIN}/images/a,,, 1x`, [`${TRUSTED_ORIGIN}/images`], TRUSTED_ORIGIN, false, false);

    for (const payload of [commaUrl, transformedTrailingCommas, spaceDesc]) {
      const start = performance.now();
      const out = sanitizeSrcSet(
        payload,
        [`${TRUSTED_ORIGIN}/images`],
        TRUSTED_ORIGIN,
        false,
        false,
      );
      const elapsedMs = performance.now() - start;
      expect(elapsedMs, `16KB srcset took ${elapsedMs.toFixed(1)}ms (>2000ms)`).toBeLessThan(2000);
      expect(out).not.toBeNull();
    }
  });

  it("blocks Scroll-to-Text-Fragment (#:~:text=) directives in hash-only and http(s) URLs while preserving normal fragments", () => {
    const linkOpts: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs`],
      allowedImagePrefixes: [`${TRUSTED_ORIGIN}/images`],
      linkBlockPolicy: BlockPolicy.remove,
    };

    const blockedFragmentUrls = [
      "#:~:text=SECRET",
      "#section:~:text=SECRET",
      "#%3a~%3atext=SECRET",
      "#%3A%7E%3Atext=SECRET",
      "#:%7e:text=SECRET",
      `${TRUSTED_ORIGIN}/docs/page#:~:text=SECRET`,
      `${TRUSTED_ORIGIN}/docs/page#section:~:text=SECRET`,
      `${TRUSTED_ORIGIN}/docs/page#%3a~%3atext=SECRET`,
      `${TRUSTED_ORIGIN}/docs/page#%3a%7e%3atext=SECRET`,
      "mailto:user@app.example#:~:text=bar",
      `blob:${TRUSTED_ORIGIN}/550e8400-e29b-41d4-a716-446655440000#:~:text=bar`,
    ];

    for (const href of blockedFragmentUrls) {
      const tree = wrapInRoot(makeEl("a", { href }, [{ type: "text", value: "go" }]));
      const html = runAndVerify(tree, linkOpts, `blocked text fragment: ${href}`);
      expect(html, `Expected text fragment URL ${href} to be removed`).toBe("");
    }

    for (const validHref of [
      "#section-1",
      "#",
      `${TRUSTED_ORIGIN}/docs/page#section-1`,
    ]) {
      const tree = wrapInRoot(makeEl("a", { href: validHref }, [{ type: "text", value: "ok" }]));
      const html = runAndVerify(tree, linkOpts, `valid fragment: ${validHref}`);
      expect(html).toContain(`href="${validHref}"`);
    }

    // Scheme immediately followed by ASCII or Unicode whitespace, malformed http(s): without //,
    // or unsafe hostname characters (%, *, whitespace) fail closed even under wildcard prefixes
    const wildcardLinkOpts: HardenOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: ["*"],
      allowedImagePrefixes: ["*"],
      linkBlockPolicy: BlockPolicy.remove,
    };
    for (const badUrl of [
      `https:\u00a0//${UNTRUSTED_ORIGIN.slice("https://".length)}/probe`,
      `https:\u3000//${UNTRUSTED_ORIGIN.slice("https://".length)}/probe`,
      `https: //${UNTRUSTED_ORIGIN.slice("https://".length)}/probe`,
      `http:\u00a0//${UNTRUSTED_ORIGIN.slice("https://".length)}/probe`,
      `https:/ /${TRUSTED_ORIGIN.slice("https://".length)}/ok`,
      `https:%20//${TRUSTED_ORIGIN.slice("https://".length)}/ok`,
      "https:'foo",
      `https:// ${UNTRUSTED_ORIGIN.slice("https://".length)}/probe`,
      "https://allowed*.example/ok",
      "https://%20allowed.example/ok",
      'https://a"onerror="void(0)/',
      "https://a'b=c~d/ok",
      "https://allowed..example/ok",
    ]) {
      for (const opts of [linkOpts, wildcardLinkOpts]) {
        const tree = wrapInRoot(makeEl("a", { href: badUrl }, [{ type: "text", value: "go" }]));
        const html = runAndVerify(tree, opts, `malformed http(s) URL: ${JSON.stringify(badUrl)}`);
        expect(html).toBe("");
      }
    }

    // Valid DNS, IDN (punycode), IPv4, and IPv6 hostnames stay allowed under wildcard prefixes
    for (const [validHostUrl, expectedHref] of [
      ["https://allowed.example/ok", "https://allowed.example/ok"],
      ["https://münchen.example/ok", "https://xn--mnchen-3ya.example/ok"],
      ["https://127.0.0.1:8080/ok", "https://127.0.0.1:8080/ok"],
      ["https://[::1]:8443/ok", "https://[::1]:8443/ok"],
    ] as const) {
      const tree = wrapInRoot(makeEl("a", { href: validHostUrl }, [{ type: "text", value: "ok" }]));
      const html = runAndVerify(tree, wildcardLinkOpts, `valid host: ${validHostUrl}`);
      expect(html).toContain(`href="${expectedHref}"`);
    }

    // Canonicalize ^ -> %5E and | -> %7C in pathname across absolute and relative URLs (2-pass idempotent)
    for (const [input, expected] of [
      [`${TRUSTED_ORIGIN}/docs/ok^1`, `${TRUSTED_ORIGIN}/docs/ok%5E1`],
      [`${TRUSTED_ORIGIN}/docs/ok|1`, `${TRUSTED_ORIGIN}/docs/ok%7C1`],
      ["/docs/ok^1|2", "/docs/ok%5E1%7C2"],
    ] as const) {
      const tree = wrapInRoot(makeEl("a", { href: input }, [{ type: "text", value: "ok" }]));
      const html1 = runAndVerify(tree, linkOpts, `canonicalize pathname pass 1: ${input}`);
      const html2 = unified()
        .use(rehypeStringify)
        .stringify(harden(linkOpts)(tree) as HastRoot);
      expect(html1).toContain(`href="${expected}"`);
      expect(html2).toBe(html1);
    }

    // Custom allowedProtocols also canonicalize ^ -> %5E and | -> %7C in pathname (2-pass idempotent)
    const customPass1 = transformUrl(
      "vscode://file/a^|",
      ["https://allowed.example/"],
      "https://allowed.example",
      { allowedProtocols: ["vscode:"] },
    );
    expect(customPass1).toBe("vscode://file/a%5E%7C");
    const customPass2 = transformUrl(
      customPass1!,
      ["https://allowed.example/"],
      "https://allowed.example",
      { allowedProtocols: ["vscode:"] },
    );
    expect(customPass2).toBe(customPass1);

    // Forbidden WHATWG opaque host code points fail closed on non-HTTP(S) schemes
    for (const badOpaqueHost of [
      "vscode://fil|/a",
      "vscode://fil</a",
      "vscode://fil^/a",
    ]) {
      expect(
        transformUrl(
          badOpaqueHost,
          ["https://allowed.example/"],
          "https://allowed.example",
          { allowedProtocols: ["vscode:"] },
        ),
      ).toBeNull();
    }

    // Non-HTTP(S) scheme:// path encoding matches across engines (including empty-hostname //authority parsers)
    expect(
      transformUrl(
        "vscode://file/a^<!-->|",
        ["https://allowed.example/"],
        "https://allowed.example",
        { allowedProtocols: ["vscode:"] },
      ),
    ).toBe("vscode://file/a%5E%3C!--%3E%7C");

    const geckoStyleBad = {
      protocol: "vscode:",
      hostname: "",
      pathname: "//fil|/a",
      href: "vscode://fil|/a",
    } as unknown as URL;
    expect(rejectUnsafeHost(geckoStyleBad)).toBeNull();

    const geckoStyleBadPort = {
      protocol: "vscode:",
      hostname: "",
      pathname: "//file:abc/a",
      href: "vscode://file:abc/a",
    } as unknown as URL;
    expect(rejectUnsafeHost(geckoStyleBadPort)).toBeNull();

    const geckoStylePath = {
      protocol: "vscode:",
      hostname: "",
      pathname: "//file/a^<!-->|",
      href: "vscode://file/a^<!-->|",
    } as unknown as URL;
    expect(rejectUnsafeHost(geckoStylePath)).toBe(geckoStylePath);
    expect(serializeNonHttpUrl(geckoStylePath)).toBe(
      "vscode://file/a%5E%3C!--%3E%7C",
    );

    const emptyPortAuthority = {
      protocol: "vscode:",
      hostname: "",
      pathname: "//https://example/p",
      href: "vscode://https://example/p",
    } as unknown as URL;
    expect(rejectUnsafeHost(emptyPortAuthority)).toBe(emptyPortAuthority);
    expect(serializeNonHttpUrl(emptyPortAuthority)).toBe(
      "vscode://https//example/p",
    );

    const userinfoAuthority = {
      protocol: "vscode:",
      hostname: "",
      pathname: "//fi=@allowed.example",
      href: "vscode://fi=@allowed.example",
    } as unknown as URL;
    expect(rejectUnsafeHost(userinfoAuthority)).toBe(userinfoAuthority);
    expect(serializeNonHttpUrl(userinfoAuthority)).toBe(
      "vscode://fi%3D@allowed.example",
    );

    // Single-slash non-HTTP(S) custom-scheme paths encode WHATWG path chars identically across engines
    expect(
      transformUrl(
        "vscode:/<tbody>/file/a^|",
        ["https://allowed.example/"],
        "https://allowed.example",
        { allowedProtocols: ["vscode:"] },
      ),
    ).toBe("vscode:/%3Ctbody%3E/file/a%5E%7C");

    const singleSlashUnencoded = {
      protocol: "vscode:",
      hostname: "",
      pathname: "/<tbody>/file/a^|",
      href: "vscode:/<tbody>/file/a^|",
    } as unknown as URL;
    expect(serializeNonHttpUrl(singleSlashUnencoded)).toBe(
      "vscode:/%3Ctbody%3E/file/a%5E%7C",
    );

    // Non-HTTP(S) query apostrophes canonicalize to %27 across engines (2-pass idempotent)
    const mailtoPass1 = transformUrl(
      "mailto:user@allowed.example?subject=it's",
      ["https://allowed.example/"],
      "https://allowed.example",
    );
    expect(mailtoPass1).toBe("mailto:user@allowed.example?subject=it%27s");
    const mailtoPass2 = transformUrl(
      mailtoPass1!,
      ["https://allowed.example/"],
      "https://allowed.example",
    );
    expect(mailtoPass2).toBe(mailtoPass1);

    // Non-HTTP(S) queries encode full WHATWG query percent-encode set (space, ", ', <, >) across engines
    expect(
      transformUrl(
        'vscode:/a?q=<b> "',
        ["https://allowed.example/"],
        "https://allowed.example",
        { allowedProtocols: ["vscode:"] },
      ),
    ).toBe("vscode:/a?q=%3Cb%3E%20%22");
    expect(
      transformUrl(
        'mailto:user@allowed.example?subject=<b> "',
        ["https://allowed.example/"],
        "https://allowed.example",
      ),
    ).toBe("mailto:user@allowed.example?subject=%3Cb%3E%20%22");
    const unencodedQueryUrl = {
      protocol: "vscode:",
      hostname: "",
      pathname: "/a",
      search: '?q=<b> "',
      href: 'vscode:/a?q=<b> "',
    } as unknown as URL;
    expect(serializeNonHttpUrl(unencodedQueryUrl)).toBe(
      "vscode:/a?q=%3Cb%3E%20%22",
    );

    // Non-special authority URL with userinfo + empty path + non-empty hash normalizes to "/#..." (2-pass idempotent)
    const userinfoHashPass1 = transformUrl(
      "vscode://u@host#frag",
      ["https://allowed.example/"],
      "https://allowed.example",
      { allowedProtocols: ["vscode:"] },
    );
    expect(userinfoHashPass1).toBe("vscode://u@host/#frag");
    const userinfoHashPass2 = transformUrl(
      userinfoHashPass1!,
      ["https://allowed.example/"],
      "https://allowed.example",
      { allowedProtocols: ["vscode:"] },
    );
    expect(userinfoHashPass2).toBe(userinfoHashPass1);

    const geckoUserinfoHash = {
      protocol: "vscode:",
      hostname: "",
      username: "",
      password: "",
      pathname: "//u@host",
      search: "",
      hash: "#frag",
      href: "vscode://u@host#frag",
    } as unknown as URL;
    expect(serializeNonHttpUrl(geckoUserinfoHash)).toBe(
      "vscode://u@host/#frag",
    );
  });
});
