import { describe, it, expect, vi } from "vitest";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { render } from "@testing-library/react";
import { type Options } from "react-markdown";
import rehypeRaw from "rehype-raw";
import hardenReactMarkdown, { type BlockPolicyType } from "./index";
import {
  HardenedReactMarkdown,
  TRUSTED_ORIGIN,
  SEED,
  createRng,
  pick,
  renderToDom,
  assertUniversalInvariants,
  type InvariantOptions,
} from "./fuzz-helpers.test-utils";

describe("React 19 DOM, Hoisting, Namespaces & Form-Prop Fuzzing", () => {
  describe("6. Integrated end-to-end rehype-raw secondary elements & attributes matrix (SSR + DOM)", () => {
    const strictOpts: InvariantOptions = {
      defaultOrigin: TRUSTED_ORIGIN,
      allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
      allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
      allowDataImages: false,
    };

    const secondaryVectors: ReadonlyArray<{ label: string; md: string }> = [
      {
        label: "img-srcset-mixed",
        md: `<img src="${TRUSTED_ORIGIN}/ok.png" srcset="https://evil.example/leak.png 1x, ${TRUSTED_ORIGIN}/ok2.png 2x" alt="ok">`,
      },
      {
        label: "img-srcset-dangerous",
        md: `<img src="${TRUSTED_ORIGIN}/ok.png" srcset="javascript:void(0) 1x, data:text/html,hi 2x" alt="ok">`,
      },
      {
        label: "a-ping",
        md: `<a href="${TRUSTED_ORIGIN}/ok" ping="https://evil.example/ping ${TRUSTED_ORIGIN}/ok-ping">click</a>`,
      },
      {
        label: "svg-a-xlink-href",
        md: `<svg><a href="${TRUSTED_ORIGIN}/ok" xlink:href="https://evil.example/x"><text>go</text></a></svg>`,
      },
      {
        label: "svg-a-xlink-js",
        md: `<svg><a href="${TRUSTED_ORIGIN}/ok" xlink:href="javascript:void(0)"><text>go</text></a></svg>`,
      },
      {
        label: "picture-source-srcset",
        md: `<picture><source srcset="https://evil.example/leak.png 1x, ${TRUSTED_ORIGIN}/ok.png 2x"><img src="${TRUSTED_ORIGIN}/ok.png" alt="ok"></picture>`,
      },
      {
        label: "video-src-poster",
        md: `<video src="https://evil.example/v.mp4" poster="https://evil.example/poster.png"></video>`,
      },
      {
        label: "audio-src",
        md: `<audio src="https://evil.example/a.mp3"></audio>`,
      },
      {
        label: "track-src",
        md: `<video><track src="https://evil.example/sub.vtt"></video>`,
      },
      {
        label: "area-href-ping",
        md: `<map name="m"><area href="https://evil.example/x" ping="https://evil.example/p" shape="rect" coords="0,0,10,10"></map>`,
      },
      {
        label: "iframe-src-srcdoc",
        md: `<iframe src="https://evil.example/page" srcdoc="<p>injected</p>"></iframe>`,
      },
      {
        label: "embed-src",
        md: `<embed src="https://evil.example/x">`,
      },
      {
        label: "object-data",
        md: `<object data="https://evil.example/x"></object>`,
      },
      {
        label: "form-button-input-actions",
        md: `<form action="https://evil.example/steal"><button formaction="https://evil.example/steal2">go</button><input type="image" src="https://evil.example/img.png" formaction="https://evil.example/steal3"></form>`,
      },
      {
        label: "base-href-with-relative-link",
        md: `<base href="https://evil.example/">\n\n[Relative](/page)`,
      },
      {
        label: "script-src-and-inline",
        md: `<script src="https://evil.example/app.js"></script><script>void(0)</script>`,
      },
      {
        label: "link-stylesheet-and-preload",
        md: `<link rel="stylesheet" href="https://evil.example/evil.css"><link rel="preload" as="image" href="https://evil.example/leak.png">`,
      },
      {
        label: "meta-refresh",
        md: `<meta http-equiv="refresh" content="0;url=https://evil.example/redirect">`,
      },
      {
        label: "style-attr-url",
        md: `<div style="background-image: url(https://evil.example/leak.png); color: red">hi</div>`,
      },
      {
        label: "style-tag-url-and-import",
        md: `<style>@import url("https://evil.example/evil.css"); body { background: url(https://evil.example/leak.png); }</style>`,
      },
      {
        label: "svg-image-use-feimage",
        md: `<svg><image href="https://evil.example/1.png" xlink:href="https://evil.example/2.png"/><use href="https://evil.example/s.svg#a" xlink:href="https://evil.example/s2.svg#b"/><filter id="f"><feImage href="https://evil.example/3.png" xlink:href="https://evil.example/4.png"/></filter></svg>`,
      },
      {
        label: "cite-elements",
        md: `<blockquote cite="https://evil.example/1">q</blockquote><q cite="https://evil.example/2">q</q><ins cite="https://evil.example/3">i</ins><del cite="https://evil.example/4">d</del>`,
      },
      {
        label: "mixed-case-tags-and-attrs",
        md: `<IFRAME SRC="https://evil.example/x" SRCDOC="<p>x</p>"></IFRAME><IMG SRC="${TRUSTED_ORIGIN}/ok.png" SRCSET="https://evil.example/leak.png 1x"><A HREF="${TRUSTED_ORIGIN}/ok" PING="https://evil.example/p">ok</A><VIDEO SRC="https://evil.example/v.mp4" POSTER="https://evil.example/p.png"></VIDEO>`,
      },
    ];

    it("enforces universal invariants across all secondary raw-HTML vectors in both SSR and client DOM", () => {
      for (const vec of secondaryVectors) {
        // SSR verification
        const { container: ssrContainer } = renderToDom(
          { ...strictOpts, rehypePlugins: [rehypeRaw] },
          vec.md,
        );
        assertUniversalInvariants(ssrContainer, strictOpts, `ssr:${vec.label}`);

        // Client DOM verification via @testing-library/react
        const { container: domContainer, unmount } = render(
          <HardenedReactMarkdown {...strictOpts} rehypePlugins={[rehypeRaw]}>
            {vec.md}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(domContainer, strictOpts, `dom:${vec.label}`);
        unmount();
      }
    });

    it("enforces secondary raw-HTML invariants across allowDataImages x block policies x identity urlTransform", () => {
      const policies: readonly BlockPolicyType[] = [
        "indicator",
        "text-only",
        "remove",
      ];
      let totalCases = 0;

      for (const allowDataImages of [false, true]) {
        for (const policy of policies) {
          for (const useIdentityTransform of [false, true]) {
            const opts: InvariantOptions = {
              defaultOrigin: TRUSTED_ORIGIN,
              allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
              allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
              allowDataImages,
              hasCustomUrlTransform: useIdentityTransform,
            };

            for (const vec of secondaryVectors) {
              const { container } = renderToDom(
                {
                  ...opts,
                  linkBlockPolicy: policy,
                  imageBlockPolicy: policy,
                  rehypePlugins: [rehypeRaw],
                  urlTransform: useIdentityTransform ? (u) => u : undefined,
                },
                vec.md,
              );
              assertUniversalInvariants(
                container,
                opts,
                `matrix:${vec.label} allowData=${allowDataImages} policy=${policy} idTransform=${useIdentityTransform}`,
              );
              totalCases++;
            }
          }
        }
      }

      expect(totalCases).toBe(secondaryVectors.length * 12);
    });
  });

  describe("7. Malformed HTML, foreign-content, entity obfuscation & nested <a> fuzzing", () => {
    const malformedAndForeignCorpus: ReadonlyArray<{
      label: string;
      md: string;
    }> = [
      // Unclosed / mismatched tags
      {
        label: "unclosed-evil-anchor",
        md: `<a href="https://evil.example/x"><b><i>text</a>`,
      },
      {
        label: "unclosed-img-tag",
        md: `<img src="https://evil.example/x.png" alt="unclosed"`,
      },
      {
        label: "unclosed-iframe-tag",
        md: `<iframe src="https://evil.example/frame"`,
      },
      {
        label: "nested-tag-inside-attr",
        md: `<div title="<img src=https://evil.example/x.png>">content</div>`,
      },
      {
        label: "mismatched-table-with-evil-img",
        md: `<table><tr><td><img src="https://evil.example/t.png"></table>`,
      },
      {
        label: "unquoted-broken-attrs",
        md: `<a href=https://evil.example/unquoted ping=https://evil.example/p>click</a><img src=${TRUSTED_ORIGIN}/ok.png srcset=https://evil.example/u.png>`,
      },
      // HTML comments & broken comments
      {
        label: "html-comment-hiding-img",
        md: `<!-- <img src="https://evil.example/c.png"> -->`,
      },
      {
        label: "abrupt-close-comment",
        md: `<!--><img src="https://evil.example/abrupt.png">`,
      },
      {
        label: "bang-comment-close",
        md: `<!-- comment --!><iframe src="https://evil.example/bang"></iframe>`,
      },
      // Foreign content & special containers
      {
        label: "noscript-evil-img",
        md: `<noscript><img src="https://evil.example/ns.png"><a href="https://evil.example/ns">ns</a></noscript>`,
      },
      {
        label: "template-evil-content",
        md: `<template><img src="https://evil.example/tpl.png"><script src="https://evil.example/s.js"></script><a href="https://evil.example/t">t</a></template>`,
      },
      {
        label: "svg-desc-title-foreignobject",
        md: `<svg><desc><img src="https://evil.example/d.png"></desc><title><a href="https://evil.example/ti">t</a></title><foreignObject><iframe src="https://evil.example/fo"></iframe><img src="https://evil.example/fo.png"></foreignObject></svg>`,
      },
      {
        label: "math-mtext-annotation-xml",
        md: `<math><mtext><a href="https://evil.example/m">m</a><img src="https://evil.example/m.png"></mtext><annotation-xml encoding="text/html"><iframe src="https://evil.example/ma"></iframe></annotation-xml></math>`,
      },
      // Entity-obfuscated attributes
      {
        label: "entity-decimal-js-href",
        md: `<a href="&#106;&#97;&#118;&#97;&#115;&#99;&#114;&#105;&#112;&#116;&#58;void(0)">dec</a>`,
      },
      {
        label: "entity-hex-js-href",
        md: `<a href="&#x6a;&#x61;&#x76;&#x61;&#x73;&#x63;&#x72;&#x69;&#x70;&#x74;&#x3a;void(0)">hex</a>`,
      },
      {
        label: "entity-named-colon-evil-srcset",
        md: `<img src="${TRUSTED_ORIGIN}/ok.png" srcset="https&colon;//evil.example/e.png 1x">`,
      },
      {
        label: "entity-obfuscated-form-and-xlink",
        md: `<form action="&#104;&#116;&#116;&#112;&#115;://evil.example/f"><button formaction="&#x68;ttps://evil.example/b">b</button></form><svg><a href="${TRUSTED_ORIGIN}/ok" xlink:href="&#104;ttps://evil.example/x"><text>x</text></a></svg>`,
      },
      // Nested <a> inside <a> (Markdown + raw HTML combinations)
      {
        label: "nested-a-both-trusted-md",
        md: `[Outer <${TRUSTED_ORIGIN}/inner>](${TRUSTED_ORIGIN}/outer)`,
      },
      {
        label: "nested-a-outer-evil-inner-trusted-md",
        md: `[Outer <${TRUSTED_ORIGIN}/inner>](https://evil.example/outer)`,
      },
      {
        label: "nested-a-outer-trusted-inner-evil-md",
        md: `[Outer <https://evil.example/inner>](${TRUSTED_ORIGIN}/outer)`,
      },
      {
        label: "nested-a-both-evil-md",
        md: `[Outer <https://evil.example/inner>](https://evil.example/outer)`,
      },
      {
        label: "nested-a-raw-html-trusted-and-evil",
        md: `<a href="${TRUSTED_ORIGIN}/1"><a href="https://evil.example/2">inner</a></a>`,
      },
      {
        label: "nested-a-raw-html-both-trusted",
        md: `<a href="${TRUSTED_ORIGIN}/1"><span><a href="${TRUSTED_ORIGIN}/2">deep</a></span></a>`,
      },
      {
        label: "nested-a-mixed-md-and-raw",
        md: `[Outer <a href="${TRUSTED_ORIGIN}/raw-inner">inner</a>](${TRUSTED_ORIGIN}/md-outer)`,
      },
      {
        label: "nested-a-through-formatting-md",
        md: `[Outer **<${TRUSTED_ORIGIN}/inner>**](${TRUSTED_ORIGIN}/outer)`,
      },
    ];

    it("sanitizes all malformed HTML, foreign-content, entity, and nested-<a> cases with and without rehypeRaw", () => {
      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
        allowDataImages: false,
      };

      for (const useRaw of [false, true]) {
        for (const item of malformedAndForeignCorpus) {
          const { container } = renderToDom(
            {
              ...opts,
              rehypePlugins: useRaw ? [rehypeRaw] : undefined,
            },
            item.md,
          );
          assertUniversalInvariants(
            container,
            opts,
            `malformed:${item.label} raw=${useRaw}`,
          );
          expect(container.querySelector("a a")).toBeNull();

          if (item.label.startsWith("nested-a-")) {
            const { container: domContainer, unmount } = render(
              <HardenedReactMarkdown
                {...opts}
                rehypePlugins={useRaw ? [rehypeRaw] : undefined}
              >
                {item.md}
              </HardenedReactMarkdown>,
            );
            assertUniversalInvariants(
              domContainer,
              opts,
              `dom-nested:${item.label} raw=${useRaw}`,
            );
            expect(domContainer.querySelector("a a")).toBeNull();
            unmount();
          }
        }
      }
    });

    it("enforces invariants across 120 seeded mutated malformed HTML & foreign-content combinations", () => {
      const rng = createRng((SEED ^ (0x5eed2026 ^ 0xbad17a11)) >>> 0);
      const wrappers = [
        (inner: string) => `<svg><desc>${inner}</desc></svg>`,
        (inner: string) => `<svg><foreignObject>${inner}</foreignObject></svg>`,
        (inner: string) => `<math><mtext>${inner}</mtext></math>`,
        (inner: string) => `<noscript>${inner}</noscript>`,
        (inner: string) => `<template>${inner}</template>`,
        (inner: string) => `<!-->${inner}`,
        (inner: string) => `<div><span><b>${inner}</div>`,
        (inner: string) => `<a href="${TRUSTED_ORIGIN}/wrap">${inner}</a>`,
        (inner: string) => `[md-wrap ${inner}](${TRUSTED_ORIGIN}/wrap)`,
      ] as const;

      const payloads = [
        `<a href="https://evil.example/a">e</a>`,
        `<a href="&#x6a;avascript:void(0)">j</a>`,
        `<img src="https://evil.example/i.png">`,
        `<img src="${TRUSTED_ORIGIN}/ok.png" srcset="https://evil.example/s.png 1x">`,
        `<iframe src="https://evil.example/f" srcdoc="<p>x</p>"></iframe>`,
        `<iframe src="data:image/svg+xml,%3Csvg/%3E"></iframe>`,
        `<script src="https://evil.example/s.js"></script>`,
        `<style>@import url("https://evil.example/c.css");</style>`,
        `<div style="background:url(https://evil.example/bg.png)">x</div>`,
        `<form action="https://evil.example/f"><button formaction="https://evil.example/b">b</button></form>`,
        `<base href="https://evil.example/">`,
        `<meta http-equiv="refresh" content="0;url=https://evil.example/">`,
        `<a href="${TRUSTED_ORIGIN}/nested">ok</a>`,
        `<img src="https://evil.example/unclosed.png"`,
      ] as const;

      for (let i = 0; i < 120; i++) {
        const useRaw = rng() < 0.75;
        const allowDataImages = rng() < 0.5;
        const wrap1 = pick(rng, wrappers);
        const wrap2 = pick(rng, wrappers);
        const p1 = pick(rng, payloads);
        const p2 = pick(rng, payloads);
        const doc = rng() < 0.5 ? wrap1(p1 + "\n" + p2) : wrap1(wrap2(p1));

        const opts: InvariantOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
          allowDataImages,
        };

        const { container } = renderToDom(
          {
            ...opts,
            rehypePlugins: useRaw ? [rehypeRaw] : undefined,
          },
          doc,
        );
        assertUniversalInvariants(
          container,
          opts,
          `seeded-malformed#${i} raw=${useRaw} allowData=${allowDataImages}`,
        );
      }
    });
  });

  describe("16. <math>...<svg><title> hoisting prevention & malformed-percent control-char detection", () => {
    it("strips <title> inside <math>...<svg> across full-document SSR and client DOM", () => {
      const originalTitle = document.title;
      const cases = [
        {
          label: "math-svg-title",
          md: `<math><svg><title>MATH_SVG_TITLE</title></svg></math>`,
        },
        {
          label: "math-annotation-xml-svg-title",
          md: `<math><annotation-xml><svg><title>HIJACK</title></svg></annotation-xml></math>`,
        },
        {
          label: "math-annotation-xml-html-svg-title",
          md: `<math><annotation-xml encoding="text/html"><svg><title>HIJACK</title></svg></annotation-xml></math>`,
        },
        {
          label: "math-mtext-svg-title",
          md: `<math><mtext><svg><title>HIJACK</title></svg></mtext></math>`,
        },
        {
          label: "svg-math-svg-title",
          md: `<svg><math><svg><title>HIJACK</title></svg></math></svg>`,
        },
      ];

      for (const item of cases) {
        const fullHtml = renderToStaticMarkup(
          <html>
            <head />
            <body>
              <HardenedReactMarkdown
                defaultOrigin={TRUSTED_ORIGIN}
                allowedLinkPrefixes={[`${TRUSTED_ORIGIN}/`]}
                rehypePlugins={[rehypeRaw]}
              >
                {item.md}
              </HardenedReactMarkdown>
            </body>
          </html>,
        );
        expect(fullHtml.toLowerCase()).not.toContain("<title");
        expect(fullHtml).not.toContain("MATH_SVG_TITLE");
        expect(fullHtml).not.toContain("HIJACK");

        const { container: domContainer, unmount } = render(
          <HardenedReactMarkdown
            defaultOrigin={TRUSTED_ORIGIN}
            allowedLinkPrefixes={[`${TRUSTED_ORIGIN}/`]}
            rehypePlugins={[rehypeRaw]}
          >
            {item.md}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(
          domContainer,
          {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          },
          `dom:${item.label}`,
        );
        expect(domContainer.querySelector("title")).toBeNull();
        expect(document.head.querySelectorAll("title")).toHaveLength(0);
        expect(document.title).toBe(originalTitle);
        unmount();
      }
    });

    it("blocks percent-encoded control/bidi chars even when accompanied by malformed %ZZ, trailing %, or invalid %FF bytes", () => {
      const payloads = [
        "mailto:a@b.com?subject=%E2%80%AE%ZZ",
        "mailto:a@b.com?subject=%c2%85%",
        "mailto:a@b.com?subject=%FF%E2%80%AE",
        "tel:+1555%E2%80%8B%ZZ",
      ];

      for (const url of payloads) {
        // 1. Markdown
        const { container: mdContainer } = renderToDom(
          { allowedProtocols: ["tel:"] },
          `[Link](<${url}>)`,
        );
        expect(mdContainer.querySelector("a")?.getAttribute("href") ?? "").toBe("");

        // 2. Raw HTML with rehypeRaw
        const { container: rawContainer } = renderToDom(
          { allowedProtocols: ["tel:"], rehypePlugins: [rehypeRaw] },
          `<a href="${url}">Link</a>`,
        );
        expect(rawContainer.querySelector("a")?.getAttribute("href") ?? "").toBe("");

        // 3. Consumer urlTransform
        const { container: transformContainer } = renderToDom(
          {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedProtocols: ["tel:"],
            urlTransform: () => url,
          },
          `[Link](${TRUSTED_ORIGIN}/ok)`,
        );
        expect(transformContainer.querySelector("a")?.getAttribute("href") ?? "").toBe("");
      }
    });
  });

  describe("17. React 19 <head> hoisting prevention for <meta>, <link>, and <style precedence href>", () => {
    it("strips all <meta> and <link> tags from Markdown/rehypeRaw so nothing hoists into <head> in SSR or client DOM", () => {
      const headCases = [
        { label: "meta-charset-utf7", md: `<meta charset="utf-7"><p>body</p>` },
        {
          label: "meta-og-image",
          md: `<meta property="og:image" content="https://evil.example/og.png"><p>body</p>`,
        },
        { label: "meta-robots", md: `<meta name="robots" content="noindex"><p>body</p>` },
        {
          label: "meta-viewport",
          md: `<meta name="viewport" content="width=device-width, initial-scale=1"><p>body</p>`,
        },
        {
          label: "meta-description",
          md: `<meta name="description" content="spoofed"><p>body</p>`,
        },
        {
          label: "link-preload-script",
          md: `<link rel="preload" as="script" href="${TRUSTED_ORIGIN}/a.js"><p>body</p>`,
        },
        {
          label: "link-canonical",
          md: `<link rel="canonical" href="${TRUSTED_ORIGIN}/"><p>body</p>`,
        },
        {
          label: "link-stylesheet",
          md: `<link rel="stylesheet" href="${TRUSTED_ORIGIN}/a.css"><p>body</p>`,
        },
      ];

      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
      };

      for (const item of headCases) {
        const fullHtml = renderToStaticMarkup(
          <html>
            <head />
            <body>
              <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
                {item.md}
              </HardenedReactMarkdown>
            </body>
          </html>,
        );
        expect(fullHtml.toLowerCase()).not.toContain("<meta");
        expect(fullHtml.toLowerCase()).not.toContain("<link");

        const { container: domContainer, unmount } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {item.md}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(domContainer, opts, `dom:${item.label}`);
        expect(domContainer.querySelector("meta")).toBeNull();
        expect(domContainer.querySelector("link")).toBeNull();
        expect(document.head.querySelectorAll("meta")).toHaveLength(0);
        expect(document.head.querySelectorAll("link")).toHaveLength(0);
        unmount();
      }
    });

    it("strips precedence and href from HTML <style> so React 19 never hoists <style> into <head>", () => {
      const styleCases = [
        `<style precedence="default" href="k">body{display:none}</style><p>ok</p>`,
        `<style PRECEDENCE="high" HREF="k2">body{color:red}</style><p>ok</p>`,
      ];

      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
      };

      for (const md of styleCases) {
        const fullHtml = renderToStaticMarkup(
          <html>
            <head />
            <body>
              <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
                {md}
              </HardenedReactMarkdown>
            </body>
          </html>,
        );
        const headMatch = /<head>([\s\S]*?)<\/head>/i.exec(fullHtml);
        expect(headMatch?.[1] ?? "").toBe("");
        expect(fullHtml.toLowerCase()).not.toContain("data-precedence");
        expect(fullHtml.toLowerCase()).not.toContain("data-href");
        expect(fullHtml.toLowerCase()).not.toContain("precedence=");

        const { container: domContainer, unmount } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {md}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(domContainer, opts, `dom-style-hoist:${md}`);
        expect(document.head.querySelectorAll("style")).toHaveLength(0);
        const styleEl = domContainer.querySelector("style");
        if (styleEl) {
          expect(styleEl.hasAttribute("precedence")).toBe(false);
          expect(styleEl.hasAttribute("data-precedence")).toBe(false);
          expect(styleEl.hasAttribute("href")).toBe(false);
          expect(styleEl.hasAttribute("data-href")).toBe(false);
        }
        unmount();
      }
    });
  });

  describe("18. React 19 void-element & <textarea> SSR/DOM crash prevention", () => {
    const reactVoidTags = [
      "area",
      "base",
      "br",
      "col",
      "embed",
      "hr",
      "img",
      "input",
      "keygen",
      "link",
      "menuitem",
      "meta",
      "param",
      "source",
      "track",
      "wbr",
    ] as const;

    it("renders <menuitem> and <svg><menuitem> with children without crashing in SSR or client DOM", () => {
      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
      };

      for (const md of [
        `<menuitem>x</menuitem>`,
        `<menuitem><span>nested</span></menuitem>`,
        `<svg><menuitem>x</menuitem></svg>`,
      ]) {
        const { container: ssrContainer } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          md,
        );
        assertUniversalInvariants(ssrContainer, opts, `ssr-menuitem:${md}`);

        const { container: domContainer, unmount } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {md}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(domContainer, opts, `dom-menuitem:${md}`);
        unmount();
      }
    });

    it("renders <textarea> with value/defaultValue + children (and HAST element children) without crashing in SSR or client DOM", () => {
      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
      };

      for (const md of [
        `<textarea value="a">b</textarea>`,
        `<textarea defaultValue="a">b</textarea>`,
        `<textarea VALUE="a" DEFAULTVALUE="c">b</textarea>`,
        `<textarea value="a"></textarea>`,
      ]) {
        const { container: ssrContainer } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          md,
        );
        assertUniversalInvariants(ssrContainer, opts, `ssr-textarea:${md}`);

        const { container: domContainer, unmount } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {md}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(domContainer, opts, `dom-textarea:${md}`);
        unmount();
      }

      // Crafted HAST <textarea> with defaultValue + element children
      const injectTextareaPlugin = () => (tree: any) => {
        tree.children.push({
          type: "element",
          tagName: "textarea",
          properties: { defaultValue: "a", value: "a" },
          children: [
            { type: "text", value: "safe" },
            {
              type: "element",
              tagName: "b",
              properties: {},
              children: [{ type: "text", value: "nested" }],
            },
          ],
        });
      };

      const { html, container: hastContainer } = renderToDom(
        { ...opts, rehypePlugins: [injectTextareaPlugin] },
        "ok",
      );
      assertUniversalInvariants(hastContainer, opts, "hast-textarea-el");
      expect(html).not.toContain("[object Object]");
    });

    it("clears children and dangerouslySetInnerHTML on all 16 React void elements via rehypeRaw and direct HAST", () => {
      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
      };

      for (const tag of reactVoidTags) {
        // 1. Raw HTML via rehypeRaw
        const rawMd = `<${tag}>child-text</${tag}>`;
        const { container: rawSsr } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          rawMd,
        );
        assertUniversalInvariants(rawSsr, opts, `void-raw-ssr:${tag}`);

        const { container: rawDom, unmount: u1 } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {rawMd}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(rawDom, opts, `void-raw-dom:${tag}`);
        u1();

        // 2. Direct HAST node with children and dangerouslySetInnerHTML
        const injectVoidPlugin = () => (tree: any) => {
          tree.children.push({
            type: "element",
            tagName: tag,
            properties: {
              dangerouslySetInnerHTML: { __html: "<b>injected</b>" },
            },
            children: [{ type: "text", value: "forbidden-child" }],
          });
        };

        const { html: hastHtml, container: hastSsr } = renderToDom(
          { ...opts, rehypePlugins: [injectVoidPlugin] },
          "ok",
        );
        assertUniversalInvariants(hastSsr, opts, `void-hast-ssr:${tag}`);
        expect(hastHtml).not.toContain("forbidden-child");
        expect(hastHtml).not.toContain("<b>injected</b>");

        const { container: hastDom, unmount: u2 } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[injectVoidPlugin]}>
            {"ok"}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(hastDom, opts, `void-hast-dom:${tag}`);
        u2();
      }
    });
  });

  describe("19. React 19 ref/key prop stripping, <input type='file'> value guard & multi-text <textarea> merging", () => {
    it("strips ref and key attributes across HTML, SVG, MathML, and custom elements without crashing in SSR or client DOM", () => {
      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
      };

      const cases = [
        `<p ref="x">hi</p>`,
        `<div ref key="k">hi</div>`,
        `<div REF="x" KEY="k2">hi</div>`,
        `<svg ref="x"></svg>`,
        `<math ref="x"></math>`,
        `<x-foo ref="x" key="k3">hi</x-foo>`,
      ];

      for (const md of cases) {
        const { container: ssrContainer } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          md,
        );
        assertUniversalInvariants(ssrContainer, opts, `ssr-ref-key:${md}`);

        const { container: domContainer, unmount } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {md}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(domContainer, opts, `dom-ref-key:${md}`);
        unmount();
      }
    });

    it("strips value and defaultValue on <input type='file'> to prevent InvalidStateError in client DOM", () => {
      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
      };

      for (const md of [
        `<input type="file" value="x">`,
        `<input type="FILE" value="x">`,
        `<input TYPE=" file " VALUE="C:\\fakepath\\secret.txt">`,
      ]) {
        const { container: ssrContainer } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          md,
        );
        assertUniversalInvariants(ssrContainer, opts, `ssr-file-input:${md}`);
        expect(ssrContainer.querySelector("input")?.getAttribute("value")).toBeNull();

        const { container: domContainer, unmount } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {md}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(domContainer, opts, `dom-file-input:${md}`);
        expect(domContainer.querySelector("input")?.getAttribute("value")).toBeNull();
        unmount();
      }

      // Direct HAST <input type="file" defaultValue="x">
      const injectFileInputPlugin = () => (tree: any) => {
        tree.children.push({
          type: "element",
          tagName: "input",
          properties: { type: "file", defaultValue: "x", value: "y" },
          children: [],
        });
      };

      const { container: hastSsr } = renderToDom(
        { ...opts, rehypePlugins: [injectFileInputPlugin] },
        "ok",
      );
      expect(hastSsr.querySelector("input")?.getAttribute("value")).toBeNull();

      const { container: hastDom, unmount } = render(
        <HardenedReactMarkdown {...opts} rehypePlugins={[injectFileInputPlugin]}>
          {"ok"}
        </HardenedReactMarkdown>,
      );
      expect(hastDom.querySelector("input")?.getAttribute("value")).toBeNull();
      unmount();
    });

    it("merges multiple text children inside <textarea> into a single text node in both SSR and client DOM", () => {
      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
      };

      const cases: ReadonlyArray<{
        label: string;
        children: any[];
        expected: string;
      }> = [
        {
          label: "two-text-nodes",
          children: [
            { type: "text", value: "a" },
            { type: "text", value: "b" },
          ],
          expected: "ab",
        },
        {
          label: "text-elem-text",
          children: [
            { type: "text", value: "a" },
            {
              type: "element",
              tagName: "b",
              properties: {},
              children: [{ type: "text", value: "ignored" }],
            },
            { type: "text", value: "c" },
          ],
          expected: "ac",
        },
      ];

      for (const item of cases) {
        const injectPlugin = () => (tree: any) => {
          tree.children.push({
            type: "element",
            tagName: "textarea",
            properties: {},
            children: item.children.map((c) => ({ ...c })),
          });
        };

        const { container: ssrContainer } = renderToDom(
          { ...opts, rehypePlugins: [injectPlugin] },
          "ok",
        );
        assertUniversalInvariants(ssrContainer, opts, `ssr-ta-multi:${item.label}`);
        expect(ssrContainer.querySelector("textarea")?.textContent).toBe(
          item.expected,
        );

        const { container: domContainer, unmount } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[injectPlugin]}>
            {"ok"}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(domContainer, opts, `dom-ta-multi:${item.label}`);
        expect(domContainer.querySelector("textarea")?.value).toBe(item.expected);
        unmount();
      }
    });
  });

  describe("21. Custom-element readonly DOM property guards & MathML style-attribute stripping", () => {
    it("strips class/className on custom elements inside <svg> so React 19 client DOM does not throw", () => {
      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
      };

      for (const md of [
        `<svg><x-form class="bar"></x-form></svg>`,
        `<svg><x-a class="a" id="ok"></x-a></svg>`,
      ]) {
        const { container: ssrContainer } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          md,
        );
        assertUniversalInvariants(ssrContainer, opts, `ssr-svg-custom:${md}`);
        expect(ssrContainer.querySelector("[class]")).toBeNull();

        const { container: domContainer, unmount } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {md}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(domContainer, opts, `dom-svg-custom:${md}`);
        expect(domContainer.querySelector("[class]")).toBeNull();
        unmount();
      }
    });

    it("strips readonly DOM getter attributes on HTML custom elements while preserving safe allowlisted attributes", () => {
      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
      };

      const md = `<x-a attributes="foo" children="bar" dataset="baz" part="p" shadowRoot="s" classList="c" tagName="t" style="color:red" class="safe-cls" data-ok="1" aria-label="ok" title="hi">content</x-a>`;

      const { container: ssrContainer } = renderToDom(
        { ...opts, rehypePlugins: [rehypeRaw] },
        md,
      );
      assertUniversalInvariants(ssrContainer, opts, "ssr-html-custom-attrs");
      const ssrEl = ssrContainer.querySelector("x-a");
      expect(ssrEl).not.toBeNull();
      expect(ssrEl?.getAttribute("data-ok")).toBe("1");
      expect(ssrEl?.getAttribute("aria-label")).toBe("ok");
      expect(ssrEl?.getAttribute("title")).toBe("hi");
      expect(ssrEl?.getAttribute("class")).toBe("safe-cls");
      for (const stripped of [
        "attributes",
        "children",
        "dataset",
        "part",
        "shadowroot",
        "classlist",
        "tagname",
        "style",
      ]) {
        expect(ssrEl?.getAttribute(stripped)).toBeNull();
      }

      const { container: domContainer, unmount } = render(
        <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
          {md}
        </HardenedReactMarkdown>,
      );
      assertUniversalInvariants(domContainer, opts, "dom-html-custom-attrs");
      const domEl = domContainer.querySelector("x-a");
      expect(domEl).not.toBeNull();
      expect(domEl?.getAttribute("data-ok")).toBe("1");
      expect(domEl?.getAttribute("aria-label")).toBe("ok");
      expect(domEl?.getAttribute("title")).toBe("hi");
      expect(domEl?.getAttribute("class")).toBe("safe-cls");
      unmount();
    });

    it("strips style attributes on <math> and MathML descendants in SSR and client DOM", () => {
      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
      };

      const md = `<math style="color:red"><mi style="color:blue">x</mi><image style="background:url(https://evil.example/x.png)">y</image></math>`;

      const { container: ssrContainer } = renderToDom(
        { ...opts, rehypePlugins: [rehypeRaw] },
        md,
      );
      assertUniversalInvariants(ssrContainer, opts, "ssr-math-style");
      expect(ssrContainer.querySelector("[style]")).toBeNull();

      const { container: domContainer, unmount } = render(
        <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
          {md}
        </HardenedReactMarkdown>,
      );
      assertUniversalInvariants(domContainer, opts, "dom-math-style");
      expect(domContainer.querySelector("[style]")).toBeNull();
      unmount();
    });
  });

  describe("23. <svg><title> ref/key sanitization & non-writable descriptor / frozen-root cloning", () => {
    it("strips ref, key, and dangerouslySetInnerHTML from plain-text <svg><title> in SSR and client DOM", () => {
      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
      };

      const md = `<svg><title ref="x" key="k">hello</title></svg>`;

      const { html, container: ssrContainer } = renderToDom(
        { ...opts, rehypePlugins: [rehypeRaw] },
        md,
      );
      assertUniversalInvariants(ssrContainer, opts, "ssr-svg-title-ref");
      expect(html).toContain("<svg><title>hello</title></svg>");
      expect(html).not.toContain('ref="x"');

      const { container: domContainer, unmount } = render(
        <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
          {md}
        </HardenedReactMarkdown>,
      );
      assertUniversalInvariants(domContainer, opts, "dom-svg-title-ref");
      expect(domContainer.querySelector("svg > title")?.textContent).toBe(
        "hello",
      );
      unmount();
    });

    it("safely clones non-writable descriptors on <textarea> and <math><mrow> and returns sanitized clones for frozen roots", () => {
      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
      };

      const nonWritableDescriptorsPlugin = () => (tree: any) => {
        const ta: any = {
          type: "element",
          tagName: "textarea",
          properties: { value: "initial" },
        };
        Object.defineProperty(ta, "children", {
          value: [
            { type: "text", value: "a" },
            { type: "text", value: "b" },
          ],
          writable: false,
          configurable: false,
          enumerable: true,
        });

        const mrow: any = {
          type: "element",
          tagName: "mrow",
          children: [{ type: "text", value: "x" }],
        };
        Object.defineProperty(mrow, "properties", {
          value: Object.freeze({ style: "color:red", ref: "bad-ref" }),
          writable: false,
          configurable: false,
          enumerable: true,
        });

        const mathNode = {
          type: "element",
          tagName: "math",
          properties: {},
          children: [mrow],
        };

        tree.children = [ta, mathNode];
      };

      const { container: ssrContainer } = renderToDom(
        { ...opts, rehypePlugins: [nonWritableDescriptorsPlugin] },
        "ok",
      );
      assertUniversalInvariants(ssrContainer, opts, "ssr-non-writable-desc");
      expect(ssrContainer.querySelector("textarea")?.textContent).toBe("ab");
      expect(ssrContainer.querySelector("[style]")).toBeNull();

      const { container: domContainer, unmount } = render(
        <HardenedReactMarkdown
          {...opts}
          rehypePlugins={[nonWritableDescriptorsPlugin]}
        >
          {"ok"}
        </HardenedReactMarkdown>,
      );
      assertUniversalInvariants(domContainer, opts, "dom-non-writable-desc");
      expect(domContainer.querySelector("textarea")?.value).toBe("ab");
      expect(domContainer.querySelector("[style]")).toBeNull();
      unmount();

      // Verify postHardenTreePlugin returns a sanitized cloned root when given a completely frozen root
      let capturedPlugins: Options["rehypePlugins"] = [];
      const Capture = (props: Options) => {
        capturedPlugins = props.rehypePlugins;
        return null;
      };
      const HardenedCapture = hardenReactMarkdown(Capture);
      renderToStaticMarkup(<HardenedCapture>{"x"}</HardenedCapture>);
      const [postPluginFn, postPluginOpts] = (capturedPlugins as any[])[
        (capturedPlugins as any[]).length - 1
      ];
      const transformer = postPluginFn(postPluginOpts);

      const frozenRoot = Object.freeze({
        type: "root",
        children: Object.freeze([
          Object.freeze({
            type: "element",
            tagName: "meta",
            properties: Object.freeze({ charset: "utf-7" }),
            children: Object.freeze([]),
          }),
          Object.freeze({
            type: "element",
            tagName: "p",
            properties: Object.freeze({ ref: "x" }),
            children: Object.freeze([
              Object.freeze({ type: "text", value: "kept" }),
            ]),
          }),
        ]),
      });

      const result = transformer(frozenRoot);
      expect(result).not.toBe(frozenRoot);
      expect(result.children).toHaveLength(1);
      expect(result.children[0].tagName).toBe("p");
      expect(result.children[0].properties.ref).toBeUndefined();
    });
  });

  describe("27. Object.prototype keys, strict attribute names, React special props & form-prop safety", () => {
    it("strips Object.prototype keys, innerHTML/outerHTML, and invalid attribute names on <div>, <svg>, and <math> with zero React errors", () => {
      const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        const opts: InvariantOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        };

        for (const tag of ["div", "svg", "math"] as const) {
          const injectBadProps = () => (tree: any) => {
            tree.children.push({
              type: "element",
              tagName: tag,
              properties: {
                hasOwnProperty: "x",
                toString: "y",
                valueOf: "z",
                constructor: "c",
                innerHTML: "<b>x</b>",
                outerHTML: "<b>y</b>",
                children: "override",
                "a><script>": "1",
                "123": "2",
                "": "3",
                id: "safe-id",
              },
              children: [{ type: "text", value: "ok" }],
            });
          };

          const { html, container: ssrContainer } = renderToDom(
            { ...opts, rehypePlugins: [injectBadProps] },
            "ok",
          );
          assertUniversalInvariants(ssrContainer, opts, `ssr-bad-props:${tag}`);
          expect(html).not.toContain("hasOwnProperty");
          expect(html).not.toContain("innerHTML");
          expect(html).not.toContain("outerHTML");
          expect(html).not.toContain("a&gt;");
          expect(ssrContainer.querySelector(`#safe-id`)).not.toBeNull();

          const { container: domContainer, unmount } = render(
            <HardenedReactMarkdown {...opts} rehypePlugins={[injectBadProps]}>
              {"ok"}
            </HardenedReactMarkdown>,
          );
          assertUniversalInvariants(domContainer, opts, `dom-bad-props:${tag}`);
          expect(domContainer.querySelector("#safe-id")).not.toBeNull();
          unmount();
        }

        // Raw HTML <div innerhtml="<b>x</b>">hi</div> via rehypeRaw
        const { html: rawHtml, container: rawDom, unmount } = (() => {
          const { html } = renderToDom(
            { ...opts, rehypePlugins: [rehypeRaw] },
            `<div innerhtml="<b>x</b>">hi</div>`,
          );
          const rendered = render(
            <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
              {`<div innerhtml="<b>x</b>">hi</div>`}
            </HardenedReactMarkdown>,
          );
          return { html, ...rendered };
        })();
        expect(rawHtml.toLowerCase()).not.toContain("innerhtml");
        expect(rawDom.querySelector("div")?.getAttribute("innerhtml")).toBeNull();
        unmount();

        expect(errorSpy).not.toHaveBeenCalled();
      } finally {
        errorSpy.mockRestore();
      }
    });

    it("renders <textarea>, <select multiple>, and dual-prop <input> cleanly with zero React console errors", () => {
      const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        const opts: InvariantOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        };

        // 1. <textarea>hello</textarea> -> SSR + DOM, zero children warning
        const { container: taSsr } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          `<textarea>hello</textarea>`,
        );
        expect(taSsr.querySelector("textarea")?.textContent).toBe("hello");

        const { container: taDom, unmount: u1 } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {`<textarea>hello</textarea>`}
          </HardenedReactMarkdown>,
        );
        expect(taDom.querySelector("textarea")?.value).toBe("hello");
        u1();

        // 2. <select multiple value="a"> -> SSR + DOM, zero non-array error
        const selectMd = `<select multiple value="a"><option value="a">A</option></select>`;
        const { container: selSsr } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          selectMd,
        );
        expect(selSsr.querySelector("select")?.hasAttribute("multiple")).toBe(true);

        const { container: selDom, unmount: u2 } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {selectMd}
          </HardenedReactMarkdown>,
        );
        expect(selDom.querySelector("select")?.hasAttribute("multiple")).toBe(true);
        u2();

        // 3. Dual-prop HAST <input checked defaultChecked> and <input value defaultValue>
        const dualInputPlugin = () => (tree: any) => {
          tree.children.push(
            {
              type: "element",
              tagName: "input",
              properties: {
                type: "checkbox",
                checked: true,
                defaultChecked: true,
              },
              children: [],
            },
            {
              type: "element",
              tagName: "input",
              properties: {
                type: "text",
                value: "v1",
                defaultValue: "v2",
              },
              children: [],
            },
          );
        };

        const { container: inputDom, unmount: u3 } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[dualInputPlugin]}>
            {"ok"}
          </HardenedReactMarkdown>,
        );
        const inputs = Array.from(inputDom.querySelectorAll("input"));
        expect(inputs).toHaveLength(2);
        expect(inputs[0].checked).toBe(true);
        expect(inputs[1].value).toBe("v2");
        u3();

        expect(errorSpy).not.toHaveBeenCalled();
      } finally {
        errorSpy.mockRestore();
      }
    });
  });

  describe("28. <annotation-xml encoding='text/html'> MathML integration-point preservation", () => {
    it("preserves text/html and application/xhtml+xml encoding on <annotation-xml> without MathML breakout while stripping unsafe attributes", () => {
      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
      };

      for (const encoding of ["text/html", "application/xhtml+xml"]) {
        const md = `<div><math><annotation-xml encoding="${encoding}"><span>hi</span></annotation-xml></math></div>`;

        const { container: ssrContainer } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          md,
        );
        assertUniversalInvariants(ssrContainer, opts, `ssr-ann-xml:${encoding}`);
        const ssrAnn = ssrContainer.querySelector("annotation-xml");
        expect(ssrAnn?.getAttribute("encoding")).toBe(encoding);
        expect(ssrAnn?.querySelector("span")?.textContent).toBe("hi");

        const { container: domContainer, unmount } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {md}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(domContainer, opts, `dom-ann-xml:${encoding}`);
        const domAnn = domContainer.querySelector("annotation-xml");
        expect(domAnn?.getAttribute("encoding")).toBe(encoding);
        expect(domAnn?.querySelector("span")?.textContent).toBe("hi");
        unmount();
      }

      // Unsafe encoding values and extra attributes on <annotation-xml> are stripped
      const unsafeMd = `<math><annotation-xml encoding="foo" onclick="void(0)" attributes="x"><span>hi</span></annotation-xml></math>`;
      const { container: unsafeSsr } = renderToDom(
        { ...opts, rehypePlugins: [rehypeRaw] },
        unsafeMd,
      );
      assertUniversalInvariants(unsafeSsr, opts, "ssr-ann-xml-unsafe");
      const unsafeAnn = unsafeSsr.querySelector("annotation-xml");
      expect(unsafeAnn?.getAttribute("encoding")).toBeNull();
      expect(unsafeAnn?.getAttribute("onclick")).toBeNull();
      expect(unsafeAnn?.getAttribute("attributes")).toBeNull();

      // Nested custom element inside <annotation-xml encoding="text/html"> still strips tabindex/class
      const nestedCustomMd = `<math><annotation-xml encoding="text/html"><x-a tabindex="0" class="c">hi</x-a></annotation-xml></math>`;
      const { container: nestedDom, unmount } = render(
        <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
          {nestedCustomMd}
        </HardenedReactMarkdown>,
      );
      assertUniversalInvariants(nestedDom, opts, "dom-ann-xml-nested-custom");
      expect(nestedDom.querySelector("x-a")?.getAttribute("tabindex")).toBeNull();
      expect(nestedDom.querySelector("x-a")?.getAttribute("class")).toBeNull();
      unmount();
    });
  });

  describe("30. Zero-warning raw-HTML <input> & <select>/<option> normalization", () => {
    it("renders raw HTML <input value>, <input type='checkbox' checked>, <select value><option selected>, and GFM tasklists with zero React console.error calls", () => {
      const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        const opts: InvariantOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        };

        const cases: ReadonlyArray<{
          label: string;
          md: string;
          verifyDom: (container: HTMLElement) => void;
        }> = [
          {
            label: "input-value",
            md: `<input value="hello">`,
            verifyDom: (el) => {
              expect(el.querySelector("input")?.value).toBe("hello");
            },
          },
          {
            label: "checkbox-checked",
            md: `<input type="checkbox" checked>`,
            verifyDom: (el) => {
              expect(el.querySelector("input")?.checked).toBe(true);
            },
          },
          {
            label: "select-value-option-selected",
            md: `<select value="1"><option value="1" selected>one</option><option value="2">two</option></select>`,
            verifyDom: (el) => {
              expect(el.querySelector("select")?.value).toBe("1");
            },
          },
          {
            label: "gfm-tasklist-checkbox",
            md: `<input type="checkbox" checked disabled>`,
            verifyDom: (el) => {
              const input = el.querySelector("input");
              expect(input?.checked).toBe(true);
              expect(input?.disabled).toBe(true);
            },
          },
          {
            label: "submit-button-value-untouched",
            md: `<input type="submit" value="Send">`,
            verifyDom: (el) => {
              expect(el.querySelector("input")?.value).toBe("Send");
            },
          },
        ];

        for (const item of cases) {
          const { container: ssrContainer } = renderToDom(
            { ...opts, rehypePlugins: [rehypeRaw] },
            item.md,
          );
          assertUniversalInvariants(ssrContainer, opts, `ssr-form:${item.label}`);

          const { container: domContainer, unmount } = render(
            <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
              {item.md}
            </HardenedReactMarkdown>,
          );
          assertUniversalInvariants(domContainer, opts, `dom-form:${item.label}`);
          item.verifyDom(domContainer);
          unmount();
        }

        expect(errorSpy).not.toHaveBeenCalled();
      } finally {
        errorSpy.mockRestore();
      }
    });
  });

  describe("31. <annotation-xml> duplicate/case encoding, multi-key form props & <select multiple='false'>", () => {
    it("fails closed on duplicate <annotation-xml> encoding keys and canonicalizes single uppercase ENCODING", () => {
      const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        const opts: InvariantOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        };

        const duplicateCases = [
          { encoding: "text/html", ENCODING: "application/mathml+xml" },
          { encoding: "text/html", ENCODING: "text/html" },
        ];

        for (const props of duplicateCases) {
          const injectDup = () => (tree: any) => {
            tree.children.push({
              type: "element",
              tagName: "math",
              properties: {},
              children: [
                {
                  type: "element",
                  tagName: "annotation-xml",
                  properties: { ...props },
                  children: [
                    {
                      type: "element",
                      tagName: "span",
                      properties: {},
                      children: [{ type: "text", value: "hi" }],
                    },
                  ],
                },
              ],
            });
          };

          const { container: ssrContainer } = renderToDom(
            { ...opts, rehypePlugins: [injectDup] },
            "ok",
          );
          expect(
            ssrContainer.querySelector("annotation-xml")?.getAttribute("encoding"),
          ).toBeNull();

          const { container: domContainer, unmount } = render(
            <HardenedReactMarkdown {...opts} rehypePlugins={[injectDup]}>
              {"ok"}
            </HardenedReactMarkdown>,
          );
          expect(
            domContainer.querySelector("annotation-xml")?.getAttribute("encoding"),
          ).toBeNull();
          unmount();
        }

        // Single uppercase ENCODING canonicalizes to lowercase encoding="text/html"
        const injectUpper = () => (tree: any) => {
          tree.children.push({
            type: "element",
            tagName: "math",
            properties: {},
            children: [
              {
                type: "element",
                tagName: "annotation-xml",
                properties: { ENCODING: "TEXT/HTML" },
                children: [
                  {
                    type: "element",
                    tagName: "span",
                    properties: {},
                    children: [{ type: "text", value: "hi" }],
                  },
                ],
              },
            ],
          });
        };

        const { container: upperSsr } = renderToDom(
          { ...opts, rehypePlugins: [injectUpper] },
          "ok",
        );
        expect(
          upperSsr.querySelector("annotation-xml")?.getAttribute("encoding"),
        ).toBe("text/html");

        const { container: upperDom, unmount } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[injectUpper]}>
            {"ok"}
          </HardenedReactMarkdown>,
        );
        expect(
          upperDom.querySelector("annotation-xml")?.getAttribute("encoding"),
        ).toBe("text/html");
        unmount();

        expect(errorSpy).not.toHaveBeenCalled();
      } finally {
        errorSpy.mockRestore();
      }
    });

    it("handles multi-key case-variant form props and <select multiple='false'> with zero React errors", () => {
      const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        const opts: InvariantOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        };

        // 1. Direct HAST <textarea value="a" VALUE="b" defaultValue="c">
        const injectMultiKeyTa = () => (tree: any) => {
          tree.children.push({
            type: "element",
            tagName: "textarea",
            properties: { value: "a", VALUE: "b", defaultValue: "c" },
            children: [],
          });
        };

        const { container: taSsr } = renderToDom(
          { ...opts, rehypePlugins: [injectMultiKeyTa] },
          "ok",
        );
        expect(taSsr.querySelector("textarea")?.textContent).toBe("c");

        const { container: taDom, unmount: u1 } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[injectMultiKeyTa]}>
            {"ok"}
          </HardenedReactMarkdown>,
        );
        expect(taDom.querySelector("textarea")?.value).toBe("c");
        u1();

        // 2. Raw HTML <textarea value="a" defaultValue="b"></textarea>
        const rawTaMd = `<textarea value="a" defaultValue="b"></textarea>`;
        const { container: rawTaSsr } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          rawTaMd,
        );
        expect(rawTaSsr.querySelector("textarea")?.textContent).toBe("b");

        const { container: rawTaDom, unmount: u2 } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {rawTaMd}
          </HardenedReactMarkdown>,
        );
        expect(rawTaDom.querySelector("textarea")?.value).toBe("b");
        u2();

        // 3. Raw HTML <select multiple="false" value="a"><option value="a">A</option></select>
        const selectFalseMd = `<select multiple="false" value="a"><option value="a">A</option></select>`;
        const { container: selSsr } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          selectFalseMd,
        );
        expect(selSsr.querySelector("select")?.hasAttribute("multiple")).toBe(false);

        const { container: selDom, unmount: u3 } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {selectFalseMd}
          </HardenedReactMarkdown>,
        );
        const selectEl = selDom.querySelector("select");
        expect(selectEl?.hasAttribute("multiple")).toBe(false);
        expect(selectEl?.value).toBe("a");
        u3();

        expect(errorSpy).not.toHaveBeenCalled();
      } finally {
        errorSpy.mockRestore();
      }
    });
  });

  describe("35. <img ismap>, duplicate boolean case variants & revoked-Proxy safety", () => {
    it("strips ismap on <img> with zero React 19 console.error calls", () => {
      const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        const opts: InvariantOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
        };
        const md = `<img src="${TRUSTED_ORIGIN}/a.png" ismap />`;

        const { container: ssrContainer } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          md,
        );
        assertUniversalInvariants(ssrContainer, opts, "ssr-img-ismap");
        const ssrImg = ssrContainer.querySelector("img");
        expect(ssrImg?.getAttribute("src")).toBe(`${TRUSTED_ORIGIN}/a.png`);
        expect(ssrImg?.hasAttribute("ismap")).toBe(false);

        const { container: domContainer, unmount } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {md}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(domContainer, opts, "dom-img-ismap");
        const domImg = domContainer.querySelector("img");
        expect(domImg?.getAttribute("src")).toBe(`${TRUSTED_ORIGIN}/a.png`);
        expect(domImg?.hasAttribute("ismap")).toBe(false);
        unmount();

        expect(errorSpy).not.toHaveBeenCalled();
      } finally {
        errorSpy.mockRestore();
      }
    });

    it("fails closed when duplicate case-variant HTML boolean attributes appear in HAST", () => {
      const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        const opts: InvariantOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        };

        const injectDupBooleans = () => (tree: any) => {
          tree.children.push(
            {
              type: "element",
              tagName: "details",
              properties: { open: "true", OPEN: "false" },
              children: [
                {
                  type: "element",
                  tagName: "summary",
                  properties: {},
                  children: [{ type: "text", value: "s" }],
                },
              ],
            },
            {
              type: "element",
              tagName: "button",
              properties: { DISABLED: true, disabled: "false" },
              children: [{ type: "text", value: "btn" }],
            },
            {
              type: "element",
              tagName: "input",
              properties: { type: "text", readonly: true, readOnly: "false" },
              children: [],
            },
          );
        };

        const { container: ssrContainer } = renderToDom(
          { ...opts, rehypePlugins: [injectDupBooleans] },
          "ok",
        );
        expect(ssrContainer.querySelector("details")?.hasAttribute("open")).toBe(false);
        expect(ssrContainer.querySelector("button")?.hasAttribute("disabled")).toBe(false);
        expect(ssrContainer.querySelector("input")?.hasAttribute("readonly")).toBe(false);

        const { container: domContainer, unmount } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[injectDupBooleans]}>
            {"ok"}
          </HardenedReactMarkdown>,
        );
        expect(domContainer.querySelector("details")?.hasAttribute("open")).toBe(false);
        expect(domContainer.querySelector("button")?.hasAttribute("disabled")).toBe(false);
        expect(domContainer.querySelector("input")?.hasAttribute("readonly")).toBe(false);
        unmount();

        expect(errorSpy).not.toHaveBeenCalled();
      } finally {
        errorSpy.mockRestore();
      }
    });

    it("handles revoked Proxies passed as allowedLinkPrefixes, allowedProtocols, rehypePlugins, and remarkRehypeOptions without throwing", () => {
      const rLinks = Proxy.revocable<string[]>([], {});
      const rProtos = Proxy.revocable<string[]>([], {});
      const rPlugins = Proxy.revocable<any[]>([], {});
      const rOpts = Proxy.revocable<Record<string, unknown>>({}, {});
      rLinks.revoke();
      rProtos.revoke();
      rPlugins.revoke();
      rOpts.revoke();

      const { container } = renderToDom(
        {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: rLinks.proxy,
          allowedProtocols: rProtos.proxy,
          rehypePlugins: rPlugins.proxy,
          remarkRehypeOptions: rOpts.proxy as any,
        },
        `[Evil](https://evil.example/x) [Trusted](${TRUSTED_ORIGIN}/ok) [Tel](tel:+1555)`,
      );

      expect(container.querySelector("a")).toBeNull();
      expect(container.textContent).toContain("Evil [blocked]");
      expect(container.textContent).toContain("Trusted [blocked]");
      expect(container.textContent).toContain("Tel [blocked]");
    });
  });

  describe("37. Declarative Shadow DOM & unrecognized property-information prop stripping", () => {
    it("strips shadowrootmode, codebase/declare, longdesc, allowpaymentrequest, closedby, and SVG requiredFonts with zero React 19 console.error calls", () => {
      const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        const opts: InvariantOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
        };

        const cases = [
          `<template shadowrootmode="open" shadowrootclonable shadowrootdelegatesfocus shadowrootserializable></template>`,
          `<object data="${TRUSTED_ORIGIN}/a" codebase="${TRUSTED_ORIGIN}/a" declare></object>`,
          `<img src="${TRUSTED_ORIGIN}/a.png" longdesc="${TRUSTED_ORIGIN}/a" alt="a">`,
          `<iframe src="${TRUSTED_ORIGIN}/a" allowpaymentrequest allowusermedia></iframe>`,
          `<dialog open closedby="any"></dialog>`,
          `<svg><g requiredFonts="test" nav-down="x" syncBehavior="locked"></g></svg>`,
        ];

        for (const md of cases) {
          const { html, container: ssrContainer } = renderToDom(
            { ...opts, rehypePlugins: [rehypeRaw] },
            md,
          );
          assertUniversalInvariants(ssrContainer, opts, `ssr-prop37:${md}`);
          expect(html.toLowerCase()).not.toContain("shadowroot");
          expect(html.toLowerCase()).not.toContain("codebase");
          expect(html.toLowerCase()).not.toContain("longdesc");
          expect(html.toLowerCase()).not.toContain("allowpaymentrequest");
          expect(html.toLowerCase()).not.toContain("closedby");
          expect(html.toLowerCase()).not.toContain("requiredfonts");

          const { container: domContainer, unmount } = render(
            <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
              {md}
            </HardenedReactMarkdown>,
          );
          assertUniversalInvariants(domContainer, opts, `dom-prop37:${md}`);
          unmount();
        }

        expect(errorSpy).not.toHaveBeenCalled();
      } finally {
        errorSpy.mockRestore();
      }
    });
  });
});
