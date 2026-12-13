import { describe, it, expect, vi } from "vitest";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { render } from "@testing-library/react";
import { type Options } from "react-markdown";
import rehypeRaw from "rehype-raw";
import hardenReactMarkdown, { type BlockPolicyType } from "./index";
import { postHardenTreePlugin } from "./post-harden-plugin";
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

  describe("38. Inline style parser-differential defense & table-cell align allowlist", () => {
    it("strips /* */ quote-parity, CSS if(), backslash-newline, non-string, and duplicate style payloads in SSR and client DOM", () => {
      const styleCases: ReadonlyArray<{
        label: string;
        allowedImagePrefixes: string[];
        style: string;
      }> = [
        {
          label: "comment-quote-parity-empty-prefixes",
          allowedImagePrefixes: [],
          style: `font-family: "/*" '*/' "; background-image: url(https://disallowed.example/probe); --x: "`,
        },
        {
          label: "comment-quote-parity-trusted-prefixes",
          allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
          style: `background-image: url("${TRUSTED_ORIGIN}/a/*"); font-family: '*/' "; background-image: url(https://disallowed.example/probe); --x: "`,
        },
        {
          label: "comment-quote-parity-css-if",
          allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
          style: `color: if(style(--x: "/*"): red; style(--y: "*/; background-image: url(https://disallowed.example/probe)"): blue)`,
        },
        {
          label: "css-if-paren-semicolon-split",
          allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
          style: `color: if(style(--x: 1): red; background-image: url(https://disallowed.example/probe))`,
        },
      ];

      for (const tc of styleCases) {
        const opts: InvariantOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          allowedImagePrefixes: tc.allowedImagePrefixes,
        };
        const md = `<div style='${tc.style.replace(/'/g, "&#39;")}'>box</div>`;

        const { html: ssrHtml, container: ssrContainer } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          md,
        );
        assertUniversalInvariants(ssrContainer, opts, `ssr-${tc.label}`);
        expect(ssrHtml.toLowerCase()).not.toContain("disallowed.example");
        expect(ssrHtml.toLowerCase()).not.toContain("evil.example");
        expect(ssrContainer.querySelector("div")?.getAttribute("style")).toBeNull();

        const { container: domContainer, unmount } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {md}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(domContainer, opts, `dom-${tc.label}`);
        expect(domContainer.innerHTML.toLowerCase()).not.toContain("disallowed.example");
        expect(domContainer.innerHTML.toLowerCase()).not.toContain("evil.example");
        expect(domContainer.querySelector("div")?.getAttribute("style")).toBeNull();
        unmount();
      }

      // Non-string style object and duplicate case-insensitive style keys fail closed,
      // while normal safe inline style survives end-to-end in SSR and client DOM.
      const injectWeirdStyles = () => (tree: any) => {
        tree.children.push(
          {
            type: "element",
            tagName: "div",
            properties: {
              id: "obj-style",
              style: { backgroundImage: "url(https://evil.example/obj.png)" },
            },
            children: [{ type: "text", value: "obj" }],
          },
          {
            type: "element",
            tagName: "div",
            properties: {
              id: "dup-style",
              style: "color: red",
              STYLE: "background-image: url(https://evil.example/dup.png)",
            },
            children: [{ type: "text", value: "dup" }],
          },
          {
            type: "element",
            tagName: "div",
            properties: {
              id: "safe-style",
              style: `color: red; background-image: url("${TRUSTED_ORIGIN}/ok.png")`,
            },
            children: [{ type: "text", value: "safe" }],
          },
        );
      };

      const pluginOpts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
      };

      const { html: pluginSsrHtml, container: pluginSsr } = renderToDom(
        { ...pluginOpts, rehypePlugins: [injectWeirdStyles] },
        "ok",
      );
      expect(pluginSsrHtml.toLowerCase()).not.toContain("evil.example");
      expect(pluginSsr.querySelector("#obj-style")?.getAttribute("style")).toBeNull();
      expect(pluginSsr.querySelector("#dup-style")?.getAttribute("style")).toBeNull();
      expect(pluginSsr.querySelector("#safe-style")?.getAttribute("style")).toContain("color:red");

      const { container: pluginDom, unmount: unmountPlugin } = render(
        <HardenedReactMarkdown {...pluginOpts} rehypePlugins={[injectWeirdStyles]}>
          {"ok"}
        </HardenedReactMarkdown>,
      );
      expect(pluginDom.innerHTML.toLowerCase()).not.toContain("evil.example");
      expect(pluginDom.querySelector("#obj-style")?.getAttribute("style")).toBeNull();
      expect(pluginDom.querySelector("#dup-style")?.getAttribute("style")).toBeNull();
      expect(
        (pluginDom.querySelector("#safe-style") as HTMLElement | null)?.style.color,
      ).toBe("red");
      unmountPlugin();

      // Direct postHardenTreePlugin defense-in-depth on raw backslash-newline / unclosed-quote styles
      const rawTree = {
        type: "root",
        children: [
          {
            type: "element",
            tagName: "div",
            properties: {
              id: "bsnl",
              style:
                '--x: "foo\\\nbar; background-image: url(https://evil.example/bsnl.png); --y: "',
            },
            children: [],
          },
          {
            type: "element",
            tagName: "div",
            properties: {
              id: "bsu2028",
              style:
                '--x: "foo\\\u2028bar; background-image: url(https://evil.example/ls.png); --y: "',
            },
            children: [],
          },
          {
            type: "element",
            tagName: "div",
            properties: {
              id: "unclosed",
              style:
                '--x: "unclosed; background-image: url(https://evil.example/u.png)',
            },
            children: [],
          },
        ],
      };
      postHardenTreePlugin({ allowBlob: false })(rawTree);
      for (const node of rawTree.children) {
        expect(node.properties.style).toBeUndefined();
      }
    });

    it("allowlists td/th align attributes fail-closed while preserving valid alignment values in SSR and client DOM", () => {
      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
      };

      const md = [
        "<table>",
        "  <thead>",
        '    <tr><th align="center; background-image: url(https://disallowed.example/th-probe)">Bad TH</th><th align="  CENTER ">Good TH</th></tr>',
        "  </thead>",
        "  <tbody>",
        '    <tr><td align="left; background-image: url(https://evil.example/td-probe)">Bad TD</td><td align="right">Good TD</td></tr>',
        "  </tbody>",
        "</table>",
      ].join("\n");

      const { html: ssrHtml, container: ssrContainer } = renderToDom(
        { ...opts, rehypePlugins: [rehypeRaw] },
        md,
      );
      assertUniversalInvariants(ssrContainer, opts, "ssr-table-align");
      expect(ssrHtml.toLowerCase()).not.toContain("disallowed.example");
      expect(ssrHtml.toLowerCase()).not.toContain("evil.example");

      const ssrThs = Array.from(ssrContainer.querySelectorAll("th"));
      const ssrTds = Array.from(ssrContainer.querySelectorAll("td"));
      expect(ssrThs[0]?.getAttribute("style")).toBeNull();
      expect(ssrThs[1]?.getAttribute("style")).toContain("text-align:center");
      expect(ssrTds[0]?.getAttribute("style")).toBeNull();
      expect(ssrTds[1]?.getAttribute("style")).toContain("text-align:right");

      const { container: domContainer, unmount } = render(
        <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
          {md}
        </HardenedReactMarkdown>,
      );
      assertUniversalInvariants(domContainer, opts, "dom-table-align");
      expect(domContainer.innerHTML.toLowerCase()).not.toContain("disallowed.example");
      expect(domContainer.innerHTML.toLowerCase()).not.toContain("evil.example");

      const domThs = Array.from(domContainer.querySelectorAll("th")) as HTMLElement[];
      const domTds = Array.from(domContainer.querySelectorAll("td")) as HTMLElement[];
      expect(domThs[0]?.getAttribute("style")).toBeNull();
      expect(domThs[1]?.style.textAlign).toBe("center");
      expect(domTds[0]?.getAttribute("style")).toBeNull();
      expect(domTds[1]?.style.textAlign).toBe("right");
      unmount();

      // Duplicate case-insensitive align keys on <td> / <th> must fail closed
      const injectDupAlign = () => (tree: any) => {
        tree.children.push({
          type: "element",
          tagName: "table",
          properties: {},
          children: [
            {
              type: "element",
              tagName: "tbody",
              properties: {},
              children: [
                {
                  type: "element",
                  tagName: "tr",
                  properties: {},
                  children: [
                    {
                      type: "element",
                      tagName: "td",
                      properties: {
                        align: "left",
                        ALIGN: "right; background-image: url(https://evil.example/dup-align)",
                      },
                      children: [{ type: "text", value: "dup-align" }],
                    },
                  ],
                },
              ],
            },
          ],
        });
      };

      const { html: dupSsrHtml, container: dupSsr } = renderToDom(
        { ...opts, rehypePlugins: [injectDupAlign] },
        "ok",
      );
      expect(dupSsrHtml.toLowerCase()).not.toContain("evil.example");
      expect(dupSsr.querySelector("td")?.getAttribute("style")).toBeNull();
      expect(dupSsr.querySelector("td")?.getAttribute("align")).toBeNull();
    });

    it("strips Object.prototype and CSSStyleDeclaration property names from inline style in SSR and client DOM while preserving benign CSS", () => {
      const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        const opts: InvariantOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
        };

        const forbiddenStyles = [
          "has-own-property: x",
          "HAS-OWN-PROPERTY: x",
          "hasOwnProperty: x",
          "length: 1",
          "parent-rule: 1",
          "set-property: x; --a: 1",
          "background-color: blue; css-text: color: rgb(1, 2, 3)",
          "c-s-s-text: color: red",
          "css-rules: x",
          "0: x",
          "42: x",
          "-0: x",
          "*color: red",
          "__proto__: x",
          "constructor: x",
          "remove-property: x",
          "get-property-value: x",
          "item: x",
        ];

        for (const badStyle of forbiddenStyles) {
          const md = `<div style="${badStyle}">bad</div>`;

          const { container: ssrContainer } = renderToDom(
            { ...opts, rehypePlugins: [rehypeRaw] },
            md,
          );
          assertUniversalInvariants(ssrContainer, opts, `ssr-style-prop:${badStyle}`);
          expect(
            ssrContainer.querySelector("div")?.getAttribute("style"),
            `SSR should strip style="${badStyle}"`,
          ).toBeNull();

          const { container: domContainer, unmount } = render(
            <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
              {md}
            </HardenedReactMarkdown>,
          );
          assertUniversalInvariants(domContainer, opts, `dom-style-prop:${badStyle}`);
          expect(
            domContainer.querySelector("div")?.getAttribute("style"),
            `DOM should strip style="${badStyle}"`,
          ).toBeNull();
          unmount();
        }

        // Benign CSS (including vendor prefixes, float, and custom properties) survives cleanly
        const benignMd = `<div style="-webkit-line-clamp: 2; --my_var: 1px; color: red; float: left; --length: 10px">ok</div>`;
        const { container: benignSsr } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          benignMd,
        );
        const benignSsrStyle = benignSsr.querySelector("div")?.getAttribute("style") ?? "";
        expect(benignSsrStyle).toContain("-webkit-line-clamp:2");
        expect(benignSsrStyle).toContain("--my_var:1px");
        expect(benignSsrStyle).toContain("color:red");
        expect(benignSsrStyle).toContain("float:left");
        expect(benignSsrStyle).toContain("--length:10px");

        const { container: benignDom, unmount: unmountBenign } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {benignMd}
          </HardenedReactMarkdown>,
        );
        const benignEl = benignDom.querySelector("div") as HTMLElement | null;
        expect(benignEl?.style.color).toBe("red");
        expect(benignEl?.style.cssFloat).toBe("left");
        expect(benignEl?.style.getPropertyValue("--my_var")).toBe("1px");
        expect(benignEl?.style.getPropertyValue("--length")).toBe("10px");
        unmountBenign();

        expect(errorSpy).not.toHaveBeenCalled();
      } finally {
        errorSpy.mockRestore();
      }
    });
  });

  describe("39. Nested <p> and block-element normalization inside <p><math>", () => {
    it("renders unclosed streaming <math><mi>a, nested <p>, and <annotation-xml><div> inside Markdown <p> with zero React console.error calls", () => {
      const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        const opts: InvariantOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        };

        const cases = [
          "<math><mi>a",
          "<math><mi><p>a</p></mi></math>",
          '<math><annotation-xml encoding="text/html"><div>a</div></annotation-xml></math>',
        ];

        for (const md of cases) {
          const { container: ssrContainer } = renderToDom(
            { ...opts, rehypePlugins: [rehypeRaw] },
            md,
          );
          assertUniversalInvariants(ssrContainer, opts, `ssr-math-p:${md}`);
          expect(ssrContainer.textContent).toContain("a");
          expect(ssrContainer.querySelector("math p")).toBeNull();
          expect(ssrContainer.querySelector("math div")).toBeNull();

          const { container: domContainer, unmount } = render(
            <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
              {md}
            </HardenedReactMarkdown>,
          );
          assertUniversalInvariants(domContainer, opts, `dom-math-p:${md}`);
          expect(domContainer.textContent).toContain("a");
          expect(domContainer.querySelector("math p")).toBeNull();
          expect(domContainer.querySelector("math div")).toBeNull();
          unmount();
        }

        expect(errorSpy).not.toHaveBeenCalled();
      } finally {
        errorSpy.mockRestore();
      }
    });
  });

  describe("40. Custom-element ARIA Element Reflection & ariaNotify allowlist", () => {
    it("strips W3C ARIA Element Reflection props and ariaNotify on custom elements while preserving safe ARIA and data-* props in SSR and client DOM", () => {
      const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        const dangerousAriaProps = [
          "ariaActiveDescendantElement",
          "ariaControlsElements",
          "ariaDescribedByElements",
          "ariaDetailsElements",
          "ariaErrorMessageElements",
          "ariaFlowToElements",
          "ariaLabelledByElements",
          "ariaOwnsElements",
          "ariaActionsElements",
          "ariaNotify",
        ] as const;

        const injectCustomElement = () => (tree: any) => {
          const properties: Record<string, string> = {
            ariaLabel: "Card",
            "aria-hidden": "true",
            dataId: "42",
          };
          for (const prop of dangerousAriaProps) {
            properties[prop] = "x";
          }
          tree.children.push({
            type: "element",
            tagName: "x-card",
            properties,
            children: [{ type: "text", value: "hello" }],
          });
        };

        const opts: InvariantOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        };

        const { html: ssrHtml, container: ssrContainer } = renderToDom(
          { ...opts, rehypePlugins: [injectCustomElement] },
          "ok",
        );
        assertUniversalInvariants(ssrContainer, opts, "ssr-custom-aria-reflection");
        const ssrCard = ssrContainer.querySelector("x-card");
        expect(ssrCard).not.toBeNull();
        expect(ssrCard?.getAttribute("aria-label")).toBe("Card");
        expect(ssrCard?.getAttribute("aria-hidden")).toBe("true");
        expect(ssrCard?.getAttribute("data-id")).toBe("42");
        for (const prop of dangerousAriaProps) {
          expect(ssrHtml.toLowerCase()).not.toContain(prop.toLowerCase());
        }

        const { container: domContainer, unmount } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[injectCustomElement]}>
            {"ok"}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(domContainer, opts, "dom-custom-aria-reflection");
        const domCard = domContainer.querySelector("x-card");
        expect(domCard).not.toBeNull();
        expect(domCard?.getAttribute("aria-label")).toBe("Card");
        expect(domCard?.getAttribute("aria-hidden")).toBe("true");
        expect(domCard?.getAttribute("data-id")).toBe("42");
        for (const prop of dangerousAriaProps) {
          expect(domContainer.innerHTML.toLowerCase()).not.toContain(
            prop.toLowerCase(),
          );
        }
        unmount();

        expect(errorSpy).not.toHaveBeenCalled();
      } finally {
        errorSpy.mockRestore();
      }
    });
  });

  describe("41. HTMLFormElement DOM-clobbering name/id stripping", () => {
    it("strips clobbering name/id values on <form> descendants while preserving safe form field names and ids in SSR and client DOM", () => {
      const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        const opts: InvariantOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
        };

        const md = `<form><input name="nodeName" value="a"><input id="nodeType"><img name="ownerDocument" src="${TRUSTED_ORIGIN}/a.png" alt="pic"><input name="email" id="user-email"></form>`;

        const { container: ssrContainer } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          md,
        );
        assertUniversalInvariants(ssrContainer, opts, "ssr-form-clobber");
        const ssrInputs = Array.from(ssrContainer.querySelectorAll("form input"));
        const ssrImg = ssrContainer.querySelector("form img");
        expect(ssrInputs).toHaveLength(3);
        expect(ssrInputs[0]?.getAttribute("name")).toBeNull();
        expect(ssrInputs[1]?.getAttribute("id")).toBeNull();
        expect(ssrImg?.getAttribute("name")).toBeNull();
        expect(ssrInputs[2]?.getAttribute("name")).toBe("email");
        expect(ssrInputs[2]?.getAttribute("id")).toBe("user-email");

        const { container: domContainer, unmount } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {md}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(domContainer, opts, "dom-form-clobber");
        const domInputs = Array.from(domContainer.querySelectorAll("form input"));
        const domImg = domContainer.querySelector("form img");
        expect(domInputs).toHaveLength(3);
        expect(domInputs[0]?.getAttribute("name")).toBeNull();
        expect(domInputs[1]?.getAttribute("id")).toBeNull();
        expect(domImg?.getAttribute("name")).toBeNull();
        expect(domInputs[2]?.getAttribute("name")).toBe("email");
        expect(domInputs[2]?.getAttribute("id")).toBe("user-email");
        unmount();

        expect(errorSpy).not.toHaveBeenCalled();
      } finally {
        errorSpy.mockRestore();
      }
    });
  });

  describe("42. HTMLDocument clobbering, slot/tabindex tightening & scroll-to-text-fragment rejection", () => {
    it("strips document-clobbering name/id, slot, positive/invalid tabindex, and #:~:text= fragments while preserving tabindex=0/-1 in SSR and client DOM", () => {
      const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        const opts: InvariantOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
        };

        const md = [
          `<form name="createElement"><img name="body" src="${TRUSTED_ORIGIN}/a.png" alt="a"></form>`,
          `<object name="cookie" id="scripts" data="${TRUSTED_ORIGIN}/o"></object>`,
          `<embed name="body" id="domain" src="${TRUSTED_ORIGIN}/e" />`,
          `<iframe name="createElement" src="${TRUSTED_ORIGIN}/f"></iframe>`,
          `<div slot="host-slot" tabindex="5" id="bad-div">bad</div>`,
          `<div tabindex="-1" id="ok-div">ok</div>`,
          `<x-card slot="host-slot" tabindex="5" id="bad-card">bad-card</x-card>`,
          `<x-card tabindex="0" id="ok-card">ok-card</x-card>`,
          `<a href="#:~:text=secret" id="bad-frag">frag1</a>`,
          `<a href="${TRUSTED_ORIGIN}/page#%3a~%3atext=secret" id="bad-frag-enc">frag2</a>`,
          `<a href="${TRUSTED_ORIGIN}/page#%3a%7e%3atext=secret" id="bad-frag-enc2">frag3</a>`,
          `<a href="#section-1" id="ok-frag">ok-frag</a>`,
        ].join("\n");

        const { container: ssrContainer } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          md,
        );
        assertUniversalInvariants(ssrContainer, opts, "ssr-doc-clobber-slot-tabindex");
        expect(ssrContainer.querySelector("form")?.getAttribute("name")).toBeNull();
        expect(ssrContainer.querySelector("img")?.getAttribute("name")).toBeNull();
        expect(ssrContainer.querySelector("object")?.getAttribute("name")).toBeNull();
        expect(ssrContainer.querySelector("object")?.getAttribute("id")).toBeNull();
        expect(ssrContainer.querySelector("embed")?.getAttribute("name")).toBeNull();
        expect(ssrContainer.querySelector("embed")?.getAttribute("id")).toBeNull();
        expect(ssrContainer.querySelector("iframe")?.getAttribute("name")).toBeNull();
        expect(ssrContainer.querySelector("#bad-div")?.getAttribute("slot")).toBeNull();
        expect(ssrContainer.querySelector("#bad-div")?.getAttribute("tabindex")).toBeNull();
        expect(ssrContainer.querySelector("#ok-div")?.getAttribute("tabindex")).toBe("-1");
        expect(ssrContainer.querySelector("#bad-card")?.getAttribute("slot")).toBeNull();
        expect(ssrContainer.querySelector("#bad-card")?.getAttribute("tabindex")).toBeNull();
        expect(ssrContainer.querySelector("#ok-card")?.getAttribute("tabindex")).toBe("0");
        expect(ssrContainer.querySelector("#bad-frag")?.getAttribute("href") ?? "").toBe("");
        expect(ssrContainer.querySelector("#bad-frag-enc")?.getAttribute("href") ?? "").toBe("");
        expect(ssrContainer.querySelector("#bad-frag-enc2")?.getAttribute("href") ?? "").toBe("");
        expect(ssrContainer.querySelector("#ok-frag")?.getAttribute("href")).toBe("#section-1");

        const { container: domContainer, unmount } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {md}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(domContainer, opts, "dom-doc-clobber-slot-tabindex");
        expect(domContainer.querySelector("form")?.getAttribute("name")).toBeNull();
        expect(domContainer.querySelector("img")?.getAttribute("name")).toBeNull();
        expect(domContainer.querySelector("#bad-div")?.getAttribute("slot")).toBeNull();
        expect(domContainer.querySelector("#bad-div")?.getAttribute("tabindex")).toBeNull();
        expect(domContainer.querySelector("#ok-div")?.getAttribute("tabindex")).toBe("-1");
        expect(domContainer.querySelector("#bad-card")?.getAttribute("slot")).toBeNull();
        expect(domContainer.querySelector("#bad-card")?.getAttribute("tabindex")).toBeNull();
        expect(domContainer.querySelector("#ok-card")?.getAttribute("tabindex")).toBe("0");
        expect(domContainer.querySelector("#bad-frag")?.getAttribute("href") ?? "").toBe("");
        expect(domContainer.querySelector("#bad-frag-enc")?.getAttribute("href") ?? "").toBe("");
        expect(domContainer.querySelector("#bad-frag-enc2")?.getAttribute("href") ?? "").toBe("");
        expect(domContainer.querySelector("#ok-frag")?.getAttribute("href")).toBe("#section-1");
        unmount();

        // Non-safe-integer numeric and string tabindex values must fail closed
        const unsafeTabTree = {
          type: "root",
          children: [
            {
              type: "element",
              tagName: "div",
              properties: { id: "unsafe-num", tabIndex: -1e30 },
              children: [],
            },
            {
              type: "element",
              tagName: "div",
              properties: { id: "unsafe-str", tabindex: "-9999999999999999999999" },
              children: [],
            },
          ],
        };
        postHardenTreePlugin({ allowBlob: false })(unsafeTabTree);
        expect(unsafeTabTree.children[0].properties.tabIndex).toBeUndefined();
        expect(unsafeTabTree.children[1].properties.tabindex).toBeUndefined();

        // Host-DOM hijack defense: radio <input name>, <map name/id>, <a name>, and anchor="..."
        const hijackMd = [
          `<input id="bad-radio" type="radio" name="host-radio" checked />`,
          `<input id="ok-text" type="text" name="email" />`,
          `<map name="host-map" id="host-map"><area href="${TRUSTED_ORIGIN}/ok" alt="ok" /></map>`,
          `<a id="bad-anchor" name="host-anchor" href="${TRUSTED_ORIGIN}/ok">ok</a>`,
          `<div id="bad-css-anchor" anchor="host-anchor">hi</div>`,
          `<template id="bad-dsd-v0" shadowroot="open"><span>x</span></template>`,
        ].join("\n");

        const { container: hjSsr } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          hijackMd,
        );
        assertUniversalInvariants(hjSsr, opts, "ssr-host-hijack");
        expect(hjSsr.querySelector("#bad-radio")?.getAttribute("name")).toBeNull();
        expect(hjSsr.querySelector("#ok-text")?.getAttribute("name")).toBe("email");
        expect(hjSsr.querySelector("map")?.getAttribute("name")).toBeNull();
        expect(hjSsr.querySelector("map")?.getAttribute("id")).toBeNull();
        expect(hjSsr.querySelector("#bad-anchor")?.getAttribute("name")).toBeNull();
        expect(hjSsr.querySelector("#bad-anchor")?.getAttribute("href")).toBe(`${TRUSTED_ORIGIN}/ok`);
        expect(hjSsr.querySelector("#bad-css-anchor")?.getAttribute("anchor")).toBeNull();
        expect(hjSsr.querySelector("#bad-dsd-v0")?.getAttribute("shadowroot")).toBeNull();

        const { container: hjDom, unmount: unmountHj } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {hijackMd}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(hjDom, opts, "dom-host-hijack");
        expect(hjDom.querySelector("#bad-radio")?.getAttribute("name")).toBeNull();
        expect(hjDom.querySelector("#ok-text")?.getAttribute("name")).toBe("email");
        expect(hjDom.querySelector("map")?.getAttribute("name")).toBeNull();
        expect(hjDom.querySelector("map")?.getAttribute("id")).toBeNull();
        expect(hjDom.querySelector("#bad-anchor")?.getAttribute("name")).toBeNull();
        expect(hjDom.querySelector("#bad-anchor")?.getAttribute("href")).toBe(`${TRUSTED_ORIGIN}/ok`);
        expect(hjDom.querySelector("#bad-css-anchor")?.getAttribute("anchor")).toBeNull();
        expect(hjDom.querySelector("#bad-dsd-v0")?.getAttribute("shadowroot")).toBeNull();
        unmountHj();

        expect(errorSpy).not.toHaveBeenCalled();
      } finally {
        errorSpy.mockRestore();
      }
    });
  });

  describe("43. Orphaned table tags, nested <form>, element-scoped multiple/action/formAction/defaultValue/attributeName, <option> complex children & <p><svg><dialog>", () => {
    it("normalizes orphaned table-internal elements, nested <form>, misplaced props, <option> complex children, and <svg><dialog> inside <p> with zero React console.error calls", () => {
      const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        const opts: InvariantOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
        };

        const rawCases = [
          `<tr align="center"><td>a</td></tr>`,
          `<td>a</td>`,
          `<col span="2">`,
          `<form><math><mi>a</form><form action="${TRUSTED_ORIGIN}/nested" method="post">b</form></mi></math></form>`,
          `<font multiple>hi</font>`,
          `<table formaction="${TRUSTED_ORIGIN}/a"><tbody><tr><td>t</td></tr></tbody></table>`,
          `<dialog action="${TRUSTED_ORIGIN}/a">d</dialog>`,
          `<select><option><span>a</span></option></select>`,
          `<svg><dialog>x</dialog></svg>`,
          `<marquee defaultvalue="b">x</marquee>`,
          `<textarea attributeName="href">x</textarea>`,
        ];

        for (const md of rawCases) {
          const { container: ssrContainer } = renderToDom(
            { ...opts, rehypePlugins: [rehypeRaw] },
            md,
          );
          assertUniversalInvariants(ssrContainer, opts, `ssr-hydrate:${md}`);

          const { container: domContainer, unmount } = render(
            <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
              {md}
            </HardenedReactMarkdown>,
          );
          assertUniversalInvariants(domContainer, opts, `dom-hydrate:${md}`);
          unmount();
        }

        // Verify direct HAST orphaned table elements, nested <form>, and <option> complex children
        const injectEdgeCases = () => (tree: any) => {
          tree.children.push(
            {
              type: "element",
              tagName: "tr",
              properties: { align: "center" },
              children: [
                {
                  type: "element",
                  tagName: "td",
                  properties: { colSpan: "2", align: "right" },
                  children: [{ type: "text", value: "orphan-cell" }],
                },
              ],
            },
            {
              type: "element",
              tagName: "col",
              properties: { span: "2" },
              children: [],
            },
            {
              type: "element",
              tagName: "form",
              properties: { action: `${TRUSTED_ORIGIN}/outer` },
              children: [
                {
                  type: "element",
                  tagName: "form",
                  properties: {
                    action: `${TRUSTED_ORIGIN}/inner`,
                    method: "post",
                    noValidate: true,
                  },
                  children: [{ type: "text", value: "nested-form-body" }],
                },
              ],
            },
            {
              type: "element",
              tagName: "select",
              properties: { multiple: "" },
              children: [
                {
                  type: "element",
                  tagName: "option",
                  properties: {},
                  children: [
                    {
                      type: "element",
                      tagName: "span",
                      properties: {},
                      children: [{ type: "text", value: "opt-text" }],
                    },
                  ],
                },
              ],
            },
            {
              type: "element",
              tagName: "p",
              properties: {},
              children: [
                {
                  type: "element",
                  tagName: "svg",
                  properties: {},
                  children: [
                    {
                      type: "element",
                      tagName: "dialog",
                      properties: { action: `${TRUSTED_ORIGIN}/a` },
                      children: [{ type: "text", value: "svg-dlg" }],
                    },
                  ],
                },
              ],
            },
            {
              type: "element",
              tagName: "font",
              properties: { multiple: "" },
              children: [{ type: "text", value: "font-text" }],
            },
            {
              type: "element",
              tagName: "table",
              properties: { formAction: `${TRUSTED_ORIGIN}/a` },
              children: [
                {
                  type: "element",
                  tagName: "tbody",
                  properties: {},
                  children: [
                    {
                      type: "element",
                      tagName: "tr",
                      properties: {},
                      children: [
                        {
                          type: "element",
                          tagName: "td",
                          properties: {},
                          children: [{ type: "text", value: "real-cell" }],
                        },
                      ],
                    },
                  ],
                },
              ],
            },
            {
              type: "element",
              tagName: "marquee",
              properties: { defaultValue: "b" },
              children: [{ type: "text", value: "mq" }],
            },
            {
              type: "element",
              tagName: "textarea",
              properties: { attributeName: "href" },
              children: [{ type: "text", value: "ta" }],
            },
          );
        };

        const { container: hastSsr } = renderToDom(
          { ...opts, rehypePlugins: [injectEdgeCases] },
          "ok",
        );
        expect(hastSsr.querySelectorAll("form")).toHaveLength(1);
        expect(hastSsr.querySelector("form form")).toBeNull();
        expect(hastSsr.querySelector("col")).toBeNull();
        expect(hastSsr.querySelector("table td")?.textContent).toBe("real-cell");
        expect(hastSsr.querySelectorAll("td")).toHaveLength(1);
        expect(hastSsr.querySelector("option")?.textContent).toBe("opt-text");
        expect(hastSsr.querySelector("option span")).toBeNull();
        expect(hastSsr.querySelector("svg dialog")).toBeNull();
        expect(hastSsr.querySelector("font")?.hasAttribute("multiple")).toBe(false);
        expect(hastSsr.querySelector("select")?.hasAttribute("multiple")).toBe(true);
        expect(hastSsr.querySelector("table")?.hasAttribute("formaction")).toBe(false);
        expect(hastSsr.querySelector("marquee")?.hasAttribute("defaultvalue")).toBe(false);
        expect(hastSsr.querySelector("textarea")?.hasAttribute("attributename")).toBe(false);

        const { container: hastDom, unmount: unmountHast } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[injectEdgeCases]}>
            {"ok"}
          </HardenedReactMarkdown>,
        );
        expect(hastDom.querySelectorAll("form")).toHaveLength(1);
        expect(hastDom.querySelector("form form")).toBeNull();
        expect(hastDom.querySelector("col")).toBeNull();
        expect(hastDom.querySelectorAll("td")).toHaveLength(1);
        expect(hastDom.querySelector("option")?.textContent).toBe("opt-text");
        expect(hastDom.querySelector("option span")).toBeNull();
        expect(hastDom.querySelector("svg dialog")).toBeNull();
        expect(hastDom.querySelector("font")?.hasAttribute("multiple")).toBe(false);
        expect(hastDom.querySelector("select")?.hasAttribute("multiple")).toBe(true);
        expect(hastDom.querySelector("table")?.hasAttribute("formaction")).toBe(false);
        expect(hastDom.querySelector("marquee")?.hasAttribute("defaultvalue")).toBe(false);
        expect(hastDom.querySelector("textarea")?.hasAttribute("attributename")).toBe(false);
        unmountHast();

        expect(errorSpy).not.toHaveBeenCalled();
      } finally {
        errorSpy.mockRestore();
      }
    });

    it("uses namespace-safe <g> and <mrow> for tag rewrites inside <svg> and <math> so HTML5 foreign-content breakout cannot promote <svg><title>", () => {
      const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
      const originalTitle = document.title;
      try {
        const opts: InvariantOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        };

        const svgCases = [
          "<svg><tr>x</tr><title>HIJACKED_TITLE</title></svg>",
          "<svg><form>x</form><title>HIJACKED_TITLE</title></svg>",
          "<svg><section>x</section><title>HIJACKED_TITLE</title></svg>",
          "<form><svg><form>x</form><title>HIJACKED_TITLE</title></svg></form>",
        ];

        for (const md of svgCases) {
          const { html: ssrHtml, container: ssrContainer } = renderToDom(
            { ...opts, rehypePlugins: [rehypeRaw] },
            md,
          );
          assertUniversalInvariants(ssrContainer, opts, `ssr-svg-ns:${md}`);
          expect(ssrContainer.querySelector("svg span")).toBeNull();
          expect(ssrContainer.querySelector("svg div")).toBeNull();
          expect(ssrContainer.querySelector("svg > g")?.textContent).toBe("x");
          const ssrTitle = ssrContainer.querySelector("svg > title");
          expect(ssrTitle?.namespaceURI).toBe("http://www.w3.org/2000/svg");
          expect(ssrTitle?.textContent).toBe("HIJACKED_TITLE");
          expect(ssrHtml).toContain("<g>x</g>");

          const { container: domContainer, unmount } = render(
            <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
              {md}
            </HardenedReactMarkdown>,
          );
          assertUniversalInvariants(domContainer, opts, `dom-svg-ns:${md}`);
          expect(domContainer.querySelector("svg span")).toBeNull();
          expect(domContainer.querySelector("svg div")).toBeNull();
          expect(domContainer.querySelector("svg > g")?.textContent).toBe("x");
          const domTitle = domContainer.querySelector("svg > title");
          expect(domTitle?.namespaceURI).toBe("http://www.w3.org/2000/svg");
          expect(domTitle?.textContent).toBe("HIJACKED_TITLE");
          expect(document.title).toBe(originalTitle);
          unmount();
        }

        // MathML rewrites must emit <mrow>, never <span>
        const mathMd = "<math><tr>x</tr></math>";
        const { html: mathSsrHtml, container: mathSsr } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          mathMd,
        );
        assertUniversalInvariants(mathSsr, opts, "ssr-math-ns");
        expect(mathSsr.querySelector("math span")).toBeNull();
        expect(mathSsr.querySelector("math > mrow")?.textContent).toBe("x");
        expect(mathSsrHtml).toContain("<mrow>x</mrow>");

        const { container: mathDom, unmount: unmountMath } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {mathMd}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(mathDom, opts, "dom-math-ns");
        expect(mathDom.querySelector("math span")).toBeNull();
        expect(mathDom.querySelector("math > mrow")?.textContent).toBe("x");
        unmountMath();

        expect(errorSpy).not.toHaveBeenCalled();
      } finally {
        errorSpy.mockRestore();
      }
    });
  });

  describe("44. Foreign-content form controls, media-only muted, strict nesting, input formaction, foreign HTML props & standard aria-* allowlist", () => {
    it("renders foreign-content <select>, non-media muted, nested <button>/<li>/<dt>/<dd> in <math>, <tr><form>, orphaned <rp>/<rt>, non-submit <input formaction>, foreign HTML attrs, and invalid custom-element aria-* with zero crashes and zero console.error calls", () => {
      const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        const opts: InvariantOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
        };

        const cases = [
          `<math><select value="v"></select></math>`,
          `<math><select defaultvalue="v"></select></math>`,
          `<svg><select value="v"></select></svg>`,
          `<svg><select defaultvalue="v"></select></svg>`,
          `<math><input value="v" /><textarea value="v">t</textarea></math>`,
          `<div muted>text</div>`,
          `<svg><details><summary>s</summary>y</details></svg>`,
          `<button><math><mi><button>x</button></mi></math></button>`,
          `<ul><li><math><mi><li>x</li></mi></math></li></ul>`,
          `<dl><dt><math><mi><dd>x</dd></mi></math></dt></dl>`,
          `<table><tbody><tr><form></form><td>x</td></tr></tbody></table>`,
          `<rp>x</rp>`,
          `<rt>y</rt>`,
          `<input formaction="${TRUSTED_ORIGIN}/a">`,
          `<input type="text" formaction="${TRUSTED_ORIGIN}/a">`,
          `<svg fetchpriority="high" colspan="2" rowspan="2" http-equiv="refresh"></svg>`,
          `<x-card aria-l--="bad" aria-label="good">x</x-card>`,
        ];

        for (const md of cases) {
          const { container: ssrContainer } = renderToDom(
            { ...opts, rehypePlugins: [rehypeRaw] },
            md,
          );
          assertUniversalInvariants(ssrContainer, opts, `ssr-strict:${md}`);

          const { container: domContainer, unmount } = render(
            <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
              {md}
            </HardenedReactMarkdown>,
          );
          assertUniversalInvariants(domContainer, opts, `dom-strict:${md}`);
          unmount();
        }

        // Verify specific attribute/tag outcomes across SSR and client DOM
        const combinedMd = [
          `<div muted id="m-div">text</div>`,
          `<video muted id="m-vid"></video>`,
          `<input id="i-text" formaction="${TRUSTED_ORIGIN}/a">`,
          `<input id="i-submit" type="submit" formaction="${TRUSTED_ORIGIN}/ok">`,
          `<svg id="s-bad" fetchpriority="high" colspan="2"></svg>`,
          `<x-card id="c-aria" aria-l--="bad" aria-label="good">x</x-card>`,
          `<ruby>A<rp>(</rp><rt>a</rt><rp>)</rp></ruby>`,
          `<rp id="orphan-rp">z</rp>`,
          `<svg><foreignObject><select id="fo-sel" value="a"><option value="a">A</option></select></foreignObject></svg>`,
          `<table><tbody><tr><form></form><td id="t-cell">x</td></tr></tbody></table>`,
        ].join("\n");

        const { container: ssr } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          combinedMd,
        );
        expect(ssr.querySelector("#m-div")?.hasAttribute("muted")).toBe(false);
        expect(ssr.querySelector("#i-text")?.hasAttribute("formaction")).toBe(false);
        expect(ssr.querySelector("#i-submit")?.getAttribute("formaction")).toBe(`${TRUSTED_ORIGIN}/ok`);
        expect(ssr.querySelector("#s-bad")?.hasAttribute("fetchpriority")).toBe(false);
        expect(ssr.querySelector("#s-bad")?.hasAttribute("colspan")).toBe(false);
        expect(ssr.querySelector("#c-aria")?.hasAttribute("aria-l--")).toBe(false);
        expect(ssr.querySelector("#c-aria")?.getAttribute("aria-label")).toBe("good");
        expect(ssr.querySelector("ruby rp")?.textContent).toBe("(");
        expect(ssr.querySelector("#orphan-rp")?.tagName.toLowerCase()).toBe("span");
        expect(ssr.querySelector("#fo-sel")?.tagName.toLowerCase()).toBe("select");
        expect(ssr.querySelector("tr form")).toBeNull();
        expect(ssr.querySelector("#t-cell")?.textContent).toBe("x");

        const { container: dom, unmount: unmountCombined } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {combinedMd}
          </HardenedReactMarkdown>,
        );
        expect(dom.querySelector("#m-div")?.hasAttribute("muted")).toBe(false);
        expect((dom.querySelector("#m-vid") as HTMLVideoElement | null)?.muted).toBe(true);
        expect(dom.querySelector("#i-text")?.hasAttribute("formaction")).toBe(false);
        expect(dom.querySelector("#i-submit")?.getAttribute("formaction")).toBe(`${TRUSTED_ORIGIN}/ok`);
        expect(dom.querySelector("#s-bad")?.hasAttribute("fetchpriority")).toBe(false);
        expect(dom.querySelector("#s-bad")?.hasAttribute("colspan")).toBe(false);
        expect(dom.querySelector("#c-aria")?.hasAttribute("aria-l--")).toBe(false);
        expect(dom.querySelector("#c-aria")?.getAttribute("aria-label")).toBe("good");
        expect(dom.querySelector("ruby rp")?.textContent).toBe("(");
        expect(dom.querySelector("#orphan-rp")?.tagName.toLowerCase()).toBe("span");
        expect(dom.querySelector("#fo-sel")?.tagName.toLowerCase()).toBe("select");
        expect(dom.querySelector("tr form")).toBeNull();
        expect(dom.querySelector("#t-cell")?.textContent).toBe("x");
        unmountCombined();

        // <style> containing literal <style or </style must clear children in both raw HTML and direct HAST
        const nestedStyleMd = `<style>.a{color:red}<style>.b{color:blue}</style>`;
        const { container: styleSsr } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          nestedStyleMd,
        );
        const ssrStyleEl = styleSsr.querySelector("style");
        expect(ssrStyleEl).not.toBeNull();
        expect(ssrStyleEl?.textContent).toBe("");

        const { container: styleDom, unmount: unmountStyle } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {nestedStyleMd}
          </HardenedReactMarkdown>,
        );
        const domStyleEl = styleDom.querySelector("style");
        expect(domStyleEl).not.toBeNull();
        expect(domStyleEl?.textContent).toBe("");
        unmountStyle();

        const injectNestedStyleHast = () => (tree: any) => {
          tree.children.push({
            type: "element",
            tagName: "style",
            properties: {},
            children: [
              { type: "text", value: ".a{color:red}<style>.b{color:blue}" },
            ],
          });
        };
        const { container: hastStyleSsr } = renderToDom(
          { ...opts, rehypePlugins: [injectNestedStyleHast] },
          "ok",
        );
        expect(hastStyleSsr.querySelector("style")?.textContent).toBe("");

        const { container: hastStyleDom, unmount: unmountHastStyle } = render(
          <HardenedReactMarkdown
            {...opts}
            rehypePlugins={[injectNestedStyleHast]}
          >
            {"ok"}
          </HardenedReactMarkdown>,
        );
        expect(hastStyleDom.querySelector("style")?.textContent).toBe("");
        unmountHastStyle();

        // Foreign-namespace <video>/<audio muted> and standard-element invalid aria-* / ARIA reflection props
        const foreignAndAriaMd = [
          `<svg><video id="svg-vid" muted></video></svg>`,
          `<math><audio id="math-aud" muted></audio></math>`,
          `<table id="aria-tbl" aria-l--="bad" aria-label="data"><tbody><tr><td>1</td></tr></tbody></table>`,
          `<div id="aria-div-raw" ariaActiveDescendantElement="x">hi</div>`,
        ].join("\n");

        const { container: faSsr } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          foreignAndAriaMd,
        );
        expect(faSsr.querySelector("#svg-vid")?.hasAttribute("muted")).toBe(false);
        expect(faSsr.querySelector("#math-aud")?.hasAttribute("muted")).toBe(false);
        expect(faSsr.querySelector("#aria-tbl")?.hasAttribute("aria-l--")).toBe(false);
        expect(faSsr.querySelector("#aria-tbl")?.getAttribute("aria-label")).toBe("data");
        expect(faSsr.querySelector("#aria-div-raw")?.hasAttribute("ariaactivedescendantelement")).toBe(false);

        const { container: faDom, unmount: unmountFa } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {foreignAndAriaMd}
          </HardenedReactMarkdown>,
        );
        expect(faDom.querySelector("#svg-vid")?.hasAttribute("muted")).toBe(false);
        expect(faDom.querySelector("#math-aud")?.hasAttribute("muted")).toBe(false);
        expect(faDom.querySelector("#aria-tbl")?.hasAttribute("aria-l--")).toBe(false);
        expect(faDom.querySelector("#aria-tbl")?.getAttribute("aria-label")).toBe("data");
        expect(faDom.querySelector("#aria-div-raw")?.hasAttribute("ariaactivedescendantelement")).toBe(false);
        unmountFa();

        const injectStdAriaReflection = () => (tree: any) => {
          tree.children.push({
            type: "element",
            tagName: "div",
            properties: {
              id: "aria-div-hast",
              ariaActiveDescendantElement: "x",
              ariaLabel: "ok-div",
            },
            children: [{ type: "text", value: "hi" }],
          });
        };
        const { html: stdAriaSsrHtml, container: stdAriaSsr } = renderToDom(
          { ...opts, rehypePlugins: [injectStdAriaReflection] },
          "ok",
        );
        expect(stdAriaSsrHtml.toLowerCase()).not.toContain("ariaactivedescendantelement");
        expect(stdAriaSsr.querySelector("#aria-div-hast")?.getAttribute("aria-label")).toBe("ok-div");

        const { container: stdAriaDom, unmount: unmountStdAria } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[injectStdAriaReflection]}>
            {"ok"}
          </HardenedReactMarkdown>,
        );
        expect(stdAriaDom.innerHTML.toLowerCase()).not.toContain("ariaactivedescendantelement");
        expect(stdAriaDom.querySelector("#aria-div-hast")?.getAttribute("aria-label")).toBe("ok-div");
        unmountStdAria();

        // Normalize \r\n? -> \n in HAST text nodes and <textarea> defaultValue so React 19 SSR leading-newline handling matches HTML5 parsing
        const crMd = `<pre>&#13;hello</pre><textarea>&#13;hello</textarea>`;
        const { html: crSsrHtml, container: crSsr } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          crMd,
        );
        expect(crSsrHtml).not.toContain("\r");
        expect(crSsr.querySelector("pre")?.textContent).toBe("\nhello");
        expect(crSsr.querySelector("textarea")?.textContent).toBe("\nhello");

        const { container: crDom, unmount: unmountCr } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {crMd}
          </HardenedReactMarkdown>,
        );
        expect(crDom.querySelector("pre")?.textContent).toBe("\nhello");
        expect((crDom.querySelector("textarea") as HTMLTextAreaElement | null)?.value).toBe("\nhello");
        unmountCr();

        const injectCrTextareaHast = () => (tree: any) => {
          tree.children.push({
            type: "element",
            tagName: "textarea",
            properties: { id: "cr-ta-hast", defaultValue: "\r\nhello\rworld" },
            children: [],
          });
        };
        const { html: crHastHtml } = renderToDom(
          { ...opts, rehypePlugins: [injectCrTextareaHast] },
          "ok",
        );
        expect(crHastHtml).not.toContain("\r");

        const { container: crHastDom, unmount: unmountCrHast } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[injectCrTextareaHast]}>
            {"ok"}
          </HardenedReactMarkdown>,
        );
        expect(
          (crHastDom.querySelector("#cr-ta-hast") as HTMLTextAreaElement | null)?.value,
        ).toBe("\nhello\nworld");
        unmountCrHast();

        // Strip srcset / sizes outside HTML <img> / <source> while preserving them on HTML <img>
        const srcsetMd = [
          `<svg id="svg-srcset" srcset="${TRUSTED_ORIGIN}/a.png 320w" sizes="100vw"></svg>`,
          `<img id="img-srcset" src="${TRUSTED_ORIGIN}/a.png" srcset="${TRUSTED_ORIGIN}/a.png 320w" sizes="100vw" alt="ok" />`,
        ].join("\n");
        const { container: ssSsr } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          srcsetMd,
        );
        expect(ssSsr.querySelector("#svg-srcset")?.hasAttribute("srcset")).toBe(false);
        expect(ssSsr.querySelector("#svg-srcset")?.hasAttribute("sizes")).toBe(false);
        expect(ssSsr.querySelector("#img-srcset")?.getAttribute("srcset")).toBe(`${TRUSTED_ORIGIN}/a.png 320w`);
        expect(ssSsr.querySelector("#img-srcset")?.getAttribute("sizes")).toBe("100vw");

        const { container: ssDom, unmount: unmountSs } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {srcsetMd}
          </HardenedReactMarkdown>,
        );
        expect(ssDom.querySelector("#svg-srcset")?.hasAttribute("srcset")).toBe(false);
        expect(ssDom.querySelector("#svg-srcset")?.hasAttribute("sizes")).toBe(false);
        expect(ssDom.querySelector("#img-srcset")?.getAttribute("srcset")).toBe(`${TRUSTED_ORIGIN}/a.png 320w`);
        expect(ssDom.querySelector("#img-srcset")?.getAttribute("sizes")).toBe("100vw");
        unmountSs();

        // Multi-child <pre>/<listing> starting with a leading-newline text node wraps children[0] in <span>
        const preCases = [
          "<pre>\n\n<span>A</span></pre>",
          "<pre>&#13;<div>A</div></pre>",
          "<listing>&#13;<span>B</span></listing>",
          '<div><math><annotation-xml encoding="text/html"><pre>&#13;<span>m</span></pre></annotation-xml></math></div>',
          '<div><svg><desc><pre>&#13;<span>m</span></pre></desc></svg></div>',
          '<div><math><annotation-xml><svg><desc><pre>&#13;<span>4hop</span></pre></desc></svg></annotation-xml></math></div>',
        ];
        for (const md of preCases) {
          const { html: preSsrHtml, container: preSsr } = renderToDom(
            { ...opts, rehypePlugins: [rehypeRaw] },
            md,
          );
          expect(preSsrHtml).not.toMatch(/<(?:pre|listing)>\r?\n/);
          expect(preSsrHtml).toMatch(/<(?:pre|listing)><span>\n<\/span>/);
          expect(preSsr.querySelector("pre, listing")?.firstElementChild?.tagName.toLowerCase()).toBe("span");

          const { container: preDom, unmount: unmountPre } = render(
            <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
              {md}
            </HardenedReactMarkdown>,
          );
          expect(preDom.querySelector("pre, listing")?.firstElementChild?.tagName.toLowerCase()).toBe("span");
          unmountPre();
        }

        // Foreign HTML camelCase attrs, reserved aria attr, imagesrcset/imagesizes, and standalone HTML <foreignObject>
        const foreignCamelCases = [
          `<svg id="svg-camel" autocomplete="x" hreflang="en" imagesrcset="${TRUSTED_ORIGIN}/a.png 1x" imagesizes="100vw" spellcheck="true"></svg>`,
          `<math id="math-camel" maxlength="5"><mi>x</mi></math>`,
          `<div id="div-aria" aria="x">hi</div>`,
          `<foreignObject><svg><summary>x</summary></svg></foreignObject>`,
        ];
        for (const md of foreignCamelCases) {
          const { container: fcSsr } = renderToDom(
            { ...opts, rehypePlugins: [rehypeRaw] },
            md,
          );
          assertUniversalInvariants(fcSsr, opts, `ssr-fc:${md}`);
          expect(fcSsr.querySelector("#svg-camel")?.hasAttribute("autocomplete")).toBeFalsy();
          expect(fcSsr.querySelector("#svg-camel")?.hasAttribute("hreflang")).toBeFalsy();
          expect(fcSsr.querySelector("#svg-camel")?.hasAttribute("imagesrcset")).toBeFalsy();
          expect(fcSsr.querySelector("#svg-camel")?.hasAttribute("imagesizes")).toBeFalsy();
          expect(fcSsr.querySelector("#svg-camel")?.hasAttribute("spellcheck")).toBeFalsy();
          expect(fcSsr.querySelector("#math-camel")?.hasAttribute("maxlength")).toBeFalsy();
          expect(fcSsr.querySelector("#div-aria")?.hasAttribute("aria")).toBeFalsy();
          expect(fcSsr.querySelector("svg summary")).toBeNull();

          const { container: fcDom, unmount: unmountFc } = render(
            <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
              {md}
            </HardenedReactMarkdown>,
          );
          assertUniversalInvariants(fcDom, opts, `dom-fc:${md}`);
          expect(fcDom.querySelector("#svg-camel")?.hasAttribute("autocomplete")).toBeFalsy();
          expect(fcDom.querySelector("#svg-camel")?.hasAttribute("hreflang")).toBeFalsy();
          expect(fcDom.querySelector("#svg-camel")?.hasAttribute("imagesrcset")).toBeFalsy();
          expect(fcDom.querySelector("#svg-camel")?.hasAttribute("imagesizes")).toBeFalsy();
          expect(fcDom.querySelector("#svg-camel")?.hasAttribute("spellcheck")).toBeFalsy();
          expect(fcDom.querySelector("#math-camel")?.hasAttribute("maxlength")).toBeFalsy();
          expect(fcDom.querySelector("#div-aria")?.hasAttribute("aria")).toBeFalsy();
          expect(fcDom.querySelector("svg summary")).toBeNull();
          unmountFc();
        }

        // Preserve insideForm across <svg><foreignObject> and strip exclusive-accordion name on <details>
        const formFoAndDetailsMd = [
          `<form><svg><foreignObject><input id="fo-clobber" name="nodeName" value="a"></foreignObject></svg></form>`,
          `<details id="det-acc" name="host-accordion" open><summary>x</summary></details>`,
        ].join("\n");

        const { container: fdSsr } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          formFoAndDetailsMd,
        );
        assertUniversalInvariants(fdSsr, opts, "ssr-fo-form-and-details");
        expect(fdSsr.querySelector("#fo-clobber")?.getAttribute("name")).toBeNull();
        expect(fdSsr.querySelector("#det-acc")?.getAttribute("name")).toBeNull();
        expect(fdSsr.querySelector("#det-acc")?.hasAttribute("open")).toBe(true);
        expect(fdSsr.querySelector("#det-acc > summary")?.textContent).toBe("x");

        const { container: fdDom, unmount: unmountFd } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {formFoAndDetailsMd}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(fdDom, opts, "dom-fo-form-and-details");
        expect(fdDom.querySelector("#fo-clobber")?.getAttribute("name")).toBeNull();
        expect(fdDom.querySelector("#det-acc")?.getAttribute("name")).toBeNull();
        expect(fdDom.querySelector("#det-acc")?.hasAttribute("open")).toBe(true);
        expect(fdDom.querySelector("#det-acc > summary")?.textContent).toBe("x");
        unmountFd();

        // <svg><foreignObject> inside MathML HTML integration point enters SVG namespace and preserves <foreignObject>
        const mathSvgFoMd =
          '<div><math><annotation-xml encoding="text/html"><div><svg><foreignObject><div>A</div></foreignObject></svg></div></annotation-xml></math></div>';
        const { html: msfSsrHtml, container: msfSsr } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          mathSvgFoMd,
        );
        assertUniversalInvariants(msfSsr, opts, "ssr-math-svg-fo");
        expect(msfSsrHtml).toContain("<foreignObject>");
        const ssrFo = msfSsr.querySelector("svg")?.firstElementChild;
        expect(ssrFo?.localName).toBe("foreignObject");
        expect(ssrFo?.namespaceURI).toBe("http://www.w3.org/2000/svg");
        expect(msfSsr.querySelector("svg > mrow")).toBeNull();
        expect(ssrFo?.firstElementChild?.textContent).toBe("A");

        const { container: msfDom, unmount: unmountMsf } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {mathSvgFoMd}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(msfDom, opts, "dom-math-svg-fo");
        const domFo = msfDom.querySelector("svg")?.firstElementChild;
        expect(domFo?.localName).toBe("foreignObject");
        expect(msfDom.querySelector("svg > mrow")).toBeNull();
        expect(domFo?.firstElementChild?.textContent).toBe("A");
        unmountMsf();

        // Block descendants inside HTML <p> (e.g., <form> inside <audio> after orphaned <thead> rewrite)
        const htmlBlockInPMd = "<thead><audio>\n\na<form></form>b</audio></thead>";
        const { container: hbpSsr } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          htmlBlockInPMd,
        );
        assertUniversalInvariants(hbpSsr, opts, "ssr-html-block-in-p");
        expect(hbpSsr.querySelector("p form")).toBeNull();

        const { container: hbpDom, unmount: unmountHbp } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {htmlBlockInPMd}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(hbpDom, opts, "dom-html-block-in-p");
        expect(hbpDom.querySelector("p form")).toBeNull();
        unmountHbp();

        // @import defense-in-depth in <style> and inline style
        const atImportMd = `<style>@a"; @import 'https://disallowed.example/p1.css'; "</style><div id="at-imp-div" style='content: "@import url(https://disallowed.example/p2.css)"'>x</div>`;
        const { html: aiSsrHtml, container: aiSsr } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          atImportMd,
        );
        expect(aiSsrHtml.toLowerCase()).not.toContain("@import");
        expect(aiSsrHtml.toLowerCase()).not.toContain("disallowed.example");
        expect(aiSsr.querySelector("style")?.textContent).toBe("");
        expect(aiSsr.querySelector("#at-imp-div")?.getAttribute("style")).toBeNull();

        const { container: aiDom, unmount: unmountAi } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {atImportMd}
          </HardenedReactMarkdown>,
        );
        expect(aiDom.innerHTML.toLowerCase()).not.toContain("@import");
        expect(aiDom.innerHTML.toLowerCase()).not.toContain("disallowed.example");
        expect(aiDom.querySelector("style")?.textContent).toBe("");
        expect(aiDom.querySelector("#at-imp-div")?.getAttribute("style")).toBeNull();
        unmountAi();

        // Unconditional nested <li> rewrite while preserving valid nested <ul><li><ul><li>
        const nestedLiMd = `<ul><li><del>x<li>y</li><table></table></del></li></ul>`;
        const { container: nliSsr } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          nestedLiMd,
        );
        assertUniversalInvariants(nliSsr, opts, "ssr-nested-li");
        expect(nliSsr.querySelector("li li")).toBeNull();

        const { container: nliDom, unmount: unmountNli } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {nestedLiMd}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(nliDom, opts, "dom-nested-li");
        expect(nliDom.querySelector("li li")).toBeNull();
        unmountNli();

        // Direct HAST nested <li> inside <li> (as produced by GFM strikethrough + table)
        const injectNestedLi = () => (tree: any) => {
          tree.children.push({
            type: "element",
            tagName: "ul",
            properties: { id: "bad-ul" },
            children: [
              {
                type: "element",
                tagName: "li",
                properties: {},
                children: [
                  {
                    type: "element",
                    tagName: "del",
                    properties: {},
                    children: [
                      { type: "text", value: "x" },
                      {
                        type: "element",
                        tagName: "li",
                        properties: {},
                        children: [{ type: "text", value: "y" }],
                      },
                    ],
                  },
                ],
              },
            ],
          });
        };
        const { container: hastNliSsr } = renderToDom(
          { ...opts, rehypePlugins: [injectNestedLi] },
          "ok",
        );
        expect(hastNliSsr.querySelector("#bad-ul li li")).toBeNull();
        expect(hastNliSsr.querySelector("#bad-ul li span")?.textContent).toBe("y");

        const { container: hastNliDom, unmount: unmountHastNli } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[injectNestedLi]}>
            {"ok"}
          </HardenedReactMarkdown>,
        );
        expect(hastNliDom.querySelector("#bad-ul li li")).toBeNull();
        expect(hastNliDom.querySelector("#bad-ul li span")?.textContent).toBe("y");
        unmountHastNli();

        // Valid nested <ul><li>a<ul><li>b</li></ul></li></ul> keeps both <li> elements intact
        const validNestedUlMd = `<ul><li>a<ul><li>b</li></ul></li></ul>`;
        const { container: validUlSsr } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          validNestedUlMd,
        );
        expect(validUlSsr.querySelectorAll("li")).toHaveLength(2);

        const { container: validUlDom, unmount: unmountValidUl } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {validNestedUlMd}
          </HardenedReactMarkdown>,
        );
        expect(validUlDom.querySelectorAll("li")).toHaveLength(2);
        unmountValidUl();

        // Form controls & media attrs inside <math>...<svg><foreignObject> (React DOM keeps MATH_NAMESPACE across <foreignObject>)
        const mathFoControls = [
          `<math><mi><svg><foreignObject><select value="v"></select></foreignObject></svg></mi></math>`,
          `<math><annotation-xml encoding="text/html"><svg><foreignObject><select defaultValue="v"></select><input value="x" /><textarea value="y"></textarea><video muted></video><img src="${TRUSTED_ORIGIN}/a.png" srcset="${TRUSTED_ORIGIN}/a.png 1x" sizes="100vw" alt="a" /></foreignObject></svg></annotation-xml></math>`,
        ];
        for (const md of mathFoControls) {
          const { container: mfcSsr } = renderToDom(
            { ...opts, rehypePlugins: [rehypeRaw] },
            md,
          );
          assertUniversalInvariants(mfcSsr, opts, `ssr-math-fo-ctrl:${md}`);
          expect(mfcSsr.querySelector("select")).toBeNull();
          expect(mfcSsr.querySelector("input")).toBeNull();
          expect(mfcSsr.querySelector("textarea")).toBeNull();
          expect(mfcSsr.querySelector("video")?.hasAttribute("muted")).toBeFalsy();
          expect(mfcSsr.querySelector("img")?.hasAttribute("srcset")).toBeFalsy();
          expect(mfcSsr.querySelector("img")?.hasAttribute("sizes")).toBeFalsy();

          const { container: mfcDom, unmount: unmountMfc } = render(
            <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
              {md}
            </HardenedReactMarkdown>,
          );
          assertUniversalInvariants(mfcDom, opts, `dom-math-fo-ctrl:${md}`);
          expect(mfcDom.querySelector("select")).toBeNull();
          expect(mfcDom.querySelector("input")).toBeNull();
          expect(mfcDom.querySelector("textarea")).toBeNull();
          expect(mfcDom.querySelector("video")?.hasAttribute("muted")).toBeFalsy();
          expect(mfcDom.querySelector("img")?.hasAttribute("srcset")).toBeFalsy();
          expect(mfcDom.querySelector("img")?.hasAttribute("sizes")).toBeFalsy();
          unmountMfc();
        }

        // Math-ancestor foreign HTML attrs (<audio hreflang>) and <listing> inside <p><math>
        const mathAttrAndListingCases = [
          `<math><mi><svg><foreignObject><audio id="m-aud-hl" hreflang="en">x</audio></foreignObject></svg></mi></math>`,
          `<math><mtext><listing>x</listing></mtext></math>`,
        ];
        for (const md of mathAttrAndListingCases) {
          const { container: malSsr } = renderToDom(
            { ...opts, rehypePlugins: [rehypeRaw] },
            md,
          );
          assertUniversalInvariants(malSsr, opts, `ssr-mal:${md}`);
          expect(malSsr.querySelector("#m-aud-hl")?.hasAttribute("hreflang")).toBeFalsy();
          expect(malSsr.querySelector("p listing")).toBeNull();

          const { container: malDom, unmount: unmountMal } = render(
            <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
              {md}
            </HardenedReactMarkdown>,
          );
          assertUniversalInvariants(malDom, opts, `dom-mal:${md}`);
          expect(malDom.querySelector("#m-aud-hl")?.hasAttribute("hreflang")).toBeFalsy();
          expect(malDom.querySelector("p listing")).toBeNull();
          unmountMal();
        }

        // <math> directly inside <svg> stays in SVG namespace per HTML5 §13.2.6.5
        const svgMathMd = `<svg><math><annotation-xml encoding="text/html"><a href="https://disallowed.example/x">x</a></annotation-xml></math></svg>`;
        const { html: smSsrHtml, container: smSsr } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          svgMathMd,
        );
        assertUniversalInvariants(smSsr, opts, "ssr-svg-math");
        expect(smSsrHtml).toContain("<g");
        expect(smSsr.querySelector("svg span")).toBeNull();
        expect(smSsr.querySelector("svg g")).not.toBeNull();

        const { container: smDom, unmount: unmountSm } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {svgMathMd}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(smDom, opts, "dom-svg-math");
        expect(smDom.querySelector("svg span")).toBeNull();
        expect(smDom.querySelector("svg g")).not.toBeNull();
        unmountSm();

        // Strip arbitrary on* attributes (on-xml, on1, xml:onfoo) so React 19 never logs unknown event handler errors
        const onAttrMd = `<div id="on-div" on-xml="1" on1="2">x</div>`;
        const { container: onSsr } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          onAttrMd,
        );
        assertUniversalInvariants(onSsr, opts, "ssr-on-attrs");
        expect(onSsr.querySelector("#on-div")?.hasAttribute("on-xml")).toBe(false);
        expect(onSsr.querySelector("#on-div")?.hasAttribute("on1")).toBe(false);

        const { container: onDom, unmount: unmountOn } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {onAttrMd}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(onDom, opts, "dom-on-attrs");
        expect(onDom.querySelector("#on-div")?.hasAttribute("on-xml")).toBe(false);
        expect(onDom.querySelector("#on-div")?.hasAttribute("on1")).toBe(false);
        unmountOn();

        // Nested <li> inside <svg><foreignObject> keeps insideLi active (matching React 19 validateDOMNesting)
        const foNestedLiMd = `<ul><li><svg><foreignObject><li>x</li></foreignObject></svg></li></ul>`;
        const { container: fnlSsr } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          foNestedLiMd,
        );
        assertUniversalInvariants(fnlSsr, opts, "ssr-fo-nested-li");
        expect(fnlSsr.querySelector("li li")).toBeNull();

        const { container: fnlDom, unmount: unmountFnl } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {foNestedLiMd}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(fnlDom, opts, "dom-fo-nested-li");
        expect(fnlDom.querySelector("li li")).toBeNull();
        unmountFnl();

        // HTML5 §13.2.6.5 foreign-content breakout tags (including rehype-raw/hastscript selector artifacts like <svg><s#>)
        const foreignBreakoutCases = [
          "<link><svg><s#>",
          "<link><svg><div.x>",
          "<link><svg><img#>",
          "<link><math><p#>",
          '<svg><font color="red" face="Arial" size="3">x</font></svg>',
        ];
        for (const md of foreignBreakoutCases) {
          const { container: fbSsr } = renderToDom(
            { ...opts, rehypePlugins: [rehypeRaw] },
            md,
          );
          assertUniversalInvariants(fbSsr, opts, `ssr-foreign-breakout:${md}`);
          expect(fbSsr.querySelector("svg > s, svg > div, svg > img, svg > font")).toBeNull();
          expect(fbSsr.querySelector("math > p")).toBeNull();

          const { container: fbDom, unmount: unmountFb } = render(
            <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
              {md}
            </HardenedReactMarkdown>,
          );
          assertUniversalInvariants(fbDom, opts, `dom-foreign-breakout:${md}`);
          expect(fbDom.querySelector("svg > s, svg > div, svg > img, svg > font")).toBeNull();
          expect(fbDom.querySelector("math > p")).toBeNull();
          unmountFb();
        }

        // Valid HTML integration points inside <svg>/<math> still preserve HTML elements
        const validIntegrationMd =
          '<div><svg><foreignObject><div id="fo-ok">fo</div></foreignObject><desc><div id="desc-ok">d</div></desc></svg><math><mi><s id="mi-s">s</s></mi></math></div>';
        const { container: viSsr } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          validIntegrationMd,
        );
        expect(viSsr.querySelector("#fo-ok")?.tagName.toLowerCase()).toBe("div");
        expect(viSsr.querySelector("#desc-ok")?.tagName.toLowerCase()).toBe("div");
        expect(viSsr.querySelector("#mi-s")?.tagName.toLowerCase()).toBe("s");

        const { container: viDom, unmount: unmountVi } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {validIntegrationMd}
          </HardenedReactMarkdown>,
        );
        expect(viDom.querySelector("#fo-ok")?.tagName.toLowerCase()).toBe("div");
        expect(viDom.querySelector("#desc-ok")?.tagName.toLowerCase()).toBe("div");
        expect(viDom.querySelector("#mi-s")?.tagName.toLowerCase()).toBe("s");
        unmountVi();

        // Reset insideTable on td/th/caption/svg/math and strip whitespace text nodes inside <colgroup>
        const tableNestAndColgroupCases = [
          "<table><tbody><tr><th><svg><tr><td>x</td></tr></svg></th></tr></tbody></table>",
          "<table><colgroup> <col></colgroup><tbody><tr><td>y</td></tr></tbody></table>",
        ];
        for (const md of tableNestAndColgroupCases) {
          const { container: tcSsr } = renderToDom(
            { ...opts, rehypePlugins: [rehypeRaw] },
            md,
          );
          assertUniversalInvariants(tcSsr, opts, `ssr-table-cg:${md}`);
          expect(tcSsr.querySelector("svg tr, svg td")).toBeNull();

          const { container: tcDom, unmount: unmountTc } = render(
            <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
              {md}
            </HardenedReactMarkdown>,
          );
          assertUniversalInvariants(tcDom, opts, `dom-table-cg:${md}`);
          expect(tcDom.querySelector("svg tr, svg td")).toBeNull();
          unmountTc();
        }

        // Rewrite nested <table> inside foreign HTML integration points within an outer <table> so outer <tbody><tr><td> survives browser HTML5 tree-building
        const outerTableForeignTableCases = [
          "<table><caption><svg><foreignObject><table><tbody><tr><td>x</td></tr></tbody></table></foreignObject></svg></caption><tbody><tr><td>z</td></tr></tbody></table>",
          '<table><tbody><tr><th><math><annotation-xml encoding="text/html"><table><tbody></tbody></table></annotation-xml></math></th></tr></tbody><tbody><tr><td>z</td></tr></tbody></table>',
          "<table><tbody><tr><td><svg><foreignObject><table><tbody></tbody></table></foreignObject></svg></td></tr></tbody><tbody><tr><td>z</td></tr></tbody></table>",
        ];
        for (const md of outerTableForeignTableCases) {
          const { container: cftSsr } = renderToDom(
            { ...opts, rehypePlugins: [rehypeRaw] },
            md,
          );
          assertUniversalInvariants(cftSsr, opts, `ssr-outer-foreign-table:${md}`);
          expect(cftSsr.querySelectorAll("table")).toHaveLength(1);
          const ssrCells = Array.from(cftSsr.querySelectorAll("table > tbody > tr > td"));
          expect(ssrCells.some((cell) => cell.textContent === "z")).toBe(true);

          const { container: cftDom, unmount: unmountCft } = render(
            <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
              {md}
            </HardenedReactMarkdown>,
          );
          assertUniversalInvariants(cftDom, opts, `dom-outer-foreign-table:${md}`);
          expect(cftDom.querySelectorAll("table")).toHaveLength(1);
          const domCells = Array.from(cftDom.querySelectorAll("table > tbody > tr > td"));
          expect(domCells.some((cell) => cell.textContent === "z")).toBe(true);
          unmountCft();
        }

        // Normal nested HTML <table> and standalone <svg><foreignObject><table> stay intact
        const validNestedTableMd =
          "<table><tbody><tr><td><table><tbody><tr><td>inner</td></tr></tbody></table></td></tr></tbody></table><svg><foreignObject><table><tbody><tr><td>fo-tbl</td></tr></tbody></table></foreignObject></svg>";
        const { container: vntSsr } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          validNestedTableMd,
        );
        expect(vntSsr.querySelectorAll("table")).toHaveLength(3);

        const { container: vntDom, unmount: unmountVnt } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {validNestedTableMd}
          </HardenedReactMarkdown>,
        );
        expect(vntDom.querySelectorAll("table")).toHaveLength(3);
        unmountVnt();

        // Keep insideForm active across <template> so React 19 validateDOMNesting never sees <form> inside <form>
        const formTplFormMd = "<form><template><form></form></template></form>";
        const { html: ftfSsrHtml, container: ftfSsr } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          formTplFormMd,
        );
        assertUniversalInvariants(ftfSsr, opts, "ssr-form-tpl-form");
        expect(ftfSsrHtml.toLowerCase()).not.toContain("<template><form");

        const { container: ftfDom, unmount: unmountFtf } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {formTplFormMd}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(ftfDom, opts, "dom-form-tpl-form");
        expect(ftfDom.querySelectorAll("form")).toHaveLength(1);
        unmountFtf();

        // Complete HTML5 <p>-closing coverage: dt, dd, li inside <p> (e.g., via rehype-raw/hastscript <p#>)
        const pListItemCases = [
          "<link><p#><dt>k</dt>",
          "<link><p#><dd>v</dd>",
          "<link><p#><li>x</li>",
        ];
        for (const md of pListItemCases) {
          const { container: pliSsr } = renderToDom(
            { ...opts, rehypePlugins: [rehypeRaw] },
            md,
          );
          assertUniversalInvariants(pliSsr, opts, `ssr-p-list:${md}`);
          expect(pliSsr.querySelector("p dt, p dd, p li")).toBeNull();

          const { container: pliDom, unmount: unmountPli } = render(
            <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
              {md}
            </HardenedReactMarkdown>,
          );
          assertUniversalInvariants(pliDom, opts, `dom-p-list:${md}`);
          expect(pliDom.querySelector("p dt, p dd, p li")).toBeNull();
          unmountPli();
        }

        // Enforce HTML5 table structural content model and <select>/<optgroup> auto-close guards
        const tableContentModelCases = [
          "<link><table#><div>x</div>",
          "<link><table#>text",
          "<link><table#><tr#><td#>x",
          "<link><table#><tbody#><div>x</div>",
          "<link><table#><tr#><div>x</div>",
          "<link><table#><colgroup#><div>x</div>",
        ];
        for (const md of tableContentModelCases) {
          const { container: tcmSsr } = renderToDom(
            { ...opts, rehypePlugins: [rehypeRaw] },
            md,
          );
          assertUniversalInvariants(tcmSsr, opts, `ssr-table-cm:${md}`);
          expect(tcmSsr.querySelector("table > div, tbody > div, tr > div, colgroup > div")).toBeNull();
          expect(tcmSsr.querySelector("table > tr")).toBeNull();

          const { container: tcmDom, unmount: unmountTcm } = render(
            <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
              {md}
            </HardenedReactMarkdown>,
          );
          assertUniversalInvariants(tcmDom, opts, `dom-table-cm:${md}`);
          expect(tcmDom.querySelector("table > div, tbody > div, tr > div, colgroup > div")).toBeNull();
          expect(tcmDom.querySelector("table > tr")).toBeNull();
          unmountTcm();
        }
        // Direct <tr> under <table> is wrapped into <tbody><tr><td>x</td></tr></tbody>
        const { container: trWrapSsr } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          "<link><table#><tr#><td#>x",
        );
        expect(trWrapSsr.querySelector("table > tbody > tr > td")?.textContent).toBe("x");

        const selectContentModelCases = [
          "<link><select#><select><option>a</option></select>",
          "<link><select#><input>",
          "<link><select#><optgroup#><optgroup><option>a</option>",
        ];
        for (const md of selectContentModelCases) {
          const { container: scmSsr } = renderToDom(
            { ...opts, rehypePlugins: [rehypeRaw] },
            md,
          );
          assertUniversalInvariants(scmSsr, opts, `ssr-select-cm:${md}`);
          expect(scmSsr.querySelector("select select, select input, select textarea, select keygen, optgroup optgroup")).toBeNull();

          const { container: scmDom, unmount: unmountScm } = render(
            <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
              {md}
            </HardenedReactMarkdown>,
          );
          assertUniversalInvariants(scmDom, opts, `dom-select-cm:${md}`);
          expect(scmDom.querySelector("select select, select input, select textarea, select keygen, optgroup optgroup")).toBeNull();
          unmountScm();
        }

        // Valid <select><optgroup><option> remains intact
        const validSelectMd =
          '<select><option>a</option><optgroup label="g"><option>b</option></optgroup></select>';
        const { container: vsDom, unmount: unmountVs } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {validSelectMd}
          </HardenedReactMarkdown>,
        );
        expect(vsDom.querySelectorAll("select option")).toHaveLength(2);
        expect(vsDom.querySelectorAll("select > optgroup")).toHaveLength(1);
        unmountVs();

        // Rewrite nested ruby annotations and nested headings while keeping valid ruby/rtc intact
        const rubyAndHeadingCases = [
          "<link><ruby#><rt><rp>x</rp></rt>",
          "<link><ruby#><rp><rt>x</rt></rp>",
          "<link><ruby#><rt><rt>x</rt></rt>",
          "<link><ruby#><rb><rt>x</rt></rb>",
          "<link><ruby#><rtc><rb>x</rb></rtc>",
          "<link><h1#><h2>x</h2>",
        ];
        const forbiddenRubyHeadingSel =
          "rt rp, rt rt, rt rb, rt rtc, rp rt, rp rp, rb rt, rb rp, rb rb, rb rtc, rtc rb, rtc rtc, h1 h2, h1 h1, h2 h1";
        for (const md of rubyAndHeadingCases) {
          const { container: rhSsr } = renderToDom(
            { ...opts, rehypePlugins: [rehypeRaw] },
            md,
          );
          assertUniversalInvariants(rhSsr, opts, `ssr-ruby-heading:${md}`);
          expect(rhSsr.querySelector(forbiddenRubyHeadingSel)).toBeNull();
          expect(rhSsr.textContent).toContain("x");

          const { container: rhDom, unmount: unmountRh } = render(
            <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
              {md}
            </HardenedReactMarkdown>,
          );
          assertUniversalInvariants(rhDom, opts, `dom-ruby-heading:${md}`);
          expect(rhDom.querySelector(forbiddenRubyHeadingSel)).toBeNull();
          expect(rhDom.textContent).toContain("x");
          unmountRh();
        }

        // Valid <ruby>漢<rp>(</rp><rt>kan</rt><rp>)</rp></ruby> and <ruby><rtc><rt>x</rt></rtc></ruby> stay intact
        const validRubyMd =
          "<ruby>漢<rp>(</rp><rt>kan</rt><rp>)</rp></ruby><ruby><rtc><rt>x</rt></rtc></ruby>";
        const { container: vrSsr } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          validRubyMd,
        );
        expect(vrSsr.querySelectorAll("ruby > rp")).toHaveLength(2);
        expect(vrSsr.querySelector("ruby > rt")?.textContent).toBe("kan");
        expect(vrSsr.querySelector("ruby > rtc > rt")?.textContent).toBe("x");

        const { container: vrDom, unmount: unmountVr } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {validRubyMd}
          </HardenedReactMarkdown>,
        );
        expect(vrDom.querySelectorAll("ruby > rp")).toHaveLength(2);
        expect(vrDom.querySelector("ruby > rt")?.textContent).toBe("kan");
        expect(vrDom.querySelector("ruby > rtc > rt")?.textContent).toBe("x");
        unmountVr();

        // Single-read TOCTOU materialization in table structural containers across configurable, non-configurable, and prototype-inherited getters
        const transformTableToctou = postHardenTreePlugin({ allowBlob: false });
        for (const mode of ["configurable", "non-configurable", "inherited"] as const) {
          // Case A: <table>[ch]</table> where read 1 -> "div", read 2 -> "tbody"
          let tableChildReads = 0;
          const makeMutatingTagNode = (first: string, second: string, extraChildren: any[] = []) => {
            const getter = () => (++tableChildReads === 1 ? first : second);
            if (mode === "inherited") {
              const proto = {};
              Object.defineProperty(proto, "tagName", { get: getter, enumerable: true, configurable: true });
              const node: any = Object.create(proto);
              node.type = "element";
              node.properties = {};
              node.children = extraChildren;
              return node;
            }
            const node: any = { type: "element", properties: {}, children: extraChildren };
            Object.defineProperty(node, "tagName", {
              get: getter,
              enumerable: true,
              configurable: mode === "configurable",
            });
            return node;
          };

          const chDivToTbody = makeMutatingTagNode("div", "tbody", [
            { type: "element", tagName: "tr", properties: {}, children: [] },
          ]);
          const tableTree: any = {
            type: "root",
            children: [
              {
                type: "element",
                tagName: "table",
                properties: {},
                children: [chDivToTbody],
              },
            ],
          };
          const outTable = transformTableToctou(tableTree);
          expect(tableChildReads).toBe(1);
          expect(outTable.children[0].children).toHaveLength(0);

          // Case B: <table><tbody><tr>[ch]</tr></tbody></table> where read 1 -> "form", read 2 -> "td"
          tableChildReads = 0;
          let unwrappedReads = 0;
          const innerTd: any =
            mode === "inherited"
              ? (() => {
                  const proto = {};
                  Object.defineProperty(proto, "tagName", {
                    get: () => (++unwrappedReads === 1 ? "td" : "script"),
                    enumerable: true,
                    configurable: true,
                  });
                  const n: any = Object.create(proto);
                  n.type = "element";
                  n.properties = {};
                  n.children = [{ type: "text", value: "safe-cell" }];
                  return n;
                })()
              : (() => {
                  const n: any = {
                    type: "element",
                    properties: {},
                    children: [{ type: "text", value: "safe-cell" }],
                  };
                  Object.defineProperty(n, "tagName", {
                    get: () => (++unwrappedReads === 1 ? "td" : "script"),
                    enumerable: true,
                    configurable: mode === "configurable",
                  });
                  return n;
                })();
          const chFormToTd = makeMutatingTagNode("form", "td", [innerTd]);
          const trTree: any = {
            type: "root",
            children: [
              {
                type: "element",
                tagName: "table",
                properties: {},
                children: [
                  {
                    type: "element",
                    tagName: "tbody",
                    properties: {},
                    children: [
                      {
                        type: "element",
                        tagName: "tr",
                        properties: {},
                        children: [chFormToTd],
                      },
                    ],
                  },
                ],
              },
            ],
          };
          const outTr = transformTableToctou(trTree);
          expect(tableChildReads).toBe(1);
          expect(unwrappedReads).toBe(1);
          const survivingRowChildren = outTr.children[0].children[0].children[0].children;
          expect(survivingRowChildren).toHaveLength(1);
          expect(Object.getOwnPropertyDescriptor(survivingRowChildren[0], "tagName")?.get).toBeUndefined();
          expect(survivingRowChildren[0].tagName).toBe("td");
          expect(survivingRowChildren[0].tagName).toBe("td");
        }

        expect(errorSpy).not.toHaveBeenCalled();
      } finally {
        errorSpy.mockRestore();
      }
    });
  });
});
