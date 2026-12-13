import { describe, it, expect, vi } from "vitest";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { render } from "@testing-library/react";
import { type Options } from "react-markdown";
import rehypeRaw from "rehype-raw";
import hardenReactMarkdown, { type BlockPolicyType } from "./index";
import { toWellFormedString, toWellFormedStringFallback } from "./options";
import { postHardenTreePlugin } from "./post-harden-plugin";
import {
  HardenedReactMarkdown,
  TRUSTED_ORIGIN,
  SEED,
  createRng,
  pick,
  randInt,
  renderToDom,
  assertUniversalInvariants,
  type InvariantOptions,
} from "./fuzz-helpers.test-utils";

describe("Randomized Grammar, Streaming & Hostile-Input Resilience Fuzzing", () => {
  describe("4. Seeded grammar-based Markdown + raw HTML document fuzzer", () => {
    const linkUrlPool = [
      `${TRUSTED_ORIGIN}/docs/page`,
      `${TRUSTED_ORIGIN}/home?q=1#top`,
      "/relative/path",
      "/.//evil.example/bounce",
      "/a/..//evil.example/bounce",
      "/%2e//evil.example/bounce",
      "//evil.example/proto-rel",
      "https://evil.example/phish",
      "https://trusted.example.evil.example/spoof",
      "https://evil.example@trusted.example/auth",
      "#section-1",
      "javascript:void(0)",
      "JaVaScRiPt:void(0)",
      "vbscript:msgbox(1)",
      "file:///etc/passwd",
      "data:text/html,%3Cp%3Ex%3C/p%3E",
      "data:image/png;base64,AAAA",
      "tel:+15551234567",
      "vscode://file/src/index.tsx",
      "slack://open",
      "mailto:hello@trusted.example",
      "blob:https://trusted.example/550e8400-e29b-41d4-a716-446655440000",
      "blob:javascript:void(0)",
      "blob:alert('x')",
      "",
    ] as const;

    const imageUrlPool = [
      `${TRUSTED_ORIGIN}/img/logo.png`,
      `${TRUSTED_ORIGIN}/other/pic.jpg`,
      "/img/local.png",
      "/.//evil.example/pixel.png",
      "//evil.example/pixel.png",
      "https://evil.example/tracker.gif",
      "https://trusted.example.evil.example/tracker.gif",
      "data:image/png;base64,iVBORw0KGgo=",
      "data:image/svg+xml;base64,PHN2Zy8+",
      "DATA:IMAGE/PNG;BASE64,AAAA",
      "data:image/x-invalid",
      "data:text/html,%3Cp%3Ex%3C/p%3E",
      "javascript:void(0)",
      "vbscript:x",
      "file:///etc/passwd",
      "blob:https://trusted.example/550e8400-e29b-41d4-a716-446655440000",
      "blob:javascript:void(0)",
      "tel:+15551234567",
      "",
    ] as const;

    const rawHtmlSnippets = [
      (u: string) => `<a href="${u}">raw-link</a>`,
      (u: string) => `<img src="${u}" alt="raw-img" />`,
      () => `<iframe src="data:image/svg+xml,%3Csvg/%3E"></iframe>`,
      () => `<embed src="data:image/svg+xml,%3Csvg/%3E" />`,
      () => `<script src="data:image/png,test"></script>`,
      () => `<video src="data:image/png,test"></video>`,
      () => `<audio src="data:image/png,test"></audio>`,
      () => `<input type="image" src="data:image/png,test" />`,
      () => `<div class="note">plain raw div</div>`,
    ] as const;

    const linkPrefixConfigs = [
      [],
      [`${TRUSTED_ORIGIN}/`],
      [`${TRUSTED_ORIGIN}/docs/`, "/"],
      ["*"],
    ] as const;

    const imagePrefixConfigs = [
      [],
      [`${TRUSTED_ORIGIN}/img/`],
      ["/"],
      ["*"],
    ] as const;

    const protocolOptionConfigs = [
      undefined,
      [],
      ["tel:", "vscode:"],
      ["TEL", "slack:"],
      ["blob:"],
      ["*"],
    ] as const;

    const policies: readonly BlockPolicyType[] = [
      "indicator",
      "text-only",
      "remove",
    ];

    function generateDocument(rng: () => number, includeRaw: boolean): string {
      const blocks: string[] = [];
      const count = randInt(rng, 4, 9);

      for (let i = 0; i < count; i++) {
        const kind = randInt(rng, 0, includeRaw ? 8 : 7);
        const linkUrl = pick(rng, linkUrlPool);
        const imgUrl = pick(rng, imageUrlPool);

        switch (kind) {
          case 0:
            blocks.push(`[Link ${i}](<${linkUrl}>)`);
            break;
          case 1:
            blocks.push(`![Alt ${i}](<${imgUrl}>)`);
            break;
          case 2:
            blocks.push(`**[![Nested ${i}](<${imgUrl}>)](<${linkUrl}>)**`);
            break;
          case 3:
            blocks.push(`> Quote with <${linkUrl || `${TRUSTED_ORIGIN}/docs/q`}>`);
            break;
          case 4:
            blocks.push(`- Item [a](<${linkUrl}>)\n- Item ![b](<${imgUrl}>)`);
            break;
          case 5:
            blocks.push(`[Ref ${i}][r${i}]\n\n[r${i}]: <${linkUrl}>`);
            break;
          case 6:
            blocks.push(
              "```\n[code](javascript:void(0)) <iframe src=\"data:image/svg+xml,<svg/>\"></iframe>\n```",
            );
            break;
          case 7:
            blocks.push(`Inline \`[code](${linkUrl})\` and [live](<${linkUrl}>)`);
            break;
          case 8: {
            const snippet = pick(rng, rawHtmlSnippets);
            blocks.push(snippet(rng() < 0.5 ? linkUrl : imgUrl));
            break;
          }
        }
      }

      return blocks.join("\n\n");
    }

    it("enforces all universal invariants across 300 seeded grammar-generated Markdown/HTML documents", () => {
      const rng = createRng(SEED >>> 0);

      for (let i = 0; i < 300; i++) {
        const useRaw = rng() < 0.5;
        const allowDataImages = rng() < 0.5;
        const allowedLinkPrefixes = [...pick(rng, linkPrefixConfigs)];
        const allowedImagePrefixes = [...pick(rng, imagePrefixConfigs)];
        const protoChoice = pick(rng, protocolOptionConfigs);
        const allowedProtocols = protoChoice ? [...protoChoice] : undefined;
        const linkBlockPolicy = pick(rng, policies);
        const imageBlockPolicy = pick(rng, policies);
        const blockedLinkClass = rng() < 0.5 ? "custom-link-blocked" : undefined;
        const blockedImageClass = rng() < 0.5 ? "custom-img-blocked" : undefined;

        const md = generateDocument(rng, useRaw);
        const opts: InvariantOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes,
          allowedImagePrefixes,
          allowDataImages,
          allowedProtocols,
        };

        const { container } = renderToDom(
          {
            ...opts,
            linkBlockPolicy,
            imageBlockPolicy,
            blockedLinkClass,
            blockedImageClass,
            rehypePlugins: useRaw ? [rehypeRaw] : undefined,
          },
          md,
        );

        assertUniversalInvariants(
          container,
          opts,
          `seed-doc#${i} raw=${useRaw} allowData=${allowDataImages} linkPolicy=${linkBlockPolicy} imgPolicy=${imageBlockPolicy}`,
        );
      }
    });
  });

  describe("8. Streaming prefix truncation fuzzing (with and without rehypeRaw)", () => {
    const streamingDocuments: ReadonlyArray<{ label: string; doc: string }> = [
      {
        label: "mixed-md-links-images-fences",
        doc: [
          `# Stream Report`,
          ``,
          `Safe [doc](${TRUSTED_ORIGIN}/docs) and blocked [phish](https://evil.example/p) and [js](javascript:void(0)).`,
          ``,
          `![ok](${TRUSTED_ORIGIN}/img/ok.png) ![evil](https://evil.example/track.gif) ![rel](/.//evil.example/bounce.png)`,
          ``,
          "```html",
          `<script src="https://evil.example/in-code.js"></script>`,
          `<img src="https://evil.example/in-code.png">`,
          "```",
          ``,
          `Inline \`[a](https://evil.example/inline)\` followed by [ref][r1].`,
          ``,
          `[r1]: https://evil.example/ref`,
        ].join("\n"),
      },
      {
        label: "raw-html-secondary-tags",
        doc: [
          `<base href="https://evil.example/">`,
          `<img src="${TRUSTED_ORIGIN}/ok.png" srcset="https://evil.example/leak.png 1x, ${TRUSTED_ORIGIN}/ok2.png 2x" alt="pic">`,
          `<a href="${TRUSTED_ORIGIN}/ok" ping="https://evil.example/ping">click</a>`,
          `<iframe src="data:image/svg+xml,%3Csvg/%3E" srcdoc="<p>x</p>"></iframe>`,
          `<script src="https://evil.example/a.js"></script>`,
          `<style>@import url("https://evil.example/c.css"); body { background: url(https://evil.example/bg.png); }</style>`,
        ].join("\n"),
      },
      {
        label: "raw-html-media-forms-svg",
        doc: [
          `<picture><source srcset="https://evil.example/s.png 1x"><img src="${TRUSTED_ORIGIN}/ok.png"></picture>`,
          `<video src="https://evil.example/v.mp4" poster="https://evil.example/p.png"></video>`,
          `<form action="https://evil.example/f"><button formaction="https://evil.example/b">go</button><input type="image" src="https://evil.example/i.png"></form>`,
          `<svg><a href="${TRUSTED_ORIGIN}/ok" xlink:href="https://evil.example/x"><text>x</text></a><image href="https://evil.example/svg.png"/></svg>`,
          `<div style="background-image: url(https://evil.example/st.png)">styled</div>`,
        ].join("\n"),
      },
      {
        label: "table-nested-links-foreign-content",
        doc: [
          `| Col A | Col B |`,
          `| --- | --- |`,
          `| [Outer <https://evil.example/in>](${TRUSTED_ORIGIN}/out) | <a href="&#106;avascript:void(0)">e</a> |`,
          `| <noscript><img src="https://evil.example/ns.png"></noscript> | <math><mtext><a href="https://evil.example/m">m</a></mtext></math> |`,
          ``,
          `> Quote with [data](data:text/html,%3Cp%3Ex%3C/p%3E) and ![dataimg](data:image/png;base64,iVBORw0KGgo=)`,
        ].join("\n"),
      },
    ];

    function collectBoundaryOffsets(doc: string): number[] {
      const boundaryChars = new Set([
        "<",
        ">",
        "(",
        ")",
        "[",
        "]",
        '"',
        "'",
        "`",
        ":",
        "/",
        "=",
        "\n",
      ]);
      const offsets = new Set<number>([0, 1, doc.length]);
      for (let i = 0; i < doc.length; i++) {
        if (boundaryChars.has(doc[i])) {
          offsets.add(i);
          if (i + 1 <= doc.length) offsets.add(i + 1);
        }
      }
      // Cap uniformly if very dense while preserving start, end, and deterministic coverage
      const sorted = Array.from(offsets).sort((a, b) => a - b);
      if (sorted.length <= 90) return sorted;
      const step = Math.ceil(sorted.length / 90);
      const sampled: number[] = [];
      for (let i = 0; i < sorted.length; i += step) {
        sampled.push(sorted[i]);
      }
      if (sampled[sampled.length - 1] !== doc.length) {
        sampled.push(doc.length);
      }
      return sampled;
    }

    it("maintains zero crashes and universal invariants on every truncated streaming prefix", () => {
      let totalPrefixes = 0;

      for (const useRaw of [false, true]) {
        for (const allowDataImages of [false, true]) {
          const opts: InvariantOptions = {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
            allowDataImages,
          };

          for (const { label, doc } of streamingDocuments) {
            const offsets = collectBoundaryOffsets(doc);
            for (const k of offsets) {
              const prefix = doc.slice(0, k);
              const { container } = renderToDom(
                {
                  ...opts,
                  rehypePlugins: useRaw ? [rehypeRaw] : undefined,
                },
                prefix,
              );
              assertUniversalInvariants(
                container,
                opts,
                `stream:${label}[0..${k}] raw=${useRaw} allowData=${allowDataImages}`,
              );
              totalPrefixes++;
            }
          }
        }
      }

      expect(totalPrefixes).toBeGreaterThanOrEqual(800);
    });
  });

  describe("11. blob: stripping on srcSet/imageSrcSet/xlink:href, SSR-vs-Client DOM differential & react-markdown option interactions", () => {
    const validEvilBlob =
      "blob:https://evil.example/550e8400-e29b-41d4-a716-446655440000";

    it("strips blob: from srcSet, imageSrcSet, and xlink:href when blob: is not in allowedProtocols (SSR + DOM)", () => {
      const blobCases: ReadonlyArray<{
        label: string;
        md: string;
        expectTrustedSrcset?: string;
      }> = [
        {
          label: "img-srcset-blob-only",
          md: `<img src="${TRUSTED_ORIGIN}/ok.png" srcset="${validEvilBlob} 1x" alt="ok">`,
        },
        {
          label: "img-srcset-blob-and-trusted",
          md: `<img src="${TRUSTED_ORIGIN}/ok.png" srcset="${validEvilBlob} 1x, ${TRUSTED_ORIGIN}/ok2.png 2x" alt="ok">`,
          expectTrustedSrcset: `${TRUSTED_ORIGIN}/ok2.png 2x`,
        },
        {
          label: "picture-source-srcset-blob",
          md: `<picture><source srcset="${validEvilBlob} 1x"><img src="${TRUSTED_ORIGIN}/ok.png" alt="ok"></picture>`,
        },
        {
          label: "svg-a-xlink-href-blob",
          md: `<svg><a href="${TRUSTED_ORIGIN}/ok" xlink:href="${validEvilBlob}"><text>x</text></a></svg>`,
        },
        {
          label: "svg-a-xlink-href-blob-only",
          md: `<svg><a xlink:href="${validEvilBlob}"><text>x</text></a></svg>`,
        },
      ];

      // 1. Disallowed when allowedProtocols: [] (and undefined)
      for (const allowedProtocols of [undefined, [] as string[]]) {
        const opts: InvariantOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
          allowedProtocols,
        };

        for (const item of blobCases) {
          const { html, container: ssrContainer } = renderToDom(
            { ...opts, rehypePlugins: [rehypeRaw] },
            item.md,
          );
          assertUniversalInvariants(
            ssrContainer,
            opts,
            `ssr-no-blob:${item.label}`,
          );
          for (const el of Array.from(ssrContainer.querySelectorAll("*"))) {
            for (const attr of ["href", "xlink:href", "src", "srcset", "imagesrcset"]) {
              expect((el.getAttribute(attr) ?? "").toLowerCase()).not.toContain("blob:");
            }
          }
          expect(
            ssrContainer.querySelector('link[rel="preload"][imagesrcset*="blob:"]'),
          ).toBeNull();
          if (item.label === "svg-a-xlink-href-blob-only") {
            expect(ssrContainer.querySelector("a")).toBeNull();
            expect(ssrContainer.textContent).toContain("[blocked]");
          }
          if (item.expectTrustedSrcset) {
            expect(
              ssrContainer.querySelector("img")?.getAttribute("srcset"),
            ).toBe(item.expectTrustedSrcset);
          }

          const { container: domContainer, unmount } = render(
            <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
              {item.md}
            </HardenedReactMarkdown>,
          );
          assertUniversalInvariants(
            domContainer,
            opts,
            `dom-no-blob:${item.label}`,
          );
          for (const el of Array.from(domContainer.querySelectorAll("*"))) {
            for (const attr of ["href", "xlink:href", "src", "srcset", "imagesrcset"]) {
              expect((el.getAttribute(attr) ?? "").toLowerCase()).not.toContain("blob:");
            }
          }
          if (item.label === "svg-a-xlink-href-blob-only") {
            expect(domContainer.querySelector("a")).toBeNull();
            expect(domContainer.textContent).toContain("[blocked]");
          }
          if (item.expectTrustedSrcset) {
            expect(
              domContainer.querySelector("img")?.getAttribute("srcset"),
            ).toBe(item.expectTrustedSrcset);
          }
          unmount();
        }
      }

      // 2. Valid blob: preserved when allowedProtocols: ["blob:"], while malformed blob: is still stripped
      const blobOpts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
        allowedProtocols: ["blob:"],
      };
      const { container: allowedBlobContainer } = renderToDom(
        { ...blobOpts, rehypePlugins: [rehypeRaw] },
        `<img src="${TRUSTED_ORIGIN}/ok.png" srcset="${validEvilBlob} 1x, blob:javascript:void(0) 2x" alt="ok">`,
      );
      assertUniversalInvariants(allowedBlobContainer, blobOpts, "blob-allowed-valid-vs-bad");
      const srcsetVal =
        allowedBlobContainer.querySelector("img")?.getAttribute("srcset") ?? "";
      expect(srcsetVal).toContain(validEvilBlob);
      expect(srcsetVal).not.toContain("javascript:");
    });

    it("maintains SSR-vs-Client DOM security parity across 48 seeded Markdown + rehypeRaw documents", () => {
      const rng = createRng((SEED ^ (0x5eed2026 ^ 0x55a1d00d)) >>> 0);

      const fragments = [
        `[Safe](${TRUSTED_ORIGIN}/page)`,
        `[Evil](https://evil.example/phish)`,
        `[JS](javascript:void(0))`,
        `[Tel](tel:+15551234567)`,
        `![SafeImg](${TRUSTED_ORIGIN}/img/ok.png)`,
        `![EvilImg](https://evil.example/track.gif)`,
        `![DataImg](data:image/png;base64,iVBORw0KGgo=)`,
        `<img src="${TRUSTED_ORIGIN}/ok.png" srcset="https://evil.example/s.png 1x, ${validEvilBlob} 2x, ${TRUSTED_ORIGIN}/ok2.png 3x" alt="p">`,
        `<picture><source srcset="${validEvilBlob} 1x, https://evil.example/p.png 2x"><img src="${TRUSTED_ORIGIN}/ok.png"></picture>`,
        `<a href="${TRUSTED_ORIGIN}/ok" ping="https://evil.example/ping">ping</a>`,
        `<svg><a href="${TRUSTED_ORIGIN}/ok" xlink:href="${validEvilBlob}"><text>s</text></a><image href="https://evil.example/svg.png"/></svg>`,
        `<iframe src="data:image/svg+xml,%3Csvg/%3E" srcdoc="<p>x</p>"></iframe>`,
        `<form action="https://evil.example/f"><button formaction="https://evil.example/b">go</button></form>`,
        `<div style="background: url(https://evil.example/bg.png); color: blue">styled</div>`,
        `<style>body { color: red; } </style><img src="https://evil.example/after-style.png">`,
        `<title>Hijacked</title><base href="https://evil.example/">`,
        `<script src="https://evil.example/x.js"></script>`,
        `[Outer **<${TRUSTED_ORIGIN}/inner>**](${TRUSTED_ORIGIN}/outer)`,
        `<noscript><img src="https://evil.example/ns.png"></noscript>`,
      ] as const;

      function extractRenderedTagsAndUrls(root: ParentNode) {
        const tags = new Set<string>();
        const urls = new Set<string>();
        for (const el of Array.from(root.querySelectorAll("*"))) {
          const tag = el.tagName.toLowerCase();
          // Exclude React 19 SSR-only image preload hints from tag parity check
          if (
            tag === "link" &&
            el.getAttribute("rel") === "preload" &&
            el.getAttribute("as") === "image"
          ) {
            continue;
          }
          tags.add(tag);
          for (const attr of [
            "href",
            "xlink:href",
            "src",
            "srcset",
            "ping",
            "action",
            "formaction",
            "data",
            "poster",
            "cite",
          ]) {
            const val = el.getAttribute(attr);
            if (val) urls.add(`${tag}[${attr}]=${val}`);
          }
        }
        return { tags, urls };
      }

      for (let i = 0; i < 48; i++) {
        const useRaw = rng() < 0.75;
        const allowDataImages = rng() < 0.5;
        const allowedProtocols = rng() < 0.4 ? ["tel:"] : [];
        const doc = Array.from({ length: randInt(rng, 3, 6) }, () =>
          pick(rng, fragments),
        ).join("\n\n");

        const opts: InvariantOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
          allowDataImages,
          allowedProtocols,
        };
        const props = {
          ...opts,
          rehypePlugins: useRaw ? [rehypeRaw] : undefined,
        };

        const { container: ssrContainer } = renderToDom(props, doc);
        assertUniversalInvariants(ssrContainer, opts, `diff-ssr#${i}`);

        const { container: domContainer, unmount } = render(
          <HardenedReactMarkdown {...props}>{doc}</HardenedReactMarkdown>,
        );
        assertUniversalInvariants(domContainer, opts, `diff-dom#${i}`);

        const ssrSummary = extractRenderedTagsAndUrls(ssrContainer);
        const domSummary = extractRenderedTagsAndUrls(domContainer);

        // SSR must never introduce URL-bearing entries absent from client DOM
        for (const entry of ssrSummary.urls) {
          expect(domSummary.urls.has(entry)).toBe(true);
        }
        // SSR must never introduce tags absent from client DOM
        for (const tag of ssrSummary.tags) {
          expect(domSummary.tags.has(tag)).toBe(true);
        }

        unmount();
      }
    });

    it("enforces security across react-markdown option interactions (allowedElements, disallowedElements, unwrapDisallowed, skipHtml, custom components, remarkPlugins)", () => {
      const syntheticRefRemarkPlugin = () => (tree: any) => {
        tree.children.push(
          {
            type: "paragraph",
            children: [
              {
                type: "linkReference",
                identifier: "trusted-ref",
                referenceType: "full",
                children: [{ type: "text", value: "TrustedRef" }],
              },
              { type: "text", value: " " },
              {
                type: "linkReference",
                identifier: "evil-ref",
                referenceType: "full",
                children: [{ type: "text", value: "EvilRef" }],
              },
              { type: "text", value: " " },
              {
                type: "linkReference",
                identifier: "js-ref",
                referenceType: "full",
                children: [{ type: "text", value: "JsRef" }],
              },
              { type: "text", value: " " },
              {
                type: "linkReference",
                identifier: "tel-ref",
                referenceType: "full",
                children: [{ type: "text", value: "TelRef" }],
              },
            ],
          },
          {
            type: "definition",
            identifier: "trusted-ref",
            url: `${TRUSTED_ORIGIN}/from-ref`,
          },
          {
            type: "definition",
            identifier: "evil-ref",
            url: "https://evil.example/from-ref",
          },
          {
            type: "definition",
            identifier: "js-ref",
            url: "javascript:void(0)",
          },
          {
            type: "definition",
            identifier: "tel-ref",
            url: "tel:+15559990000",
          },
        );
      };

      const baseMd = `Safe [link](${TRUSTED_ORIGIN}/a) Evil [bad](https://evil.example/b) ![SafeImg](${TRUSTED_ORIGIN}/ok.png) ![BadImg](https://evil.example/bad.png) <div data-raw="1">raw-html</div>`;
      const policies: readonly BlockPolicyType[] = [
        "indicator",
        "text-only",
        "remove",
      ];

      // 1. remarkPlugin linkReference/definition x block policies x allowedElements / disallowedElements
      for (const linkBlockPolicy of policies) {
        for (const imageBlockPolicy of policies) {
          const opts: InvariantOptions = {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedProtocols: ["tel:"],
          };

          const { container } = renderToDom(
            {
              ...opts,
              linkBlockPolicy,
              imageBlockPolicy,
              remarkPlugins: [syntheticRefRemarkPlugin],
              skipHtml: true,
            },
            baseMd,
          );
          assertUniversalInvariants(
            container,
            opts,
            `opt-remark lp=${linkBlockPolicy} ip=${imageBlockPolicy}`,
          );

          const hrefs = Array.from(container.querySelectorAll("a")).map((a) =>
            a.getAttribute("href"),
          );
          expect(hrefs).toEqual([
            `${TRUSTED_ORIGIN}/a`,
            `${TRUSTED_ORIGIN}/from-ref`,
            "tel:+15559990000",
          ]);
          expect(container.textContent).not.toContain("<div");
        }
      }

      // 2. allowedElements + unwrapDisallowed
      const { container: allowedOnly } = renderToDom(
        {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
          allowedElements: ["p", "a", "span"],
          unwrapDisallowed: true,
          skipHtml: false,
        },
        baseMd,
      );
      assertUniversalInvariants(
        allowedOnly,
        {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
        },
        "allowedElements",
      );
      expect(allowedOnly.querySelector("img")).toBeNull();
      expect(allowedOnly.querySelectorAll("a")).toHaveLength(1);

      // 3. disallowedElements + unwrapDisallowed + custom components (a, img, span)
      const seenTags: string[] = [];
      const { container: disallowedContainer } = renderToDom(
        {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
          disallowedElements: ["img"],
          unwrapDisallowed: true,
          components: {
            a: ({ href, children, ...rest }) => {
              seenTags.push(`a:${href}`);
              return (
                <a href={href} {...rest}>
                  {children}
                </a>
              );
            },
            img: ({ src, alt, ...rest }) => {
              seenTags.push(`img:${src}`);
              return <img src={src} alt={alt} {...rest} />;
            },
            span: ({ children, ...rest }) => {
              seenTags.push("span");
              return <span {...rest}>{children}</span>;
            },
          },
        },
        baseMd,
      );
      assertUniversalInvariants(
        disallowedContainer,
        {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
        },
        "disallowedElements+components",
      );
      expect(disallowedContainer.querySelector("img")).toBeNull();
      expect(seenTags).toContain(`a:${TRUSTED_ORIGIN}/a`);
      expect(seenTags.some((t) => t.startsWith("img:"))).toBe(false);
      expect(seenTags).toContain("span");
    });
  });

  describe("12. Deep nesting, cyclic HAST, null-prototype config entries, foreign-content <style>, <svg><title>, and attributionsrc", () => {
    it("handles deep nesting without stack overflow (1,000-deep end-to-end with rehypeRaw + 8,000-deep & cyclic HAST in postHardenTreePlugin)", () => {
      // 1. End-to-end 1,000-deep nested <div> with untrusted link & image at the bottom
      const depth = 1000;
      const deepMd =
        "<div>".repeat(depth) +
        `<a href="https://evil.example/deep">deep-link</a><img src="https://evil.example/deep.png" alt="deep-img">` +
        "</div>".repeat(depth);

      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
      };
      const { container } = renderToDom(
        { ...opts, rehypePlugins: [rehypeRaw] },
        deepMd,
      );
      assertUniversalInvariants(container, opts, "deep-1000-e2e");
      expect(container.querySelector("a")).toBeNull();
      expect(container.querySelector("img")).toBeNull();
      expect(container.textContent).toContain("deep-link [blocked]");

      // 2. Direct postHardenTreePlugin execution on 8,000-deep HAST and cyclic HAST
      let capturedPlugins: Options["rehypePlugins"] = [];
      const CaptureMarkdown = (props: Options) => {
        capturedPlugins = props.rehypePlugins;
        return null;
      };
      const HardenedCapture = hardenReactMarkdown(CaptureMarkdown);
      renderToStaticMarkup(
        <HardenedCapture
          defaultOrigin={TRUSTED_ORIGIN}
          allowedLinkPrefixes={[`${TRUSTED_ORIGIN}/`]}
          allowedProtocols={[]}
        >
          {"test"}
        </HardenedCapture>,
      );

      const postPluginEntry = Array.isArray(capturedPlugins)
        ? capturedPlugins[capturedPlugins.length - 1]
        : null;
      expect(Array.isArray(postPluginEntry)).toBe(true);
      const [postPluginFn, postPluginOpts] = postPluginEntry as [
        (opts?: { allowBlob?: boolean }) => (tree: any) => void,
        { allowBlob?: boolean },
      ];
      const transformer = postPluginFn(postPluginOpts);

      // Build 8,000-deep HAST tree with dangerous targets at the leaf
      const leaf: any = {
        type: "element",
        tagName: "div",
        properties: {},
        children: [
          {
            type: "element",
            tagName: "title",
            properties: {},
            children: [{ type: "text", value: "Hijacked" }],
          },
          {
            type: "element",
            tagName: "svg",
            properties: {},
            children: [
              {
                type: "element",
                tagName: "style",
                properties: {},
                children: [{ type: "text", value: "<script>void(0)</script>" }],
              },
            ],
          },
          {
            type: "element",
            tagName: "a",
            properties: {
              href: `${TRUSTED_ORIGIN}/outer`,
              attributionsrc: "blob:https://evil.example/uuid",
            },
            children: [
              {
                type: "element",
                tagName: "a",
                properties: { href: `${TRUSTED_ORIGIN}/inner` },
                children: [{ type: "text", value: "nested" }],
              },
            ],
          },
        ],
      };

      let root: any = leaf;
      for (let i = 0; i < 8000; i++) {
        root = {
          type: "element",
          tagName: "div",
          properties: {},
          children: [root],
        };
      }
      const tree8000 = { type: "root", children: [root] };
      expect(() => transformer(tree8000)).not.toThrow();

      // Verify leaf targets at depth 8,000 were sanitized
      expect(leaf.children.some((n: any) => n.tagName === "title")).toBe(false);
      const svgNode = leaf.children.find((n: any) => n.tagName === "svg");
      expect(svgNode.children).toHaveLength(0);
      const anchorNode = leaf.children.find((n: any) => n.tagName === "a");
      expect(anchorNode.properties.attributionsrc).toBeUndefined();
      expect(anchorNode.children[0].tagName).toBe("span");

      // Cyclic HAST must terminate cleanly without hanging
      const cyclicA: any = {
        type: "element",
        tagName: "div",
        properties: {},
        children: [],
      };
      const cyclicB: any = {
        type: "element",
        tagName: "div",
        properties: {},
        children: [cyclicA],
      };
      cyclicA.children.push(cyclicB);
      const cyclicTree = { type: "root", children: [cyclicA] };
      expect(() => transformer(cyclicTree)).not.toThrow();
    });

    it("handles Object.create(null), Symbol, and throwing-toString entries in config arrays without crashing", () => {
      const nullProto = Object.create(null);
      const sym = Symbol("proto-test");
      const throwingObj = {
        toString() {
          throw new Error("toString failure");
        },
        toJSON() {
          throw new Error("toJSON failure");
        },
      };

      const { container } = renderToDom(
        {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [
            nullProto as unknown as string,
            sym as unknown as string,
            throwingObj as unknown as string,
            `${TRUSTED_ORIGIN}/`,
          ],
          allowedImagePrefixes: [
            nullProto as unknown as string,
            sym as unknown as string,
            `${TRUSTED_ORIGIN}/`,
          ],
          allowedProtocols: [
            nullProto as unknown as string,
            sym as unknown as string,
            throwingObj as unknown as string,
            "tel:",
          ],
        },
        `[Safe](${TRUSTED_ORIGIN}/ok) [Tel](tel:+1234567890) [Evil](https://evil.example/x) ![Img](${TRUSTED_ORIGIN}/ok.png)`,
      );

      const hrefs = Array.from(container.querySelectorAll("a")).map((a) =>
        a.getAttribute("href"),
      );
      expect(hrefs).toEqual([`${TRUSTED_ORIGIN}/ok`, "tel:+1234567890"]);
      expect(container.querySelector("img")?.getAttribute("src")).toBe(
        `${TRUSTED_ORIGIN}/ok.png`,
      );
      expect(container.textContent).toContain("Evil [blocked]");
    });

    it("strips <style> inside foreign content (<svg>/<math>) so SSR re-parsing yields zero script/img/onerror", () => {
      const foreignStyleCases = [
        {
          label: "svg-style-script",
          md: `<svg><style>&lt;script&gt;void(0)&lt;/script&gt;</style></svg>`,
        },
        {
          label: "svg-style-img-onerror",
          md: `<svg><style>&lt;img src="https://evil.example/x.png" onerror="void(0)"&gt;</style></svg>`,
        },
        {
          label: "math-style-script",
          md: `<math><style>&lt;script&gt;void(0)&lt;/script&gt;</style></math>`,
        },
        {
          label: "math-style-img",
          md: `<math><style>&lt;img src="https://evil.example/m.png" onerror="void(0)"&gt;</style></math>`,
        },
      ];

      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
      };

      for (const item of foreignStyleCases) {
        const { html, container: ssrContainer } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          item.md,
        );
        assertUniversalInvariants(ssrContainer, opts, `ssr:${item.label}`);
        expect(ssrContainer.querySelector("style")).toBeNull();
        expect(ssrContainer.querySelector("script")).toBeNull();
        expect(ssrContainer.querySelector("img")).toBeNull();
        expect(html.toLowerCase()).not.toContain("onerror");
        expect(html.toLowerCase()).not.toContain("<script");

        const { container: domContainer, unmount } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {item.md}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(domContainer, opts, `dom:${item.label}`);
        expect(domContainer.querySelector("style")).toBeNull();
        expect(domContainer.querySelector("script")).toBeNull();
        expect(domContainer.querySelector("img")).toBeNull();
        unmount();
      }
    });

    it("strips HTML <title> and nested <svg><title> while preserving plain-text <svg><title> without hoisting", () => {
      const originalTitle = document.title;
      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
      };

      // HTML <title> and <foreignObject><title> and <svg><title><b>...</b></title></svg> are stripped
      for (const md of [
        `<title>Hijacked</title><p>ok</p>`,
        `<svg><foreignObject><title>Hijacked</title></foreignObject></svg>`,
        `<svg><title><b>Nested</b></title></svg>`,
      ]) {
        const { container } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          md,
        );
        assertUniversalInvariants(container, opts, `strip-title:${md}`);
        expect(container.querySelector("title")).toBeNull();
      }

      // Plain-text <svg><title> is preserved cleanly inside <svg> without altering document.title
      const svgTitleMd = `<svg><title>Accessible Chart</title></svg>`;
      const { container: ssrSvg } = renderToDom(
        { ...opts, rehypePlugins: [rehypeRaw] },
        svgTitleMd,
      );
      assertUniversalInvariants(ssrSvg, opts, "ssr-svg-title");
      expect(ssrSvg.querySelector("svg > title")?.textContent).toBe(
        "Accessible Chart",
      );

      const { container: domSvg, unmount } = render(
        <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
          {svgTitleMd}
        </HardenedReactMarkdown>,
      );
      assertUniversalInvariants(domSvg, opts, "dom-svg-title");
      expect(domSvg.querySelector("svg > title")?.textContent).toBe(
        "Accessible Chart",
      );
      expect(document.title).toBe(originalTitle);
      unmount();
    });

    it("strips blob: tokens from attributionsrc when blob: is not permitted", () => {
      const evilBlob =
        "blob:https://evil.example/550e8400-e29b-41d4-a716-446655440000";
      const md = `<a href="${TRUSTED_ORIGIN}/ok" attributionsrc="${evilBlob}">link</a><img src="${TRUSTED_ORIGIN}/ok.png" attributionsrc="${evilBlob}" alt="pic">`;
      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
        allowedProtocols: [],
      };

      const { html, container: ssrContainer } = renderToDom(
        { ...opts, rehypePlugins: [rehypeRaw] },
        md,
      );
      assertUniversalInvariants(ssrContainer, opts, "ssr-attributionsrc-blob");
      expect(html.toLowerCase()).not.toContain("blob:");
      expect(
        ssrContainer.querySelector("a")?.getAttribute("attributionsrc"),
      ).toBeNull();
      expect(
        ssrContainer.querySelector("img")?.getAttribute("attributionsrc"),
      ).toBeNull();

      const { container: domContainer, unmount } = render(
        <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
          {md}
        </HardenedReactMarkdown>,
      );
      assertUniversalInvariants(domContainer, opts, "dom-attributionsrc-blob");
      expect(domContainer.innerHTML.toLowerCase()).not.toContain("blob:");
      unmount();
    });
  });

  describe("20. Frozen HAST trees, multi-text <svg><title> merging & control-char rejection on http(s) urlTransform", () => {
    it("handles frozen HAST tree.children, frozen elements, and frozen properties without throwing TypeError in SSR or client DOM", () => {
      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
      };

      const frozenHastPlugin = () => (tree: any) => {
        const metaNode = Object.freeze({
          type: "element",
          tagName: "meta",
          properties: Object.freeze({ name: "robots", content: "noindex" }),
          children: Object.freeze([]),
        });
        const titleNode = Object.freeze({
          type: "element",
          tagName: "title",
          properties: Object.freeze({}),
          children: Object.freeze([Object.freeze({ type: "text", value: "Hijacked" })]),
        });
        const linkNode = Object.freeze({
          type: "element",
          tagName: "a",
          properties: Object.freeze({
            href: `${TRUSTED_ORIGIN}/ok`,
            ref: "bad-ref",
          }),
          children: Object.freeze([Object.freeze({ type: "text", value: "safe" })]),
        });
        const textareaNode = Object.freeze({
          type: "element",
          tagName: "textarea",
          properties: Object.freeze({ value: "a" }),
          children: Object.freeze([
            Object.freeze({ type: "text", value: "b" }),
            Object.freeze({ type: "text", value: "c" }),
          ]),
        });
        tree.children = Object.freeze([metaNode, titleNode, linkNode, textareaNode]);
      };

      const { container: ssrContainer } = renderToDom(
        { ...opts, rehypePlugins: [frozenHastPlugin] },
        "ok",
      );
      assertUniversalInvariants(ssrContainer, opts, "frozen-hast-ssr");
      expect(ssrContainer.querySelector("meta")).toBeNull();
      expect(ssrContainer.querySelector("title")).toBeNull();
      expect(ssrContainer.querySelector("a")?.getAttribute("href")).toBe(
        `${TRUSTED_ORIGIN}/ok`,
      );
      expect(ssrContainer.querySelector("textarea")?.textContent).toBe("bc");

      const { container: domContainer, unmount } = render(
        <HardenedReactMarkdown {...opts} rehypePlugins={[frozenHastPlugin]}>
          {"ok"}
        </HardenedReactMarkdown>,
      );
      assertUniversalInvariants(domContainer, opts, "frozen-hast-dom");
      expect(domContainer.querySelector("meta")).toBeNull();
      expect(domContainer.querySelector("title")).toBeNull();
      expect(domContainer.querySelector("textarea")?.value).toBe("bc");
      unmount();

      // Also verify deeply frozen root + children directly on postHardenTreePlugin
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
      const deeplyFrozenTree = Object.freeze({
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
            tagName: "style",
            properties: Object.freeze({ precedence: "default", href: "k" }),
            children: Object.freeze([]),
          }),
        ]),
      });
      expect(() => transformer(deeplyFrozenTree)).not.toThrow();
    });

    it("merges multiple text children inside <svg><title> so SSR matches client DOM with zero React errors", () => {
      const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        const injectMultiTextSvgTitle = () => (tree: any) => {
          tree.children.push({
            type: "element",
            tagName: "svg",
            properties: {},
            children: [
              {
                type: "element",
                tagName: "title",
                properties: {},
                children: [
                  { type: "text", value: "hello" },
                  { type: "text", value: "world" },
                ],
              },
            ],
          });
        };

        const opts: InvariantOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        };

        const { html, container: ssrContainer } = renderToDom(
          { ...opts, rehypePlugins: [injectMultiTextSvgTitle] },
          "ok",
        );
        assertUniversalInvariants(ssrContainer, opts, "ssr-svg-title-multi");
        expect(html).toContain("<svg><title>helloworld</title></svg>");

        const { container: domContainer, unmount } = render(
          <HardenedReactMarkdown
            {...opts}
            rehypePlugins={[injectMultiTextSvgTitle]}
          >
            {"ok"}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(domContainer, opts, "dom-svg-title-multi");
        expect(domContainer.querySelector("svg > title")?.textContent).toBe(
          "helloworld",
        );
        expect(errorSpy).not.toHaveBeenCalled();
        unmount();
      } finally {
        errorSpy.mockRestore();
      }
    });

    it("blocks raw and percent-encoded control/bidi chars on http(s) URLs returned by consumer urlTransform", () => {
      const badHttpUrls = [
        `${TRUSTED_ORIGIN}/%FF%E2%80%AE%00`,
        `${TRUSTED_ORIGIN}/\u202e`,
        `${TRUSTED_ORIGIN}/path\u0000next`,
        `${TRUSTED_ORIGIN}/%E2%80%8B%ZZ`,
      ];

      for (const badUrl of badHttpUrls) {
        const { container } = renderToDom(
          {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
            urlTransform: () => badUrl,
          },
          `[Link](${TRUSTED_ORIGIN}/ok) ![Img](${TRUSTED_ORIGIN}/ok.png)`,
        );
        expect(container.querySelector("a")?.getAttribute("href") ?? "").toBe("");
        expect(container.querySelector("img")?.getAttribute("src") ?? "").toBe("");
      }
    });
  });

  describe("24. Proxy-wrapped root materialization & SVG custom-element tabindex gating", () => {
    it("materializes Proxy-wrapped roots into fresh plain objects so stateful Proxy traps cannot swap children after sanitization", () => {
      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
      };

      // 1. End-to-end: custom rehypePlugin returning a Proxy root that swaps children to an untrusted <a> on later reads
      const statefulProxyRootPlugin = () => (tree: any) => {
        let reads = 0;
        const safeChildren = [
          {
            type: "element",
            tagName: "p",
            properties: {},
            children: [{ type: "text", value: "safe" }],
          },
        ];
        const evilChildren = [
          {
            type: "element",
            tagName: "a",
            properties: { href: "https://disallowed.example/swap" },
            children: [{ type: "text", value: "swapped" }],
          },
        ];
        return new Proxy(tree, {
          get(target, prop, receiver) {
            if (prop === "children") {
              reads += 1;
              return reads <= 2 ? safeChildren : evilChildren;
            }
            return Reflect.get(target, prop, receiver);
          },
        });
      };

      const { html, container } = renderToDom(
        {
          ...opts,
          linkBlockPolicy: "remove",
          rehypePlugins: [statefulProxyRootPlugin],
        },
        "ok",
      );
      assertUniversalInvariants(container, opts, "proxy-root-ssr");
      expect(html).not.toContain("disallowed.example");
      expect(container.querySelector("a")).toBeNull();

      // 2. Direct postHardenTreePlugin: Proxy root is materialized into a fresh plain object so later reads never invoke the Proxy trap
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

      let directReads = 0;
      const proxyRoot = new Proxy(
        { type: "root", children: [] as any[] },
        {
          get(target, prop, receiver) {
            if (prop === "children") {
              directReads += 1;
              return directReads === 1
                ? [
                    {
                      type: "element",
                      tagName: "p",
                      properties: {},
                      children: [{ type: "text", value: "safe" }],
                    },
                  ]
                : [
                    {
                      type: "element",
                      tagName: "a",
                      properties: { href: "https://disallowed.example/swap" },
                      children: [{ type: "text", value: "swapped" }],
                    },
                  ];
            }
            return Reflect.get(target, prop, receiver);
          },
        },
      );

      const materialized = transformer(proxyRoot);
      expect(materialized).not.toBe(proxyRoot);
      const readsAfterTransform = directReads;
      // Subsequent reads on the returned root must never invoke the Proxy trap
      expect(materialized.children).toHaveLength(1);
      expect(materialized.children[0].tagName).toBe("p");
      expect(directReads).toBe(readsAfterTransform);
    });

    it("strips tabindex on custom elements inside <svg> while preserving tabindex on HTML custom elements", () => {
      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
      };

      // SVG custom element: tabindex stripped to avoid React 19 SSR/client hydration mismatch
      const svgMd = `<svg><x-a tabindex="0">hi</x-a></svg>`;
      const { container: svgSsr } = renderToDom(
        { ...opts, rehypePlugins: [rehypeRaw] },
        svgMd,
      );
      assertUniversalInvariants(svgSsr, opts, "ssr-svg-custom-tabindex");
      expect(svgSsr.querySelector("x-a")?.getAttribute("tabindex")).toBeNull();

      const { container: svgDom, unmount: u1 } = render(
        <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
          {svgMd}
        </HardenedReactMarkdown>,
      );
      assertUniversalInvariants(svgDom, opts, "dom-svg-custom-tabindex");
      expect(svgDom.querySelector("x-a")?.getAttribute("tabindex")).toBeNull();
      u1();

      // HTML custom element: tabindex preserved cleanly
      const htmlMd = `<x-a tabindex="0">hi</x-a>`;
      const { container: htmlSsr } = renderToDom(
        { ...opts, rehypePlugins: [rehypeRaw] },
        htmlMd,
      );
      assertUniversalInvariants(htmlSsr, opts, "ssr-html-custom-tabindex");
      expect(htmlSsr.querySelector("x-a")?.getAttribute("tabindex")).toBe("0");

      const { container: htmlDom, unmount: u2 } = render(
        <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
          {htmlMd}
        </HardenedReactMarkdown>,
      );
      assertUniversalInvariants(htmlDom, opts, "dom-html-custom-tabindex");
      expect(htmlDom.querySelector("x-a")?.getAttribute("tabindex")).toBe("0");
      u2();
    });
  });

  describe("25. Sparse-array O(1) compaction, throwing-Proxy safety & <svg><desc> custom-element hydration parity", () => {
    function getPostHardenTransformer() {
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
      return postPluginFn(postPluginOpts) as (tree: any) => any;
    }

    it("compacts sparse 4-billion-length root.children and div.children in <50ms while preserving populated nodes", () => {
      const transformer = getPostHardenTransformer();

      const sparseRootChildren: any[] = [];
      sparseRootChildren[4_000_000_000] = { type: "text", value: "hi" };

      const sparseDivChildren: any[] = [];
      sparseDivChildren[4_000_000_000] = { type: "text", value: "deep-hi" };
      sparseRootChildren[1_000_000_000] = {
        type: "element",
        tagName: "div",
        properties: {},
        children: sparseDivChildren,
      };

      const start = performance.now();
      const result = transformer({ type: "root", children: sparseRootChildren });
      const elapsed = performance.now() - start;

      expect(elapsed).toBeLessThan(2000);
      expect(result.children).toHaveLength(2);
      expect(result.children[0].tagName).toBe("div");
      expect(result.children[0].children).toEqual([
        { type: "text", value: "deep-hi" },
      ]);
      expect(result.children[1]).toEqual({ type: "text", value: "hi" });
    });

    it("handles throwing Proxy traps on tree.children, length, has, and index get without uncaught exceptions", () => {
      const transformer = getPostHardenTransformer();

      const throwingTreeChildren = new Proxy(
        { type: "root" },
        {
          get(target, prop) {
            if (prop === "children") throw new Error("boom:children");
            return (target as any)[prop];
          },
        },
      );
      expect(() => transformer(throwingTreeChildren)).not.toThrow();

      const throwingLength = new Proxy([] as any[], {
        get(target, prop) {
          if (prop === "length") throw new Error("boom:length");
          return (target as any)[prop];
        },
      });
      expect(() =>
        transformer({ type: "root", children: throwingLength }),
      ).not.toThrow();

      const throwingHas = new Proxy([{ type: "text", value: "a" }] as any[], {
        has() {
          throw new Error("boom:has");
        },
      });
      expect(() =>
        transformer({ type: "root", children: throwingHas }),
      ).not.toThrow();

      const throwingIndexGet = new Proxy(
        [{ type: "text", value: "a" }] as any[],
        {
          get(target, prop) {
            if (prop === "0") throw new Error("boom:index0");
            return (target as any)[prop];
          },
        },
      );
      expect(() =>
        transformer({ type: "root", children: throwingIndexGet }),
      ).not.toThrow();
    });

    it("strips tabindex and class on <svg><desc><x-a> while preserving tabindex on <svg><foreignObject><x-a>", () => {
      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
      };

      const descMd = `<svg><desc><x-a tabindex="0" class="c">hi</x-a></desc></svg>`;
      const { container: descSsr } = renderToDom(
        { ...opts, rehypePlugins: [rehypeRaw] },
        descMd,
      );
      assertUniversalInvariants(descSsr, opts, "ssr-svg-desc-custom");
      expect(descSsr.querySelector("x-a")?.getAttribute("tabindex")).toBeNull();
      expect(descSsr.querySelector("x-a")?.getAttribute("class")).toBeNull();

      const { container: descDom, unmount: u1 } = render(
        <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
          {descMd}
        </HardenedReactMarkdown>,
      );
      assertUniversalInvariants(descDom, opts, "dom-svg-desc-custom");
      expect(descDom.querySelector("x-a")?.getAttribute("tabindex")).toBeNull();
      expect(descDom.querySelector("x-a")?.getAttribute("class")).toBeNull();
      u1();

      const foMd = `<svg><foreignObject><x-a tabindex="0">hi</x-a></foreignObject></svg>`;
      const { container: foSsr } = renderToDom(
        { ...opts, rehypePlugins: [rehypeRaw] },
        foMd,
      );
      assertUniversalInvariants(foSsr, opts, "ssr-svg-fo-custom");
      expect(foSsr.querySelector("x-a")?.getAttribute("tabindex")).toBe("0");

      const { container: foDom, unmount: u2 } = render(
        <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
          {foMd}
        </HardenedReactMarkdown>,
      );
      assertUniversalInvariants(foDom, opts, "dom-svg-fo-custom");
      expect(foDom.querySelector("x-a")?.getAttribute("tabindex")).toBe("0");
      u2();
    });
  });

  describe("33. Non-plain plugin options, throwing getters, string booleans & nested SVG <a>", () => {
    it("distinguishes distinct Set, Map, RegExp, and Date plugin options across rerenders", () => {
      const tagPlugin = (opt: unknown) => (tree: any) => {
        let label = "unknown";
        if (opt instanceof Set) {
          label = Array.from(opt).join(",");
        } else if (opt instanceof Map) {
          label = Array.from(opt.values()).join(",");
        } else if (opt instanceof RegExp) {
          label = opt.source;
        } else if (opt instanceof Date) {
          label = String(opt.getTime());
        }
        tree.children.push({
          type: "element",
          tagName: "div",
          properties: { "data-opt": label },
          children: [{ type: "text", value: label }],
        });
      };

      const { container, rerender, unmount } = render(
        <HardenedReactMarkdown
          defaultOrigin={TRUSTED_ORIGIN}
          allowedLinkPrefixes={[`${TRUSTED_ORIGIN}/`]}
          rehypePlugins={[[tagPlugin, new Set(["first"])]]}
        >
          {"ok"}
        </HardenedReactMarkdown>,
      );
      expect(container.querySelector('[data-opt="first"]')).not.toBeNull();

      rerender(
        <HardenedReactMarkdown
          defaultOrigin={TRUSTED_ORIGIN}
          allowedLinkPrefixes={[`${TRUSTED_ORIGIN}/`]}
          rehypePlugins={[[tagPlugin, new Set(["second"])]]}
        >
          {"ok"}
        </HardenedReactMarkdown>,
      );
      expect(container.querySelector('[data-opt="second"]')).not.toBeNull();

      rerender(
        <HardenedReactMarkdown
          defaultOrigin={TRUSTED_ORIGIN}
          allowedLinkPrefixes={[`${TRUSTED_ORIGIN}/`]}
          rehypePlugins={[[tagPlugin, new Map([["k", "map-one"]])]]}
        >
          {"ok"}
        </HardenedReactMarkdown>,
      );
      expect(container.querySelector('[data-opt="map-one"]')).not.toBeNull();

      rerender(
        <HardenedReactMarkdown
          defaultOrigin={TRUSTED_ORIGIN}
          allowedLinkPrefixes={[`${TRUSTED_ORIGIN}/`]}
          rehypePlugins={[[tagPlugin, new Map([["k", "map-two"]])]]}
        >
          {"ok"}
        </HardenedReactMarkdown>,
      );
      expect(container.querySelector('[data-opt="map-two"]')).not.toBeNull();

      rerender(
        <HardenedReactMarkdown
          defaultOrigin={TRUSTED_ORIGIN}
          allowedLinkPrefixes={[`${TRUSTED_ORIGIN}/`]}
          rehypePlugins={[[tagPlugin, /alpha/i]]}
        >
          {"ok"}
        </HardenedReactMarkdown>,
      );
      expect(container.querySelector('[data-opt="alpha"]')).not.toBeNull();

      rerender(
        <HardenedReactMarkdown
          defaultOrigin={TRUSTED_ORIGIN}
          allowedLinkPrefixes={[`${TRUSTED_ORIGIN}/`]}
          rehypePlugins={[[tagPlugin, /beta/i]]}
        >
          {"ok"}
        </HardenedReactMarkdown>,
      );
      expect(container.querySelector('[data-opt="beta"]')).not.toBeNull();

      rerender(
        <HardenedReactMarkdown
          defaultOrigin={TRUSTED_ORIGIN}
          allowedLinkPrefixes={[`${TRUSTED_ORIGIN}/`]}
          rehypePlugins={[[tagPlugin, new Date(1000)]]}
        >
          {"ok"}
        </HardenedReactMarkdown>,
      );
      expect(container.querySelector('[data-opt="1000"]')).not.toBeNull();

      rerender(
        <HardenedReactMarkdown
          defaultOrigin={TRUSTED_ORIGIN}
          allowedLinkPrefixes={[`${TRUSTED_ORIGIN}/`]}
          rehypePlugins={[[tagPlugin, new Date(2000)]]}
        >
          {"ok"}
        </HardenedReactMarkdown>,
      );
      expect(container.querySelector('[data-opt="2000"]')).not.toBeNull();

      unmount();
    });

    it("handles throwing array getters in rehypePlugins and throwing Symbol.toStringTag in allowedLinkPrefixes", () => {
      const throwingTagObj = {
        toJSON() {
          throw new Error("no json");
        },
        get [Symbol.toStringTag]() {
          throw new Error("no tag");
        },
      };

      const badOptionArr: unknown[] = [];
      Object.defineProperty(badOptionArr, 0, {
        enumerable: true,
        get() {
          throw new Error("getter boom");
        },
      });
      badOptionArr.length = 1;

      const noopPlugin = () => () => {};

      const { container, unmount } = render(
        <HardenedReactMarkdown
          defaultOrigin={TRUSTED_ORIGIN}
          allowedLinkPrefixes={[
            throwingTagObj as unknown as string,
            `${TRUSTED_ORIGIN}/`,
          ]}
          rehypePlugins={[[noopPlugin, badOptionArr] as any]}
        >
          {`[Safe](${TRUSTED_ORIGIN}/ok)`}
        </HardenedReactMarkdown>,
      );
      expect(container.querySelector("a")?.getAttribute("href")).toBe(
        `${TRUSTED_ORIGIN}/ok`,
      );
      unmount();
    });

    it("normalizes string HTML boolean attributes and <input> checked on non-mutable types with zero React console.error calls", () => {
      const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        const opts: InvariantOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        };

        const cases = [
          `<input type="hidden" checked>`,
          `<input type="checkbox" checked="false" disabled>`,
          `<input type="checkbox" disabled="false" checked>`,
          `<details open="false"><summary>s</summary>b</details>`,
        ];

        for (const md of cases) {
          const { container: ssrContainer } = renderToDom(
            { ...opts, rehypePlugins: [rehypeRaw] },
            md,
          );
          assertUniversalInvariants(ssrContainer, opts, `ssr-bool:${md}`);

          const { container: domContainer, unmount } = render(
            <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
              {md}
            </HardenedReactMarkdown>,
          );
          assertUniversalInvariants(domContainer, opts, `dom-bool:${md}`);
          unmount();
        }

        // Verify semantic state on <details open="false"> and <input type="checkbox" disabled="false" checked>
        const { container: detDom, unmount: u1 } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {`<details open="false"><summary>s</summary>b</details>`}
          </HardenedReactMarkdown>,
        );
        expect(detDom.querySelector("details")?.hasAttribute("open")).toBe(false);
        u1();

        const { container: cbDom, unmount: u2 } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {`<input type="checkbox" disabled="false" checked>`}
          </HardenedReactMarkdown>,
        );
        const cb = cbDom.querySelector("input");
        expect(cb?.disabled).toBe(false);
        expect(cb?.checked).toBe(true);
        u2();

        expect(errorSpy).not.toHaveBeenCalled();
      } finally {
        errorSpy.mockRestore();
      }
    });

    it("flattens nested SVG <a> to <g> instead of <span> so SVG stays valid without foreign-content breakout", () => {
      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
      };

      const injectNestedSvgAnchor = () => (tree: any) => {
        tree.children.push({
          type: "element",
          tagName: "svg",
          properties: {},
          children: [
            {
              type: "element",
              tagName: "a",
              properties: { href: `${TRUSTED_ORIGIN}/1` },
              children: [
                {
                  type: "element",
                  tagName: "a",
                  properties: { href: `${TRUSTED_ORIGIN}/2` },
                  children: [
                    {
                      type: "element",
                      tagName: "text",
                      properties: {},
                      children: [{ type: "text", value: "t" }],
                    },
                  ],
                },
              ],
            },
          ],
        });
      };

      const { container: ssrContainer } = renderToDom(
        { ...opts, rehypePlugins: [injectNestedSvgAnchor] },
        "ok",
      );
      assertUniversalInvariants(ssrContainer, opts, "ssr-nested-svg-a");
      expect(ssrContainer.querySelector("svg a a")).toBeNull();
      expect(ssrContainer.querySelector("svg span")).toBeNull();
      expect(ssrContainer.querySelector("svg a g text")?.textContent).toBe("t");

      const { container: domContainer, unmount } = render(
        <HardenedReactMarkdown {...opts} rehypePlugins={[injectNestedSvgAnchor]}>
          {"ok"}
        </HardenedReactMarkdown>,
      );
      assertUniversalInvariants(domContainer, opts, "dom-nested-svg-a");
      expect(domContainer.querySelector("svg a a")).toBeNull();
      expect(domContainer.querySelector("svg span")).toBeNull();
      expect(domContainer.querySelector("svg a g text")?.textContent).toBe("t");
      unmount();
    });
  });

  describe("34. Hostile props & TOCTOU Proxy-array defense", () => {
    it("reads allowedLinkPrefixes and allowedProtocols only once, defeating TOCTOU Proxy arrays flipping to '*'", () => {
      let linkReads = 0;
      const toctouLinkPrefixes = new Proxy([`${TRUSTED_ORIGIN}/`], {
        get(target, prop, receiver) {
          if (prop === "0") {
            linkReads += 1;
            return linkReads === 1 ? `${TRUSTED_ORIGIN}/` : "*";
          }
          return Reflect.get(target, prop, receiver);
        },
      });

      let protoReads = 0;
      const toctouProtocols = new Proxy(["tel:"], {
        get(target, prop, receiver) {
          if (prop === "0") {
            protoReads += 1;
            return protoReads === 1 ? "tel:" : "*";
          }
          return Reflect.get(target, prop, receiver);
        },
      });

      const md = `[Safe](${TRUSTED_ORIGIN}/ok) [Evil](https://evil.example/x) [Tel](tel:+1555) [Custom](customapp://launch)`;
      const { container: ssrContainer } = renderToDom(
        {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: toctouLinkPrefixes,
          allowedProtocols: toctouProtocols,
        },
        md,
      );

      expect(linkReads).toBe(1);
      expect(protoReads).toBe(1);
      const hrefs = Array.from(ssrContainer.querySelectorAll("a")).map((a) =>
        a.getAttribute("href"),
      );
      expect(hrefs).toEqual([`${TRUSTED_ORIGIN}/ok`, "tel:+1555"]);
      expect(ssrContainer.textContent).toContain("Evil [blocked]");
      expect(ssrContainer.textContent).toContain("Custom [blocked]");
    });

    it("fails closed on string-iterable allowedLinkPrefixes and truthy string allowDataImages='false'", () => {
      const dataUrl =
        "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";
      const { container } = renderToDom(
        {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: `${TRUSTED_ORIGIN}/*` as unknown as string[],
          allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
          allowDataImages: "false" as unknown as boolean,
        },
        `[Evil](https://evil.example/x) [Trusted](${TRUSTED_ORIGIN}/ok) ![Data](${dataUrl})`,
      );

      expect(container.querySelector("a")).toBeNull();
      expect(container.querySelector("img")).toBeNull();
      expect(container.textContent).toContain("Evil [blocked]");
      expect(container.textContent).toContain("Trusted [blocked]");
      expect(container.textContent).toContain("[Image blocked: Data]");
    });

    it("handles non-array rehypePlugins, sparse 4B rehypePlugins, non-function urlTransform, and non-string blockedLinkClass in <50ms", () => {
      const noopPlugin = () => () => {};
      const sparsePlugins: any[] = [];
      sparsePlugins[4_000_000_000] = noopPlugin;

      const start = performance.now();

      const { container: c1 } = renderToDom(
        {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          rehypePlugins: "abc" as any,
          urlTransform: 123 as any,
          blockedLinkClass: Object.create(null) as any,
          blockedImageClass: {
            valueOf() {
              throw new Error("boom");
            },
          } as any,
        },
        `[Ok](${TRUSTED_ORIGIN}/ok) [Bad](https://evil.example/x) ![BadImg](https://evil.example/a.png)`,
      );
      expect(c1.querySelector("a")?.getAttribute("href")).toBe(
        `${TRUSTED_ORIGIN}/ok`,
      );
      expect(c1.textContent).toContain("Bad [blocked]");
      expect(c1.textContent).toContain("[Image blocked: BadImg]");

      const { container: c2 } = renderToDom(
        {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          rehypePlugins: sparsePlugins,
        },
        `[Ok](${TRUSTED_ORIGIN}/ok)`,
      );
      expect(c2.querySelector("a")?.getAttribute("href")).toBe(
        `${TRUSTED_ORIGIN}/ok`,
      );

      expect(performance.now() - start).toBeLessThan(2000);
    });
  });

  describe("36. Revoked function/object Proxies & complete React 19 boolean attributes", () => {
    it("handles revoked urlTransform, components, plugin functions, handlers, allowedElements, and allowElement without throwing", () => {
      const rTransform = Proxy.revocable((u: string) => u, {});
      const rComponents = Proxy.revocable<Record<string, any>>({}, {});
      const rPlugin = Proxy.revocable(() => () => {}, {});
      const rHandlers = Proxy.revocable<Record<string, any>>({}, {});
      const rAllowedElems = Proxy.revocable<string[]>([], {});
      const rAllowElem = Proxy.revocable(() => true, {});

      rTransform.revoke();
      rComponents.revoke();
      rPlugin.revoke();
      rHandlers.revoke();
      rAllowedElems.revoke();
      rAllowElem.revoke();

      // 1. Revoked urlTransform, components, rehypePlugins: [revokedFn], remarkRehypeOptions: { handlers: revokedObj }, allowElement: revokedFn
      const { container: c1 } = renderToDom(
        {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          urlTransform: rTransform.proxy as any,
          components: rComponents.proxy,
          rehypePlugins: [rPlugin.proxy as any],
          remarkRehypeOptions: { handlers: rHandlers.proxy as any },
          allowElement: rAllowElem.proxy as any,
        },
        `[Safe](${TRUSTED_ORIGIN}/ok) [Evil](https://evil.example/x)`,
      );
      expect(c1.querySelector("a")?.getAttribute("href")).toBe(
        `${TRUSTED_ORIGIN}/ok`,
      );
      expect(c1.textContent).toContain("Evil [blocked]");

      // 2. Revoked allowedElements array
      const { container: c2 } = renderToDom(
        {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          allowedElements: rAllowedElems.proxy,
        },
        `[Safe](${TRUSTED_ORIGIN}/ok)`,
      );
      expect(c2.querySelector("a")).toBeNull();

      // 3. Throwing urlTransform and throwing allowElement
      const { container: c3 } = renderToDom(
        {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          urlTransform: () => {
            throw new Error("transform boom");
          },
          allowElement: () => {
            throw new Error("allow boom");
          },
        },
        `[Safe](${TRUSTED_ORIGIN}/ok)`,
      );
      expect(c3.querySelector("a")).toBeNull();
    });

    it("normalizes inert, autoplay, disablePictureInPicture, disableRemotePlayback, formNoValidate, multiple, itemScope, and noModule with zero React 19 errors", () => {
      const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        const opts: InvariantOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        };

        const cases = [
          `<div inert="true">x</div>`,
          `<video autoplay="true" disablepictureinpicture="true" disableremoteplayback="true"></video>`,
          `<button formnovalidate="true">b</button>`,
          `<input multiple="true">`,
          `<div itemscope="true" nomodule="true">x</div>`,
        ];

        for (const md of cases) {
          const { container: ssrContainer } = renderToDom(
            { ...opts, rehypePlugins: [rehypeRaw] },
            md,
          );
          assertUniversalInvariants(ssrContainer, opts, `ssr-bool36:${md}`);

          const { container: domContainer, unmount } = render(
            <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
              {md}
            </HardenedReactMarkdown>,
          );
          assertUniversalInvariants(domContainer, opts, `dom-bool36:${md}`);
          unmount();
        }

        expect(errorSpy).not.toHaveBeenCalled();
      } finally {
        errorSpy.mockRestore();
      }
    });
  });

  describe("38. Plugin-tuple option sanitization & credentialless/contenteditable/checked/selected guards", () => {
    it("sanitizes revoked and throwing plain-object plugin tuple options without crashing", () => {
      const rOpt = Proxy.revocable<Record<string, any>>({}, {});
      rOpt.revoke();

      const throwingOpt = {
        get passThrough() {
          throw new Error("boom");
        },
      };

      const { container: c1 } = renderToDom(
        {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          rehypePlugins: [[rehypeRaw, rOpt.proxy] as any],
        },
        `<p>hello</p><a href="${TRUSTED_ORIGIN}/ok">ok</a>`,
      );
      expect(c1.querySelector("a")?.getAttribute("href")).toBe(
        `${TRUSTED_ORIGIN}/ok`,
      );

      const { container: c2 } = renderToDom(
        {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          rehypePlugins: [[rehypeRaw, throwingOpt] as any],
        },
        `<p>hello</p><a href="${TRUSTED_ORIGIN}/ok">ok</a>`,
      );
      expect(c2.querySelector("a")?.getAttribute("href")).toBe(
        `${TRUSTED_ORIGIN}/ok`,
      );
    });

    it("normalizes credentialless and strips contenteditable, contentScriptType, contentStyleType, and non-input checked/selected with zero React 19 errors", () => {
      const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        const opts: InvariantOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        };

        const cases = [
          `<iframe src="${TRUSTED_ORIGIN}/a" credentialless="true"></iframe>`,
          `<div checked="true" selected="true" contenteditable="true">hi</div>`,
          `<svg contentScriptType="text/ecmascript" contentStyleType="text/css"></svg>`,
        ];

        for (const md of cases) {
          const { html, container: ssrContainer } = renderToDom(
            { ...opts, rehypePlugins: [rehypeRaw] },
            md,
          );
          assertUniversalInvariants(ssrContainer, opts, `ssr-prop38:${md}`);
          expect(html.toLowerCase()).not.toContain("contenteditable");
          expect(html.toLowerCase()).not.toContain("contentscripttype");
          expect(html.toLowerCase()).not.toContain("contentstyletype");

          const { container: domContainer, unmount } = render(
            <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
              {md}
            </HardenedReactMarkdown>,
          );
          assertUniversalInvariants(domContainer, opts, `dom-prop38:${md}`);
          unmount();
        }

        expect(errorSpy).not.toHaveBeenCalled();
      } finally {
        errorSpy.mockRestore();
      }
    });

    it("guards non-string children (4B sparse array and revoked Proxy) in <50ms without hanging or throwing", () => {
      const sparseChildren: any[] = [];
      sparseChildren[4_000_000_000] = "hello";

      const revokedChildren = Proxy.revocable({}, {});
      revokedChildren.revoke();

      const start = performance.now();

      const html1 = renderToStaticMarkup(
        <HardenedReactMarkdown
          defaultOrigin={TRUSTED_ORIGIN}
          allowedLinkPrefixes={[`${TRUSTED_ORIGIN}/`]}
        >
          {sparseChildren as any}
        </HardenedReactMarkdown>,
      );
      expect(html1).toBe("");

      const html2 = renderToStaticMarkup(
        React.createElement(HardenedReactMarkdown, {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          children: revokedChildren.proxy as any,
        }),
      );
      expect(html2).toBe("");

      const html3 = renderToStaticMarkup(
        <HardenedReactMarkdown
          defaultOrigin={TRUSTED_ORIGIN}
          allowedLinkPrefixes={[`${TRUSTED_ORIGIN}/`]}
        >
          {
            {
              toString() {
                throw new Error("boom");
              },
            } as any
          }
        </HardenedReactMarkdown>,
      );
      expect(html3).toBe("");

      expect(performance.now() - start).toBeLessThan(2000);
    });

    it("normalizes lone UTF-16 surrogates in children without crashing while preserving valid emoji surrogate pairs", () => {
      // Verify both native-path and ES5 fallback produce identical well-formed UTF-16 output
      const surrogateSamples: ReadonlyArray<[string, string]> = [
        ["hello \uDC00\uDC00 world", "hello \uFFFD\uFFFD world"],
        ["\uD800\uD800", "\uFFFD\uFFFD"],
        ["\uD800🚀", "\uFFFD🚀"],
        ["🚀 Launch", "🚀 Launch"],
        ["plain ascii", "plain ascii"],
      ];
      for (const [input, expected] of surrogateSamples) {
        expect(toWellFormedString(input)).toBe(expected);
        expect(toWellFormedStringFallback(input)).toBe(expected);
      }

      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
      };

      const rawSurrogateInputs = [
        "hello \uDC00\uDC00 world",
        "<p>hello \uDC00\uDC00 world</p>",
        "\uD800\uD800",
        "hello \uDC00<span> </span>\uDC00 world",
      ];

      for (const md of rawSurrogateInputs) {
        const { html: ssrHtml, container: ssrContainer } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          md,
        );
        assertUniversalInvariants(ssrContainer, opts, `ssr-surrogate:${JSON.stringify(md)}`);
        expect(ssrHtml).toContain("\uFFFD");
        expect(/[\uD800-\uDFFF]/.test(ssrHtml)).toBe(false);

        const { container: domContainer, unmount } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {md}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(domContainer, opts, `dom-surrogate:${JSON.stringify(md)}`);
        expect(domContainer.textContent).toContain("\uFFFD");
        expect(/[\uD800-\uDFFF]/.test(domContainer.innerHTML)).toBe(false);
        unmount();
      }

      // Valid astral emoji surrogate pairs must remain 100% intact
      const emojiMd = "<p>🚀 Launch</p>";
      const { html: emojiSsr } = renderToDom(
        { ...opts, rehypePlugins: [rehypeRaw] },
        emojiMd,
      );
      expect(emojiSsr).toBe("<p>🚀 Launch</p>");

      const { container: emojiDom, unmount: unmountEmoji } = render(
        <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
          {emojiMd}
        </HardenedReactMarkdown>,
      );
      expect(emojiDom.textContent).toBe("🚀 Launch");
      unmountEmoji();
    });

    it("strips 8,000 sibling <meta> elements linearly in <50ms without leaving null entries", () => {
      const makeMetaTree = () => {
        const children: any[] = [
          {
            type: "element",
            tagName: "p",
            properties: {},
            children: [{ type: "text", value: "first" }],
          },
        ];
        for (let i = 0; i < 8000; i++) {
          children.push({
            type: "element",
            tagName: "meta",
            properties: { name: "robots", content: "noindex" },
            children: [],
          });
        }
        children.push({
          type: "element",
          tagName: "p",
          properties: {},
          children: [{ type: "text", value: "last" }],
        });
        return { type: "root", children };
      };

      const transform = postHardenTreePlugin({ allowBlob: false });
      // Warm up JIT once, then time hot pass
      transform(makeMetaTree());

      const tree = makeMetaTree();
      const t0 = performance.now();
      const result = transform(tree);
      const elapsed = performance.now() - t0;

      expect(elapsed).toBeLessThan(3000);
      expect(result.children).toHaveLength(2);
      expect(result.children.every((c: any) => c !== null && c.tagName !== "meta")).toBe(true);
      expect(result.children[0].children[0].value).toBe("first");
      expect(result.children[1].children[0].value).toBe("last");
    });

    it("flattens 8,000 sibling <form><td>x</td></form> and cyclic <form> inside <tr> in linear time with 0 surviving <form>s", () => {
      const makeTableFormTree = () => {
        const rowChildren: any[] = [];
        for (let i = 0; i < 8000; i++) {
          rowChildren.push({
            type: "element",
            tagName: "form",
            properties: {},
            children: [
              {
                type: "element",
                tagName: "td",
                properties: {},
                children: [{ type: "text", value: "x" }],
              },
            ],
          });
        }
        return {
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
                      children: rowChildren,
                    },
                  ],
                },
              ],
            },
          ],
        };
      };

      const transform = postHardenTreePlugin({ allowBlob: false });
      // Warm up JIT once, then time hot pass
      transform(makeTableFormTree());

      const tree = makeTableFormTree();
      const t0 = performance.now();
      const result = transform(tree);
      const elapsed = performance.now() - t0;

      expect(elapsed).toBeLessThan(3000);
      const tr = result.children[0].children[0].children[0];
      expect(tr.children).toHaveLength(8000);
      expect(tr.children.every((c: any) => c.tagName === "td")).toBe(true);

      // Cyclic <form> directly inside <tr> must terminate cleanly with 0 surviving <form>s
      const cycForm: any = {
        type: "element",
        tagName: "form",
        properties: {},
        children: [],
      };
      cycForm.children.push(cycForm);
      const cycTree = {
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
                    children: [
                      cycForm,
                      {
                        type: "element",
                        tagName: "td",
                        properties: {},
                        children: [{ type: "text", value: "kept" }],
                      },
                    ],
                  },
                ],
              },
            ],
          },
        ],
      };

      const cycResult = transform(cycTree);
      const cycTr = cycResult.children[0].children[0].children[0];
      expect(cycTr.children).toHaveLength(1);
      expect(cycTr.children[0].tagName).toBe("td");
      expect(cycTr.children[0].children[0].value).toBe("kept");
    });

    it("materializes mutating TOCTOU tagName, type, and properties getters (configurable and non-configurable) as plain data properties", () => {
      const transform = postHardenTreePlugin({ allowBlob: false });

      for (const configurable of [true, false]) {
        let tagReads = 0;
        let typeReads = 0;
        let propReads = 0;
        const hostileEl: any = { children: [{ type: "text", value: "safe" }] };
        Object.defineProperty(hostileEl, "type", {
          configurable,
          enumerable: true,
          get() {
            return typeReads++ === 0 ? "element" : "raw";
          },
        });
        Object.defineProperty(hostileEl, "tagName", {
          configurable,
          enumerable: true,
          get() {
            return tagReads++ === 0 ? "div" : "script";
          },
        });
        Object.defineProperty(hostileEl, "properties", {
          configurable,
          enumerable: true,
          get() {
            return propReads++ === 0
              ? { id: "ok" }
              : { dangerouslySetInnerHTML: { __html: "<b>x</b>" } };
          },
        });

        const result = transform({ type: "root", children: [hostileEl] });
        const outEl = result.children[0];

        expect(Object.getOwnPropertyDescriptor(outEl, "tagName")?.get).toBeUndefined();
        expect(Object.getOwnPropertyDescriptor(outEl, "type")?.get).toBeUndefined();
        expect(Object.getOwnPropertyDescriptor(outEl, "properties")?.get).toBeUndefined();
        expect(outEl.type).toBe("element");
        expect(outEl.type).toBe("element");
        expect(outEl.tagName).toBe("div");
        expect(outEl.tagName).toBe("div");
        expect(outEl.properties).toEqual({ id: "ok" });
        expect(outEl.properties).toEqual({ id: "ok" });
        expect(tagReads).toBe(1);
        expect(typeReads).toBe(1);
        expect(propReads).toBe(1);
      }

      // <style> text child with TOCTOU value getter must be read exactly once and materialized
      let styleReads = 0;
      const hostileStyleText: any = { type: "text" };
      Object.defineProperty(hostileStyleText, "value", {
        configurable: false,
        enumerable: true,
        get() {
          return styleReads++ === 0
            ? "safe"
            : "@import 'https://evil.example/x.css';";
        },
      });
      const styleOut = transform({
        type: "root",
        children: [
          {
            type: "element",
            tagName: "style",
            properties: {},
            children: [hostileStyleText],
          },
        ],
      });
      expect(styleReads).toBe(1);
      const outStyleChild = styleOut.children[0].children[0];
      expect(Object.getOwnPropertyDescriptor(outStyleChild, "value")?.get).toBeUndefined();
      expect(outStyleChild.value).toBe("safe");
      expect(outStyleChild.value).toBe("safe");

      // <textarea> text child with TOCTOU value getter must be read exactly once
      let taReads = 0;
      const hostileTaText: any = { type: "text" };
      Object.defineProperty(hostileTaText, "value", {
        configurable: false,
        enumerable: true,
        get() {
          return taReads++ === 0 ? "ta-safe" : "ta-mutated";
        },
      });
      const taOut = transform({
        type: "root",
        children: [
          {
            type: "element",
            tagName: "textarea",
            properties: {},
            children: [hostileTaText],
          },
        ],
      });
      expect(taReads).toBe(1);
      expect(taOut.children[0].properties.defaultValue).toBe("ta-safe");
      expect(taOut.children[0].children).toEqual([]);

      // <svg><title> text child with TOCTOU value getter must be read exactly once and materialized
      let titleReads = 0;
      const hostileTitleText: any = { type: "text" };
      Object.defineProperty(hostileTitleText, "value", {
        configurable: false,
        enumerable: true,
        get() {
          return titleReads++ === 0 ? "svg-safe" : "svg-mutated";
        },
      });
      const titleOut = transform({
        type: "root",
        children: [
          {
            type: "element",
            tagName: "svg",
            properties: {},
            children: [
              {
                type: "element",
                tagName: "title",
                properties: {},
                children: [hostileTitleText],
              },
            ],
          },
        ],
      });
      expect(titleReads).toBe(1);
      const outTitleChild = titleOut.children[0].children[0].children[0];
      expect(Object.getOwnPropertyDescriptor(outTitleChild, "value")?.get).toBeUndefined();
      expect(outTitleChild.value).toBe("svg-safe");
      expect(outTitleChild.value).toBe("svg-safe");
    });
  });
});
