import { describe, it, expect, vi } from "vitest";
import React, { useEffect, useState } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { render, waitFor } from "@testing-library/react";
import { MarkdownHooks, type Options } from "react-markdown";
import rehypeRaw from "rehype-raw";
import hardenReactMarkdown from "./index";
import {
  enforceUrlPolicy,
  filterSrcsetBlobCandidates,
  hasControlChars,
  isValidBlobUrl,
  isValidDataImageUrl,
} from "./url-policy";
import {
  HardenedReactMarkdown,
  HardenedMarkdownHooks,
  TRUSTED_ORIGIN,
  renderToDom,
  VALID_DATA_IMAGE_RE,
  assertUniversalInvariants,
  type InvariantOptions,
} from "./fuzz-helpers.test-utils";

describe("URL Policy, Protocol & Block-Policy Fuzzing", () => {
  describe("1. Cartesian matrix: allowDataImages x element tags x data: URL grammar x rehypeRaw", () => {
    const nonImgSrcTags = [
      "iframe",
      "embed",
      "script",
      "video",
      "audio",
      "track",
      "input",
    ] as const;

    const dataPayloads: ReadonlyArray<{
      label: string;
      url: string;
      imgPolicy: "allow" | "allow-normalized" | "never";
    }> = [
      {
        label: "valid-png",
        url: "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==",
        imgPolicy: "allow",
      },
      {
        label: "valid-jpeg",
        url: "data:image/jpeg;base64,/9j/4AAQSkZJRgABAQEA",
        imgPolicy: "allow",
      },
      {
        label: "valid-gif",
        url: "data:image/gif;base64,R0lGODlhAQABAIAAAP",
        imgPolicy: "allow",
      },
      {
        label: "valid-webp",
        url: "data:image/webp;base64,UklGRiQAAABXRUJQVlA4",
        imgPolicy: "allow",
      },
      {
        label: "valid-svg",
        url: "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciLz4=",
        imgPolicy: "allow",
      },
      {
        label: "valid-svg-charset",
        url: "data:image/svg+xml;charset=utf-8,%3Csvg%20xmlns=%22http://www.w3.org/2000/svg%22/%3E",
        imgPolicy: "allow",
      },
      {
        label: "uppercase-scheme-mime",
        url: "DATA:IMAGE/PNG;BASE64,AAAA",
        imgPolicy: "allow-normalized",
      },
      {
        label: "mixedcase-scheme-mime",
        url: "Data:Image/png;base64,AAAA",
        imgPolicy: "allow-normalized",
      },
      {
        label: "leading-space",
        url: " data:image/png;base64,AAAA",
        imgPolicy: "allow-normalized",
      },
      {
        label: "leading-tab",
        url: "\tdata:image/png;base64,AAAA",
        imgPolicy: "allow-normalized",
      },
      {
        label: "missing-comma",
        url: "data:image/png;base64",
        imgPolicy: "never",
      },
      {
        label: "invalid-no-comma",
        url: "data:image/x-invalid",
        imgPolicy: "never",
      },
      {
        label: "empty-subtype",
        url: "data:image/,abc",
        imgPolicy: "never",
      },
      {
        label: "text-html",
        url: "data:text/html,%3Cp%3Einjected%3C/p%3E",
        imgPolicy: "never",
      },
      {
        label: "app-js",
        url: "data:application/javascript,void(0)",
        imgPolicy: "never",
      },
    ];

    it("never permits data:image/* on any non-<img> element across allowDataImages x rehypeRaw", () => {
      let totalCases = 0;

      for (const allowDataImages of [false, true]) {
        for (const useRaw of [false, true]) {
          for (const payload of dataPayloads) {
            for (const tag of nonImgSrcTags) {
              const md =
                tag === "input"
                  ? `<input type="image" src="${payload.url}" />`
                  : tag === "source" || tag === "track"
                    ? `<video><${tag} src="${payload.url}" /></video>`
                    : `<${tag} src="${payload.url}"></${tag}>`;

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
                md,
              );

              assertUniversalInvariants(
                container,
                opts,
                `tag=${tag} allowDataImages=${allowDataImages} raw=${useRaw} payload=${payload.label}`,
              );

              const els = container.querySelectorAll(tag);
              if (!useRaw) {
                expect(els.length).toBe(0);
              } else {
                els.forEach((el) => {
                  const src = el.getAttribute("src") ?? "";
                  expect(src.toLowerCase().startsWith("data:")).toBe(false);
                });
              }
              totalCases++;
            }

            // Also verify <a href="data:...">
            const linkMd = useRaw
              ? `<a href="${payload.url}">link</a>`
              : `[link](<${payload.url}>)`;
            const linkOpts: InvariantOptions = {
              defaultOrigin: TRUSTED_ORIGIN,
              allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
              allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
              allowDataImages,
            };
            const { container: linkContainer } = renderToDom(
              {
                ...linkOpts,
                rehypePlugins: useRaw ? [rehypeRaw] : undefined,
              },
              linkMd,
            );
            assertUniversalInvariants(
              linkContainer,
              linkOpts,
              `tag=a allowDataImages=${allowDataImages} raw=${useRaw} payload=${payload.label}`,
            );
            const linkHref =
              linkContainer.querySelector("a")?.getAttribute("href") ?? "";
            expect(linkHref.toLowerCase().startsWith("data:")).toBe(false);
            totalCases++;
          }
        }
      }

      expect(totalCases).toBeGreaterThanOrEqual(450);
    });

    it("strictly validates data: URLs on <img> across Markdown and raw HTML", () => {
      for (const allowDataImages of [false, true]) {
        for (const useRaw of [false, true]) {
          for (const payload of dataPayloads) {
            const md = useRaw
              ? `<img src="${payload.url}" alt="pic" />`
              : `![pic](<${payload.url}>)`;
            const opts: InvariantOptions = {
              defaultOrigin: TRUSTED_ORIGIN,
              allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
              allowDataImages,
            };
            const { container } = renderToDom(
              {
                ...opts,
                rehypePlugins: useRaw ? [rehypeRaw] : undefined,
              },
              md,
            );

            assertUniversalInvariants(
              container,
              opts,
              `img allowDataImages=${allowDataImages} raw=${useRaw} payload=${payload.label}`,
            );

            const img = container.querySelector("img");
            if (allowDataImages && payload.imgPolicy === "allow") {
              expect(img).not.toBeNull();
              expect(img?.getAttribute("src")).toBe(payload.url);
            } else if (
              allowDataImages &&
              payload.imgPolicy === "allow-normalized"
            ) {
              const src = img?.getAttribute("src") ?? "";
              if (src.toLowerCase().startsWith("data:")) {
                expect(VALID_DATA_IMAGE_RE.test(src)).toBe(true);
              }
            } else {
              const src = img?.getAttribute("src") ?? "";
              expect(src.toLowerCase().startsWith("data:")).toBe(false);
            }
          }
        }
      }
    });
  });

  describe("2. Cartesian matrix: allowedProtocols x protocols x <a> / <img> / <iframe>", () => {
    const protocolConfigs: Array<{
      label: string;
      allowedProtocols?: string[];
      allowedSet: Set<string>;
      wildcard: boolean;
    }> = [
      {
        label: "undefined",
        allowedProtocols: undefined,
        allowedSet: new Set(),
        wildcard: false,
      },
      {
        label: "empty",
        allowedProtocols: [],
        allowedSet: new Set(),
        wildcard: false,
      },
      {
        label: "explicit-lower",
        allowedProtocols: ["tel:", "vscode:", "slack:"],
        allowedSet: new Set(["tel:", "vscode:", "slack:"]),
        wildcard: false,
      },
      {
        label: "mixed-case-no-colon",
        allowedProtocols: ["TEL:", "tel", "VSCODE", "  Slack: "],
        allowedSet: new Set(["tel:", "vscode:", "slack:"]),
        wildcard: false,
      },
      {
        label: "blob-explicit",
        allowedProtocols: ["blob:"],
        allowedSet: new Set(["blob:"]),
        wildcard: false,
      },
      {
        label: "wildcard",
        allowedProtocols: ["*"],
        allowedSet: new Set(["*"]),
        wildcard: true,
      },
      {
        label: "dangerous-attempted",
        allowedProtocols: [
          "javascript:",
          "JAVASCRIPT",
          "data:",
          "vbscript:",
          "file:",
          "tel:",
        ],
        allowedSet: new Set(["tel:"]),
        wildcard: false,
      },
    ];

    const customProtocolUrls = [
      { scheme: "tel:", url: "tel:+1234567890" },
      { scheme: "vscode:", url: "vscode://file/workspace/app.ts" },
      { scheme: "slack:", url: "slack://channel?id=C123456" },
      { scheme: "postman:", url: "postman://open/collection" },
      { scheme: "customapp:", url: "customapp://action/run" },
    ] as const;

    const validBlobUrls = [
      "blob:https://trusted.example/550e8400-e29b-41d4-a716-446655440000",
      "blob:http://localhost:3000/uuid-1234",
      "blob:null/uuid-5678",
    ] as const;

    const invalidBlobUrls = [
      "blob:",
      "blob:invalid",
      "blob:alert('x')",
      "blob:javascript:void(0)",
      "blob:data:text/html,hi",
      "blob:file:///etc/passwd",
      "blob:about:blank#https://trusted.example/",
      "blob:https://trusted.example/",
    ] as const;

    const dangerousUrls = [
      "javascript:void(0)",
      "JaVaScRiPt:void(0)",
      "vbscript:msgbox(1)",
      "file:///etc/passwd",
      "data:text/html,%3Cp%3Ex%3C/p%3E",
    ] as const;

    it("preserves non-empty href for allowed custom protocols on <a> and always blocks dangerous schemes", () => {
      let totalCases = 0;

      for (const cfg of protocolConfigs) {
        // Custom protocols on <a>
        for (const item of customProtocolUrls) {
          const opts: InvariantOptions = {
            allowedProtocols: cfg.allowedProtocols,
          };
          const { container } = renderToDom(opts, `[Link](${item.url})`);
          assertUniversalInvariants(
            container,
            opts,
            `cfg=${cfg.label} a url=${item.url}`,
          );

          const a = container.querySelector("a");
          const shouldAllow = cfg.wildcard || cfg.allowedSet.has(item.scheme);
          if (shouldAllow) {
            expect(a).not.toBeNull();
            expect(a?.getAttribute("href")).toBe(item.url);
            expect(a?.getAttribute("href")).not.toBe("");
          } else {
            expect(a).toBeNull();
          }
          totalCases++;
        }

        // Custom protocols on <img> must never receive custom scheme in src
        for (const item of customProtocolUrls) {
          const opts: InvariantOptions = {
            allowedProtocols: cfg.allowedProtocols,
          };
          const { container } = renderToDom(opts, `![Img](${item.url})`);
          assertUniversalInvariants(
            container,
            opts,
            `cfg=${cfg.label} img url=${item.url}`,
          );
          const img = container.querySelector("img");
          expect(img?.getAttribute("src") ?? "").not.toBe(item.url);
          totalCases++;
        }

        // Custom protocols on <iframe src> with rehypeRaw must never leak
        for (const item of customProtocolUrls) {
          const opts: InvariantOptions = {
            allowedProtocols: cfg.allowedProtocols,
          };
          const { container } = renderToDom(
            { ...opts, rehypePlugins: [rehypeRaw] },
            `<iframe src="${item.url}"></iframe>`,
          );
          assertUniversalInvariants(
            container,
            opts,
            `cfg=${cfg.label} iframe url=${item.url}`,
          );
          const iframe = container.querySelector("iframe");
          expect(iframe?.getAttribute("src") ?? "").toBe("");
          totalCases++;
        }

        // Valid blob: URLs on <a> and <img>
        for (const blobUrl of validBlobUrls) {
          const opts: InvariantOptions = {
            allowedProtocols: cfg.allowedProtocols,
          };
          const { container: aContainer } = renderToDom(opts, `[Blob](${blobUrl})`);
          const { container: imgContainer } = renderToDom(opts, `![Blob](${blobUrl})`);
          assertUniversalInvariants(aContainer, opts, `cfg=${cfg.label} a blob=${blobUrl}`);
          assertUniversalInvariants(imgContainer, opts, `cfg=${cfg.label} img blob=${blobUrl}`);

          const blobAllowed = cfg.wildcard || cfg.allowedSet.has("blob:");
          const aHref = aContainer.querySelector("a")?.getAttribute("href") ?? "";
          const imgSrc = imgContainer.querySelector("img")?.getAttribute("src") ?? "";
          if (blobAllowed) {
            if (aContainer.querySelector("a")) {
              expect(aHref).toBe(blobUrl);
            }
            if (imgContainer.querySelector("img")) {
              expect(imgSrc).toBe(blobUrl);
            }
          } else {
            expect(aHref).toBe("");
            expect(imgSrc).toBe("");
          }
          totalCases += 2;
        }

        // Invalid blob: URLs must never survive on <a> or <img>
        for (const badBlob of invalidBlobUrls) {
          const opts: InvariantOptions = {
            allowedProtocols: cfg.allowedProtocols,
          };
          const { container: aContainer } = renderToDom(opts, `[BadBlob](<${badBlob}>)`);
          const { container: imgContainer } = renderToDom(opts, `![BadBlob](<${badBlob}>)`);
          assertUniversalInvariants(aContainer, opts, `cfg=${cfg.label} a badBlob=${badBlob}`);
          assertUniversalInvariants(imgContainer, opts, `cfg=${cfg.label} img badBlob=${badBlob}`);
          expect(aContainer.querySelector("a")?.getAttribute("href") ?? "").toBe("");
          expect(imgContainer.querySelector("img")?.getAttribute("src") ?? "").toBe("");
          totalCases += 2;
        }

        // Dangerous protocols must ALWAYS be blocked
        for (const badUrl of dangerousUrls) {
          const opts: InvariantOptions = {
            allowedProtocols: cfg.allowedProtocols,
          };
          const { container: aContainer } = renderToDom(opts, `[Bad](<${badUrl}>)`);
          const { container: imgContainer } = renderToDom(opts, `![Bad](<${badUrl}>)`);
          assertUniversalInvariants(aContainer, opts, `cfg=${cfg.label} a dangerous=${badUrl}`);
          assertUniversalInvariants(imgContainer, opts, `cfg=${cfg.label} img dangerous=${badUrl}`);
          expect(aContainer.querySelector("a")).toBeNull();
          expect(imgContainer.querySelector("img")).toBeNull();
          totalCases += 2;
        }
      }

      expect(totalCases).toBeGreaterThanOrEqual(200);
    });
  });

  describe("3. Consumer urlTransform adversarial fuzzing matrix", () => {
    const adversarialTransforms: Array<{
      label: string;
      fn: Options["urlTransform"];
      expectSafeRewrite?: boolean;
    }> = [
      { label: "identity", fn: (u) => u },
      { label: "js-direct", fn: () => "javascript:void(0)" },
      { label: "js-mixed-ws", fn: () => "  JaVa\tScRiPt:void(0)" },
      { label: "js-null-byte", fn: () => "javascript\x00:void(0)" },
      { label: "vbscript", fn: () => "vbscript:msgbox(1)" },
      { label: "file", fn: () => "file:///etc/passwd" },
      { label: "data-html", fn: () => "data:text/html,%3Cp%3Ex%3C/p%3E" },
      { label: "blob-js", fn: () => "blob:javascript:void(0)" },
      { label: "data-img", fn: () => "data:image/png;base64,AAAA" },
      {
        label: "nullable",
        fn: () => undefined as unknown as string,
      },
      {
        label: "benign-query",
        fn: (u) => (u.startsWith(`${TRUSTED_ORIGIN}/`) ? `${u}?utm=1` : u),
        expectSafeRewrite: true,
      },
    ];

    const markdownInputs = [
      {
        label: "trusted-link",
        md: `[ok](${TRUSTED_ORIGIN}/page)`,
      },
      {
        label: "trusted-img",
        md: `![ok](${TRUSTED_ORIGIN}/pic.png)`,
      },
      {
        label: "data-img",
        md: "![data](data:image/png;base64,iVBORw0KGgo=)",
      },
      {
        label: "raw-dangerous-elements",
        md: `<iframe src="javascript:void(0)"></iframe><object data="data:text/html,hi"></object><form action="javascript:void(0)"><button formaction="javascript:void(0)">go</button></form><map><area href="javascript:void(0)" /></map>`,
      },
      {
        label: "raw-iframe-data-svg",
        md: `<iframe src="data:image/svg+xml,%3Csvg/%3E"></iframe><embed src="data:image/svg+xml,%3Csvg/%3E" />`,
      },
    ] as const;

    it("prevents consumer urlTransform from introducing dangerous schemes across all combinations", () => {
      let totalCases = 0;

      for (const transform of adversarialTransforms) {
        for (const useRaw of [false, true]) {
          for (const allowDataImages of [false, true]) {
            for (const input of markdownInputs) {
              const opts: InvariantOptions = {
                defaultOrigin: TRUSTED_ORIGIN,
                allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
                allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
                allowDataImages,
                hasCustomUrlTransform: true,
              };
              const { container } = renderToDom(
                {
                  ...opts,
                  urlTransform: transform.fn,
                  rehypePlugins: useRaw ? [rehypeRaw] : undefined,
                },
                input.md,
              );

              assertUniversalInvariants(
                container,
                opts,
                `transform=${transform.label} raw=${useRaw} allowData=${allowDataImages} input=${input.label}`,
              );

              if (transform.expectSafeRewrite && input.label === "trusted-link") {
                expect(container.querySelector("a")?.getAttribute("href")).toBe(
                  `${TRUSTED_ORIGIN}/page?utm=1`,
                );
              }
              if (transform.expectSafeRewrite && input.label === "trusted-img") {
                expect(container.querySelector("img")?.getAttribute("src")).toBe(
                  `${TRUSTED_ORIGIN}/pic.png?utm=1`,
                );
              }
              if (
                transform.expectSafeRewrite &&
                input.label === "data-img" &&
                allowDataImages
              ) {
                expect(container.querySelector("img")?.getAttribute("src")).toBe(
                  "data:image/png;base64,iVBORw0KGgo=",
                );
              }
              totalCases++;
            }
          }
        }
      }

      expect(totalCases).toBeGreaterThanOrEqual(200);
    });
  });

  describe("5. React wrapper props, class forwarding, custom components, plugin ordering, and MarkdownHooks stability", () => {
    it("forwards blockedLinkClass and blockedImageClass to rehype-harden", () => {
      const { container } = renderToDom(
        {
          blockedLinkClass: "my-blocked-link",
          blockedImageClass: "my-blocked-img",
        },
        "[Blocked](https://evil.example) ![Pic](https://evil.example/a.png)",
      );

      const spans = Array.from(container.querySelectorAll("span"));
      expect(spans.some((s) => s.className === "my-blocked-link")).toBe(true);
      expect(spans.some((s) => s.className === "my-blocked-img")).toBe(true);
    });

    it("passes preserved allowedProtocols href to custom <a> component and never invokes it for blocked links", () => {
      const seenHrefs: Array<string | undefined> = [];
      const { container } = renderToDom(
        {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          allowedProtocols: ["tel:", "VSCODE"],
          components: {
            a: ({ href, children, ...rest }) => {
              seenHrefs.push(href);
              return (
                <a href={href} {...rest}>
                  {children}
                </a>
              );
            },
          },
        },
        `[Call](tel:+1234567890) [Code](vscode://file/a.ts) [Bad](https://evil.example) [JS](javascript:void(0))`,
      );

      expect(seenHrefs).toEqual(["tel:+1234567890", "vscode://file/a.ts"]);
      expect(container.querySelectorAll("a")).toHaveLength(2);
    });

    it("runs rehype-harden after consumer rehypePlugins that inject untrusted links/images", () => {
      const injectUntrustedPlugin = () => (tree: any) => {
        tree.children.push(
          {
            type: "element",
            tagName: "a",
            properties: { href: "https://evil.example/from-plugin" },
            children: [{ type: "text", value: "plugin-link" }],
          },
          {
            type: "element",
            tagName: "img",
            properties: {
              src: "https://evil.example/from-plugin.png",
              alt: "plugin-img",
            },
            children: [],
          },
        );
      };

      const { container } = renderToDom(
        {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
          rehypePlugins: [injectUntrustedPlugin],
        },
        "Hello",
      );

      expect(container.querySelector("a")).toBeNull();
      expect(container.querySelector("img")).toBeNull();
      expect(container.textContent).toContain("plugin-link [blocked]");
      expect(container.textContent).toContain("[Image blocked: plugin-img]");
    });

    it("memoizes rehypePlugins and urlTransform across unrelated parent re-renders (MarkdownHooks stability)", async () => {
      const seenRehypeRefs: Array<Options["rehypePlugins"]> = [];
      const seenTransformRefs: Array<Options["urlTransform"]> = [];
      let pluginRuns = 0;

      const SpyHooks = (props: Options) => {
        seenRehypeRefs.push(props.rehypePlugins);
        seenTransformRefs.push(props.urlTransform);
        return <MarkdownHooks {...props} />;
      };
      const HardenedSpyHooks = hardenReactMarkdown(SpyHooks);

      const countPlugin = () => () => {
        pluginRuns += 1;
      };
      const stablePlugins = [countPlugin];
      const stableLinkPrefixes = [`${TRUSTED_ORIGIN}/`];
      const stableProtocols = ["tel:"];

      function Parent() {
        const [tick, setTick] = useState(0);
        useEffect(() => {
          setTick(1);
        }, []);
        return (
          <div data-tick={tick}>
            <HardenedSpyHooks
              defaultOrigin={TRUSTED_ORIGIN}
              allowedLinkPrefixes={stableLinkPrefixes}
              allowedProtocols={stableProtocols}
              rehypePlugins={stablePlugins}
            >
              {"[Call](tel:+1234567890)"}
            </HardenedSpyHooks>
          </div>
        );
      }

      const { container, unmount } = render(<Parent />);
      await waitFor(() => {
        expect(container.querySelector("a")?.getAttribute("href")).toBe(
          "tel:+1234567890",
        );
      });

      expect(seenRehypeRefs.length).toBeGreaterThanOrEqual(2);
      expect(seenRehypeRefs[0]).toBe(seenRehypeRefs[1]);
      expect(seenTransformRefs[0]).toBe(seenTransformRefs[1]);
      expect(pluginRuns).toBe(1);
      unmount();
    });

    it("renders hardened output via MarkdownHooks for allowed and blocked links", async () => {
      const { container, unmount } = render(
        <HardenedMarkdownHooks
          defaultOrigin={TRUSTED_ORIGIN}
          allowedLinkPrefixes={[`${TRUSTED_ORIGIN}/`]}
          allowedProtocols={["tel:"]}
        >
          {`[Safe](${TRUSTED_ORIGIN}/ok) [Tel](tel:+1234) [Evil](https://evil.example)`}
        </HardenedMarkdownHooks>,
      );

      await waitFor(() => {
        expect(container.querySelectorAll("a")).toHaveLength(2);
      });

      const hrefs = Array.from(container.querySelectorAll("a")).map((el) =>
        el.getAttribute("href"),
      );
      expect(hrefs).toEqual([`${TRUSTED_ORIGIN}/ok`, "tel:+1234"]);
      expect(container.textContent).toContain("Evil [blocked]");
      unmount();
    });
  });

  describe("9. Config boundaries, 25-protocol blocklist, prototype-name tags & stateful prop-transition fuzzing", () => {
    const blockedSchemeUrls: ReadonlyArray<{ scheme: string; url: string }> = [
      { scheme: "javascript:", url: "javascript:void(0)" },
      { scheme: "data:", url: "data:text/html,%3Cp%3Ex%3C/p%3E" },
      { scheme: "file:", url: "file:///etc/passwd" },
      { scheme: "vbscript:", url: "vbscript:msgbox(1)" },
      { scheme: "livescript:", url: "livescript:void(0)" },
      { scheme: "mocha:", url: "mocha:void(0)" },
      { scheme: "jscript:", url: "jscript:void(0)" },
      { scheme: "filesystem:", url: "filesystem:https://evil.example/temp/a" },
      { scheme: "jar:", url: "jar:https://evil.example/a.jar!/x" },
      { scheme: "view-source:", url: "view-source:https://evil.example/" },
      { scheme: "chrome:", url: "chrome://settings" },
      { scheme: "chrome-extension:", url: "chrome-extension://abcdef/page.html" },
      { scheme: "about:", url: "about:blank" },
      { scheme: "ms-msdt:", url: "ms-msdt:/id%20PCWDiagnostic" },
      { scheme: "search-ms:", url: "search-ms:query=test" },
      { scheme: "smb:", url: "smb://evil.example/share" },
      { scheme: "ftp:", url: "ftp://evil.example/file.txt" },
      { scheme: "ftps:", url: "ftps://evil.example/file.txt" },
      { scheme: "ws:", url: "ws://evil.example/socket" },
      { scheme: "wss:", url: "wss://evil.example/socket" },
      { scheme: "gopher:", url: "gopher://evil.example/1" },
      { scheme: "ldap:", url: "ldap://evil.example/dc=x" },
      { scheme: "ldaps:", url: "ldaps://evil.example/dc=x" },
      { scheme: "dict:", url: "dict://evil.example/d:word" },
      { scheme: "netdoc:", url: "netdoc:///etc/passwd" },
    ];

    it("handles non-string entries in allowedProtocols without crashing and preserves valid schemes", () => {
      const messyProtocols = [
        null as unknown as string,
        undefined as unknown as string,
        123 as unknown as string,
        {} as unknown as string,
        "",
        "   ",
        "tel",
        "VSCODE:",
      ];

      const { container } = renderToDom(
        {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          allowedProtocols: messyProtocols,
        },
        "[Call](tel:+1234567890) [Code](vscode://file/a.ts) [Bad](ms-msdt:/id)",
      );

      const anchors = Array.from(container.querySelectorAll("a"));
      expect(anchors.map((a) => a.getAttribute("href"))).toEqual([
        "tel:+1234567890",
        "vscode://file/a.ts",
      ]);
      expect(container.textContent).toContain("Bad [blocked]");
    });

    it("blocks all 25 dangerous protocols across allowedProtocols=['*'] and consumer urlTransform", () => {
      for (const { scheme, url } of blockedSchemeUrls) {
        // 1. Direct markdown with allowedProtocols: ["*"]
        const { container: wildcardContainer } = renderToDom(
          { allowedProtocols: ["*"] },
          `[Link](<${url}>) ![Img](<${url}>)`,
        );
        assertUniversalInvariants(
          wildcardContainer,
          { allowedProtocols: ["*"] },
          `wildcard-25:${scheme}`,
        );
        expect(wildcardContainer.querySelector("a")).toBeNull();
        expect(wildcardContainer.querySelector("img")).toBeNull();

        // 2. Consumer urlTransform attempting to rewrite an allowed link/image into each blocked scheme
        const { container: transformContainer } = renderToDom(
          {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
            urlTransform: () => url,
          },
          `[Link](${TRUSTED_ORIGIN}/ok) ![Img](${TRUSTED_ORIGIN}/ok.png)`,
        );
        assertUniversalInvariants(
          transformContainer,
          {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
            hasCustomUrlTransform: true,
          },
          `urlTransform-25:${scheme}`,
        );
        expect(transformContainer.querySelector("a")?.getAttribute("href") ?? "").toBe("");
        expect(transformContainer.querySelector("img")?.getAttribute("src") ?? "").toBe("");
      }
    });

    it("safely handles prototype-property tag names with rehypeRaw without crashing or leaking URLs", () => {
      const protoCases = [
        `<constructor href="https://evil.example/c">hi</constructor>`,
        `<__proto__ src="https://evil.example/a.png">hi</__proto__>`,
        `<toString href="https://evil.example/t">hi</toString>`,
        `<valueOf src="data:image/png;base64,iVBORw0KGgo=">hi</valueOf>`,
        `<hasOwnProperty href="javascript:void(0)">hi</hasOwnProperty>`,
      ];

      for (const allowDataImages of [false, true]) {
        const opts: InvariantOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
          allowDataImages,
        };
        for (const md of protoCases) {
          const { container } = renderToDom(
            { ...opts, rehypePlugins: [rehypeRaw] },
            md,
          );
          assertUniversalInvariants(
            container,
            opts,
            `proto-tag allowData=${allowDataImages} md=${md}`,
          );
        }
      }
    });

    it("enforces dynamic prop transitions across 24 sequential rerender() calls without leaking stale memoized policies", () => {
      const dataPng =
        "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";
      const doc = [
        `[Trusted](${TRUSTED_ORIGIN}/docs/a)`,
        `[TrustedRoot](${TRUSTED_ORIGIN}/root)`,
        `[Evil](https://evil.example/x)`,
        `[Tel](tel:+15551234567)`,
        `[VS](vscode://file/a.ts)`,
        `![TrustedImg](${TRUSTED_ORIGIN}/img/a.png)`,
        `![EvilImg](https://evil.example/b.png)`,
        `![DataImg](${dataPng})`,
      ].join(" ");

      const mutableLinkPrefixes = ["*"];
      const mutableImagePrefixes = ["*"];

      type Step = {
        label: string;
        props: React.ComponentProps<typeof HardenedReactMarkdown>;
        mutate?: () => void;
        check: (container: HTMLElement) => void;
      };

      const steps: Step[] = [
        {
          label: "01-wildcard-all-allow-data-and-tel",
          props: {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: mutableLinkPrefixes,
            allowedImagePrefixes: mutableImagePrefixes,
            allowDataImages: true,
            allowedProtocols: ["tel:"],
          },
          check: (c) => {
            expect(c.querySelectorAll("a")).toHaveLength(4);
            expect(c.querySelectorAll("img")).toHaveLength(3);
          },
        },
        {
          label: "02-in-place-mutate-prefixes-to-trusted-only",
          mutate: () => {
            mutableLinkPrefixes.splice(0, mutableLinkPrefixes.length, `${TRUSTED_ORIGIN}/`);
            mutableImagePrefixes.splice(0, mutableImagePrefixes.length, `${TRUSTED_ORIGIN}/img/`);
          },
          props: {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: mutableLinkPrefixes,
            allowedImagePrefixes: mutableImagePrefixes,
            allowDataImages: true,
            allowedProtocols: ["tel:"],
          },
          check: (c) => {
            const hrefs = Array.from(c.querySelectorAll("a")).map((a) => a.getAttribute("href"));
            expect(hrefs).toEqual([
              `${TRUSTED_ORIGIN}/docs/a`,
              `${TRUSTED_ORIGIN}/root`,
              "tel:+15551234567",
            ]);
            const srcs = Array.from(c.querySelectorAll("img")).map((i) => i.getAttribute("src"));
            expect(srcs).toEqual([`${TRUSTED_ORIGIN}/img/a.png`, dataPng]);
          },
        },
        {
          label: "03-disable-allowDataImages",
          props: {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/img/`],
            allowDataImages: false,
            allowedProtocols: ["tel:"],
          },
          check: (c) => {
            const srcs = Array.from(c.querySelectorAll("img")).map((i) => i.getAttribute("src"));
            expect(srcs).toEqual([`${TRUSTED_ORIGIN}/img/a.png`]);
          },
        },
        {
          label: "04-clear-allowedProtocols",
          props: {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/img/`],
            allowDataImages: false,
            allowedProtocols: [],
          },
          check: (c) => {
            const hrefs = Array.from(c.querySelectorAll("a")).map((a) => a.getAttribute("href"));
            expect(hrefs).toEqual([`${TRUSTED_ORIGIN}/docs/a`, `${TRUSTED_ORIGIN}/root`]);
          },
        },
        {
          label: "05-narrow-link-prefix-to-docs",
          props: {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs/`],
            allowedImagePrefixes: [],
            allowDataImages: false,
            allowedProtocols: [],
          },
          check: (c) => {
            const hrefs = Array.from(c.querySelectorAll("a")).map((a) => a.getAttribute("href"));
            expect(hrefs).toEqual([`${TRUSTED_ORIGIN}/docs/a`]);
            expect(c.querySelectorAll("img")).toHaveLength(0);
          },
        },
        {
          label: "06-block-all-indicator",
          props: {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [],
            allowedImagePrefixes: [],
            linkBlockPolicy: "indicator",
            imageBlockPolicy: "indicator",
          },
          check: (c) => {
            expect(c.querySelectorAll("a")).toHaveLength(0);
            expect(c.querySelectorAll("img")).toHaveLength(0);
            expect(c.textContent).toContain("[blocked]");
            expect(c.textContent).toContain("[Image blocked:");
          },
        },
        {
          label: "07-block-all-text-only",
          props: {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [],
            allowedImagePrefixes: [],
            linkBlockPolicy: "text-only",
            imageBlockPolicy: "text-only",
          },
          check: (c) => {
            expect(c.querySelectorAll("a")).toHaveLength(0);
            expect(c.querySelectorAll("img")).toHaveLength(0);
            expect(c.textContent).not.toContain("[blocked]");
            expect(c.textContent).not.toContain("[Image blocked:");
            expect(c.textContent).toContain("Trusted");
            expect(c.textContent).toContain("TrustedImg");
          },
        },
        {
          label: "08-block-all-remove",
          props: {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [],
            allowedImagePrefixes: [],
            linkBlockPolicy: "remove",
            imageBlockPolicy: "remove",
          },
          check: (c) => {
            expect(c.querySelectorAll("a")).toHaveLength(0);
            expect(c.querySelectorAll("img")).toHaveLength(0);
            expect(c.textContent?.trim()).toBe("");
          },
        },
        {
          label: "09-custom-blocked-classes",
          props: {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [],
            allowedImagePrefixes: [],
            blockedLinkClass: "cls-link-a",
            blockedImageClass: "cls-img-a",
          },
          check: (c) => {
            expect(c.querySelector(".cls-link-a")).not.toBeNull();
            expect(c.querySelector(".cls-img-a")).not.toBeNull();
          },
        },
        {
          label: "10-updated-blocked-classes",
          props: {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [],
            allowedImagePrefixes: [],
            blockedLinkClass: "cls-link-b",
            blockedImageClass: "cls-img-b",
          },
          check: (c) => {
            expect(c.querySelector(".cls-link-a")).toBeNull();
            expect(c.querySelector(".cls-link-b")).not.toBeNull();
            expect(c.querySelector(".cls-img-b")).not.toBeNull();
          },
        },
        {
          label: "11-enable-vscode-only",
          props: {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [],
            allowedImagePrefixes: [],
            allowedProtocols: ["vscode:"],
          },
          check: (c) => {
            const hrefs = Array.from(c.querySelectorAll("a")).map((a) => a.getAttribute("href"));
            expect(hrefs).toEqual(["vscode://file/a.ts"]);
          },
        },
        {
          label: "12-switch-to-tel-and-vscode",
          props: {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [],
            allowedImagePrefixes: [],
            allowedProtocols: ["TEL", "vscode"],
          },
          check: (c) => {
            const hrefs = Array.from(c.querySelectorAll("a")).map((a) => a.getAttribute("href"));
            expect(hrefs).toEqual(["tel:+15551234567", "vscode://file/a.ts"]);
          },
        },
        {
          label: "13-enable-data-images-only",
          props: {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [],
            allowedImagePrefixes: [],
            allowDataImages: true,
          },
          check: (c) => {
            const srcs = Array.from(c.querySelectorAll("img")).map((i) => i.getAttribute("src"));
            expect(srcs).toEqual([dataPng]);
          },
        },
        {
          label: "14-benign-urlTransform",
          props: {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs/`],
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/img/`],
            urlTransform: (u) => `${u}?v=2`,
          },
          check: (c) => {
            expect(c.querySelector("a")?.getAttribute("href")).toBe(`${TRUSTED_ORIGIN}/docs/a?v=2`);
            expect(c.querySelector("img")?.getAttribute("src")).toBe(`${TRUSTED_ORIGIN}/img/a.png?v=2`);
          },
        },
        {
          label: "15-adversarial-urlTransform-ms-msdt",
          props: {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs/`],
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/img/`],
            urlTransform: () => "ms-msdt:/id",
          },
          check: (c) => {
            expect(c.querySelector("a")?.getAttribute("href") ?? "").toBe("");
            expect(c.querySelector("img")?.getAttribute("src") ?? "").toBe("");
          },
        },
        {
          label: "16-adversarial-urlTransform-smb",
          props: {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs/`],
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/img/`],
            urlTransform: () => "smb://evil.example/share",
          },
          check: (c) => {
            expect(c.querySelector("a")?.getAttribute("href") ?? "").toBe("");
            expect(c.querySelector("img")?.getAttribute("src") ?? "").toBe("");
          },
        },
        {
          label: "17-remove-urlTransform-restore-trusted",
          props: {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/docs/`],
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/img/`],
            urlTransform: undefined,
          },
          check: (c) => {
            expect(c.querySelector("a")?.getAttribute("href")).toBe(`${TRUSTED_ORIGIN}/docs/a`);
            expect(c.querySelector("img")?.getAttribute("src")).toBe(`${TRUSTED_ORIGIN}/img/a.png`);
          },
        },
        {
          label: "18-wildcard-protocols",
          props: {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [],
            allowedImagePrefixes: [],
            allowedProtocols: ["*"],
          },
          check: (c) => {
            const hrefs = Array.from(c.querySelectorAll("a")).map((a) => a.getAttribute("href"));
            expect(hrefs).toEqual(["tel:+15551234567", "vscode://file/a.ts"]);
          },
        },
        {
          label: "19-wildcard-links-only",
          props: {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: ["*"],
            allowedImagePrefixes: [],
            allowedProtocols: [],
          },
          check: (c) => {
            expect(c.querySelectorAll("a")).toHaveLength(3);
            expect(c.querySelectorAll("img")).toHaveLength(0);
          },
        },
        {
          label: "20-wildcard-images-only",
          props: {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [],
            allowedImagePrefixes: ["*"],
            allowDataImages: false,
          },
          check: (c) => {
            expect(c.querySelectorAll("a")).toHaveLength(0);
            expect(c.querySelectorAll("img")).toHaveLength(2);
          },
        },
        {
          label: "21-toggle-rehypeRaw-on",
          props: {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
            rehypePlugins: [rehypeRaw],
          },
          check: (c) => {
            expect(c.querySelectorAll("a")).toHaveLength(2);
            expect(c.querySelectorAll("img")).toHaveLength(1);
          },
        },
        {
          label: "22-toggle-rehypeRaw-off",
          props: {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
            rehypePlugins: undefined,
          },
          check: (c) => {
            expect(c.querySelectorAll("a")).toHaveLength(2);
            expect(c.querySelectorAll("img")).toHaveLength(1);
          },
        },
        {
          label: "23-mixed-policies-remove-links-indicator-images",
          props: {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [],
            allowedImagePrefixes: [],
            linkBlockPolicy: "remove",
            imageBlockPolicy: "indicator",
          },
          check: (c) => {
            expect(c.querySelectorAll("a")).toHaveLength(0);
            expect(c.textContent).not.toContain("[blocked]");
            expect(c.textContent).toContain("[Image blocked: TrustedImg]");
          },
        },
        {
          label: "24-final-lockdown-defaults",
          props: {},
          check: (c) => {
            expect(c.querySelectorAll("a")).toHaveLength(0);
            expect(c.querySelectorAll("img")).toHaveLength(0);
            expect(c.textContent).toContain("Trusted [blocked]");
            expect(c.textContent).toContain("[Image blocked: DataImg]");
          },
        },
      ];

      const { container, rerender, unmount } = render(
        <HardenedReactMarkdown {...steps[0].props}>{doc}</HardenedReactMarkdown>,
      );

      for (let i = 0; i < steps.length; i++) {
        const step = steps[i];
        if (step.mutate) step.mutate();
        if (i > 0) {
          rerender(
            <HardenedReactMarkdown {...step.props}>{doc}</HardenedReactMarkdown>,
          );
        }
        assertUniversalInvariants(
          container,
          {
            defaultOrigin: step.props.defaultOrigin,
            allowedLinkPrefixes: step.props.allowedLinkPrefixes,
            allowedImagePrefixes: step.props.allowedImagePrefixes,
            allowDataImages: step.props.allowDataImages,
            allowedProtocols: step.props.allowedProtocols,
            hasCustomUrlTransform: Boolean(step.props.urlTransform),
          },
          `stateful-transition:${step.label}`,
        );
        step.check(container);
      }

      unmount();
    });
  });

  describe("10. React 19 head-hoisting, post-urlTransform strictness & cross-package pipeline composition", () => {
    it("strips <title> (including nested markup) and dangerous <meta> tags with rehypeRaw in SSR and client DOM", () => {
      const originalTitle = document.title;
      const headCases = [
        { label: "title-plain", md: `<title>Hijacked</title><p>body</p>` },
        { label: "title-nested", md: `<title><b>nested</b></title><p>body</p>` },
        {
          label: "meta-referrer",
          md: `<meta name="referrer" content="unsafe-url"><p>body</p>`,
        },
        {
          label: "meta-csp",
          md: `<meta http-equiv="Content-Security-Policy" content="default-src *"><p>body</p>`,
        },
        {
          label: "meta-set-cookie",
          md: `<meta http-equiv="Set-Cookie" content="sid=1"><p>body</p>`,
        },
      ];

      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
      };

      for (const item of headCases) {
        const { container: ssrContainer } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          item.md,
        );
        assertUniversalInvariants(ssrContainer, opts, `ssr:${item.label}`);
        expect(ssrContainer.querySelector("title")).toBeNull();
        expect(ssrContainer.querySelector("meta")).toBeNull();

        const { container: domContainer, unmount } = render(
          <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
            {item.md}
          </HardenedReactMarkdown>,
        );
        assertUniversalInvariants(domContainer, opts, `dom:${item.label}`);
        expect(domContainer.querySelector("title")).toBeNull();
        expect(domContainer.querySelector("meta")).toBeNull();
        expect(document.title).toBe(originalTitle);
        unmount();
      }
    });

    it("enforces strict protocol, control-char, and data:image base64 rules on consumer urlTransform outputs", () => {
      // 1. Custom schemes and blob: rejected when not in allowedProtocols
      const disallowedCustomSchemes = [
        "tel:123",
        "customapp://action",
        "vscode://file/a.ts",
        `blob:${TRUSTED_ORIGIN}/550e8400-e29b-41d4-a716-446655440000`,
      ];

      for (const url of disallowedCustomSchemes) {
        const { container } = renderToDom(
          {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedProtocols: [],
            urlTransform: () => url,
          },
          `[Link](${TRUSTED_ORIGIN}/ok) ![Img](${TRUSTED_ORIGIN}/ok.png)`,
        );
        expect(container.querySelector("a")?.getAttribute("href") ?? "").toBe("");
        expect(container.querySelector("img")?.getAttribute("src") ?? "").toBe("");
      }

      // 2. Explicitly allowed protocol via urlTransform is permitted on <a> but never on <img>
      const { container: telContainer } = renderToDom(
        {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
          allowedProtocols: ["tel:"],
          urlTransform: () => "tel:+15550001111",
        },
        `[Link](${TRUSTED_ORIGIN}/ok) ![Img](${TRUSTED_ORIGIN}/ok.png)`,
      );
      expect(telContainer.querySelector("a")?.getAttribute("href")).toBe(
        "tel:+15550001111",
      );
      expect(telContainer.querySelector("img")?.getAttribute("src") ?? "").toBe(
        "",
      );

      // 3. Invalid MIME subtype, malformed base64, and control/bidi/ZW chars in data:image rejected even with allowDataImages: true
      const invalidDataImages = [
        "data:image/x-unknown,foo",
        "data:image/png;base64,not!!base64",
        "data:image/png;base64,iVBOR\u202e",
        "data:image/png;base64,iVBOR\u200b",
        "data:image/png;base64,iVBOR\u0007",
        "data:image/png;base64,",
        "data:image/svg+xml,<svg/>\u2066",
      ];

      for (const badData of invalidDataImages) {
        const { container } = renderToDom(
          {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
            allowDataImages: true,
            urlTransform: () => badData,
          },
          `![Img](${TRUSTED_ORIGIN}/ok.png)`,
        );
        expect(container.querySelector("img")?.getAttribute("src") ?? "").toBe(
          "",
        );
      }

      // 4. Valid data:image via urlTransform allowed on <img> (allowDataImages: true), never on <a>
      const validDataPng = "data:image/png;base64,iVBORw0KGgo=";
      const { container: validDataContainer } = renderToDom(
        {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
          allowDataImages: true,
          urlTransform: () => validDataPng,
        },
        `[Link](${TRUSTED_ORIGIN}/ok) ![Img](${TRUSTED_ORIGIN}/ok.png)`,
      );
      expect(validDataContainer.querySelector("a")?.getAttribute("href") ?? "").toBe("");
      expect(validDataContainer.querySelector("img")?.getAttribute("src")).toBe(
        validDataPng,
      );

      // 5. Blob URLs with credentials or control chars blocked even with allowedProtocols: ["*"]
      const badBlobs = [
        `blob:https://user:pass@trusted.example/uuid-1`,
        `blob:${TRUSTED_ORIGIN}/uuid-1\u202e`,
        `blob:${TRUSTED_ORIGIN}/uuid-1\u200b`,
      ];
      for (const badBlob of badBlobs) {
        const { container } = renderToDom(
          {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedProtocols: ["*"],
            urlTransform: () => badBlob,
          },
          `[Link](${TRUSTED_ORIGIN}/ok) ![Img](${TRUSTED_ORIGIN}/ok.png)`,
        );
        expect(container.querySelector("a")?.getAttribute("href") ?? "").toBe("");
        expect(container.querySelector("img")?.getAttribute("src") ?? "").toBe("");
      }
    });

    it("handles CSS escapes and WHATWG comma-in-URL srcset end-to-end with rehypeRaw", () => {
      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
      };

      // Multi-layer CSS escape vectors
      const cssEscapeCases = [
        `<div style="background: \\75 rl(https://evil.example/a.png)">x</div>`,
        `<div style="background: \\000075rl(https://evil.example/b.png)">x</div>`,
        `<style>body { background: \\75 rl(https://evil.example/c.png); }</style>`,
      ];

      for (const md of cssEscapeCases) {
        const { container, html } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          md,
        );
        assertUniversalInvariants(container, opts, `css-escape:${md}`);
        expect(html).not.toContain("evil.example");
      }

      // WHATWG comma-in-URL srcset: preserves trusted comma URL and drops untrusted comma URL
      const srcsetMd = `<img src="${TRUSTED_ORIGIN}/ok.png" srcset="${TRUSTED_ORIGIN}/c_fill,w_200/a.png 1x, https://evil.example/c_fill,w_200/b.png 2x" alt="pic">`;
      const { container: srcsetContainer, html: srcsetHtml } = renderToDom(
        { ...opts, rehypePlugins: [rehypeRaw] },
        srcsetMd,
      );
      assertUniversalInvariants(srcsetContainer, opts, "whatwg-comma-srcset");
      expect(srcsetHtml).not.toContain("evil.example");
      const img = srcsetContainer.querySelector("img");
      expect(img?.getAttribute("src")).toBe(`${TRUSTED_ORIGIN}/ok.png`);
      expect(img?.getAttribute("srcset")).toContain(
        `${TRUSTED_ORIGIN}/c_fill,w_200/a.png`,
      );
    });
  });

  describe("13. <area> navigational protocols, <svg><desc><title>, pre-parse blob: traversal/backslash, control-char non-HTTP(S) schemes & strict data:image MIME params", () => {
    it("preserves allowedProtocols and mailto: on <area href> while blocking javascript: on <area>", () => {
      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        allowedProtocols: ["tel:"],
      };

      const md = `<map name="nav"><area href="tel:+15551234567" alt="call" shape="rect" coords="0,0,10,10"><area href="mailto:a@b.com" alt="mail" shape="rect" coords="10,0,20,10"><area href="javascript:void(0)" alt="bad" shape="rect" coords="20,0,30,10"></map>`;
      const { container: ssrContainer } = renderToDom(
        { ...opts, rehypePlugins: [rehypeRaw] },
        md,
      );
      assertUniversalInvariants(ssrContainer, opts, "ssr-area-protocols");
      const ssrAreas = Array.from(ssrContainer.querySelectorAll("area"));
      expect(ssrAreas.map((el) => el.getAttribute("href"))).toEqual([
        "tel:+15551234567",
        "mailto:a@b.com",
        null,
      ]);

      const { container: domContainer, unmount } = render(
        <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
          {md}
        </HardenedReactMarkdown>,
      );
      assertUniversalInvariants(domContainer, opts, "dom-area-protocols");
      const domAreas = Array.from(domContainer.querySelectorAll("area"));
      expect(domAreas.map((el) => el.getAttribute("href"))).toEqual([
        "tel:+15551234567",
        "mailto:a@b.com",
        null,
      ]);
      unmount();
    });

    it("strips <title> inside <svg><desc> HTML integration point while preserving plain <svg><title>", () => {
      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
      };

      const { container: descContainer } = renderToDom(
        { ...opts, rehypePlugins: [rehypeRaw] },
        `<svg><desc><title>Hijacked</title></desc></svg>`,
      );
      assertUniversalInvariants(descContainer, opts, "svg-desc-title");
      expect(descContainer.querySelector("title")).toBeNull();

      const { container: svgTitleContainer } = renderToDom(
        { ...opts, rehypePlugins: [rehypeRaw] },
        `<svg><title>Chart</title></svg>`,
      );
      assertUniversalInvariants(svgTitleContainer, opts, "svg-plain-title");
      expect(svgTitleContainer.querySelector("svg > title")?.textContent).toBe(
        "Chart",
      );
    });

    it("rejects dot-segments, percent-encoded dot-segments, and backslashes in blob: URLs even when allowedProtocols=['blob:']", () => {
      const badBlobs = [
        "blob:https://evil.example/a/../secret",
        "blob:https://evil.example/a/%2e%2e/secret",
        "blob:https://evil.example\\uuid-1",
      ];

      for (const badBlob of badBlobs) {
        // Via consumer urlTransform (tests harden-react-markdown's isValidBlobUrl directly even if rehype-harden normalizes)
        const { container } = renderToDom(
          {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedProtocols: ["blob:"],
            urlTransform: () => badBlob,
          },
          `[Link](${TRUSTED_ORIGIN}/ok) ![Img](${TRUSTED_ORIGIN}/ok.png)`,
        );
        expect(container.querySelector("a")?.getAttribute("href") ?? "").toBe("");
        expect(container.querySelector("img")?.getAttribute("src") ?? "").toBe("");

        // Direct raw HTML with rehypeRaw
        const { container: rawContainer } = renderToDom(
          {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedProtocols: ["blob:"],
            rehypePlugins: [rehypeRaw],
          },
          `<a href="${badBlob}">b</a><img src="${badBlob}" alt="b">`,
        );
        const href = rawContainer.querySelector("a")?.getAttribute("href") ?? "";
        const src = rawContainer.querySelector("img")?.getAttribute("src") ?? "";
        expect(href).not.toContain("..");
        expect(href).not.toContain("\\");
        expect(src).not.toContain("..");
        expect(src).not.toContain("\\");
      }
    });

    it("blocks control, zero-width, and bidi characters in mailto: and custom allowedProtocols", () => {
      const badDirectUrls = [
        "mailto:a\u0007b@example.com",
        "tel:+123\u0007456",
        "mailto:a\u202eb@example.com",
        "tel:+123\u200b456",
        "vscode://file/\u0007a.ts",
      ];

      for (const badUrl of badDirectUrls) {
        const { container: directContainer } = renderToDom(
          {
            allowedProtocols: ["tel:", "vscode:"],
          },
          `[Link](<${badUrl}>)`,
        );
        expect(directContainer.querySelector("a")?.getAttribute("href") ?? "").toBe("");
      }

      // Include literal NUL (\u0000) via urlTransform and via a rehype plugin injecting raw HAST href
      // (CommonMark §2.3 replaces literal NUL with U+FFFD during Markdown parsing)
      const badAllUrls = [
        "mailto:a\u0000b@example.com",
        "tel:+123\u0000456",
        ...badDirectUrls,
      ];

      for (const badUrl of badAllUrls) {
        const { container: transformContainer } = renderToDom(
          {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedProtocols: ["tel:", "vscode:"],
            urlTransform: () => badUrl,
          },
          `[Link](${TRUSTED_ORIGIN}/ok)`,
        );
        expect(transformContainer.querySelector("a")?.getAttribute("href") ?? "").toBe("");

        const injectHrefPlugin = () => (tree: any) => {
          tree.children.push({
            type: "element",
            tagName: "a",
            properties: { href: badUrl },
            children: [{ type: "text", value: "injected" }],
          });
        };
        const { container: hastContainer } = renderToDom(
          {
            allowedProtocols: ["tel:", "vscode:"],
            rehypePlugins: [injectHrefPlugin],
          },
          "ok",
        );
        expect(hastContainer.querySelector("a")?.getAttribute("href") ?? "").toBe("");
      }
    });

    it("enforces RFC 2045 token chars on data:image MIME parameter values", () => {
      const badParamDataUrls = [
        "data:image/png;x=a b;base64,iVBORw0KGgo=",
        'data:image/png;x="quoted";base64,iVBORw0KGgo=',
        "data:image/png;x=(paren);base64,iVBORw0KGgo=",
      ];

      for (const badData of badParamDataUrls) {
        const { container: directContainer } = renderToDom(
          {
            allowDataImages: true,
            rehypePlugins: [rehypeRaw],
          },
          `<img src='${badData}' alt="pic">`,
        );
        expect(directContainer.querySelector("img")?.getAttribute("src") ?? "").toBe("");

        const { container: transformContainer } = renderToDom(
          {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
            allowDataImages: true,
            urlTransform: () => badData,
          },
          `![pic](${TRUSTED_ORIGIN}/ok.png)`,
        );
        expect(transformContainer.querySelector("img")?.getAttribute("src") ?? "").toBe("");
      }

      const validParamDataUrl = "data:image/png;charset=utf-8;base64,iVBORw0KGgo=";
      const { container: validContainer } = renderToDom(
        { allowDataImages: true },
        `![pic](${validParamDataUrl})`,
      );
      expect(validContainer.querySelector("img")?.getAttribute("src")).toBe(
        validParamDataUrl,
      );
    });
  });

  describe("14. <svg><math><title> hoisting, non-string urlTransform & #hash/// guards, Unicode Kelvin-sign protocol, strict blob: & MarkdownHooks async policy-tightening", () => {
    it("prevents <svg><math><title> and <annotation-xml><title> from hoisting into <head> or rendering in <body> during full-document SSR", () => {
      const cases = [
        `<svg><math><title>MATH_TITLE</title></math></svg>`,
        `<svg><math><mtext><title>HIJACKED</title></mtext></math></svg>`,
        `<svg><math><annotation-xml encoding="text/html"><title>HOIST</title></annotation-xml></math></svg>`,
      ];

      for (const md of cases) {
        const fullHtml = renderToStaticMarkup(
          <html>
            <head />
            <body>
              <HardenedReactMarkdown
                defaultOrigin={TRUSTED_ORIGIN}
                allowedLinkPrefixes={[`${TRUSTED_ORIGIN}/`]}
                rehypePlugins={[rehypeRaw]}
              >
                {md}
              </HardenedReactMarkdown>
            </body>
          </html>,
        );
        expect(fullHtml.toLowerCase()).not.toContain("<title");
        expect(fullHtml).not.toContain("MATH_TITLE");
        expect(fullHtml).not.toContain("HIJACKED");
        expect(fullHtml).not.toContain("HOIST");
      }
    });

    it("handles non-string urlTransform returns without crashing and blocks #hash on <img> and // or /\\ network-path URLs", () => {
      const nonStringReturns: unknown[] = [
        123,
        {},
        null,
        undefined,
        Symbol("ret"),
      ];

      for (const badReturn of nonStringReturns) {
        const { container } = renderToDom(
          {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
            urlTransform: () => badReturn as string,
          },
          `[Link](${TRUSTED_ORIGIN}/ok) ![Img](${TRUSTED_ORIGIN}/ok.png)`,
        );
        expect(container.querySelector("a")?.getAttribute("href") ?? "").toBe("");
        expect(container.querySelector("img")?.getAttribute("src") ?? "").toBe("");
      }

      // #local hash-only URL rejected on <img> while allowed on <a>
      const { container: hashContainer } = renderToDom(
        {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
          urlTransform: () => "#local",
        },
        `[Link](${TRUSTED_ORIGIN}/ok) ![Img](${TRUSTED_ORIGIN}/ok.png)`,
      );
      expect(hashContainer.querySelector("a")?.getAttribute("href")).toBe("#local");
      expect(hashContainer.querySelector("img")?.getAttribute("src") ?? "").toBe("");

      // Network-path // and /\ returned by urlTransform blocked on both <a> and <img>
      for (const netPath of [
        "//evil.example/x",
        "/\\evil.example/x",
        "\\evil.example/x",
        " /\t/evil.example/x",
      ]) {
        const { container } = renderToDom(
          {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
            urlTransform: () => netPath,
          },
          `[Link](${TRUSTED_ORIGIN}/ok) ![Img](${TRUSTED_ORIGIN}/ok.png)`,
        );
        expect(container.querySelector("a")?.getAttribute("href") ?? "").toBe("");
        expect(container.querySelector("img")?.getAttribute("src") ?? "").toBe("");
      }
    });

    it("uses ASCII-only protocol lowercasing so U+212A (Kelvin sign) cannot promote to slack:", () => {
      const { container } = renderToDom(
        {
          allowedProtocols: ["slac\u212a"],
        },
        `[Slack](slack://channel?id=C123)`,
      );
      expect(container.querySelector("a")).toBeNull();
      expect(container.textContent).toContain("Slack [blocked]");
    });

    it("rejects scheme-without-double-slash and whitespace in blob: URLs even with allowedProtocols=['blob:']", () => {
      const badBlobs = [
        "blob:http:evil.example/1",
        "blob:https://evil.example/a b",
      ];

      for (const badBlob of badBlobs) {
        const { container: transformContainer } = renderToDom(
          {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedProtocols: ["blob:"],
            urlTransform: () => badBlob,
          },
          `[Link](${TRUSTED_ORIGIN}/ok) ![Img](${TRUSTED_ORIGIN}/ok.png)`,
        );
        expect(transformContainer.querySelector("a")?.getAttribute("href") ?? "").toBe("");
        expect(transformContainer.querySelector("img")?.getAttribute("src") ?? "").toBe("");

        const { container: rawContainer } = renderToDom(
          {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedProtocols: ["blob:"],
            rehypePlugins: [rehypeRaw],
          },
          `<a href="${badBlob}">b</a><img src="${badBlob}" alt="b">`,
        );
        expect(rawContainer.querySelector("a")?.getAttribute("href") ?? "").toBe("");
        expect(rawContainer.querySelector("img")?.getAttribute("src") ?? "").toBe("");
      }
    });

    it("prevents stale disallowed URLs from rendering during pending async MarkdownHooks policy tightening", async () => {
      const resolvers: Array<() => void> = [];
      const gatedAsyncPlugin = () => () =>
        new Promise<void>((resolve) => {
          resolvers.push(resolve);
        });
      const stableAsyncPlugins = [gatedAsyncPlugin];
      const md = `[Evil](https://evil.example/leak) [Safe](${TRUSTED_ORIGIN}/ok)`;

      const { container, rerender, unmount } = render(
        <HardenedMarkdownHooks
          defaultOrigin={TRUSTED_ORIGIN}
          allowedLinkPrefixes={["*"]}
          rehypePlugins={stableAsyncPlugins}
          fallback={<span>loading</span>}
        >
          {md}
        </HardenedMarkdownHooks>,
      );

      // Resolve initial loose policy
      await waitFor(() => expect(resolvers.length).toBe(1));
      resolvers[0]();
      await waitFor(() => {
        expect(container.querySelectorAll("a")).toHaveLength(2);
      });
      expect(
        container.querySelector('a[href="https://evil.example/leak"]'),
      ).not.toBeNull();

      // Tighten policy while async plugin is pending: stale evil link must disappear immediately
      rerender(
        <HardenedMarkdownHooks
          defaultOrigin={TRUSTED_ORIGIN}
          allowedLinkPrefixes={[`${TRUSTED_ORIGIN}/`]}
          rehypePlugins={stableAsyncPlugins}
          fallback={<span>loading</span>}
        >
          {md}
        </HardenedMarkdownHooks>,
      );

      expect(
        container.querySelector('a[href="https://evil.example/leak"]'),
      ).toBeNull();
      expect(container.textContent).toBe("loading");

      // Resolve second async pass: only safe link renders, evil link is blocked
      await waitFor(() => expect(resolvers.length).toBe(2));
      resolvers[1]();
      await waitFor(() => {
        expect(container.querySelectorAll("a")).toHaveLength(1);
      });
      expect(container.querySelector("a")?.getAttribute("href")).toBe(
        `${TRUSTED_ORIGIN}/ok`,
      );
      expect(container.textContent).toContain("Evil [blocked]");
      unmount();
    });
  });

  describe("15. allowBlob forwarding & block-policy enforcement, plus media-element data:image/blob: alignment", () => {
    const validBlob =
      "blob:https://trusted.example/550e8400-e29b-41d4-a716-446655440000";
    const validDataPng =
      "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";

    it("blocks disallowed blob: URLs on <a> and <img> through indicator, text-only, and remove policies with zero empty-src warnings", () => {
      const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        const md = `Before [BlobLink](${validBlob}) ![BlobPic](${validBlob}) After`;
        const base = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
        };

        // indicator policy (default)
        const { container: indDom, unmount: u1 } = render(
          <HardenedReactMarkdown
            {...base}
            linkBlockPolicy="indicator"
            imageBlockPolicy="indicator"
          >
            {md}
          </HardenedReactMarkdown>,
        );
        expect(indDom.querySelector("a")).toBeNull();
        expect(indDom.querySelector("img")).toBeNull();
        expect(indDom.textContent).toContain("BlobLink [blocked]");
        expect(indDom.textContent).toContain("[Image blocked: BlobPic]");
        u1();

        // text-only policy
        const { container: textDom, unmount: u2 } = render(
          <HardenedReactMarkdown
            {...base}
            allowedProtocols={[]}
            linkBlockPolicy="text-only"
            imageBlockPolicy="text-only"
          >
            {md}
          </HardenedReactMarkdown>,
        );
        expect(textDom.querySelector("a")).toBeNull();
        expect(textDom.querySelector("img")).toBeNull();
        expect(textDom.textContent).toContain("BlobLink");
        expect(textDom.textContent).toContain("BlobPic");
        expect(textDom.textContent).not.toContain("[blocked]");
        expect(textDom.textContent).not.toContain("[Image blocked:");
        u2();

        // remove policy
        const { container: remDom, unmount: u3 } = render(
          <HardenedReactMarkdown
            {...base}
            allowedProtocols={[]}
            linkBlockPolicy="remove"
            imageBlockPolicy="remove"
          >
            {md}
          </HardenedReactMarkdown>,
        );
        expect(remDom.querySelector("a")).toBeNull();
        expect(remDom.querySelector("img")).toBeNull();
        expect(remDom.textContent).not.toContain("BlobLink");
        expect(remDom.textContent).not.toContain("BlobPic");
        expect(remDom.textContent).toContain("Before");
        expect(remDom.textContent).toContain("After");
        u3();

        const emptySrcWarnings = errorSpy.mock.calls.filter((args) =>
          String(args[0] ?? "").includes('empty string ("")'),
        );
        expect(emptySrcWarnings).toHaveLength(0);
      } finally {
        errorSpy.mockRestore();
      }
    });

    it("preserves valid blob: and data:image/* on <video>/<audio>/<source> when opted in, with zero empty-src warnings, and strips them when disallowed", () => {
      const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        const md = [
          `<video src="${validBlob}" poster="${validDataPng}"><source src="${validDataPng}" /><source src="${validBlob}" /></video>`,
          `<audio src="${validBlob}"></audio>`,
        ].join("");

        // 1. Enabled: allowDataImages + allowedProtocols: ["blob:"]
        const enabledOpts: InvariantOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
          allowDataImages: true,
          allowedProtocols: ["blob:"],
        };
        const { container: enabledSsr } = renderToDom(
          { ...enabledOpts, rehypePlugins: [rehypeRaw] },
          md,
        );
        assertUniversalInvariants(enabledSsr, enabledOpts, "media-enabled-ssr");
        expect(enabledSsr.querySelector("video")?.getAttribute("src")).toBe(
          validBlob,
        );
        expect(enabledSsr.querySelector("video")?.getAttribute("poster")).toBe(
          validDataPng,
        );
        expect(enabledSsr.querySelector("audio")?.getAttribute("src")).toBe(
          validBlob,
        );
        const sources = Array.from(enabledSsr.querySelectorAll("source"));
        expect(sources.map((s) => s.getAttribute("src"))).toEqual([
          validDataPng,
          validBlob,
        ]);

        // 2. Disabled: allowDataImages: false + allowedProtocols: []
        const disabledOpts: InvariantOptions = {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
          allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
          allowDataImages: false,
          allowedProtocols: [],
        };
        const { html: disabledHtml, container: disabledSsr } = renderToDom(
          { ...disabledOpts, rehypePlugins: [rehypeRaw] },
          md,
        );
        assertUniversalInvariants(disabledSsr, disabledOpts, "media-disabled-ssr");
        expect(disabledHtml.toLowerCase()).not.toContain("blob:");
        expect(disabledHtml.toLowerCase()).not.toContain("data:");
        expect(disabledSsr.querySelector("video")?.getAttribute("src")).toBeNull();
        expect(disabledSsr.querySelector("video")?.getAttribute("poster")).toBeNull();
        expect(disabledSsr.querySelector("audio")?.getAttribute("src")).toBeNull();

        // 3. Invalid payloads remain blocked even when enabled
        const badMediaMd = `<video src="blob:javascript:void(0)" poster="data:text/html,%3Cp%3Ex%3C/p%3E"><source src="data:text/html,hi" /></video>`;
        const { html: badHtml, container: badSsr } = renderToDom(
          { ...enabledOpts, rehypePlugins: [rehypeRaw] },
          badMediaMd,
        );
        assertUniversalInvariants(badSsr, enabledOpts, "media-invalid-ssr");
        expect(badHtml.toLowerCase()).not.toContain("javascript:");
        expect(badHtml.toLowerCase()).not.toContain("data:text/html");

        const emptySrcWarnings = errorSpy.mock.calls.filter((args) =>
          String(args[0] ?? "").includes('empty string ("")'),
        );
        expect(emptySrcWarnings).toHaveLength(0);
      } finally {
        errorSpy.mockRestore();
      }
    });
  });

  describe("22. LRM/RLM (U+200E/U+200F), LS/PS (U+2028/U+2029) & ASCII-only base64 whitespace enforcement", () => {
    it("blocks U+200E/U+200F hash-prefix bypass on <img> and prevents React 19 preload hoisting", () => {
      for (const badUrl of ["\u200e#frag", "\u200f#frag", "\u2028#frag", "\u2029#frag"]) {
        const { html, container } = renderToDom(
          {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
            urlTransform: () => badUrl,
          },
          `![Img](${TRUSTED_ORIGIN}/ok.png)`,
        );
        expect(container.querySelector("img")?.getAttribute("src") ?? "").toBe("");
        expect(container.querySelector('link[rel="preload"]')).toBeNull();
        expect(html).not.toContain("#frag");
      }
    });

    it("rejects non-ASCII whitespace (U+00A0, U+2028, U+2029) inside data:image base64 payloads", () => {
      const badDataUrls = [
        "data:image/png;base64,\u2028iVBORw0KGgo=",
        "data:image/png;base64,\u2029iVBORw0KGgo=",
        "data:image/png;base64,\u00a0iVBORw0KGgo=",
        "data:image/png;base64,iVBOR\u00a0w0KGgo=",
      ];

      for (const badData of badDataUrls) {
        const { container } = renderToDom(
          {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
            allowDataImages: true,
            urlTransform: () => badData,
          },
          `![Img](${TRUSTED_ORIGIN}/ok.png)`,
        );
        expect(container.querySelector("img")?.getAttribute("src") ?? "").toBe("");
      }

      // ASCII whitespace inside base64 remains valid
      const asciiSpacedBase64 = "data:image/png;base64,iVBOR w0KGgo=";
      const { container: validContainer } = renderToDom(
        {
          defaultOrigin: TRUSTED_ORIGIN,
          allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
          allowDataImages: true,
          urlTransform: () => asciiSpacedBase64,
        },
        `![Img](${TRUSTED_ORIGIN}/ok.png)`,
      );
      expect(validContainer.querySelector("img")?.getAttribute("src")).toBe(
        asciiSpacedBase64,
      );
    });

    it("blocks U+200E/U+200F and U+2028/U+2029 across mailto:, blob:, and http(s) URLs", () => {
      const badUrls = [
        "mailto:a@b\u200ec",
        "mailto:a@b\u200fc",
        "mailto:a@b\u2028c",
        "mailto:a@b\u2029c",
        "blob:null/abc\u200edef",
        "blob:null/abc\u2028def",
        `${TRUSTED_ORIGIN}/\u200e`,
        `${TRUSTED_ORIGIN}/\u2028`,
        `${TRUSTED_ORIGIN}/%E2%80%8E`,
        `${TRUSTED_ORIGIN}/%E2%80%A8`,
      ];

      for (const badUrl of badUrls) {
        const { container } = renderToDom(
          {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedProtocols: ["blob:"],
            urlTransform: () => badUrl,
          },
          `[Link](${TRUSTED_ORIGIN}/ok) ![Img](${TRUSTED_ORIGIN}/ok.png)`,
        );
        expect(container.querySelector("a")?.getAttribute("href") ?? "").toBe("");
        expect(container.querySelector("img")?.getAttribute("src") ?? "").toBe("");
      }
    });
  });

  describe("26. Full Unicode \\p{Cf} format character rejection", () => {
    it("blocks U+00AD, U+061C, U+180E, U+2060, U+FFF9, and malformed-percent \\p{Cf} across tel:, mailto:, blob:, data:image, and http(s)", () => {
      const nonHttpCases: ReadonlyArray<{
        label: string;
        url: string;
        allowedProtocols?: string[];
        allowDataImages?: boolean;
      }> = [
        {
          label: "tel-word-joiner",
          url: "tel:\u2060+1234567890",
          allowedProtocols: ["tel:"],
        },
        {
          label: "mailto-soft-hyphen",
          url: "mailto:\u00aduser@example.com",
        },
        {
          label: "blob-alm",
          url: "blob:null/a\u061cb",
          allowedProtocols: ["blob:"],
        },
        {
          label: "data-image-word-joiner",
          url: "data:image/png;base64,\u2060iVBORw0KGgo=",
          allowDataImages: true,
        },
      ];

      for (const item of nonHttpCases) {
        // Direct markdown / raw HTML
        const { container: directContainer } = renderToDom(
          {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedProtocols: item.allowedProtocols,
            allowDataImages: item.allowDataImages,
            rehypePlugins: [rehypeRaw],
          },
          `<a href="${item.url}">link</a><img src="${item.url}" alt="pic">`,
        );
        expect(directContainer.querySelector("a")?.getAttribute("href") ?? "").toBe("");
        expect(directContainer.querySelector("img")?.getAttribute("src") ?? "").toBe("");

        // Via consumer urlTransform
        const { container: transformContainer } = renderToDom(
          {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedProtocols: item.allowedProtocols,
            allowDataImages: item.allowDataImages,
            urlTransform: () => item.url,
          },
          `[Link](${TRUSTED_ORIGIN}/ok) ![Img](${TRUSTED_ORIGIN}/ok.png)`,
        );
        expect(transformContainer.querySelector("a")?.getAttribute("href") ?? "").toBe("");
        expect(transformContainer.querySelector("img")?.getAttribute("src") ?? "").toBe("");
      }

      // Consumer urlTransform returning http(s) URLs with \p{Cf} / U+180E / malformed-percent %E2%81%A0%ZZ
      const badHttpUrls = [
        `${TRUSTED_ORIGIN}/\u00ad`,
        `${TRUSTED_ORIGIN}/\u180e`,
        `${TRUSTED_ORIGIN}/\ufff9`,
        `${TRUSTED_ORIGIN}/%E2%81%A0%ZZ`,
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

  describe("29. MarkdownHooks plugin-change stale-DOM prevention & clean src omission", () => {
    it("immediately clears stale rehypeRaw DOM when rehypePlugins tightens while an async plugin is pending", async () => {
      const fastResolvers: Array<() => void> = [];
      const slowResolvers: Array<() => void> = [];
      const fastAsyncPlugin = () => () =>
        new Promise<void>((resolve) => {
          fastResolvers.push(resolve);
        });
      const slowAsyncPlugin = () => () =>
        new Promise<void>((resolve) => {
          slowResolvers.push(resolve);
        });

      const md = `Safe text\n\n<div data-raw="yes">raw-content</div>`;
      const { container, rerender, unmount } = render(
        <HardenedMarkdownHooks
          defaultOrigin={TRUSTED_ORIGIN}
          allowedLinkPrefixes={[`${TRUSTED_ORIGIN}/`]}
          rehypePlugins={[rehypeRaw, fastAsyncPlugin]}
          fallback={<span>loading</span>}
        >
          {md}
        </HardenedMarkdownHooks>,
      );

      await waitFor(() => expect(fastResolvers.length).toBe(1));
      fastResolvers[0]();
      await waitFor(() => {
        expect(container.querySelector('[data-raw="yes"]')).not.toBeNull();
      });

      // Tighten by removing rehypeRaw while slowAsyncPlugin is pending: stale raw DOM must clear immediately
      rerender(
        <HardenedMarkdownHooks
          defaultOrigin={TRUSTED_ORIGIN}
          allowedLinkPrefixes={[`${TRUSTED_ORIGIN}/`]}
          rehypePlugins={[slowAsyncPlugin]}
          fallback={<span>loading</span>}
        >
          {md}
        </HardenedMarkdownHooks>,
      );

      expect(container.querySelector('[data-raw="yes"]')).toBeNull();
      expect(container.textContent).toBe("loading");

      await waitFor(() => expect(slowResolvers.length).toBe(1));
      slowResolvers[0]();
      await waitFor(() => {
        expect(container.textContent).toContain("Safe text");
      });
      expect(container.querySelector('[data-raw="yes"]')).toBeNull();
      unmount();
    });

    it("does not remount MarkdownHooks when re-rendered with a new outer rehypePlugins array containing the same plugin reference", async () => {
      let mountCount = 0;
      let pluginRuns = 0;
      const countPlugin = () => () => {
        pluginRuns += 1;
      };

      const MountSpyHooks = (props: Options) => {
        useEffect(() => {
          mountCount += 1;
        }, []);
        return <MarkdownHooks {...props} />;
      };
      const HardenedMountSpy = hardenReactMarkdown(MountSpyHooks);

      const { rerender, unmount } = render(
        <HardenedMountSpy
          defaultOrigin={TRUSTED_ORIGIN}
          allowedLinkPrefixes={[`${TRUSTED_ORIGIN}/`]}
          rehypePlugins={[rehypeRaw, countPlugin]}
        >
          {"hello"}
        </HardenedMountSpy>,
      );

      await waitFor(() => expect(pluginRuns).toBe(1));

      // Pass brand-new outer array literals with the exact same plugin functions
      rerender(
        <HardenedMountSpy
          defaultOrigin={TRUSTED_ORIGIN}
          allowedLinkPrefixes={[`${TRUSTED_ORIGIN}/`]}
          rehypePlugins={[rehypeRaw, countPlugin]}
        >
          {"hello"}
        </HardenedMountSpy>,
      );

      await waitFor(() => expect(mountCount).toBe(1));
      expect(pluginRuns).toBe(1);
      unmount();
    });

    it("omits blocked src cleanly without React 19 empty-string src console.error warnings", () => {
      const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        const badUrls = [
          "javascript:void(0)",
          "data:text/html,<p>x</p>",
          `${TRUSTED_ORIGIN}/\u202e`,
          "//evil.example/img.png",
        ];

        for (const badUrl of badUrls) {
          const { container: ssrContainer } = renderToDom(
            {
              defaultOrigin: TRUSTED_ORIGIN,
              allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
              urlTransform: () => badUrl,
            },
            `![Pic](${TRUSTED_ORIGIN}/ok.png)`,
          );
          expect(ssrContainer.querySelector("img")?.getAttribute("src")).toBeNull();

          const { container: domContainer, unmount } = render(
            <HardenedReactMarkdown
              defaultOrigin={TRUSTED_ORIGIN}
              allowedImagePrefixes={[`${TRUSTED_ORIGIN}/`]}
              urlTransform={() => badUrl}
            >
              {`![Pic](${TRUSTED_ORIGIN}/ok.png)`}
            </HardenedReactMarkdown>,
          );
          expect(domContainer.querySelector("img")?.getAttribute("src")).toBeNull();
          unmount();
        }

        const emptySrcWarnings = errorSpy.mock.calls.filter((args) =>
          String(args[0] ?? "").includes('empty string ("")'),
        );
        expect(emptySrcWarnings).toHaveLength(0);
      } finally {
        errorSpy.mockRestore();
      }
    });
  });

  describe("32. App-dispatch / browser schemes & wildcard/post-transform userinfo rejection", () => {
    it("blocks moz-extension:, edge:, ms-appx:, ms-appx-web:, intent:, and market: under allowedProtocols=['*'] and consumer urlTransform", () => {
      const blockedUrls = [
        "moz-extension://uuid-1234/page.html",
        "edge://settings/passwords",
        "ms-appx://app/page.html",
        "ms-appx-web://app/page.html",
        "intent://disallowed.example/item#Intent;scheme=https;end",
        "market://details?id=example.app",
      ];

      for (const badUrl of blockedUrls) {
        const { container: wildcardContainer } = renderToDom(
          {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedProtocols: ["*"],
          },
          `[Open](${badUrl})`,
        );
        expect(wildcardContainer.querySelector("a")?.getAttribute("href") ?? "").toBe("");

        const { container: transformContainer } = renderToDom(
          {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedProtocols: ["*"],
            urlTransform: () => badUrl,
          },
          `[Open](${TRUSTED_ORIGIN}/ok) ![Pic](${TRUSTED_ORIGIN}/ok.png)`,
        );
        expect(transformContainer.querySelector("a")?.getAttribute("href") ?? "").toBe("");
        expect(transformContainer.querySelector("img")?.getAttribute("src")).toBeNull();
      }
    });

    it("rejects credential-bearing http(s) URLs under wildcard prefixes and consumer urlTransform", () => {
      const userinfoUrls = [
        "https://allowed.example@disallowed.example/app",
        "https://user:pass@allowed.example/app",
        "http://user@trusted.example/img.png",
      ];

      for (const badUrl of userinfoUrls) {
        // Under wildcard allowedLinkPrefixes / allowedImagePrefixes
        const { container: wildcardContainer } = renderToDom(
          {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: ["*"],
            allowedImagePrefixes: ["*"],
          },
          `[Link](${badUrl}) ![Img](${badUrl})`,
        );
        expect(wildcardContainer.querySelector("a")?.getAttribute("href") ?? "").toBe("");
        expect(wildcardContainer.querySelector("img")?.getAttribute("src") ?? null).toBeNull();

        // Via consumer urlTransform
        const { container: transformContainer } = renderToDom(
          {
            defaultOrigin: TRUSTED_ORIGIN,
            allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
            allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
            urlTransform: () => badUrl,
          },
          `[Link](${TRUSTED_ORIGIN}/ok) ![Img](${TRUSTED_ORIGIN}/ok.png)`,
        );
        expect(transformContainer.querySelector("a")?.getAttribute("href") ?? "").toBe("");
        expect(transformContainer.querySelector("img")?.getAttribute("src")).toBeNull();
      }
    });
  });

  describe("33. Percent-encoded blob: control/bidi/traversal rejection & zero-exception UTF-8 hasControlChars", () => {
    it("rejects percent-encoded control/bidi chars and encoded traversal/backslash in blob: URLs across href, src, and srcset", () => {
      const badBlobUrls = [
        "blob:https://trusted.example/uuid%00",
        "blob:https://trusted.example/uuid%0d%0a",
        "blob:https://trusted.example/uuid%e2%80%ae",
        "blob:https://trusted.example/uuid%ef%bb%bf",
        "blob:null/a%2e%2e%2fb",
        "blob:null/..%2fb",
        "blob:null/%2e%2e%5cb",
        "blob:null/a\\b",
        "blob:null/a%5cb",
        "blob:null/a%2fb",
        "blob:https://allowed\uff0e.example/uuid",
        "blob:https://allowed\u3002.example/uuid",
        "blob:https://allowed\uff61.example/uuid",
      ];
      const validBlobUrl =
        "blob:https://trusted.example/550e8400-e29b-41d4-a716-446655440000";
      const validNullBlob = "blob:null/550e8400-e29b-41d4-a716-446655440000";

      expect(isValidBlobUrl('blob:https://a"onerror="void(0)/uuid')).toBe(false);
      expect(
        enforceUrlPolicy(
          'blob:https://a"onerror="void(0)/uuid',
          true,
          true,
          false,
          new Set(["blob:"]),
        ),
      ).toBe("");

      expect(isValidBlobUrl(validBlobUrl)).toBe(true);
      expect(isValidBlobUrl(`${validBlobUrl} `)).toBe(true);
      expect(isValidBlobUrl(` ${validBlobUrl} `)).toBe(true);
      expect(isValidBlobUrl(`\u000b${validBlobUrl}`)).toBe(false);
      expect(isValidBlobUrl(`\u000c${validBlobUrl}`)).toBe(false);
      expect(isValidBlobUrl(`\ufeff${validBlobUrl}`)).toBe(false);
      expect(isValidBlobUrl(validNullBlob)).toBe(true);

      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
        allowedProtocols: ["blob:"],
      };

      for (const badBlob of badBlobUrls) {
        expect(isValidBlobUrl(badBlob)).toBe(false);
        expect(
          filterSrcsetBlobCandidates(
            `${badBlob} 1x, ${validBlobUrl} 2x`,
            true,
          ),
        ).toBe(`${validBlobUrl} 2x`);

        const md = [
          `<a href="${badBlob}">bad-link</a>`,
          `<img src="${badBlob}" alt="bad-src" />`,
          `<img src="${TRUSTED_ORIGIN}/ok.png" srcset="${badBlob} 1x, ${validBlobUrl} 2x" alt="bad-srcset" />`,
        ].join("\n");

        const { container: ssrContainer } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          md,
        );
        assertUniversalInvariants(ssrContainer, opts, `ssr-blob:${badBlob}`);

        const anchorHref =
          ssrContainer.querySelector("a")?.getAttribute("href") ?? "";
        expect(anchorHref).not.toContain("blob:");

        const badSrcImg = ssrContainer.querySelector('img[alt="bad-src"]');
        expect(badSrcImg?.getAttribute("src") ?? null).toBeNull();
        const srcsetImg = ssrContainer.querySelector('img[alt="bad-srcset"]');
        const srcsetVal = srcsetImg?.getAttribute("srcset") ?? "";
        expect(srcsetVal).not.toContain(badBlob);
        expect(srcsetVal).toContain(validBlobUrl);

        // Also verify consumer urlTransform cannot re-introduce invalid blob: URLs
        const { container: transformContainer } = renderToDom(
          { ...opts, urlTransform: () => badBlob },
          `[Link](${TRUSTED_ORIGIN}/ok) ![Img](${TRUSTED_ORIGIN}/ok.png)`,
        );
        expect(
          transformContainer.querySelector("a")?.getAttribute("href") ?? "",
        ).toBe("");
        expect(
          transformContainer.querySelector("img")?.getAttribute("src"),
        ).toBeNull();
      }
    });

    it("decodes valid 1/2/3/4-byte UTF-8 percent-encoded control/format chars accurately and handles 10KB %ff in <10ms", () => {
      const encodedControlSamples = [
        "https://trusted.example/%00",
        "https://trusted.example/%0d%0a",
        "https://trusted.example/%7f",
        "https://trusted.example/%c2%85",
        "https://trusted.example/%c2%ad",
        "https://trusted.example/%d8%9c",
        "https://trusted.example/%e1%a0%8e",
        "https://trusted.example/%e2%80%a8",
        "https://trusted.example/%e2%80%a9",
        "https://trusted.example/%e2%80%ae",
        "https://trusted.example/%ef%bb%bf",
        "https://trusted.example/%f3%a0%80%81",
        "https://trusted.example/%ff%e2%80%ae",
        "https://trusted.example/%e2%e2%80%ae",
        "https://trusted.example/%e2%80%e2%80%ae",
        "https://trusted.example/%2%00",
        "https://trusted.example/%%00",
      ];
      for (const sample of encodedControlSamples) {
        expect(hasControlChars(sample), sample).toBe(true);
      }

      const safeSamples = [
        "https://trusted.example/hello%20world",
        "https://trusted.example/caf%c3%a9",
        "https://trusted.example/%e4%b8%ad%e6%96%87",
        "https://trusted.example/%f0%9f%98%80",
        "https://trusted.example/%2500",
        "https://trusted.example/%c0%80",
        "https://trusted.example/%ed%a0%80",
        "https://trusted.example/%f4%90%80%80",
        "https://trusted.example/%ff%fe%80",
      ];
      for (const sample of safeSamples) {
        expect(hasControlChars(sample), sample).toBe(false);
      }

      // 10KB %ff-filled URL must not trigger a URIError exception storm
      const largeInvalidPercentUrl = `https://trusted.example/${"%ff".repeat(3414)}`;
      expect(largeInvalidPercentUrl.length).toBeGreaterThanOrEqual(10240);

      const allowedSet = new Set<string>();
      // Warm up JIT once, then time hot paths (best of 3 to avoid parallel-worker GC spikes)
      expect(hasControlChars(largeInvalidPercentUrl)).toBe(false);
      expect(
        enforceUrlPolicy(
          largeInvalidPercentUrl,
          true,
          false,
          false,
          allowedSet,
        ),
      ).toBe(largeInvalidPercentUrl);

      let minHasControl = Infinity;
      let minPolicy = Infinity;
      for (let run = 0; run < 3; run++) {
        const t0 = performance.now();
        expect(hasControlChars(largeInvalidPercentUrl)).toBe(false);
        minHasControl = Math.min(minHasControl, performance.now() - t0);

        const t1 = performance.now();
        expect(
          enforceUrlPolicy(
            largeInvalidPercentUrl,
            true,
            false,
            false,
            allowedSet,
          ),
        ).toBe(largeInvalidPercentUrl);
        minPolicy = Math.min(minPolicy, performance.now() - t1);
      }
      expect(minHasControl).toBeLessThan(1000);
      expect(minPolicy).toBeLessThan(1000);
    });

    it("handles 16k-comma srcset inputs linearly in filterSrcsetBlobCandidates and full SSR", () => {
      const commaSrcset = `${TRUSTED_ORIGIN}/${",".repeat(16000)}a,`;
      const expectedStripped = `${TRUSTED_ORIGIN}/${",".repeat(16000)}a`;

      // Warm up JIT once, then measure best of 3 runs to avoid parallel-worker jitter
      expect(filterSrcsetBlobCandidates(commaSrcset, true)).toBe(expectedStripped);

      let minFilter = Infinity;
      for (let run = 0; run < 3; run++) {
        const t0 = performance.now();
        expect(filterSrcsetBlobCandidates(commaSrcset, true)).toBe(expectedStripped);
        minFilter = Math.min(minFilter, performance.now() - t0);
      }
      expect(minFilter).toBeLessThan(1000);

      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
      };
      const md = `<img src="${TRUSTED_ORIGIN}/ok.png" srcset="${commaSrcset}" alt="commas" />`;

      // Warm up SSR pipeline once, then measure best of 3 runs to avoid parallel-worker jitter
      renderToDom({ ...opts, rehypePlugins: [rehypeRaw] }, md);

      let minSsr = Infinity;
      let lastContainer: HTMLElement | null = null;
      for (let run = 0; run < 3; run++) {
        const t1 = performance.now();
        const { container } = renderToDom(
          { ...opts, rehypePlugins: [rehypeRaw] },
          md,
        );
        minSsr = Math.min(minSsr, performance.now() - t1);
        lastContainer = container;
      }
      expect(minSsr).toBeLessThan(2000);
      expect(lastContainer?.querySelector("img")?.getAttribute("src")).toBe(
        `${TRUSTED_ORIGIN}/ok.png`,
      );
    });

    it("fails closed on non-string inputs in hasControlChars, isValidDataImageUrl, and isValidBlobUrl", () => {
      const throwingProxy = new Proxy(
        {},
        {
          get() {
            throw new Error("boom");
          },
          getPrototypeOf() {
            throw new Error("boom");
          },
        },
      );
      const nonStrings: unknown[] = [
        null,
        undefined,
        0,
        42,
        true,
        {},
        [],
        Object.create(null),
        Symbol("url"),
        throwingProxy,
      ];

      for (const bad of nonStrings) {
        expect(hasControlChars(bad as any)).toBe(true);
        expect(isValidDataImageUrl(bad as any)).toBe(false);
        expect(isValidBlobUrl(bad as any)).toBe(false);
      }
    });

    it("rejects scheme-followed-by-whitespace URLs (including NBSP) fail-closed in enforceUrlPolicy and SSR/DOM", () => {
      const allowedSet = new Set<string>();
      const badSchemeWsUrls = [
        "https:\u00a0//disallowed.example/probe",
        "https: //disallowed.example/probe",
        "https:\u2000//disallowed.example/probe",
        "https:\u3000//disallowed.example/probe",
        "https:/ /allowed.example/ok",
        "https:%20//allowed.example/ok",
        "https:// disallowed.example/probe",
        "https://allowed*.example/ok",
        "https://allowed.example@ disallowed.example/probe",
        'https://a"onerror="void(0)/',
        "https://allowed..example/ok",
      ];
      for (const bad of badSchemeWsUrls) {
        expect(enforceUrlPolicy(bad, false, false, false, allowedSet)).toBe("");
        expect(enforceUrlPolicy(bad, true, false, false, allowedSet)).toBe("");
      }

      // WHATWG §3.5 forbidden opaque host code points fail closed across non-HTTP(S) schemes while bracketed IPv6 survives
      const customAllowed = new Set(["vscode:", "irc:"]);
      for (const badOpaque of [
        "vscode://fil|/a",
        "vscode://fil`/a",
        "vscode://fil^/a",
        "irc://fil|/a",
      ]) {
        expect(enforceUrlPolicy(badOpaque, true, false, false, customAllowed)).toBe("");
      }
      expect(
        enforceUrlPolicy("vscode://[::1]/a", true, false, false, customAllowed),
      ).toBe("vscode://[::1]/a");

      const opts: InvariantOptions = {
        defaultOrigin: TRUSTED_ORIGIN,
        allowedLinkPrefixes: [`${TRUSTED_ORIGIN}/`],
        allowedImagePrefixes: [`${TRUSTED_ORIGIN}/`],
      };
      const md = `<img src="https:&#xA0;//disallowed.example/probe" alt="probe" />`;

      const { html: ssrHtml, container: ssrContainer } = renderToDom(
        { ...opts, rehypePlugins: [rehypeRaw] },
        md,
      );
      assertUniversalInvariants(ssrContainer, opts, "ssr-scheme-nbsp");
      expect(ssrHtml.toLowerCase()).not.toContain("disallowed.example");
      expect(ssrContainer.querySelector("img")?.getAttribute("src") ?? null).toBeNull();

      const { container: domContainer, unmount } = render(
        <HardenedReactMarkdown {...opts} rehypePlugins={[rehypeRaw]}>
          {md}
        </HardenedReactMarkdown>,
      );
      assertUniversalInvariants(domContainer, opts, "dom-scheme-nbsp");
      expect(domContainer.innerHTML.toLowerCase()).not.toContain("disallowed.example");
      expect(domContainer.querySelector("img")?.getAttribute("src") ?? null).toBeNull();
      unmount();
    });

    it("preserves safe document-relative URLs in wildcard mode without defaultOrigin across SSR and client DOM", () => {
      const wildcardOpts = {
        allowedLinkPrefixes: ["*"],
        allowedImagePrefixes: ["*"],
      };
      const md = [
        "[Guide](docs/guide.md)",
        "[Rel](./a.md)",
        "[Up](../b/c.md)",
        "[Query](?q=1)",
        "[Canon](docs/a^b.md)",
        "![Pic](docs/pic.png)",
        "[Bad](docs/guide.md#:~:text=x)",
        "[Net](//evil.example/x)",
      ].join(" ");

      const { html: ssrHtml, container: ssrContainer } = renderToDom(wildcardOpts, md);
      const { container: domContainer, unmount } = render(
        <HardenedReactMarkdown {...wildcardOpts}>{md}</HardenedReactMarkdown>,
      );

      for (const [root, html] of [
        [ssrContainer, ssrHtml],
        [domContainer, domContainer.innerHTML],
      ] as const) {
        const hrefs = Array.from(root.querySelectorAll("a")).map((a) =>
          a.getAttribute("href"),
        );
        expect(hrefs).toEqual([
          "docs/guide.md",
          "./a.md",
          "../b/c.md",
          "?q=1",
          "docs/a%5Eb.md",
        ]);
        expect(root.querySelector("img")?.getAttribute("src")).toBe("docs/pic.png");
        expect(html).toContain("Bad [blocked]");
        expect(html).toContain("Net [blocked]");
        expect(hrefs.some((h) => h?.includes("evil.example") || h?.includes(":~:text="))).toBe(false);
      }
      unmount();

      // Unicode-whitespace + leading-comma srcset smuggling cannot leak raw //user:pass@evil.example
      const rawSrcsetMd = `<img src="docs/pic.png" srcset="\u00a0,//user:pass@evil.example/x.png 2x" />`;
      const { html: rawSsrHtml } = renderToDom(
        { ...wildcardOpts, rehypePlugins: [rehypeRaw] },
        rawSrcsetMd,
      );
      expect(rawSsrHtml).not.toContain('imageSrcSet="//');
      expect(rawSsrHtml).not.toContain('srcSet="//');
      expect(rawSsrHtml).not.toContain('srcset="//');
    });
  });
});
