import { describe, it, expect } from "vitest";
import { unified } from "unified";
import remarkParse from "remark-parse";
import remarkRehype from "remark-rehype";
import rehypeStringify from "rehype-stringify";
import type { Root as HastRoot, Element, Text } from "hast";
import { harden } from "../index.js";
import {
  GENERIC_URL_ATTR_SPECS,
  SVG_PRESENTATION_URL_ATTRS,
} from "../elements.js";

// Helper function to process markdown through our plugin
async function processMarkdown(
  markdown: string,
  options: Parameters<typeof harden>[0] = {},
): Promise<HastRoot> {
  let tree: HastRoot | undefined;

  const processor = unified()
    .use(remarkParse)
    .use(remarkRehype)
    .use(harden, options)
    .use(() => (hastTree) => {
      tree = hastTree as HastRoot;
    })
    .use(rehypeStringify);

  await processor.process(markdown);

  if (!tree) {
    throw new Error("Failed to capture HAST tree");
  }

  return tree;
}

// Helper function to find elements by tag name (recursive)
function findElement(tree: HastRoot, tagName: string): Element | null {
  function search(node: any): Element | null {
    if (node.type === "element" && node.tagName === tagName) {
      return node;
    }
    if (node.children) {
      for (const child of node.children) {
        const result = search(child);
        if (result) return result;
      }
    }
    return null;
  }

  return search(tree);
}

// Helper function to find elements by tag name (all matches, recursive)
function findElements(tree: HastRoot, tagName: string): Element[] {
  const elements: Element[] = [];

  function search(node: any): void {
    if (node.type === "element" && node.tagName === tagName) {
      elements.push(node);
    }
    if (node.children) {
      for (const child of node.children) {
        search(child);
      }
    }
  }

  search(tree);
  return elements;
}

// Helper function to find text content
function getTextContent(element: Element): string {
  let text = "";
  for (const child of element.children) {
    if (child.type === "text") {
      text += child.value;
    } else if (child.type === "element") {
      text += getTextContent(child);
    }
  }
  return text;
}

// Helper function to find span elements with specific text content (recursive)
function findSpanWithText(tree: HastRoot, text: string): Element | null {
  function search(node: any): Element | null {
    if (node.type === "element" && node.tagName === "span") {
      const spanText = getTextContent(node);
      if (spanText.includes(text)) {
        return node;
      }
    }
    if (node.children) {
      for (const child of node.children) {
        const result = search(child);
        if (result) return result;
      }
    }
    return null;
  }

  return search(tree);
}

describe("rehype-harden", () => {
  // Helper function to test blocked URLs concisely
  const testBlockedUrls = (
    urlType: "link" | "image",
    badUrls: string[],
    allowedPrefixes: string[],
    defaultOrigin: string,
  ) => {
    it.each(badUrls)(`blocks ${urlType} with URL: %s`, async (url) => {
      const markdown =
        urlType === "link" ? `[Test](${url})` : `![Test](${url})`;

      const tree = await processMarkdown(markdown, {
        defaultOrigin,
        allowedLinkPrefixes: urlType === "link" ? allowedPrefixes : [],
        allowedImagePrefixes: urlType === "image" ? allowedPrefixes : [],
      });

      if (urlType === "link") {
        // Should not have any <a> elements
        const link = findElement(tree, "a");
        expect(link).toBeNull();

        // Should have a span with [blocked] text
        const blockedSpan = findSpanWithText(tree, "[blocked]");
        expect(blockedSpan).not.toBeNull();
        expect(getTextContent(blockedSpan!)).toContain("Test [blocked]");
      } else {
        // Should not have any <img> elements
        const img = findElement(tree, "img");
        expect(img).toBeNull();

        // Should have a span with blocked image text
        const blockedSpan = findSpanWithText(tree, "[Image blocked:");
        expect(blockedSpan).not.toBeNull();
        expect(getTextContent(blockedSpan!)).toContain("[Image blocked: Test]");
      }
    });
  };

  describe("defaultOrigin requirement", () => {
    it("throws error when allowedLinkPrefixes provided without defaultOrigin", async () => {
      await expect(
        processMarkdown("[Test](https://github.com)", {
          allowedLinkPrefixes: ["https://github.com/"],
        }),
      ).rejects.toThrow(
        "defaultOrigin is required when allowedLinkPrefixes or allowedImagePrefixes are provided",
      );
    });

    it("throws error when allowedImagePrefixes provided without defaultOrigin", async () => {
      await expect(
        processMarkdown("![Test](https://example.com/image.jpg)", {
          allowedImagePrefixes: ["https://example.com/"],
        }),
      ).rejects.toThrow(
        "defaultOrigin is required when allowedLinkPrefixes or allowedImagePrefixes are provided",
      );
    });

    it("does not throw when no prefixes are provided", async () => {
      await expect(
        processMarkdown("[Test](https://github.com)"),
      ).resolves.not.toThrow();
    });
  });

  describe("URL transformation", () => {
    it("allows hash-only anchor links without requiring prefixes", async () => {
      const tree = await processMarkdown("[Jump to section](#hero)", {
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: ["https://example.com/blog"],
      });

      const link = findElement(tree, "a");
      expect(link).not.toBeNull();
      expect(link!.properties.href).toBe("#hero");
      expect(link!.properties.target).toBe("_blank");
      expect(link!.properties.rel).toBe("noopener noreferrer");
    });

    it("allows hash-only anchor links even with no allowed prefixes", async () => {
      const tree = await processMarkdown("[Jump to top](#top)", {
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: [],
      });

      const link = findElement(tree, "a");
      expect(link).not.toBeNull();
      expect(link!.properties.href).toBe("#top");
    });

    it("allows hash-only anchor links without defaultOrigin", async () => {
      const tree = await processMarkdown("[Footnote](#footnote-1)", {
        allowedLinkPrefixes: ["*"],
      });

      const link = findElement(tree, "a");
      expect(link).not.toBeNull();
      expect(link!.properties.href).toBe("#footnote-1");
      expect(link!.properties.target).toBe("_blank");
      expect(link!.properties.rel).toBe("noopener noreferrer");
    });

    it("allows hash-only anchor links with special characters without defaultOrigin", async () => {
      const tree = await processMarkdown("[Link](#user-content-special-123)", {
        allowedLinkPrefixes: ["*"],
      });

      const link = findElement(tree, "a");
      expect(link).not.toBeNull();
      expect(link!.properties.href).toBe("#user-content-special-123");
    });

    it("preserves relative URLs when input is relative and allowed", async () => {
      const tree = await processMarkdown("[Test](/path/to/page?query=1#hash)", {
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: ["https://example.com/"],
      });

      const link = findElement(tree, "a");
      expect(link).not.toBeNull();
      expect(link!.properties.href).toBe("/path/to/page?query=1#hash");
    });

    it("returns absolute URL when input is absolute and allowed", async () => {
      const tree = await processMarkdown(
        "[Test](https://github.com/user/repo)",
        {
          defaultOrigin: "https://example.com",
          allowedLinkPrefixes: ["https://github.com/"],
        },
      );

      const link = findElement(tree, "a");
      expect(link).not.toBeNull();
      expect(link!.properties.href).toBe("https://github.com/user/repo");
    });

    it("correctly resolves relative URLs against defaultOrigin for validation", async () => {
      const tree = await processMarkdown("[Test](/api/data)", {
        defaultOrigin: "https://trusted.com",
        allowedLinkPrefixes: ["https://trusted.com/"],
      });

      const link = findElement(tree, "a");
      expect(link).not.toBeNull();
      expect(link!.properties.href).toBe("/api/data");
    });

    it("blocks relative URLs that resolve to disallowed origins", async () => {
      const tree = await processMarkdown("[Test](/api/data)", {
        defaultOrigin: "https://untrusted.com",
        allowedLinkPrefixes: ["https://trusted.com/"],
      });

      const link = findElement(tree, "a");
      expect(link).toBeNull();

      const blockedSpan = findSpanWithText(tree, "[blocked]");
      expect(blockedSpan).not.toBeNull();
    });

    it("handles protocol-relative URLs", async () => {
      const tree = await processMarkdown("[Test](//cdn.example.com/resource)", {
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: ["https://cdn.example.com/"],
      });

      const link = findElement(tree, "a");
      expect(link).not.toBeNull();
      expect(link!.properties.href).toBe("https://cdn.example.com/resource");
    });

    it("normalizes URLs to prevent bypasses", async () => {
      const tree = await processMarkdown(
        "[Test](https://github.com/../../../evil.com)",
        {
          defaultOrigin: "https://example.com",
          allowedLinkPrefixes: ["https://github.com/"],
        },
      );

      const link = findElement(tree, "a");
      expect(link).not.toBeNull();
      expect(link!.properties.href).toBe("https://github.com/evil.com");
    });
  });

  describe("Bad URL cases - Links", () => {
    const badLinkUrls = [
      'javascript:alert("XSS")',
      'data:text/html,<script>alert("XSS")</script>',
      'vbscript:msgbox("XSS")',
      "file:///etc/passwd",
      "about:blank",
      "tel:+1234567890",
      "ftp://ftp.example.com/file",
      "../../../etc/passwd",
      "//evil.com/malware",
      "https://evil.com@github.com",
      "https://github.com.evil.com",
      "https://github.com%2e%2e%2f%2e%2e%2fevil.com",
      "https://github.com\\.evil.com",
      "https://github.com%00.evil.com",
      "https://github.com%E2%80%8B.evil.com", // Zero-width space
      "\x00javascript:alert(1)",
      " javascript:alert(1)",
      "javascript\x00:alert(1)",
      "jav&#x61;script:alert(1)",
      "jav&#97;script:alert(1)",
    ];

    testBlockedUrls(
      "link",
      badLinkUrls,
      ["https://github.com/"],
      "https://example.com",
    );

    testBlockedUrls(
      "link",
      badLinkUrls,
      ["https://github.com"],
      "https://example.com",
    );
  });

  describe("Bad URL cases - Images", () => {
    const badImageUrls = [
      "javascript:void(0)",
      "vbscript:execute",
      "file:///etc/passwd",
      "../../../sensitive.jpg",
      "//evil.com/tracker.gif",
      "https://evil.com@trusted.com/image.jpg",
      "https://trusted.com.evil.com/image.jpg",
      "\x00javascript:void(0)",
    ];

    testBlockedUrls(
      "image",
      badImageUrls,
      ["https://trusted.com/"],
      "https://example.com",
    );
  });

  describe("Edge cases with malformed URLs", () => {
    it("handles null href gracefully", async () => {
      const tree = await processMarkdown("[Test]()", {
        defaultOrigin: "https://example.com",
      });

      const blockedSpan = findSpanWithText(tree, "[blocked]");
      expect(blockedSpan).not.toBeNull();
    });

    it("handles undefined src gracefully", async () => {
      const tree = await processMarkdown("![Test]()", {
        defaultOrigin: "https://example.com",
      });

      const blockedSpan = findSpanWithText(tree, "[Image blocked:");
      expect(blockedSpan).not.toBeNull();
    });

    it("handles numeric URL inputs", async () => {
      const tree = await processMarkdown("[Test](123)", {
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: ["https://example.com/"],
      });

      const link = findElement(tree, "a");
      expect(link).not.toBeNull();
      expect(link!.properties.href).toBe("https://example.com/123");
    });

    it("handles URLs with unicode characters", async () => {
      const tree = await processMarkdown(
        "[Test](https://example.com/路径/文件)",
        {
          defaultOrigin: "https://example.com",
          allowedLinkPrefixes: ["https://example.com/"],
        },
      );

      const link = findElement(tree, "a");
      expect(link).not.toBeNull();
      expect(link!.properties.href).toBe(
        "https://example.com/%E8%B7%AF%E5%BE%84/%E6%96%87%E4%BB%B6",
      );
    });

    it("handles extremely long URLs", async () => {
      const longPath = "a".repeat(10000);
      const tree = await processMarkdown(
        `[Test](https://example.com/${longPath})`,
        {
          defaultOrigin: "https://example.com",
          allowedLinkPrefixes: ["https://example.com/"],
        },
      );

      const link = findElement(tree, "a");
      expect(link).not.toBeNull();
      expect(link!.properties.href).toBe(`https://example.com/${longPath}`);
    });
  });

  describe("Basic markdown rendering", () => {
    it("renders headings correctly", async () => {
      const tree = await processMarkdown("# Heading 1\n## Heading 2");

      const h1 = findElement(tree, "h1");
      const h2 = findElement(tree, "h2");

      expect(h1).not.toBeNull();
      expect(h2).not.toBeNull();
      expect(getTextContent(h1!)).toBe("Heading 1");
      expect(getTextContent(h2!)).toBe("Heading 2");
    });

    it("renders paragraphs and text formatting", async () => {
      const tree = await processMarkdown(
        "This is **bold** and this is *italic*",
      );

      const p = findElement(tree, "p");
      expect(p).not.toBeNull();

      const strong = p!.children.find(
        (child) => child.type === "element" && child.tagName === "strong",
      ) as Element;
      const em = p!.children.find(
        (child) => child.type === "element" && child.tagName === "em",
      ) as Element;

      expect(strong).not.toBeNull();
      expect(em).not.toBeNull();
      expect(getTextContent(strong)).toBe("bold");
      expect(getTextContent(em)).toBe("italic");
    });

    it("renders lists correctly", async () => {
      const markdown = `
- Item 1
- Item 2

1. First
2. Second
      `;

      const tree = await processMarkdown(markdown);

      const ul = findElement(tree, "ul");
      const ol = findElement(tree, "ol");

      expect(ul).not.toBeNull();
      expect(ol).not.toBeNull();
    });

    it("renders code blocks", async () => {
      const tree = await processMarkdown(`\`inline code\`

\`\`\`
block code
\`\`\``);

      const p = findElement(tree, "p");
      const pre = findElement(tree, "pre");

      expect(p).not.toBeNull();
      expect(pre).not.toBeNull();

      const code = p!.children.find(
        (child) => child.type === "element" && child.tagName === "code",
      ) as Element;
      expect(code).not.toBeNull();
      expect(getTextContent(code)).toBe("inline code");
    });
  });

  describe("Security properties - Links", () => {
    it("blocks all links when no prefixes are allowed", async () => {
      const tree = await processMarkdown("[GitHub](https://github.com)");

      const link = findElement(tree, "a");
      expect(link).toBeNull();

      const blockedSpan = findSpanWithText(tree, "[blocked]");
      expect(blockedSpan).not.toBeNull();
    });

    it("blocks all links when empty allowedLinkPrefixes array is provided", async () => {
      const tree = await processMarkdown("[GitHub](https://github.com)", {
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: [],
      });

      const link = findElement(tree, "a");
      expect(link).toBeNull();

      const blockedSpan = findSpanWithText(tree, "[blocked]");
      expect(blockedSpan).not.toBeNull();
    });

    it("allows links with allowed prefixes", async () => {
      const tree = await processMarkdown(
        "[GitHub](https://github.com/user/repo)",
        {
          defaultOrigin: "https://example.com",
          allowedLinkPrefixes: ["https://github.com/"],
        },
      );

      const link = findElement(tree, "a");
      expect(link).not.toBeNull();
      expect(link!.properties.href).toBe("https://github.com/user/repo");
      expect(link!.properties.target).toBe("_blank");
      expect(link!.properties.rel).toBe("noopener noreferrer");
    });

    it("blocks links that do not match allowed prefixes", async () => {
      const tree = await processMarkdown(
        `
[Allowed](https://github.com/repo)
[Blocked](https://evil.com/malware)
      `,
        {
          defaultOrigin: "https://example.com",
          allowedLinkPrefixes: ["https://github.com/"],
        },
      );

      const links = findElements(tree, "a");
      expect(links).toHaveLength(1);
      expect(getTextContent(links[0])).toBe("Allowed");

      const blockedSpan = findSpanWithText(tree, "[blocked]");
      expect(blockedSpan).not.toBeNull();
    });

    it("handles multiple allowed prefixes", async () => {
      const tree = await processMarkdown(
        `
[GitHub](https://github.com/repo)
[Docs](https://docs.example.com/page)
[Website](https://www.example.com/)
[Blocked](https://malicious.com)
      `,
        {
          defaultOrigin: "https://example.com",
          allowedLinkPrefixes: [
            "https://github.com/",
            "https://docs.example.com",
            "https://www.example.com",
          ],
        },
      );

      const links = findElements(tree, "a");
      expect(links).toHaveLength(3);

      const hrefs = links.map((link) => link.properties.href);
      expect(hrefs).toContain("https://github.com/repo");
      expect(hrefs).toContain("https://docs.example.com/page");
      expect(hrefs).toContain("https://www.example.com/");

      const blockedSpan = findSpanWithText(tree, "[blocked]");
      expect(blockedSpan).not.toBeNull();
    });
  });

  describe("Security properties - Images", () => {
    it("blocks all images when no prefixes are allowed", async () => {
      const tree = await processMarkdown(
        "![Alt text](https://example.com/image.jpg)",
      );

      const img = findElement(tree, "img");
      expect(img).toBeNull();

      const blockedSpan = findSpanWithText(tree, "[Image blocked:");
      expect(blockedSpan).not.toBeNull();
    });

    it("blocks all images when empty allowedImagePrefixes array is provided", async () => {
      const tree = await processMarkdown(
        "![Alt text](https://example.com/image.jpg)",
        {
          defaultOrigin: "https://example.com",
          allowedImagePrefixes: [],
        },
      );

      const img = findElement(tree, "img");
      expect(img).toBeNull();

      const blockedSpan = findSpanWithText(tree, "[Image blocked:");
      expect(blockedSpan).not.toBeNull();
    });

    it("allows images with allowed prefixes", async () => {
      const tree = await processMarkdown(
        "![Placeholder](https://via.placeholder.com/150)",
        {
          defaultOrigin: "https://example.com",
          allowedImagePrefixes: ["https://via.placeholder.com/"],
        },
      );

      const img = findElement(tree, "img");
      expect(img).not.toBeNull();
      expect(img!.properties.src).toBe("https://via.placeholder.com/150");
      expect(img!.properties.alt).toBe("Placeholder");
    });

    it("blocks images that do not match allowed prefixes", async () => {
      const tree = await processMarkdown(
        `
![Allowed](https://via.placeholder.com/150)
![Blocked](https://evil.com/malware.jpg)
      `,
        {
          defaultOrigin: "https://example.com",
          allowedImagePrefixes: ["https://via.placeholder.com/"],
        },
      );

      const imgs = findElements(tree, "img");
      expect(imgs).toHaveLength(1);
      expect(imgs[0].properties.alt).toBe("Allowed");

      const blockedSpan = findSpanWithText(tree, "[Image blocked:");
      expect(blockedSpan).not.toBeNull();
    });

    it("handles images without alt text", async () => {
      const tree = await processMarkdown("![](https://example.com/image.jpg)");

      const blockedSpan = findSpanWithText(
        tree,
        "[Image blocked: No description]",
      );
      expect(blockedSpan).not.toBeNull();
    });

    it("allows local images with correct origin", async () => {
      const tree = await processMarkdown("![Logo](/logo.png)", {
        defaultOrigin: "https://example.com",
        allowedImagePrefixes: ["https://example.com/"],
      });

      const img = findElement(tree, "img");
      expect(img).not.toBeNull();
      expect(img!.properties.src).toBe("/logo.png");
    });

    it("transforms relative image URLs correctly", async () => {
      const tree = await processMarkdown(
        "![Image](/images/test.jpg?v=1#section)",
        {
          defaultOrigin: "https://trusted.com",
          allowedImagePrefixes: ["https://trusted.com/"],
        },
      );

      const img = findElement(tree, "img");
      expect(img).not.toBeNull();
      expect(img!.properties.src).toBe("/images/test.jpg?v=1#section");
    });
  });

  describe("Edge cases", () => {
    it("handles undefined href in links", async () => {
      const tree = await processMarkdown("[No href]()");

      const blockedSpan = findSpanWithText(tree, "[blocked]");
      expect(blockedSpan).not.toBeNull();
    });

    it("handles undefined src in images", async () => {
      const tree = await processMarkdown("![No src]()");

      const blockedSpan = findSpanWithText(tree, "[Image blocked:");
      expect(blockedSpan).not.toBeNull();
    });

    it("handles complex markdown with mixed allowed/blocked content", async () => {
      const tree = await processMarkdown(
        `
# My Document

This has [allowed link](https://github.com/repo) and [blocked link](https://bad.com).

![Allowed image](https://via.placeholder.com/100)
![Blocked image](https://external.com/img.jpg)

> Quote with [another link](https://docs.github.com/)
      `,
        {
          defaultOrigin: "https://example.com",
          allowedLinkPrefixes: [
            "https://github.com/",
            "https://docs.github.com",
          ],
          allowedImagePrefixes: ["https://via.placeholder.com/"],
        },
      );

      // Check allowed content
      const links = findElements(tree, "a");
      const imgs = findElements(tree, "img");

      expect(links).toHaveLength(2);
      expect(imgs).toHaveLength(1);

      const hrefs = links.map((link) => link.properties.href);
      expect(hrefs).toContain("https://github.com/repo");
      expect(hrefs).toContain("https://docs.github.com/");

      expect(imgs[0].properties.alt).toBe("Allowed image");

      // Check blocked content
      const blockedSpans = [
        findSpanWithText(tree, "blocked link [blocked]"),
        findSpanWithText(tree, "[Image blocked: Blocked image]"),
      ];

      blockedSpans.forEach((span) => expect(span).not.toBeNull());
    });
  });

  describe("Image transformation with relative URLs", () => {
    it("preserves query params and hash in relative image URLs", async () => {
      const tree = await processMarkdown(
        "![Test](/img.jpg?size=large&v=2#section)",
        {
          defaultOrigin: "https://trusted.com",
          allowedImagePrefixes: ["https://trusted.com/"],
        },
      );

      const img = findElement(tree, "img");
      expect(img).not.toBeNull();
      expect(img!.properties.src).toBe("/img.jpg?size=large&v=2#section");
    });

    it("blocks relative images when origin not allowed", async () => {
      const tree = await processMarkdown("![Test](/evil.jpg)", {
        defaultOrigin: "https://untrusted.com",
        allowedImagePrefixes: ["https://trusted.com/"],
      });

      const img = findElement(tree, "img");
      expect(img).toBeNull();

      const blockedSpan = findSpanWithText(tree, "[Image blocked:");
      expect(blockedSpan).not.toBeNull();
    });
  });

  describe("Specific bypass attempts", () => {
    it("correctly handles URLs that appear to bypass but actually resolve correctly", async () => {
      const tree = await processMarkdown(
        "![Test](https://trusted.com/../../../evil.com/image.jpg)",
        {
          defaultOrigin: "https://example.com",
          allowedImagePrefixes: ["https://trusted.com/"],
        },
      );

      const img = findElement(tree, "img");
      expect(img).not.toBeNull();
      expect(img!.properties.src).toBe(
        "https://trusted.com/evil.com/image.jpg",
      );
    });

    it("blocks images inside blocked links", async () => {
      const tree = await processMarkdown(
        '[![click](http://evil.com/img.png)](javascript:alert("nested-img-link"))',
        {
          defaultOrigin: "https://example.com",
          allowedLinkPrefixes: ["https://example.com/", "https://trusted.org/"],
          allowedImagePrefixes: ["https://example.com/", "https://images.com/"],
        },
      );

      // The link should be blocked
      const link = findElement(tree, "a");
      expect(link).toBeNull();

      // No img elements should exist (even the nested one should be blocked)
      const img = findElement(tree, "img");
      expect(img).toBeNull();

      // Should have a blocked link span
      const blockedLinkSpan = findSpanWithText(tree, "[blocked]");
      expect(blockedLinkSpan).not.toBeNull();

      // Should have a blocked image placeholder inside the blocked link
      const blockedImageSpan = findSpanWithText(tree, "[Image blocked: click]");
      expect(blockedImageSpan).not.toBeNull();
    });

    it("blocks nested images in complex blocked link structures", async () => {
      const tree = await processMarkdown(
        '[![![nested](javascript:alert("inner"))](https://safe.com)](javascript:alert("outer"))',
        {
          defaultOrigin: "https://example.com",
          allowedLinkPrefixes: ["https://example.com/", "https://trusted.org/"],
          allowedImagePrefixes: ["https://example.com/", "https://images.com/"],
        },
      );

      // No links or images should exist
      const link = findElement(tree, "a");
      const img = findElement(tree, "img");
      expect(link).toBeNull();
      expect(img).toBeNull();

      // Should have blocked content
      const blockedLinkSpan = findSpanWithText(tree, "[blocked]");
      expect(blockedLinkSpan).not.toBeNull();

      // The nested image should also be blocked
      const blockedImageSpan = findSpanWithText(
        tree,
        "[Image blocked: nested]",
      );
      expect(blockedImageSpan).not.toBeNull();
    });

    it.each([
      "[Test](javascript:alert)",
      "[Test](data:text)",
      "[Test](vbscript:)",
    ])(
      "handles malformed URLs that contain invalid characters (%s)",
      async (markdown) => {
        const tree = await processMarkdown(markdown, {
          defaultOrigin: "https://example.com",
        });

        // These should be blocked
        const link = findElement(tree, "a");
        expect(link).toBeNull();
      },
    );
  });
});

describe("URL prefix validation behavior", () => {
  it("requires complete valid URL prefixes (protocol-only prefixes don't work)", async () => {
    const tree = await processMarkdown("[Test Link](https://github.com/test)", {
      defaultOrigin: "https://example.com",
      allowedLinkPrefixes: ["https://"],
    });

    // The link should be blocked because "https://" cannot be parsed as a valid URL
    const link = findElement(tree, "a");
    expect(link).toBeNull();

    const blockedSpan = findSpanWithText(tree, "[blocked]");
    expect(blockedSpan).not.toBeNull();
  });

  it("works with complete domain prefixes", async () => {
    const tree = await processMarkdown(
      "[Test Link](https://github.com/user/repo)",
      {
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: ["https://github.com/"],
      },
    );

    const link = findElement(tree, "a");
    expect(link).not.toBeNull();
    expect(link!.properties.href).toBe("https://github.com/user/repo");
  });

  it("requires origin and prefix to match for validation", async () => {
    const tree = await processMarkdown(
      "[Allowed](https://github.com/user/repo) [Blocked](https://github.com/other/repo)",
      {
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: ["https://github.com/user/"],
      },
    );

    // Only the first link should be rendered since it matches the prefix
    const links = findElements(tree, "a");
    expect(links).toHaveLength(1);
    expect(getTextContent(links[0])).toBe("Allowed");
    expect(links[0].properties.href).toBe("https://github.com/user/repo");

    const blockedSpan = findSpanWithText(tree, "[blocked]");
    expect(blockedSpan).not.toBeNull();
  });
});

describe("Attribute specs", () => {
  it("never share a name, so sanitizing one cannot add another", () => {
    const names = [
      ...SVG_PRESENTATION_URL_ATTRS,
      ...GENERIC_URL_ATTR_SPECS,
    ].flatMap((spec) => [
      ...new Set(
        [spec.canonical, ...(spec.aliases ?? [])].map((n) => n.toLowerCase()),
      ),
    ]);
    expect(new Set(names).size).toBe(names.length);
  });
});

describe("Wildcard prefix support", () => {
  it.each([
    {
      input: "https://example.com/test",
      expected: "https://example.com/test",
    },
    {
      input: "https://malicious-site.com/tracker",
      expected: "https://malicious-site.com/tracker",
    },
    {
      input: "http://insecure-site.com/",
      expected: "http://insecure-site.com/",
    },
    {
      input: "https://any-domain.org/path",
      expected: "https://any-domain.org/path",
    },
  ])(
    "allows all links when allowedLinkPrefixes includes '*' (input: $input, expected: $expected)",
    async ({ input, expected }) => {
      const tree = await processMarkdown(`[Test Link](${input})`, {
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: ["*"],
      });

      const link = findElement(tree, "a");
      expect(link).not.toBeNull();
      expect(link!.properties.href).toBe(expected);
      expect(getTextContent(link!)).toBe("Test Link");
    },
  );

  it.each([
    "https://example.com/image.png",
    "https://untrusted-site.com/tracker.gif",
    "http://insecure-images.com/photo.jpg",
    "https://any-cdn.net/asset.svg",
  ])(
    "allows all images when allowedImagePrefixes includes '*' (%s)",
    async (url) => {
      const tree = await processMarkdown(`![Test Image](${url})`, {
        defaultOrigin: "https://example.com",
        allowedImagePrefixes: ["*"],
      });

      const img = findElement(tree, "img");
      expect(img).not.toBeNull();
      expect(img!.properties.src).toBe(url);
      expect(img!.properties.alt).toBe("Test Image");
    },
  );

  it.each([
    ["*", "https://example.com/*/a", "https://example.com/*/a"],
    ["*", "https://user:pass@example.com/*/a", undefined],
    ["*", "https://other.com/a", "https://other.com/a"],
    // Only the exact string "*" is the wildcard; " * " is a path relative to defaultOrigin
    [" * ", "https://example.com/*/a", "https://example.com/*/a"],
    [" * ", "https://other.com/a", undefined],
  ])(
    "does not mix up the wildcard %j with a URL prefix (%s)",
    (prefix, href, expected) => {
      const tree: HastRoot = {
        type: "root",
        children: [
          { type: "element", tagName: "a", properties: { href }, children: [] },
        ],
      };
      harden({
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: [prefix],
      })(tree);
      expect(findElement(tree, "a")?.properties.href).toBe(expected);
    },
  );

  it("handles relative URLs with wildcard prefix", async () => {
    const tree1 = await processMarkdown("[Relative Link](/internal-page)", {
      defaultOrigin: "https://example.com",
      allowedLinkPrefixes: ["*"],
    });

    const link = findElement(tree1, "a");
    expect(link).not.toBeNull();
    expect(link!.properties.href).toBe("/internal-page");

    const tree2 = await processMarkdown("![Relative Image](/images/logo.png)", {
      defaultOrigin: "https://example.com",
      allowedImagePrefixes: ["*"],
    });

    const img = findElement(tree2, "img");
    expect(img).not.toBeNull();
    expect(img!.properties.src).toBe("/images/logo.png");
  });

  it("handles relative URLs with wildcard prefix and no defaultOrigin", async () => {
    const tree1 = await processMarkdown("[Relative Link](/internal-page)", {
      allowedLinkPrefixes: ["*"],
    });

    const link = findElement(tree1, "a");
    expect(link).not.toBeNull();
    expect(link!.properties.href).toBe("/internal-page");

    const tree2 = await processMarkdown("![Relative Image](/images/logo.png)", {
      allowedImagePrefixes: ["*"],
    });

    const img = findElement(tree2, "img");
    expect(img).not.toBeNull();
    expect(img!.properties.src).toBe("/images/logo.png");

    // Test with ./ relative paths - kept relative to the current page
    const tree3 = await processMarkdown("[Relative Link](./page)", {
      allowedLinkPrefixes: ["*"],
    });

    const link3 = findElement(tree3, "a");
    expect(link3).not.toBeNull();
    expect(link3!.properties.href).toBe("./page");

    // Test with ../ relative paths - kept relative to the current page
    const tree4 = await processMarkdown("[Parent Link](../parent)", {
      allowedLinkPrefixes: ["*"],
    });

    const link4 = findElement(tree4, "a");
    expect(link4).not.toBeNull();
    expect(link4!.properties.href).toBe("../parent");
  });

  it.each([
    "docs/guide.md",
    "a.md#heading",
    "?q=1",
    "sub/../x.md",
    "./a.md",
    "../b/c.md",
    "./a:b.md",
  ])(
    "keeps document-relative URL %s as written with wildcard and no defaultOrigin (2-pass idempotent)",
    async (url) => {
      const opts = {
        allowedLinkPrefixes: ["*"],
        allowedImagePrefixes: ["*"],
      };
      const tree = await processMarkdown(`[Link](<${url}>) ![Img](<${url}>)`, opts);

      const href = findElement(tree, "a")!.properties.href as string;
      const src = findElement(tree, "img")!.properties.src as string;
      expect(href).toBe(url);
      expect(src).toBe(url);

      // 2-pass idempotent
      const tree2 = await processMarkdown(`[Link](<${href}>) ![Img](<${src}>)`, opts);
      expect(findElement(tree2, "a")!.properties.href).toBe(href);
      expect(findElement(tree2, "img")!.properties.src).toBe(src);
    },
  );

  it("preserves valid astral UTF-16 surrogate pairs in document-relative HAST URLs without defaultOrigin", () => {
    const tree: HastRoot = {
      type: "root",
      children: [
        {
          type: "element",
          tagName: "a",
          properties: { href: "docs/🎉.md" },
          children: [{ type: "text", value: "party" }],
        },
      ],
    };
    harden({ allowedLinkPrefixes: ["*"] })(tree);
    expect(findElement(tree, "a")!.properties.href).toBe("docs/🎉.md");
  });

  it.each([
    ["docs/a^b.md", "docs/a%5Eb.md"],
    ["docs/a|b.md", "docs/a%7Cb.md"],
    ["docs/a{b}.md?q=1#h", "docs/a%7Bb%7D.md?q=1#h"],
    ["./a^b|c.md", "./a%5Eb%7Cc.md"],
  ])(
    "canonicalizes %s -> %s consistently for document-relative URLs without defaultOrigin",
    async (input, expected) => {
      const opts = {
        allowedLinkPrefixes: ["*"],
        allowedImagePrefixes: ["*"],
      };
      const tree = await processMarkdown(`[Link](<${input}>) ![Img](<${input}>)`, opts);
      expect(findElement(tree, "a")!.properties.href).toBe(expected);
      expect(findElement(tree, "img")!.properties.src).toBe(expected);

      // 2-pass idempotent
      const tree2 = await processMarkdown(`[Link](<${expected}>) ![Img](<${expected}>)`, opts);
      expect(findElement(tree2, "a")!.properties.href).toBe(expected);
      expect(findElement(tree2, "img")!.properties.src).toBe(expected);
    },
  );

  it("still blocks document-relative URLs without a wildcard prefix", async () => {
    const tree = await processMarkdown("[Link](docs/guide.md) ![Img](./a.png)", {});

    expect(findElement(tree, "a")).toBeNull();
    expect(findElement(tree, "img")).toBeNull();
  });

  it.each([
    `0; url="'//evil.com/x"`,
    `0; url="'\\\\evil.com"`,
    `0;url=" '//evil.com"`,
    `0; url='a b'`,
  ])(
    "removes malformed meta refresh %j with wildcard and no defaultOrigin",
    (content) => {
      const tree: HastRoot = {
        type: "root",
        children: [
          {
            type: "element",
            tagName: "meta",
            properties: { httpEquiv: "refresh", content },
            children: [],
          },
        ],
      };
      harden({ allowedLinkPrefixes: ["*"] })(tree);

      expect(findElement(tree, "meta")).toBeNull();
    },
  );

  it.each([
    "a b.md",
    "a\\b.md",
    "a'b.md",
    'a"b.md',
    "a<b.md",
    "a`b.md",
    "docs/a\uD800b.md",
    "docs/a\uDFFFb.md",
    "docs/guide.md#:~:text=secret",
    "docs/%2e%2e/secret",
    "docs/%00a.md",
    "docs/%e2%80%aeb.md",
    "%00/..",
    "a/%00/../b",
    "a/%e2%80%ae/../b",
    "a/%0d%0a/../b",
    "a/%7f/../b",
    "a/%c2%85/../b",
    "a/%ef%bb%bf/../b",
    "./%2e%2e/sec\tret",
    "./%2e%2e/a b",
    "./a\uD800b.md",
    "./a b.md",
    "./a'b.md",
    "./\\evil.com/x",
    "../a b.md",
    "./?q=a b",
  ])(
    "blocks unsafe document-relative input %j with wildcard and no defaultOrigin",
    (url) => {
      const tree: HastRoot = {
        type: "root",
        children: [
          {
            type: "element",
            tagName: "a",
            properties: { href: url },
            children: [{ type: "text", value: "x" }],
          },
        ],
      };
      harden({ allowedLinkPrefixes: ["*"] })(tree);

      expect(findElement(tree, "a")).toBeNull();
    },
  );

  it("percent-encodes leading commas in srcset so Unicode whitespace cannot smuggle network-path or credentialed URLs", () => {
    const cases = [
      "\u00a0,//evil.com/x.png 2x",
      "\u00a0,//user:pass@evil.com/x.png 2x",
      "\u00a0,%2e%2e/secret.png 2x",
      "\u00a0,#frag 2x",
    ];
    for (const srcset of cases) {
      const tree: HastRoot = {
        type: "root",
        children: [
          {
            type: "element",
            tagName: "img",
            properties: { src: "docs/ok.png", srcSet: srcset },
            children: [],
          },
        ],
      };
      harden({ allowedImagePrefixes: ["*"] })(tree);
      const img = findElement(tree, "img");
      const out = img?.properties.srcSet as string | undefined;
      if (out !== undefined) {
        expect(out.startsWith(",")).toBe(false);
        expect(out.startsWith("%2C")).toBe(true);
        // 2-pass idempotent
        const tree2: HastRoot = {
          type: "root",
          children: [
            {
              type: "element",
              tagName: "img",
              properties: { src: "docs/ok.png", srcSet: out },
              children: [],
            },
          ],
        };
        harden({ allowedImagePrefixes: ["*"] })(tree2);
        expect(findElement(tree2, "img")?.properties.srcSet).toBe(out);
      }
    }
  });

  it("still blocks fragment-only image URLs with wildcard and no defaultOrigin", async () => {
    const tree = await processMarkdown("![Img](#x)", {
      allowedImagePrefixes: ["*"],
    });

    expect(findElement(tree, "img")).toBeNull();
  });

  it.each([
    "//evil.com/x",
    "/\t/evil.com/x",
    "\\\\evil.com/x",
    "\t//evil.com/x",
    " \\/evil.com/x",
  ])(
    "blocks network-path reference %j with wildcard and no defaultOrigin",
    (url) => {
      const tree: HastRoot = {
        type: "root",
        children: [
          {
            type: "element",
            tagName: "a",
            properties: { href: url },
            children: [{ type: "text", value: "x" }],
          },
        ],
      };
      harden({ allowedLinkPrefixes: ["*"] })(tree);

      expect(findElement(tree, "a")).toBeNull();
    },
  );

  it.each([
    "javascript:alert(1)",
    "java\tscript:alert(1)",
    " javascript:alert(1)",
    "JaVaScRiPt:alert(1)",
    "vbscript:msgbox(1)",
    "data:text/html,x",
    "ht@tp://not-a-valid-url",
  ])("still blocks %j with wildcard and no defaultOrigin", (url) => {
    const tree: HastRoot = {
      type: "root",
      children: [
        {
          type: "element",
          tagName: "a",
          properties: { href: url },
          children: [{ type: "text", value: "x" }],
        },
      ],
    };
    harden({ allowedLinkPrefixes: ["*"] })(tree);

    expect(findElement(tree, "a")).toBeNull();
  });

  it("wildcard with no defaultOrigin still blocks dangerous protocols", async () => {
    // Test javascript: protocol is blocked
    const tree1 = await processMarkdown("[XSS](javascript:alert('XSS'))", {
      allowedLinkPrefixes: ["*"],
    });

    const blocked1 = findSpanWithText(tree1, "[blocked]");
    expect(blocked1).not.toBeNull();

    // Test data: protocol is blocked for links
    const tree2 = await processMarkdown(
      "[Data](data:text/html,<script>alert('XSS')</script>)",
      {
        allowedLinkPrefixes: ["*"],
      },
    );

    const blocked2 = findSpanWithText(tree2, "[blocked]");
    expect(blocked2).not.toBeNull();

    // Test vbscript: protocol is blocked
    const tree3 = await processMarkdown("[VBS](vbscript:msgbox('XSS'))", {
      allowedLinkPrefixes: ["*"],
    });

    const blocked3 = findSpanWithText(tree3, "[blocked]");
    expect(blocked3).not.toBeNull();

    // Test file: protocol is blocked
    const tree4 = await processMarkdown("[File](file:///etc/passwd)", {
      allowedLinkPrefixes: ["*"],
    });

    const blocked4 = findSpanWithText(tree4, "[blocked]");
    expect(blocked4).not.toBeNull();

    // Test data:image is blocked for images without allowDataImages
    const tree5 = await processMarkdown(
      "![Image](data:image/png;base64,iVBORw0KGg)",
      {
        allowedImagePrefixes: ["*"],
        allowDataImages: false,
      },
    );

    const blockedImg = findSpanWithText(tree5, "[Image blocked");
    expect(blockedImg).not.toBeNull();
  });

  it("wildcard with no defaultOrigin blocks invalid/unparseable URLs", async () => {
    // Test empty URL - markdown parsers typically convert () to href=""
    const tree1 = await processMarkdown("[Empty]()", {
      allowedLinkPrefixes: ["*"],
    });

    const link1 = findElement(tree1, "a");
    // Empty href should either be blocked or converted to #
    if (link1) {
      expect(link1.properties.href).toBe("#");
    } else {
      const blocked1 = findSpanWithText(tree1, "[blocked]");
      expect(blocked1).not.toBeNull();
    }

    // Test malformed protocol-like string
    const tree2 = await processMarkdown("[Malformed](ht!tp://invalid)", {
      allowedLinkPrefixes: ["*"],
    });

    // This should either be blocked or the markdown parser might treat it as text
    const link2 = findElement(tree2, "a");
    if (link2) {
      // If parsed as a link, it should be blocked or normalized
      const blocked2 = findSpanWithText(tree2, "[blocked]");
      expect(blocked2).not.toBeNull();
    }
  });

  it("wildcard with no defaultOrigin blocks disallowed protocols even with allowedProtocols", async () => {
    // javascript: should be blocked even with allowedProtocols: ["*"]
    const tree1 = await processMarkdown("[JS](javascript:alert(1))", {
      allowedLinkPrefixes: ["*"],
      allowedProtocols: ["*"],
    });

    const blocked1 = findSpanWithText(tree1, "[blocked]");
    expect(blocked1).not.toBeNull();

    // data: should be blocked for links even with allowedProtocols: ["*"]
    const tree2 = await processMarkdown("[Data](data:text/html,test)", {
      allowedLinkPrefixes: ["*"],
      allowedProtocols: ["*"],
    });

    const blocked2 = findSpanWithText(tree2, "[blocked]");
    expect(blocked2).not.toBeNull();

    // file: should be blocked even with allowedProtocols: ["*"]
    const tree3 = await processMarkdown("[File](file:///etc/passwd)", {
      allowedLinkPrefixes: ["*"],
      allowedProtocols: ["*"],
    });

    const blocked3 = findSpanWithText(tree3, "[blocked]");
    expect(blocked3).not.toBeNull();
  });

  it("relative URLs are blocked when wildcard is not used and defaultOrigin is different", async () => {
    // With specific prefixes and a defaultOrigin that doesn't match, relative URLs should be blocked
    const tree1 = await processMarkdown("[Relative](/path)", {
      defaultOrigin: "https://mysite.com",
      allowedLinkPrefixes: ["https://example.com/"],
    });

    const blocked1 = findSpanWithText(tree1, "[blocked]");
    expect(blocked1).not.toBeNull();

    // Images should also be blocked
    const tree2 = await processMarkdown("![Image](/image.png)", {
      defaultOrigin: "https://mysite.com",
      allowedImagePrefixes: ["https://example.com/"],
    });

    const blockedImg = findSpanWithText(tree2, "[Image blocked");
    expect(blockedImg).not.toBeNull();
  });

  it("wildcard works alongside other prefixes", async () => {
    const tree = await processMarkdown(
      "[Any Link](https://random-site.com/path)",
      {
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: ["https://github.com/", "*"],
      },
    );

    const link = findElement(tree, "a");
    expect(link).not.toBeNull();
    expect(link!.properties.href).toBe("https://random-site.com/path");
  });

  it("wildcard allows malformed URLs that can still be parsed", async () => {
    const tree = await processMarkdown(
      "[Test](//example.com/protocol-relative)",
      {
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: ["*"],
      },
    );

    const link = findElement(tree, "a");
    expect(link).not.toBeNull();
    expect(link!.properties.href).toBe("https://example.com/protocol-relative");
  });

  it("wildcard allows URLs that can be resolved with defaultOrigin", async () => {
    const tree = await processMarkdown("[Test](invalid-url-without-protocol)", {
      defaultOrigin: "https://example.com",
      allowedLinkPrefixes: ["*"],
    });

    // With defaultOrigin, this gets resolved to an absolute URL
    const link = findElement(tree, "a");
    expect(link).not.toBeNull();
    expect(link!.properties.href).toBe(
      "https://example.com/invalid-url-without-protocol",
    );
  });

  it("wildcard doesn't require defaultOrigin for absolute URLs", async () => {
    const tree = await processMarkdown("[Test](https://example.com/test)", {
      allowedLinkPrefixes: ["*"],
    });

    const link = findElement(tree, "a");
    expect(link).not.toBeNull();
    expect(link!.properties.href).toBe("https://example.com/test");
  });

  it("wildcard still blocks completely unparseable URLs", async () => {
    const tree = await processMarkdown("[Test](ht@tp://not-a-valid-url)", {
      allowedLinkPrefixes: ["*"],
    });

    const link = findElement(tree, "a");
    expect(link).toBeNull();

    const blockedSpan = findSpanWithText(tree, "[blocked]");
    expect(blockedSpan).not.toBeNull();
  });

  it("wildcard still blocks javascript: URLs", async () => {
    const tree = await processMarkdown("[Test](javascript:alert('XSS'))", {
      allowedLinkPrefixes: ["*"],
    });

    // Even with wildcard "*", javascript: URLs are blocked because they can't be parsed by URL()
    const link = findElement(tree, "a");
    expect(link).toBeNull();

    const blockedSpan = findSpanWithText(tree, "[blocked]");
    expect(blockedSpan).not.toBeNull();
  });

  it("wildcard blocks data: URLs", async () => {
    const tree = await processMarkdown("[Test](data:text/html,123)", {
      allowedLinkPrefixes: ["*"],
    });

    // Even with wildcard "*", data: URLs are blocked because they can't be parsed by URL()
    const link = findElement(tree, "a");
    expect(link).toBeNull();

    const blockedSpan = findSpanWithText(tree, "[blocked]");
    expect(blockedSpan).not.toBeNull();
  });

  it("wildcard still blocks javascript: URLs (with identity transform)", async () => {
    const tree = await processMarkdown('[Test](javascript:alert("XSS"))', {
      allowedLinkPrefixes: ["*"],
    });

    const link = findElement(tree, "a");
    expect(link).toBeNull();

    const blockedSpan = findSpanWithText(tree, "[blocked]");
    expect(blockedSpan).not.toBeNull();
  });

  it("wildcard still blocks data: URLs (with identity transform)", async () => {
    const tree = await processMarkdown("[Test](data:text/html,123)", {
      allowedLinkPrefixes: ["*"],
    });

    const link = findElement(tree, "a");
    expect(link).toBeNull();

    const blockedSpan = findSpanWithText(tree, "[blocked]");
    expect(blockedSpan).not.toBeNull();
  });
});

describe("Data image support", () => {
  const base64Image =
    "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";

  it("blocks data: image URLs by default", async () => {
    const tree = await processMarkdown(`![Test](${base64Image})`);

    const img = findElement(tree, "img");
    expect(img).toBeNull();

    const blockedSpan = findSpanWithText(tree, "[Image blocked:");
    expect(blockedSpan).not.toBeNull();
  });

  it("allows data: image URLs when allowDataImages is true", async () => {
    const tree = await processMarkdown(`![Test](${base64Image})`, {
      allowDataImages: true,
    });

    const img = findElement(tree, "img");
    expect(img).not.toBeNull();
    expect(img!.properties.src).toBe(base64Image);
    expect(img!.properties.alt).toBe("Test");
  });

  it("blocks data: image URLs when allowDataImages is false", async () => {
    const tree = await processMarkdown(`![Test](${base64Image})`, {
      allowDataImages: false,
    });

    const img = findElement(tree, "img");
    expect(img).toBeNull();

    const blockedSpan = findSpanWithText(tree, "[Image blocked:");
    expect(blockedSpan).not.toBeNull();
  });

  it("blocks non-image data: URLs even when allowDataImages is true", async () => {
    const tree = await processMarkdown(
      "![Test](data:text/html,<script>alert('XSS')</script>)",
      {
        allowDataImages: true,
      },
    );

    const img = findElement(tree, "img");
    expect(img).toBeNull();

    const blockedSpan = findSpanWithText(tree, "[Image blocked:");
    expect(blockedSpan).not.toBeNull();
  });

  it("blocks data: URLs in links even when allowDataImages is true", async () => {
    const tree = await processMarkdown(
      "[Test](data:text/html,<script>alert('XSS')</script>)",
      {
        allowDataImages: true,
      },
    );

    const link = findElement(tree, "a");
    expect(link).toBeNull();

    const blockedSpan = findSpanWithText(tree, "[blocked]");
    expect(blockedSpan).not.toBeNull();
  });

  it("supports various data: image formats", async () => {
    const formats = [
      "data:image/png;base64,iVBORw0KGgoAAAANS",
      "data:image/jpeg;base64,/9j/4AAQSkZJRgABAQEA",
      "data:image/gif;base64,R0lGODlhAQABAIAAAP",
      "data:image/svg+xml;base64,PHN2ZyB4bWxucz0",
      "data:image/webp;base64,UklGRiQAAABXRUJQVlA4",
    ];

    for (const format of formats) {
      const tree = await processMarkdown(`![Test](${format})`, {
        allowDataImages: true,
      });

      const img = findElement(tree, "img");
      expect(img).not.toBeNull();
      expect(img!.properties.src).toBe(format);
    }
  });

  it("allows data: images alongside allowedImagePrefixes", async () => {
    const markdown = `
![Data Image](${base64Image})
![HTTP Image](https://example.com/image.png)
    `;

    const tree = await processMarkdown(markdown, {
      defaultOrigin: "https://example.com",
      allowedImagePrefixes: ["https://example.com/"],
      allowDataImages: true,
    });

    const imgs = findElements(tree, "img");
    expect(imgs).toHaveLength(2);
    expect(imgs[0].properties.src).toBe(base64Image);
    expect(imgs[1].properties.src).toBe("https://example.com/image.png");
  });

  it("blocks data: images when allowedImagePrefixes is set but allowDataImages is false", async () => {
    const tree = await processMarkdown(`![Test](${base64Image})`, {
      defaultOrigin: "https://example.com",
      allowedImagePrefixes: ["https://example.com/"],
      allowDataImages: false,
    });

    const img = findElement(tree, "img");
    expect(img).toBeNull();

    const blockedSpan = findSpanWithText(tree, "[Image blocked:");
    expect(blockedSpan).not.toBeNull();
  });
});

describe("Custom protocol support", () => {
  describe("allowedProtocols parameter", () => {
    it("blocks custom protocols by default", async () => {
      const tree = await processMarkdown("[Postman](postman://open)", {
        allowedLinkPrefixes: ["*"],
      });

      const link = findElement(tree, "a");
      expect(link).toBeNull();

      const blockedSpan = findSpanWithText(tree, "[blocked]");
      expect(blockedSpan).not.toBeNull();
    });

    it("allows tel: protocol when specified in allowedProtocols", async () => {
      const tree = await processMarkdown("[Call us](tel:+1234567890)", {
        allowedProtocols: ["tel:"],
      });

      const link = findElement(tree, "a");
      expect(link).not.toBeNull();
      expect(link!.properties.href).toBe("tel:+1234567890");
      expect(link!.properties.target).toBe("_blank");
      expect(link!.properties.rel).toBe("noopener noreferrer");
    });

    it("allows postman: protocol when specified in allowedProtocols", async () => {
      const tree = await processMarkdown("[Open Postman](postman://)", {
        allowedProtocols: ["postman:"],
      });

      const link = findElement(tree, "a");
      expect(link).not.toBeNull();
      expect(link!.properties.href).toBe("postman://");
    });

    it("allows vscode: protocol when specified in allowedProtocols", async () => {
      const tree = await processMarkdown(
        "[Open in VS Code](vscode://file/path/to/file.ts)",
        {
          allowedProtocols: ["vscode:"],
        },
      );

      const link = findElement(tree, "a");
      expect(link).not.toBeNull();
      expect(link!.properties.href).toBe("vscode://file/path/to/file.ts");
    });

    it("allows slack: protocol when specified in allowedProtocols", async () => {
      const tree = await processMarkdown("[Open Slack](slack://channel?id=123)", {
        allowedProtocols: ["slack:"],
      });

      const link = findElement(tree, "a");
      expect(link).not.toBeNull();
      expect(link!.properties.href).toBe("slack://channel?id=123");
    });

    it("allows multiple custom protocols", async () => {
      const markdown = `
[Call](tel:+1234567890)
[Postman](postman://open)
[VS Code](vscode://file/test.ts)
[Slack](slack://channel)
      `;

      const tree = await processMarkdown(markdown, {
        allowedProtocols: ["tel:", "postman:", "vscode:", "slack:"],
      });

      const links = findElements(tree, "a");
      expect(links).toHaveLength(4);

      const hrefs = links.map((link) => link.properties.href);
      expect(hrefs).toContain("tel:+1234567890");
      expect(hrefs).toContain("postman://open");
      expect(hrefs).toContain("vscode://file/test.ts");
      expect(hrefs).toContain("slack://channel");
    });

    it("blocks protocols not in allowedProtocols list", async () => {
      const markdown = `
[Allowed](tel:+1234567890)
[Blocked](postman://open)
      `;

      const tree = await processMarkdown(markdown, {
        allowedProtocols: ["tel:"],
      });

      const links = findElements(tree, "a");
      expect(links).toHaveLength(1);
      expect(getTextContent(links[0])).toBe("Allowed");

      const blockedSpan = findSpanWithText(tree, "[blocked]");
      expect(blockedSpan).not.toBeNull();
    });

    it("allows all protocols with wildcard '*'", async () => {
      const markdown = `
[Tel](tel:+1234567890)
[Postman](postman://open)
[VS Code](vscode://file)
[Custom](customprotocol://test)
      `;

      const tree = await processMarkdown(markdown, {
        allowedProtocols: ["*"],
      });

      const links = findElements(tree, "a");
      expect(links).toHaveLength(4);

      const hrefs = links.map((link) => link.properties.href);
      expect(hrefs).toContain("tel:+1234567890");
      expect(hrefs).toContain("postman://open");
      expect(hrefs).toContain("vscode://file");
      expect(hrefs).toContain("customprotocol://test");
    });

    it("still blocks javascript: even with wildcard allowedProtocols", async () => {
      const tree = await processMarkdown("[XSS](javascript:alert('XSS'))", {
        allowedProtocols: ["*"],
      });

      // javascript: URLs can't be parsed by URL constructor, so they should be blocked
      const link = findElement(tree, "a");
      expect(link).toBeNull();

      const blockedSpan = findSpanWithText(tree, "[blocked]");
      expect(blockedSpan).not.toBeNull();
    });

    it("works with allowedLinkPrefixes for http/https", async () => {
      const markdown = `
[GitHub](https://github.com/repo)
[Call](tel:+1234567890)
[Evil](https://evil.com/malware)
      `;

      const tree = await processMarkdown(markdown, {
        defaultOrigin: "https://example.com",
        allowedLinkPrefixes: ["https://github.com/"],
        allowedProtocols: ["tel:"],
      });

      const links = findElements(tree, "a");
      expect(links).toHaveLength(2);

      const hrefs = links.map((link) => link.properties.href);
      expect(hrefs).toContain("https://github.com/repo");
      expect(hrefs).toContain("tel:+1234567890");

      const blockedSpan = findSpanWithText(tree, "[blocked]");
      expect(blockedSpan).not.toBeNull();
    });

    it("works with wildcard allowedLinkPrefixes and custom protocols", async () => {
      const markdown = `
[Any HTTP](https://example.com)
[Tel](tel:+1234567890)
[Postman](postman://open)
      `;

      const tree = await processMarkdown(markdown, {
        allowedLinkPrefixes: ["*"],
        allowedProtocols: ["tel:", "postman:"],
      });

      const links = findElements(tree, "a");
      expect(links).toHaveLength(3);

      const hrefs = links.map((link) => link.properties.href);
      expect(hrefs).toContain("https://example.com/");
      expect(hrefs).toContain("tel:+1234567890");
      expect(hrefs).toContain("postman://open");
    });

    it("handles custom protocols with complex paths and query params", async () => {
      const tree = await processMarkdown(
        "[Complex](customapp://path/to/resource?param=value&other=123#section)",
        {
          allowedProtocols: ["customapp:"],
        },
      );

      const link = findElement(tree, "a");
      expect(link).not.toBeNull();
      expect(link!.properties.href).toBe(
        "customapp://path/to/resource?param=value&other=123#section",
      );
    });

    it("preserves default safe protocols without allowedProtocols", async () => {
      const markdown = `
[HTTPS](https://example.com)
[HTTP](http://example.com)
[Mailto](mailto:test@example.com)
[IRC](irc://chat.freenode.net/channel)
[XMPP](xmpp:user@example.com)
      `;

      const tree = await processMarkdown(markdown, {
        allowedLinkPrefixes: ["*"],
      });

      const links = findElements(tree, "a");
      expect(links).toHaveLength(5);
    });
  });

  describe("Security considerations", () => {
    it("tel: URLs are safe for user interaction", async () => {
      const tree = await processMarkdown("[Call](tel:+1-555-0123)", {
        allowedProtocols: ["tel:"],
      });

      const link = findElement(tree, "a");
      expect(link).not.toBeNull();
      expect(link!.properties.href).toBe("tel:+1-555-0123");
    });

    it("blocks file: protocol even if specified", async () => {
      const tree = await processMarkdown("[File](file:///etc/passwd)", {
        allowedProtocols: ["file:"],
      });

      // file: URLs will fail to parse in browser context, so should be blocked
      const link = findElement(tree, "a");
      expect(link).toBeNull();
    });

    it("requires explicit opt-in for each custom protocol", async () => {
      const markdown = `
[Allowed](tel:+123)
[Blocked](sms:+456)
      `;

      const tree = await processMarkdown(markdown, {
        allowedProtocols: ["tel:"],
      });

      const links = findElements(tree, "a");
      expect(links).toHaveLength(1);
      expect(getTextContent(links[0])).toBe("Allowed");
    });
  });
});

describe("Blob URL support", () => {
  const blobUrl = "blob:https://example.com/40a5fb5a-d56d-4a33-b4e2-0acf6a8e5f64";

  it("allows blob: URLs in images by default", async () => {
    const tree = await processMarkdown(`![Test](${blobUrl})`);

    const img = findElement(tree, "img");
    expect(img).not.toBeNull();
    expect(img!.properties.src).toBe(blobUrl);
    expect(img!.properties.alt).toBe("Test");
  });

  it("allows blob: URLs in links by default", async () => {
    const tree = await processMarkdown(`[Test](${blobUrl})`);

    const link = findElement(tree, "a");
    expect(link).not.toBeNull();
    expect(link!.properties.href).toBe(blobUrl);
    expect(link!.properties.target).toBe("_blank");
    expect(link!.properties.rel).toBe("noopener noreferrer");
  });

  it("allows blob: URLs with different origins", async () => {
    const blobUrls = [
      "blob:https://example.com/uuid-1",
      "blob:http://localhost:3000/uuid-2",
      "blob:null/uuid-3", // blob URLs from sandboxed iframes
    ];

    for (const url of blobUrls) {
      const tree = await processMarkdown(`![Test](${url})`);
      const img = findElement(tree, "img");
      expect(img).not.toBeNull();
      expect(img!.properties.src).toBe(url);
    }
  });

  it("blocks truly malformed blob: URLs", async () => {
    // Only test "blob:" with nothing after it
    // Note: The URL constructor is quite permissive with blob: URLs
    const tree = await processMarkdown(`![Test](blob:)`);
    const img = findElement(tree, "img");
    expect(img).toBeNull();

    const blockedSpan = findSpanWithText(tree, "[Image blocked:");
    expect(blockedSpan).not.toBeNull();
  });

  it("allows blob: URLs alongside allowedImagePrefixes", async () => {
    const markdown = `
![Blob Image](${blobUrl})
![HTTP Image](https://example.com/image.png)
    `;

    const tree = await processMarkdown(markdown, {
      defaultOrigin: "https://example.com",
      allowedImagePrefixes: ["https://example.com/"],
    });

    const imgs = findElements(tree, "img");
    expect(imgs).toHaveLength(2);
    expect(imgs[0].properties.src).toBe(blobUrl);
    expect(imgs[1].properties.src).toBe("https://example.com/image.png");
  });

  it("allows blob: URLs with empty allowedPrefixes", async () => {
    const tree = await processMarkdown(`![Test](${blobUrl})`, {
      defaultOrigin: "https://example.com",
      allowedImagePrefixes: [],
    });

    const img = findElement(tree, "img");
    expect(img).not.toBeNull();
    expect(img!.properties.src).toBe(blobUrl);
  });

  it("allows blob: URLs in links with wildcard prefix", async () => {
    const tree = await processMarkdown(`[Test](${blobUrl})`, {
      allowedLinkPrefixes: ["*"],
    });

    const link = findElement(tree, "a");
    expect(link).not.toBeNull();
    expect(link!.properties.href).toBe(blobUrl);
  });
});

describe("linkBlockPolicy", () => {
  it.each([
    { markdown: "[Link](https://evil.com)", policy: undefined, expected: "Link [blocked]" },
    { markdown: "[Link](https://evil.com)", policy: "indicator" as const, expected: "Link [blocked]" },
    { markdown: "[Link](https://evil.com)", policy: "text-only" as const, expected: "Link" },
    { markdown: "[Link](https://evil.com)", policy: "remove" as const, expected: "" },
  ])("$markdown + $policy → $expected", async ({ markdown, policy, expected }) => {
    const tree = await processMarkdown(markdown, policy ? { linkBlockPolicy: policy } : {});
    const text = getTextContent(findElement(tree, "p")!);
    expect(findElement(tree, "a")).toBeNull();
    if (expected) {
      expect(text).toContain(expected);
    } else {
      expect(text).not.toContain("Link");
    }
  });
});

describe("imageBlockPolicy", () => {
  it.each([
    { markdown: "![Alt](https://evil.com/x.jpg)", policy: undefined, expected: "[Image blocked: Alt]" },
    { markdown: "![Alt](https://evil.com/x.jpg)", policy: "indicator" as const, expected: "[Image blocked: Alt]" },
    { markdown: "![Alt](https://evil.com/x.jpg)", policy: "text-only" as const, expected: "Alt" },
    { markdown: "![Alt](https://evil.com/x.jpg)", policy: "remove" as const, expected: "" },
    { markdown: "![](https://evil.com/x.jpg)", policy: undefined, expected: "[Image blocked: No description]" },
    { markdown: "![](https://evil.com/x.jpg)", policy: "text-only" as const, expected: "" },
  ])("$markdown + $policy → $expected", async ({ markdown, policy, expected }) => {
    const tree = await processMarkdown(markdown, policy ? { imageBlockPolicy: policy } : {});
    const text = getTextContent(findElement(tree, "p")!);
    expect(findElement(tree, "img")).toBeNull();
    if (expected) {
      expect(text).toContain(expected);
    } else {
      expect(text.trim()).toBe("");
    }
  });
});

describe("undefined nodes", () => {
  it("does not crash when tree contains undefined children", async () => {
    let tree: HastRoot | undefined;

    const processor = unified()
      .use(remarkParse)
      .use(remarkRehype)
      // Inject undefined children to simulate malformed AST
      .use(() => (hastTree) => {
        const root = hastTree as HastRoot;
        for (const child of root.children) {
          if ("children" in child && Array.isArray(child.children)) {
            (child.children as unknown[]).push(undefined);
          }
        }
      })
      .use(harden, { defaultOrigin: "https://example.com" })
      .use(() => (hastTree) => {
        tree = hastTree as HastRoot;
      })
      .use(rehypeStringify);

    // Should not throw and should preserve valid content
    const result = await processor.process("Hello **world**");
    expect(tree).toBeDefined();
    expect(String(result)).toContain("Hello");
    expect(String(result)).toContain("world");
  });
});

describe("Path-relative URLs whose normalized pathname begins with an empty segment", () => {
  const ORIGIN = "https://app.example";
  // Pages on the defaultOrigin from which the rendered output could be viewed.
  const PAGES = [
    `${ORIGIN}/`,
    `${ORIGIN}/chat/123`,
    `${ORIGIN}/a/b/c/`,
    `${ORIGIN}/a/b/c?x=1#y`,
  ];

  // Each input normalizes (dot segments resolved) to a pathname that begins
  // with "//". `expectedPathname` is the pathname the URL resolves to when
  // parsed against ORIGIN.
  const variants: Array<{ input: string; expectedPathname: string }> = [
    // Single-dot segments
    { input: "/.//other.example/x.png", expectedPathname: "//other.example/x.png" },
    { input: "/././/other.example/x.png", expectedPathname: "//other.example/x.png" },
    { input: "/./././/other.example/x.png", expectedPathname: "//other.example/x.png" },
    { input: ".//other.example/x.png", expectedPathname: "//other.example/x.png" },
    { input: "././/other.example/x.png", expectedPathname: "//other.example/x.png" },
    // Double-dot segments
    { input: "/a/..//other.example/x.png", expectedPathname: "//other.example/x.png" },
    { input: "/a/b/../..//other.example/x.png", expectedPathname: "//other.example/x.png" },
    { input: "/..//other.example/x.png", expectedPathname: "//other.example/x.png" },
    { input: "/../..//other.example/x.png", expectedPathname: "//other.example/x.png" },
    { input: "../..//other.example/x.png", expectedPathname: "//other.example/x.png" },
    { input: "./..//other.example/x.png", expectedPathname: "//other.example/x.png" },
    { input: "../other/..//other.example/x.png", expectedPathname: "//other.example/x.png" },
    // Percent-encoded dot segments (lower and upper case)
    { input: "/%2e//other.example/x.png", expectedPathname: "//other.example/x.png" },
    { input: "/%2E//other.example/x.png", expectedPathname: "//other.example/x.png" },
    { input: "/%2e%2e//other.example/x.png", expectedPathname: "//other.example/x.png" },
    { input: "/%2E%2E//other.example/x.png", expectedPathname: "//other.example/x.png" },
    { input: "/.%2e//other.example/x.png", expectedPathname: "//other.example/x.png" },
    { input: "/%2e.//other.example/x.png", expectedPathname: "//other.example/x.png" },
    { input: "/a/%2e%2e//other.example/x.png", expectedPathname: "//other.example/x.png" },
    { input: "/a/.%2E//other.example/x.png", expectedPathname: "//other.example/x.png" },
    // More than two leading slashes after normalization
    { input: "/.///other.example/x.png", expectedPathname: "///other.example/x.png" },
    { input: "/.////other.example/x.png", expectedPathname: "////other.example/x.png" },
    { input: "/a/..///other.example/x.png", expectedPathname: "///other.example/x.png" },
    // Only an empty segment
    { input: "/.//", expectedPathname: "//" },
    { input: "/a/..//", expectedPathname: "//" },
    // Hosts that look like IPs, ports, credentials
    { input: "/.//127.0.0.1/x.png", expectedPathname: "//127.0.0.1/x.png" },
    { input: "/.//other.example:8080/x.png", expectedPathname: "//other.example:8080/x.png" },
    { input: "/.//user@other.example/x.png", expectedPathname: "//user@other.example/x.png" },
    { input: "/.//[::1]/x.png", expectedPathname: "//%5B::1%5D/x.png" },
  ];

  const withSuffixes = variants.flatMap(({ input, expectedPathname }) => [
    { input, expectedPathname, search: "", hash: "" },
    { input: `${input}?q=1`, expectedPathname, search: "?q=1", hash: "" },
    { input: `${input}#frag`, expectedPathname, search: "", hash: "#frag" },
    { input: `${input}?q=1&r=2#frag`, expectedPathname, search: "?q=1&r=2", hash: "#frag" },
  ]);

  const configs: Array<{ name: string; options: Parameters<typeof harden>[0]; origin: string }> = [
    {
      name: "defaultOrigin + '/' prefix",
      options: { defaultOrigin: ORIGIN, allowedLinkPrefixes: ["/"], allowedImagePrefixes: ["/"] },
      origin: ORIGIN,
    },
    {
      name: "defaultOrigin + absolute origin prefix",
      options: {
        defaultOrigin: ORIGIN,
        allowedLinkPrefixes: [`${ORIGIN}/`],
        allowedImagePrefixes: [`${ORIGIN}/`],
      },
      origin: ORIGIN,
    },
    {
      name: "defaultOrigin + wildcard prefix",
      options: { defaultOrigin: ORIGIN, allowedLinkPrefixes: ["*"], allowedImagePrefixes: ["*"] },
      origin: ORIGIN,
    },
    {
      name: "wildcard prefix without defaultOrigin",
      options: { allowedLinkPrefixes: ["*"], allowedImagePrefixes: ["*"] },
      origin: ORIGIN,
    },
  ];

  // The output must resolve to the same origin and the same path as the input,
  // regardless of which page on the origin it is rendered on.
  function expectSameOriginAndPath(
    output: unknown,
    expected: { expectedPathname: string; search: string; hash: string },
  ) {
    expect(typeof output).toBe("string");
    const value = output as string;
    expect(value.startsWith("//")).toBe(false);
    expect(value).not.toMatch(/^[\\/]{2}/);
    expect(value).not.toMatch(/^[a-z][a-z0-9+.-]*:/i);
    for (const page of PAGES) {
      const resolved = new URL(value, page);
      expect(resolved.origin).toBe(ORIGIN);
      expect(resolved.pathname).toBe(expected.expectedPathname);
      expect(resolved.search).toBe(expected.search);
      expect(resolved.hash).toBe(expected.hash);
    }
  }

  // Without a defaultOrigin, document-relative inputs (`./`, `../`) are kept
  // as written and resolve against the current page, so only their origin is
  // fixed. They are checked separately below.
  const documentRelative = withSuffixes.filter((v) => !v.input.startsWith("/"));

  it.each(documentRelative)(
    "wildcard prefix without defaultOrigin keeps $input as written on the same origin",
    async (variant) => {
      const tree = await processMarkdown(
        `![Img](<${variant.input}>) [Link](<${variant.input}>)`,
        { allowedLinkPrefixes: ["*"], allowedImagePrefixes: ["*"] },
      );
      for (const value of [
        findElement(tree, "img")!.properties.src,
        findElement(tree, "a")!.properties.href,
      ]) {
        expect(value).toBe(variant.input);
        for (const page of PAGES) {
          expect(new URL(value as string, page).origin).toBe(ORIGIN);
        }
      }
    },
  );

  for (const config of configs) {
    const variants = config.options.defaultOrigin
      ? withSuffixes
      : withSuffixes.filter((v) => v.input.startsWith("/"));
    describe(config.name, () => {
      it.each(variants)("image: $input", async (variant) => {
        const tree = await processMarkdown(`![Img](<${variant.input}>)`, config.options);
        const img = findElement(tree, "img");
        expect(img).not.toBeNull();
        expectSameOriginAndPath(img!.properties.src, variant);
      });

      it.each(variants)("link: $input", async (variant) => {
        const tree = await processMarkdown(`[Link](<${variant.input}>)`, config.options);
        const link = findElement(tree, "a");
        expect(link).not.toBeNull();
        expectSameOriginAndPath(link!.properties.href, variant);
      });

      it.each(variants)("reference-style link and image: $input", async (variant) => {
        const tree = await processMarkdown(
          `[Link][ref] ![Img][ref]\n\n[ref]: <${variant.input}>`,
          config.options,
        );
        const link = findElement(tree, "a");
        const img = findElement(tree, "img");
        expect(link).not.toBeNull();
        expect(img).not.toBeNull();
        expectSameOriginAndPath(link!.properties.href, variant);
        expectSameOriginAndPath(img!.properties.src, variant);
      });

      it.each(variants)("output is stable when processed again: $input", async (variant) => {
        const first = await processMarkdown(`![Img](<${variant.input}>)`, config.options);
        const firstSrc = findElement(first, "img")!.properties.src as string;
        const second = await processMarkdown(`![Img](<${firstSrc}>)`, config.options);
        expect(findElement(second, "img")!.properties.src).toBe(firstSrc);
      });
    });
  }

  it.each([
    ["/.//other.example/x.png", "/.//other.example/x.png"],
    ["/a/..//other.example/x.png", "/.//other.example/x.png"],
    ["/%2e//other.example/x.png", "/.//other.example/x.png"],
    ["/..//other.example", "/.//other.example"],
    [".//other.example?a=b#c", "/.//other.example?a=b#c"],
    ["/.///other.example", "/.///other.example"],
  ])("emits a stable relative form for %s", async (input, expected) => {
    const tree = await processMarkdown(`![Img](<${input}>) [Link](<${input}>)`, {
      defaultOrigin: ORIGIN,
      allowedImagePrefixes: ["/"],
      allowedLinkPrefixes: ["/"],
    });
    expect(findElement(tree, "img")!.properties.src).toBe(expected);
    expect(findElement(tree, "a")!.properties.href).toBe(expected);
  });

  it("serializes to HTML with a same-origin src and href", async () => {
    const html = String(
      await unified()
        .use(remarkParse)
        .use(remarkRehype)
        .use(harden, {
          defaultOrigin: ORIGIN,
          allowedImagePrefixes: ["/"],
          allowedLinkPrefixes: ["/"],
        })
        .use(rehypeStringify)
        .process("![Img](/.//other.example/x.png) [Link](/a/..//other.example/x)"),
    );
    expect(html).not.toMatch(/(src|href)="\/\//);
    expect(html).toContain('src="/.//other.example/x.png"');
    expect(html).toContain('href="/.//other.example/x"');
  });

  describe("values that only reach the plugin through raw HTML / other rehype plugins", () => {
    // Markdown parsing percent-encodes backslashes and strips whitespace, so
    // these are exercised directly on a HAST tree.
    function runOnTree(
      tagName: "a" | "img",
      value: string,
      options: Parameters<typeof harden>[0],
    ): Element | null {
      const tree: HastRoot = {
        type: "root",
        children: [
          {
            type: "element",
            tagName: "p",
            properties: {},
            children: [
              {
                type: "element",
                tagName,
                properties: tagName === "a" ? { href: value } : { src: value, alt: "x" },
                children: tagName === "a" ? [{ type: "text", value: "x" }] : [],
              },
            ],
          },
        ],
      };
      harden(options)(tree);
      return findElement(tree, tagName);
    }

    const rawVariants = [
      // Backslashes are treated as path separators for http(s) URLs
      { input: "/.\\/other.example/x.png", expectedPathname: "//other.example/x.png" },
      { input: "/.\\\\other.example/x.png", expectedPathname: "//other.example/x.png" },
      { input: "/a\\..//other.example/x.png", expectedPathname: "//other.example/x.png" },
      { input: "/a/..\\\\other.example/x.png", expectedPathname: "//other.example/x.png" },
      { input: "/%2e\\/other.example/x.png", expectedPathname: "//other.example/x.png" },
      // Tabs and newlines are stripped by the URL parser
      { input: "/.\t//other.example/x.png", expectedPathname: "//other.example/x.png" },
      { input: "/.\n//other.example/x.png", expectedPathname: "//other.example/x.png" },
      { input: "/.\r\n//other.example/x.png", expectedPathname: "//other.example/x.png" },
      { input: "/\t.//other.example/x.png", expectedPathname: "//other.example/x.png" },
      { input: "/a/.\t.//other.example/x.png", expectedPathname: "//other.example/x.png" },
      // Unescaped variants that markdown would otherwise reject
      { input: "/.//other.example/x y.png", expectedPathname: "//other.example/x%20y.png" },
    ];

    const rawConfigs = configs.filter((c) => c.options.defaultOrigin);

    for (const config of rawConfigs) {
      describe(config.name, () => {
        it.each(rawVariants)("img src: $input", ({ input, expectedPathname }) => {
          const img = runOnTree("img", input, config.options);
          expect(img).not.toBeNull();
          expectSameOriginAndPath(img!.properties.src, { expectedPathname, search: "", hash: "" });
        });

        it.each(rawVariants)("a href: $input", ({ input, expectedPathname }) => {
          const link = runOnTree("a", input, config.options);
          expect(link).not.toBeNull();
          expectSameOriginAndPath(link!.properties.href, { expectedPathname, search: "", hash: "" });
        });
      });
    }

    it.each([
      "//other.example/x.png",
      "///other.example/x.png",
      "/\\other.example/x.png",
      "\\\\other.example/x.png",
      "/\t/other.example/x.png",
      "/\n/other.example/x.png",
      " //other.example/x.png",
    ])("still blocks network-path references with a '/' prefix: %j", (input) => {
      const options = {
        defaultOrigin: ORIGIN,
        allowedLinkPrefixes: ["/"],
        allowedImagePrefixes: ["/"],
      };
      expect(runOnTree("img", input, options)).toBeNull();
      expect(runOnTree("a", input, options)).toBeNull();
    });
  });

  describe("prefix restrictions are still applied to the normalized path", () => {
    const options = {
      defaultOrigin: ORIGIN,
      allowedImagePrefixes: [`${ORIGIN}/images/`],
      allowedLinkPrefixes: [`${ORIGIN}/docs/`],
    };

    it.each([
      "/images/..//other.example/x.png",
      "/images/%2e%2e//other.example/x.png",
      "/images/../..//other.example/x.png",
      "/.//other.example/images/x.png",
    ])("blocks image %s that leaves the allowed prefix", async (input) => {
      const tree = await processMarkdown(`![Img](<${input}>)`, options);
      expect(findElement(tree, "img")).toBeNull();
      expect(findSpanWithText(tree, "[Image blocked: Img]")).not.toBeNull();
    });

    it.each([
      "/docs/..//other.example/x",
      "/docs/%2E%2E//other.example/x",
      "/.//other.example/docs/x",
    ])("blocks link %s that leaves the allowed prefix", async (input) => {
      const tree = await processMarkdown(`[Link](<${input}>)`, options);
      expect(findElement(tree, "a")).toBeNull();
      expect(findSpanWithText(tree, "[blocked]")).not.toBeNull();
    });

    it.each([
      ["/images/.//other.example/x.png", "/images//other.example/x.png"],
      ["/images/a/..//other.example/x.png", "/images//other.example/x.png"],
      ["/images/%2e//other.example/x.png", "/images//other.example/x.png"],
    ])("keeps empty segments inside an allowed prefix: %s", async (input, expected) => {
      const tree = await processMarkdown(`![Img](<${input}>)`, options);
      const src = findElement(tree, "img")!.properties.src as string;
      expect(src).toBe(expected);
      expect(new URL(src, `${ORIGIN}/page`).origin).toBe(ORIGIN);
    });
  });

  describe("ordinary relative URLs are unchanged", () => {
    const options = {
      defaultOrigin: ORIGIN,
      allowedImagePrefixes: ["/"],
      allowedLinkPrefixes: ["/"],
    };

    it.each([
      ["/images/a.png", "/images/a.png"],
      ["/images/a.png?x=1#y", "/images/a.png?x=1#y"],
      ["./a.png", "/a.png"],
      ["../a.png", "/a.png"],
      ["/a/../b.png", "/b.png"],
      ["/a/./b.png", "/a/b.png"],
      ["/%2e/b.png", "/b.png"],
      ["/", "/"],
      ["/other.example/x.png", "/other.example/x.png"],
      ["/.%2f/other.example", "/.%2f/other.example"],
      ["/%2f%2fother.example", "/%2f%2fother.example"],
      ["/a//b.png", "/a//b.png"],
    ])("%s -> %s", async (input, expected) => {
      const tree = await processMarkdown(`![Img](<${input}>) [Link](<${input}>)`, options);
      expect(findElement(tree, "img")!.properties.src).toBe(expected);
      expect(findElement(tree, "a")!.properties.href).toBe(expected);
    });
  });
});
