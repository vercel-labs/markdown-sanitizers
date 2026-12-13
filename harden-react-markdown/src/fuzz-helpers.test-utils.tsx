import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import ReactMarkdown, { MarkdownHooks } from "react-markdown";
import hardenReactMarkdown from "./index";

export const HardenedReactMarkdown = hardenReactMarkdown(ReactMarkdown);
export const HardenedMarkdownHooks = hardenReactMarkdown(MarkdownHooks);

export const TRUSTED_ORIGIN = "https://trusted.example";

// Deterministic PRNG (Mulberry32)
export const SEED = Number(process.env.FUZZ_SEED ?? 0x5eed2026);

export function createRng(seed: number) {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function pick<T>(rng: () => number, items: readonly T[]): T {
  return items[Math.floor(rng() * items.length)];
}

export function randInt(rng: () => number, min: number, max: number): number {
  return min + Math.floor(rng() * (max - min + 1));
}

export function renderToDom(
  props: React.ComponentProps<typeof HardenedReactMarkdown>,
  markdown: string,
) {
  const html = renderToStaticMarkup(
    <HardenedReactMarkdown {...props}>{markdown}</HardenedReactMarkdown>,
  );
  const template = document.createElement("template");
  template.innerHTML = html;
  return { html, container: template.content };
}

export const DANGEROUS_SCHEMES = new Set([
  "javascript:",
  "vbscript:",
  "file:",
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
  "moz-extension:",
  "edge:",
  "ms-appx:",
  "ms-appx-web:",
  "intent:",
  "market:",
]);

export const VALID_DATA_IMAGE_RE =
  /^data:image\/[a-z0-9][a-z0-9.+-]*(?:;[a-z0-9.-]+(?:=[^;,]*)?)*,/i;

export function extractScheme(value: string): string | null {
  const cleaned = value.replace(/[\u0000-\u0020]+/g, "");
  try {
    return new URL(value).protocol.toLowerCase();
  } catch {
    try {
      return new URL(cleaned).protocol.toLowerCase();
    } catch {
      const colon = cleaned.indexOf(":");
      if (colon > 0) {
        const slash = cleaned.indexOf("/");
        const query = cleaned.indexOf("?");
        const hash = cleaned.indexOf("#");
        if (
          (slash === -1 || colon < slash) &&
          (query === -1 || colon < query) &&
          (hash === -1 || colon < hash)
        ) {
          return `${cleaned.slice(0, colon).toLowerCase()}:`;
        }
      }
      return null;
    }
  }
}

export function isValidBlob(value: string): boolean {
  if (!/^blob:/i.test(value)) return false;
  const inner = value.slice(5);
  if (!inner || inner === "invalid" || /\.\./.test(inner)) return false;
  if (/^null\/[^/\s#?]+$/i.test(inner)) return true;
  try {
    const parsed = new URL(inner);
    return (
      (parsed.protocol === "https:" || parsed.protocol === "http:") &&
      parsed.pathname.length > 1
    );
  } catch {
    return false;
  }
}

export interface InvariantOptions {
  defaultOrigin?: string;
  allowedLinkPrefixes?: string[];
  allowedImagePrefixes?: string[];
  allowDataImages?: boolean;
  allowedProtocols?: string[];
  hasCustomUrlTransform?: boolean;
}

export function parseSrcsetUrls(srcset: string): string[] {
  const urls: string[] = [];
  let i = 0;
  const len = srcset.length;
  while (i < len) {
    while (i < len && /[\s,]/.test(srcset[i])) i++;
    if (i >= len) break;
    const urlStart = i;
    while (i < len && !/\s/.test(srcset[i])) i++;
    let url = srcset.slice(urlStart, i);
    if (url.endsWith(",")) {
      let end = url.length;
      while (end > 0 && url.charCodeAt(end - 1) === 44) {
        end--;
      }
      url = url.slice(0, end);
      if (url) urls.push(url);
      continue;
    }
    if (url) urls.push(url);
    // Skip descriptor (respecting parentheses) up to the next comma
    let inParens = false;
    while (i < len) {
      const ch = srcset[i];
      if (ch === "(") inParens = true;
      else if (ch === ")") inParens = false;
      else if (ch === "," && !inParens) {
        i++;
        break;
      }
      i++;
    }
  }
  return urls;
}

export function matchesAllowedPrefixes(
  rawUrl: string,
  prefixes: string[],
  defaultOrigin: string,
): boolean {
  if (prefixes.includes("*")) return true;
  if (prefixes.length === 0) return false;
  try {
    const resolved = new URL(rawUrl, defaultOrigin || TRUSTED_ORIGIN);
    return prefixes.some((prefix) => {
      const p = new URL(prefix, defaultOrigin || TRUSTED_ORIGIN);
      return p.origin === resolved.origin && resolved.href.startsWith(p.href);
    });
  } catch {
    return false;
  }
}

function extractCssUrls(css: string): string[] {
  const urls: string[] = [];
  const lower = css.toLowerCase();
  const len = css.length;
  let pos = 0;

  while (pos < len) {
    const start = lower.indexOf("url(", pos);
    if (start === -1) break;
    let i = start + 4;
    while (i < len && /\s/.test(css[i])) i++;
    if (i >= len) break;

    const ch = css[i];
    if (ch === "'" || ch === '"') {
      const quote = ch;
      i++;
      const closeQuote = css.indexOf(quote, i);
      if (closeQuote === -1) {
        pos = i;
        continue;
      }
      const rawUrl = css.slice(i, closeQuote).trim();
      i = closeQuote + 1;
      while (i < len && /\s/.test(css[i])) i++;
      if (i < len && css[i] === ")") {
        if (rawUrl) urls.push(rawUrl);
        pos = i + 1;
      } else {
        pos = i;
      }
    } else {
      const closeParen = css.indexOf(")", i);
      if (closeParen === -1) break;
      const rawUrl = css.slice(i, closeParen).trim();
      if (rawUrl && !rawUrl.includes("'") && !rawUrl.includes('"')) {
        urls.push(rawUrl);
      }
      pos = closeParen + 1;
    }
  }

  return urls;
}

export function assertUniversalInvariants(
  container: ParentNode,
  opts: InvariantOptions,
  context: string,
) {
  const urlAttrs = [
    "href",
    "xlink:href",
    "src",
    "action",
    "formaction",
    "data",
    "poster",
    "cite",
  ];
  const allElements = Array.from(container.querySelectorAll("*"));
  const defaultOrigin = opts.defaultOrigin || TRUSTED_ORIGIN;
  const linkPrefixes = opts.allowedLinkPrefixes ?? [];
  const imagePrefixes = opts.allowedImagePrefixes ?? [];
  const combinedPrefixes = [...linkPrefixes, ...imagePrefixes];

  // Nested <a> inside <a> must never be emitted
  if (container.querySelector("a a")) {
    throw new Error(`[${context}] Nested <a> inside <a> detected`);
  }

  for (const el of allElements) {
    const tag = el.tagName.toLowerCase();

    // Dangerous raw HTML tags/attributes that must never survive
    if (tag === "script" || tag === "base") {
      throw new Error(`[${context}] Disallowed <${tag}> element survived`);
    }
    if (tag === "title") {
      const insideSvg = Boolean(
        el.closest("svg") &&
          !el.closest("foreignobject") &&
          !el.closest("math") &&
          !el.closest("desc") &&
          !el.closest("annotation-xml"),
      );
      if (!insideSvg || el.children.length > 0) {
        throw new Error(`[${context}] Disallowed <title> element survived`);
      }
    }
    if (tag === "style" && (el.closest("svg") || el.closest("math"))) {
      throw new Error(`[${context}] Disallowed foreign-content <style> survived`);
    }
    if (tag === "meta") {
      throw new Error(`[${context}] Disallowed <meta> element survived`);
    }
    if (
      tag === "style" &&
      (el.hasAttribute("precedence") ||
        el.hasAttribute("data-precedence") ||
        el.hasAttribute("href") ||
        el.hasAttribute("data-href"))
    ) {
      throw new Error(`[${context}] Hoistable <style> attribute survived`);
    }
    if (tag === "iframe" && el.hasAttribute("srcdoc")) {
      throw new Error(
        `[${context}] <iframe srcdoc="${el.getAttribute("srcdoc")}"> survived`,
      );
    }

    // Check CSS style attribute and <style> element for untrusted url(...) / @import
    const styleAttr = el.getAttribute("style");
    if (styleAttr) {
      const cssUrls = extractCssUrls(styleAttr);
      for (const cssUrl of cssUrls) {
        const scheme = extractScheme(cssUrl);
        if (scheme && (DANGEROUS_SCHEMES.has(scheme) || scheme === "data:")) {
          throw new Error(
            `[${context}] Dangerous CSS url(${cssUrl}) leaked in style attribute on <${tag}>`,
          );
        }
        if (
          !opts.hasCustomUrlTransform &&
          (scheme === "http:" || scheme === "https:" || scheme === null) &&
          !matchesAllowedPrefixes(cssUrl, combinedPrefixes, defaultOrigin)
        ) {
          throw new Error(
            `[${context}] Untrusted CSS url(${cssUrl}) leaked in style attribute on <${tag}>`,
          );
        }
      }
    }

    if (tag === "style") {
      const cssText = el.textContent ?? "";
      if (/@import\b/i.test(cssText)) {
        throw new Error(
          `[${context}] CSS @import leaked inside <style>: ${cssText}`,
        );
      }
      const cssUrls = extractCssUrls(cssText);
      for (const cssUrl of cssUrls) {
        const scheme = extractScheme(cssUrl);
        if (scheme && (DANGEROUS_SCHEMES.has(scheme) || scheme === "data:")) {
          throw new Error(
            `[${context}] Dangerous CSS url(${cssUrl}) leaked in <style>`,
          );
        }
        if (
          !opts.hasCustomUrlTransform &&
          (scheme === "http:" || scheme === "https:" || scheme === null) &&
          !matchesAllowedPrefixes(cssUrl, combinedPrefixes, defaultOrigin)
        ) {
          throw new Error(
            `[${context}] Untrusted CSS url(${cssUrl}) leaked in <style>`,
          );
        }
      }
    }

    // Check srcset / imagesrcset candidates (WHATWG comma-in-URL aware)
    for (const srcsetAttr of ["srcset", "imagesrcset"]) {
      const srcset = el.getAttribute(srcsetAttr);
      if (!srcset) continue;
      const candidates = parseSrcsetUrls(srcset);
      for (const candidate of candidates) {
        const scheme = extractScheme(candidate);
        if (scheme && (DANGEROUS_SCHEMES.has(scheme) || scheme === "data:")) {
          const allowedData =
            scheme === "data:" &&
            Boolean(opts.allowDataImages) &&
            VALID_DATA_IMAGE_RE.test(candidate);
          if (!allowedData) {
            throw new Error(
              `[${context}] Dangerous ${srcsetAttr} candidate "${candidate}" on <${tag}>`,
            );
          }
        }
        if (scheme === "blob:") {
          const normalized = (opts.allowedProtocols ?? []).map((p) =>
            p.trim().toLowerCase(),
          );
          const blobAllowed =
            normalized.includes("*") ||
            normalized.includes("blob:") ||
            normalized.includes("blob");
          if (!blobAllowed || !isValidBlob(candidate)) {
            throw new Error(
              `[${context}] Unpermitted blob: ${srcsetAttr} candidate "${candidate}" on <${tag}>`,
            );
          }
        }
        if (
          !opts.hasCustomUrlTransform &&
          (scheme === "http:" || scheme === "https:" || scheme === null) &&
          !matchesAllowedPrefixes(candidate, imagePrefixes, defaultOrigin)
        ) {
          throw new Error(
            `[${context}] Untrusted ${srcsetAttr} candidate "${candidate}" on <${tag}>`,
          );
        }
      }
    }

    // Check space-separated ping URLs
    const ping = el.getAttribute("ping");
    if (ping) {
      for (const target of ping.trim().split(/\s+/).filter(Boolean)) {
        const scheme = extractScheme(target);
        if (scheme && (DANGEROUS_SCHEMES.has(scheme) || scheme === "data:")) {
          throw new Error(
            `[${context}] Dangerous ping URL "${target}" on <${tag}>`,
          );
        }
        if (
          !opts.hasCustomUrlTransform &&
          (scheme === "http:" || scheme === "https:" || scheme === null) &&
          !matchesAllowedPrefixes(target, linkPrefixes, defaultOrigin)
        ) {
          throw new Error(
            `[${context}] Untrusted ping URL "${target}" on <${tag}>`,
          );
        }
      }
    }

    for (const attr of urlAttrs) {
      const val = el.getAttribute(attr);
      if (val === null || val === "") continue;

      const scheme = extractScheme(val);
      if (scheme && DANGEROUS_SCHEMES.has(scheme)) {
        throw new Error(
          `[${context}] Dangerous scheme "${scheme}" leaked on <${tag} ${attr}="${val}">`,
        );
      }

      if (scheme === "data:") {
        const permittedDataImg =
          ((tag === "img" && attr === "src") ||
            (tag === "video" && attr === "poster") ||
            (tag === "source" && attr === "src")) &&
          Boolean(opts.allowDataImages) &&
          VALID_DATA_IMAGE_RE.test(val);
        if (!permittedDataImg) {
          throw new Error(
            `[${context}] Disallowed data: URL leaked on <${tag} ${attr}="${val}">`,
          );
        }
      }

      if (scheme === "blob:") {
        if (!isValidBlob(val)) {
          throw new Error(
            `[${context}] Malformed blob: URL leaked on <${tag} ${attr}="${val}">`,
          );
        }
        if (!opts.hasCustomUrlTransform) {
          const normalized = (opts.allowedProtocols ?? []).map((p) =>
            p.trim().toLowerCase(),
          );
          const blobAllowed =
            normalized.includes("*") ||
            normalized.includes("blob:") ||
            normalized.includes("blob");
          const isReactPreloadLink =
            tag === "link" &&
            el.getAttribute("rel") === "preload" &&
            el.getAttribute("as") === "image";
          const allowedBlobTag =
            tag === "a" ||
            tag === "area" ||
            tag === "img" ||
            tag === "video" ||
            tag === "audio" ||
            tag === "source" ||
            isReactPreloadLink;
          if (!blobAllowed || !allowedBlobTag) {
            throw new Error(
              `[${context}] Unpermitted blob: URL leaked on <${tag} ${attr}="${val}">`,
            );
          }
        }
      }

      // Origin/prefix enforcement on HTTP(S)/relative URLs across all URL-bearing elements
      if (
        !opts.hasCustomUrlTransform &&
        !val.startsWith("#") &&
        (scheme === "http:" || scheme === "https:" || scheme === null)
      ) {
        const isReactPreloadImage =
          tag === "link" &&
          el.getAttribute("rel") === "preload" &&
          el.getAttribute("as") === "image";
        const useImagePrefixes =
          tag === "img" ||
          tag === "image" ||
          tag === "feimage" ||
          tag === "video" ||
          tag === "audio" ||
          tag === "source" ||
          tag === "track" ||
          tag === "input" ||
          attr === "poster" ||
          isReactPreloadImage;
        const targetPrefixes = useImagePrefixes
          ? imagePrefixes
          : tag === "a" || tag === "area"
            ? linkPrefixes
            : combinedPrefixes;

        if (!matchesAllowedPrefixes(val, targetPrefixes, defaultOrigin)) {
          throw new Error(
            `[${context}] Untrusted URL "${val}" on <${tag} ${attr}> escaped allowed prefixes=${JSON.stringify(targetPrefixes)}`,
          );
        }
      }
    }
  }
}
