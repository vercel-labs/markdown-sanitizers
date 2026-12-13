"use client";

import { useCallback, useMemo, type ComponentType } from "react";
import type { Options } from "react-markdown";
import { defaultUrlTransform } from "react-markdown";
import { harden, type BlockPolicyType } from "rehype-harden";
import {
  isUsableObjectOrFn,
  safeSerializeEntry,
  sanitizePlainRecord,
  sanitizePluginList,
  serializeStructuralValue,
  snapshotKey,
  snapshotStringArrayProp,
  toWellFormedString,
} from "./options";
import { postHardenTreePlugin } from "./post-harden-plugin";
import {
  enforceUrlPolicy,
  isValidBlobUrl,
  isValidDataImageUrl,
  normalizeAllowedProtocols,
} from "./url-policy";

export type { BlockPolicyType };

export interface HardenReactMarkdownOptions {
  defaultOrigin?: string;
  allowedLinkPrefixes?: string[];
  allowedImagePrefixes?: string[];
  allowDataImages?: boolean;
  allowedProtocols?: string[];
  blockedLinkClass?: string;
  blockedImageClass?: string;
  linkBlockPolicy?: BlockPolicyType;
  imageBlockPolicy?: BlockPolicyType;
}

export default function hardenReactMarkdown(
  MarkdownComponent: ComponentType<Options>,
): ComponentType<Options & HardenReactMarkdownOptions> {
  return function HardenedReactMarkdown({
    defaultOrigin,
    allowedLinkPrefixes,
    allowedImagePrefixes,
    allowDataImages,
    allowedProtocols,
    blockedLinkClass,
    blockedImageClass,
    linkBlockPolicy,
    imageBlockPolicy,
    rehypePlugins,
    remarkPlugins,
    remarkRehypeOptions,
    components,
    allowedElements,
    disallowedElements,
    allowElement,
    urlTransform,
    children,
    ...props
  }: Options & HardenReactMarkdownOptions) {
    // One-shot sparse-safe snapshots defeat TOCTOU Proxy arrays, string-iterables, revoked Proxies, and sparse DoS
    const safeChildren =
      typeof children === "string" ? toWellFormedString(children) : undefined;
    const safeLinkPrefixes = snapshotStringArrayProp(allowedLinkPrefixes);
    const safeImagePrefixes = snapshotStringArrayProp(allowedImagePrefixes);
    const safeProtocols = snapshotStringArrayProp(allowedProtocols);
    const safeAllowDataImages = allowDataImages === true;
    const safeUrlTransform =
      typeof urlTransform === "function" && isUsableObjectOrFn(urlTransform)
        ? urlTransform
        : undefined;
    const safeBlockedLinkClass =
      typeof blockedLinkClass === "string" ? blockedLinkClass : undefined;
    const safeBlockedImageClass =
      typeof blockedImageClass === "string" ? blockedImageClass : undefined;
    const safeRehypePlugins = sanitizePluginList(rehypePlugins);
    const safeRemarkPlugins =
      remarkPlugins === undefined
        ? undefined
        : sanitizePluginList(remarkPlugins);
    const safeRemarkRehypeOptions = sanitizePlainRecord(
      remarkRehypeOptions,
      "handlers",
    );
    const safeComponents = sanitizePlainRecord(components);
    const safeAllowedElements =
      allowedElements === undefined
        ? undefined
        : snapshotStringArrayProp(allowedElements);
    const safeDisallowedElements =
      disallowedElements === undefined
        ? undefined
        : snapshotStringArrayProp(disallowedElements);
    const usableAllowElement =
      typeof allowElement === "function" && isUsableObjectOrFn(allowElement)
        ? allowElement
        : undefined;
    const safeAllowElement = useMemo<Options["allowElement"]>(
      () =>
        usableAllowElement
          ? (element, index, parent) => {
              try {
                return Boolean(usableAllowElement(element, index, parent));
              } catch {
                return false;
              }
            }
          : undefined,
      [usableAllowElement],
    );

    const allowedProtocolsKey = snapshotKey(safeProtocols);
    const allowedLinkPrefixesKey = snapshotKey(safeLinkPrefixes);
    const allowedImagePrefixesKey = snapshotKey(safeImagePrefixes);
    const rehypePluginsKey = serializeStructuralValue(safeRehypePlugins);
    const remarkPluginsKey = serializeStructuralValue(safeRemarkPlugins);
    const remarkRehypeOptionsKey = serializeStructuralValue(
      safeRemarkRehypeOptions,
    );

    const normalizedAllowedProtocols = useMemo(
      () => normalizeAllowedProtocols(safeProtocols),
      [allowedProtocolsKey],
    );

    const allowedProtocolSet = useMemo(
      () => new Set(normalizedAllowedProtocols ?? []),
      [normalizedAllowedProtocols],
    );

    const allowBlob =
      allowedProtocolSet.has("*") || allowedProtocolSet.has("blob:");

    const customUrlTransform = useCallback(
      (url: string, key: string, node: any) => {
        const tagName =
          typeof node?.tagName === "string" ? node.tagName.toLowerCase() : "";
        const isImgSrc = tagName === "img" && key === "src";
        const isAnchorHref =
          (tagName === "a" || tagName === "area") && key === "href";
        const isDataImageTarget =
          isImgSrc ||
          (tagName === "video" && key === "poster") ||
          (tagName === "source" && key === "src");
        const isBlobTarget =
          isAnchorHref ||
          isImgSrc ||
          (tagName === "video" && (key === "src" || key === "poster")) ||
          (tagName === "audio" && key === "src") ||
          (tagName === "source" && key === "src");
        const allowImgData = Boolean(safeAllowDataImages && isDataImageTarget);
        const omitOnBlock = key === "src" || key === "poster";
        const blockedReturn = (omitOnBlock ? undefined : "") as unknown as string;

        if (safeUrlTransform) {
          // Enforce safe baseline before invoking consumer urlTransform
          const baseUrl =
            (allowImgData && isValidDataImageUrl(url)) ||
            (allowBlob && isBlobTarget && isValidBlobUrl(url))
              ? url
              : isAnchorHref || isImgSrc
                ? url
                : defaultUrlTransform(url);
          if (!baseUrl) {
            return blockedReturn;
          }
          let transformed: unknown;
          try {
            transformed = safeUrlTransform(baseUrl, key, node);
          } catch {
            return blockedReturn;
          }
          if (typeof transformed !== "string") {
            return blockedReturn;
          }
          const enforced = enforceUrlPolicy(
            transformed,
            isAnchorHref,
            isBlobTarget,
            allowImgData,
            allowedProtocolSet,
          );
          return enforced || blockedReturn;
        }

        const enforced = enforceUrlPolicy(
          url,
          isAnchorHref,
          isBlobTarget,
          allowImgData,
          allowedProtocolSet,
        );
        return enforced || blockedReturn;
      },
      [allowBlob, safeAllowDataImages, allowedProtocolSet, safeUrlTransform],
    );

    const policyKey = useMemo(
      () =>
        [
          safeSerializeEntry(defaultOrigin),
          allowedLinkPrefixesKey,
          allowedImagePrefixesKey,
          allowedProtocolsKey,
          safeAllowDataImages ? "1" : "0",
          safeSerializeEntry(linkBlockPolicy),
          safeSerializeEntry(imageBlockPolicy),
          safeSerializeEntry(safeBlockedLinkClass),
          safeSerializeEntry(safeBlockedImageClass),
          rehypePluginsKey,
          remarkPluginsKey,
          remarkRehypeOptionsKey,
        ].join("|"),
      [
        defaultOrigin,
        allowedLinkPrefixesKey,
        allowedImagePrefixesKey,
        allowedProtocolsKey,
        safeAllowDataImages,
        linkBlockPolicy,
        imageBlockPolicy,
        safeBlockedLinkClass,
        safeBlockedImageClass,
        rehypePluginsKey,
        remarkPluginsKey,
        remarkRehypeOptionsKey,
      ],
    );

    const composedRehypePlugins = useMemo<Options["rehypePlugins"]>(
      () => [
        ...safeRehypePlugins,
        [
          harden,
          {
            defaultOrigin,
            allowedLinkPrefixes: safeLinkPrefixes
              ? [...safeLinkPrefixes]
              : undefined,
            allowedImagePrefixes: safeImagePrefixes
              ? [...safeImagePrefixes]
              : undefined,
            allowDataImages: safeAllowDataImages,
            allowBlob,
            allowedProtocols: normalizedAllowedProtocols
              ? [...normalizedAllowedProtocols]
              : undefined,
            blockedLinkClass: safeBlockedLinkClass,
            blockedImageClass: safeBlockedImageClass,
            linkBlockPolicy,
            imageBlockPolicy,
          },
        ],
        [postHardenTreePlugin, { allowBlob }],
      ],
      [
        rehypePluginsKey,
        defaultOrigin,
        allowedLinkPrefixesKey,
        allowedImagePrefixesKey,
        safeAllowDataImages,
        normalizedAllowedProtocols,
        allowBlob,
        safeBlockedLinkClass,
        safeBlockedImageClass,
        linkBlockPolicy,
        imageBlockPolicy,
      ],
    );

    return (
      <MarkdownComponent
        key={policyKey}
        {...props}
        components={safeComponents}
        allowedElements={safeAllowedElements}
        disallowedElements={safeDisallowedElements}
        allowElement={safeAllowElement}
        remarkPlugins={safeRemarkPlugins}
        remarkRehypeOptions={safeRemarkRehypeOptions}
        urlTransform={customUrlTransform}
        rehypePlugins={composedRehypePlugins}
      >
        {safeChildren}
      </MarkdownComponent>
    );
  };
}
