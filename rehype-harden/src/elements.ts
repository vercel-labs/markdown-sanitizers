import type { Element } from "hast";
import {
  BlockPolicy,
  type BlockPolicyType,
  type HardenConfig,
  type ParentContainer,
  type VisitAction,
  type SvgBreakoutState,
  MDX_JSX_ELEMENT_TYPES,
  type MdxJsxAttributeLike,
  CONTROL_CHAR_RE,
  VALID_ATTR_NAME_RE,
  FORBIDDEN_PROTO_ATTRS_LOWER,
  asciiToLowerCase,
  safeGet,
  setPlainProperty,
  snapshotChildrenArray,
  snapshotProperties,
  safeStringifyValue,
  getSafeChildren,
  safeIsArray,
  canonicalizeAttribute,
  deleteAttributeCaseInsensitive,
  setSafeLinkTargetAndRel,
} from "./utils.js";
import {
  SAFE_SVG_FRAGMENT_RE,
  hasControlChars,
  transformUrl,
  sanitizeSrcSet,
  sanitizeArchive,
  sanitizePing,
} from "./url.js";
import {
  decodeCssToFixedPoint,
  sanitizeCssValue,
  sanitizeMetaRefreshContent,
} from "./css.js";

const SMIL_STRIP_OBFUSCATION_RE = /[\u0000-\u0020\p{Cc}\p{Cf}\u180e]+/gu;
const VALID_SMIL_ATTR_NAME_RE = /^[a-z][a-z0-9:_-]*$/i;
const ALLOWED_TABLE_CELL_ALIGN = new Set([
  "left",
  "center",
  "right",
  "justify",
  "char",
]);
const DOCUMENT_CLOBBERING_NAME_TAGS = new Set([
  "img",
  "form",
  "embed",
  "object",
  "iframe",
  "details",
  "map",
  "a",
]);
export const DOCUMENT_CLOBBERING_ID_TAGS = new Set(["object", "embed", "map"]);
const SAFE_OBJECT_EMBED_MIME_TYPES = new Set([
  "image/png",
  "image/jpeg",
  "image/gif",
  "image/webp",
  "image/avif",
]);

type BlockedResult = { type: "remove" } | { type: "replace"; element: Element };

export function resolveLinkBlockPolicy(
  node: Element,
  policy: BlockPolicyType,
  blockedLinkClass: string,
  originalHref: unknown,
  replacementTag: "span" | "g" | "mrow" = "span",
): BlockedResult {
  if (policy === BlockPolicy.remove) {
    return { type: "remove" };
  }

  const children = getSafeChildren(node);

  if (policy === BlockPolicy.textOnly) {
    return {
      type: "replace",
      element: {
        type: "element",
        tagName: replacementTag,
        properties: {},
        children: [...children],
      },
    };
  }

  // "indicator" - default behavior
  return {
    type: "replace",
    element: {
      type: "element",
      tagName: replacementTag,
      properties: {
        title:
          "Blocked URL: " +
          safeStringifyValue(originalHref)
            .replace(/\r\n?/g, "\n")
            .replace(/[<>]/g, ""),
        class: blockedLinkClass,
      },
      children: [
        ...children,
        {
          type: "text",
          value: " [blocked]",
        },
      ],
    },
  };
}

export function resolveImageBlockPolicy(
  node: Element,
  policy: BlockPolicyType,
  blockedImageClass: string,
  replacementTag: "span" | "g" | "mrow" = "span",
): BlockedResult {
  if (policy === BlockPolicy.remove) {
    return { type: "remove" };
  }

  const props =
    node.properties && typeof node.properties === "object"
      ? node.properties
      : {};

  if (policy === BlockPolicy.textOnly) {
    const altText = safeStringifyValue(props.alt || "").replace(/\r\n?/g, "\n");
    if (!altText) {
      return { type: "remove" };
    }
    return {
      type: "replace",
      element: {
        type: "element",
        tagName: replacementTag,
        properties: {},
        children: [{ type: "text", value: altText }],
      },
    };
  }

  // "indicator" - default behavior
  return {
    type: "replace",
    element: {
      type: "element",
      tagName: replacementTag,
      properties: {
        class: blockedImageClass,
      },
      children: [
        {
          type: "text",
          value:
            "[Image blocked: " +
            safeStringifyValue(
              props.alt || "No description",
              "No description",
            ).replace(/\r\n?/g, "\n") +
            "]",
        },
      ],
    },
  };
}

export const VALID_HAST_TAG_NAME_RE = /^[a-zA-Z][a-zA-Z0-9-]*$/;

const DATA_IMAGE_ATTRS_BY_TAG = new Map<string, Set<string>>([
  ["img", new Set(["src", "srcset"])],
  ["source", new Set(["src", "srcset"])],
  ["video", new Set(["poster"])],
  ["input", new Set(["src"])],
  ["image", new Set(["href", "xlinkhref", "xlink:href"])],
  ["feimage", new Set(["href", "xlinkhref", "xlink:href"])],
]);

const BLOB_ATTRS_BY_TAG = new Map<string, Set<string>>([
  ["a", new Set(["href", "xlinkhref", "xlink:href"])],
  ["img", new Set(["src", "srcset"])],
  ["source", new Set(["src", "srcset"])],
  ["video", new Set(["src", "poster"])],
  ["audio", new Set(["src"])],
]);

const NAVIGATIONAL_HREF_TAGS = new Set(["a", "area"]);

const SVG_FRAGMENT_HREF_TAGS = new Set([
  "use",
  "feimage",
  "lineargradient",
  "radialgradient",
  "pattern",
  "textpath",
  "filter",
  "mpath",
]);

const SMIL_ANIMATION_TAGS = new Set([
  "animate",
  "set",
  "animatemotion",
  "animatetransform",
  "animatecolor",
  "discard",
]);

export const SVG_PRESENTATION_URL_ATTRS: ReadonlyArray<{
  canonical: string;
  aliases?: readonly string[];
}> = [
  { canonical: "fill" },
  { canonical: "stroke" },
  { canonical: "filter" },
  { canonical: "clipPath", aliases: ["clip-path"] },
  { canonical: "mask" },
  { canonical: "mask-image", aliases: ["maskImage"] },
  { canonical: "shape-outside", aliases: ["shapeOutside"] },
  { canonical: "marker" },
  { canonical: "markerStart", aliases: ["marker-start"] },
  { canonical: "markerMid", aliases: ["marker-mid"] },
  { canonical: "markerEnd", aliases: ["marker-end"] },
  { canonical: "cursor" },
  { canonical: "offset-path", aliases: ["offsetPath"] },
];

export const SMIL_BLOCKED_ATTR_TARGETS = new Set([
  "attributename",
  "href",
  "xlink:href",
  "xlinkhref",
  "src",
  "srcset",
  "imagesrcset",
  "srcdoc",
  "action",
  "formaction",
  "poster",
  "data",
  "ping",
  "cite",
  "longdesc",
  "background",
  "codebase",
  "style",
  "content",
  "from",
  "to",
  "values",
  "by",
  "fill",
  "stroke",
  "filter",
  "clippath",
  "clip-path",
  "mask",
  "maskimage",
  "mask-image",
  "shapeoutside",
  "shape-outside",
  "marker",
  "markerstart",
  "marker-start",
  "markermid",
  "marker-mid",
  "markerend",
  "marker-end",
  "cursor",
  "xml:base",
  "xmlbase",
  "manifest",
  "dynsrc",
  "lowsrc",
  "classid",
  "profile",
  "referrerpolicy",
  "archive",
  "background-image",
  "backgroundimage",
  "list-style",
  "list-style-image",
  "liststyle",
  "liststyleimage",
  "border-image",
  "border-image-source",
  "borderimage",
  "borderimagesource",
  "-webkit-mask",
  "-webkit-mask-image",
  "mask-border-source",
  "offset-path",
  "offsetpath",
  "attributionsrc",
  "attribution-src",
  "target",
  "rel",
  "sandbox",
  "-webkit-border-image",
  "-webkit-border-image-source",
  "-webkit-mask-box-image",
  "-webkit-mask-box-image-source",
  "-webkit-filter",
  "-webkit-clip-path",
  "-webkit-shape-outside",
  "mask-border",
  "backdrop-filter",
  "icon",
  "popovertarget",
  "popovertargetaction",
  "commandfor",
  "command",
  "interesttarget",
  "interestfor",
  "is",
  "ev:event",
  "evevent",
  "formtarget",
  "autofocus",
  "popover",
  "form",
  "for",
  "htmlfor",
  "download",
  "name",
  "usemap",
  "list",
  "slot",
  "accesskey",
  "headers",
  "tabindex",
  "allow",
  "csp",
  "allowfullscreen",
  "browsingtopics",
  "adauctionheaders",
  "type",
  "anchor",
  "contenteditable",
  "shadowroot",
  "shadowrootmode",
  "shadowrootclonable",
  "shadowrootdelegatesfocus",
  "shadowrootserializable",
  "shadowrootcustomelementregistry",
]);

export const HTML5_FOREIGN_BREAKOUT_TAGS = new Set([
  "b",
  "big",
  "blockquote",
  "body",
  "br",
  "center",
  "code",
  "dd",
  "div",
  "dl",
  "dt",
  "em",
  "embed",
  "font",
  "h1",
  "h2",
  "h3",
  "h4",
  "h5",
  "h6",
  "head",
  "hr",
  "i",
  "img",
  "li",
  "listing",
  "menu",
  "meta",
  "nobr",
  "ol",
  "p",
  "pre",
  "ruby",
  "s",
  "small",
  "span",
  "strong",
  "strike",
  "sub",
  "sup",
  "table",
  "tt",
  "u",
  "ul",
  "var",
]);

export const SMIL_DANGEROUS_VALUE_RE =
  /(?:url|src|(?:-(?:webkit|moz|o|ms)-)?(?:image-set|cross-fade|filter|image|element)|expression|attr)\s*\(|(?:^|[\s;,"'(])[a-z][a-z0-9+.-]*\s*:|(?:javascript|data|vbscript|blob|https?)\s*:|(?:behavior|-moz-binding)\s*:|\/\/|\\\\/i;

export const GENERIC_URL_ATTR_SPECS: ReadonlyArray<{
  canonical: string;
  aliases?: readonly string[];
  kind: "link" | "link-http-only" | "image" | "image-http-only" | "auto-href";
}> = [
  { canonical: "src", kind: "image" },
  { canonical: "poster", kind: "image" },
  { canonical: "data", kind: "image-http-only" },
  { canonical: "background", kind: "image-http-only" },
  { canonical: "codebase", aliases: ["codeBase"], kind: "image-http-only" },
  { canonical: "action", kind: "link-http-only" },
  { canonical: "formAction", aliases: ["formaction"], kind: "link-http-only" },
  { canonical: "cite", kind: "link" },
  { canonical: "longdesc", aliases: ["longDesc"], kind: "link" },
  { canonical: "href", kind: "auto-href" },
  { canonical: "xlinkHref", aliases: ["xlink:href"], kind: "auto-href" },
];

export const ALLOWED_COLON_ATTRS_LOWER = new Set([
  "xlink:href",
  "xml:lang",
  "xml:space",
  "xmlns:xlink",
]);

export function isAllowedColonAttribute(lowerKey: string, value: unknown): boolean {
  if (!ALLOWED_COLON_ATTRS_LOWER.has(lowerKey)) {
    return false;
  }
  if (lowerKey === "xmlns:xlink") {
    return (
      typeof value === "string" &&
      asciiToLowerCase(value.trim()) === "http://www.w3.org/1999/xlink"
    );
  }
  return true;
}

// Always removed: srcDoc, dangerouslySetInnerHTML, innerHTML/outerHTML,
// invoker/popover/is, and legacy/XML base & network-sink attributes.
// Names must be lowercase.
const ALWAYS_REMOVED_ATTRS_LOWER = new Set([
  "srcdoc",
  "dangerouslysetinnerhtml",
  "innerhtml",
  "outerhtml",
  "xml:base",
  "xmlbase",
  "manifest",
  "dynsrc",
  "lowsrc",
  "classid",
  "profile",
  "referrerpolicy",
  "icon",
  "popovertarget",
  "popovertargetaction",
  "commandfor",
  "command",
  "interesttarget",
  "interestfor",
  "is",
  "ev:event",
  "evevent",
  "formtarget",
  "autofocus",
  "popover",
  "form",
  "for",
  "htmlfor",
  "download",
  "usemap",
  "list",
  "slot",
  "accesskey",
  "headers",
  "allow",
  "csp",
  "allowfullscreen",
  "browsingtopics",
  "adauctionheaders",
  "anchor",
  "contenteditable",
  "shadowroot",
  "shadowrootmode",
  "shadowrootclonable",
  "shadowrootdelegatesfocus",
  "shadowrootserializable",
  "shadowrootcustomelementregistry",
]);

function withLowerNames<
  T extends { canonical: string; aliases?: readonly string[] },
>(spec: T): T & { lowerNames: string[] } {
  const names = [spec.canonical, ...(spec.aliases ?? [])];
  return { ...spec, lowerNames: names.map((name) => asciiToLowerCase(name)) };
}

const SVG_PRESENTATION_SPECS = SVG_PRESENTATION_URL_ATTRS.map((spec) =>
  withLowerNames(spec),
);
const GENERIC_URL_SPECS = GENERIC_URL_ATTR_SPECS.map((spec) =>
  withLowerNames(spec),
);

export function sanitizeSecondaryAttributes(
  props: Record<string, unknown>,
  tagLower: string,
  skipAttrs: Set<string>,
  config: HardenConfig,
): void {
  // Every step below only checks, rewrites or removes attributes that are present
  if (Object.keys(props).length === 0) return;

  const {
    defaultOrigin,
    allowedLinkPrefixes,
    allowedImagePrefixes,
    allowDataImages,
    allowBlob,
    allowedProtocols,
  } = config;

  // Strip inline event handler attributes (including namespaced e.g. x:onclick),
  // non-href XLink attributes (xLinkActuate, xLinkShow, xLinkRole, xLinkArcRole, etc.),
  // and arbitrary XML namespace-prefixed attributes (x:href, ns:style, custom xmlns:*, etc.)
  if (!Object.isFrozen(props)) {
    for (const key of Object.keys(props)) {
      if (CONTROL_CHAR_RE.test(key) || !VALID_ATTR_NAME_RE.test(key)) {
        delete props[key];
        continue;
      }
      const lower = asciiToLowerCase(key);
      if (
        FORBIDDEN_PROTO_ATTRS_LOWER.has(lower) ||
        ALWAYS_REMOVED_ATTRS_LOWER.has(lower)
      ) {
        delete props[key];
        continue;
      }
      const localLower = lower.includes(":")
        ? lower.slice(lower.lastIndexOf(":") + 1)
        : lower;
      if (
        (lower.length > 2 && lower.startsWith("on")) ||
        (localLower.length > 2 && localLower.startsWith("on"))
      ) {
        delete props[key];
        continue;
      }
      if (
        lower.startsWith("xlink") &&
        lower !== "xlinkhref" &&
        lower !== "xlink:href"
      ) {
        delete props[key];
        continue;
      }
      if (lower.includes(":") && !isAllowedColonAttribute(lower, props[key])) {
        delete props[key];
      }
    }

    // Canonicalize xmlns:xlink / xmlnsXLink and reject non-XLink or duplicate bindings
    const xmlnsXlinkAttr = canonicalizeAttribute(props, "xmlns:xlink", [
      "xmlnsXLink",
    ]);
    if (xmlnsXlinkAttr.present) {
      if (
        xmlnsXlinkAttr.conflicted ||
        typeof xmlnsXlinkAttr.value !== "string" ||
        asciiToLowerCase(xmlnsXlinkAttr.value.trim()) !==
          "http://www.w3.org/1999/xlink"
      ) {
        delete props["xmlns:xlink"];
      }
    }

    // Canonicalize xml:lang / xmlLang and xml:space / xmlSpace so duplicates fail closed
    canonicalizeAttribute(props, "xml:lang", ["xmlLang"]);
    canonicalizeAttribute(props, "xml:space", ["xmlSpace"]);
  }

  // Sanitize archive attribute (space/comma-separated subresource URLs)
  if (!skipAttrs.has("archive")) {
    const archiveAttr = canonicalizeAttribute(props, "archive");
    if (archiveAttr.present) {
      if (archiveAttr.conflicted) {
        delete props.archive;
      } else {
        const cleaned = sanitizeArchive(
          archiveAttr.value,
          allowedImagePrefixes,
          defaultOrigin,
        );
        if (cleaned === null) {
          delete props.archive;
        } else {
          props.archive = cleaned;
        }
      }
    }
  }

  // Sanitize srcSet / srcset / imageSrcSet
  for (const [canonical, aliases] of [
    ["srcSet", ["srcset"]],
    ["imageSrcSet", ["imagesrcset"]],
  ] as const) {
    if (skipAttrs.has(asciiToLowerCase(canonical))) continue;
    const attr = canonicalizeAttribute(props, canonical, aliases);
    if (!attr.present) continue;
    if (attr.conflicted) {
      delete props[canonical];
      continue;
    }
    const allowDataHere =
      allowDataImages &&
      (DATA_IMAGE_ATTRS_BY_TAG.get(tagLower)?.has("srcset") ?? false);
    const allowBlobHere =
      allowBlob && (BLOB_ATTRS_BY_TAG.get(tagLower)?.has("srcset") ?? false);
    const cleaned = sanitizeSrcSet(
      attr.value,
      allowedImagePrefixes,
      defaultOrigin,
      allowDataHere,
      allowBlobHere,
    );
    if (cleaned === null) {
      delete props[canonical];
    } else {
      props[canonical] = cleaned;
    }
  }

  // Sanitize ping
  if (!skipAttrs.has("ping")) {
    const pingAttr = canonicalizeAttribute(props, "ping");
    if (pingAttr.present) {
      if (pingAttr.conflicted) {
        delete props.ping;
      } else {
        const cleaned = sanitizePing(
          pingAttr.value,
          allowedLinkPrefixes,
          defaultOrigin,
        );
        if (cleaned === null) {
          delete props.ping;
        } else {
          props.ping = cleaned;
        }
      }
    }
  }

  // Sanitize attributionsrc (space-separated background beacon URLs)
  if (!skipAttrs.has("attributionsrc")) {
    const attributionAttr = canonicalizeAttribute(props, "attributionsrc", [
      "attributionSrc",
      "attribution-src",
    ]);
    if (attributionAttr.present) {
      if (attributionAttr.conflicted) {
        delete props.attributionsrc;
      } else {
        const prefixes = NAVIGATIONAL_HREF_TAGS.has(tagLower)
          ? allowedLinkPrefixes
          : allowedImagePrefixes;
        const cleaned = sanitizePing(
          attributionAttr.value,
          prefixes,
          defaultOrigin,
        );
        if (cleaned === null) {
          delete props.attributionsrc;
        } else {
          props.attributionsrc = cleaned;
        }
      }
    }
  }

  // Strip HTMLDocument / window DOM-clobbering name and id attributes
  if (DOCUMENT_CLOBBERING_NAME_TAGS.has(tagLower)) {
    deleteAttributeCaseInsensitive(props, ["name"]);
  }
  if (DOCUMENT_CLOBBERING_ID_TAGS.has(tagLower)) {
    deleteAttributeCaseInsensitive(props, ["id"]);
  }

  // Strip name on radio <input> (failing closed on duplicate/non-string/control-char type)
  // so form-less radio buttons cannot join and deselect host-page radio groups
  if (tagLower === "input") {
    let typeCount = 0;
    let stripInputName = false;
    for (const key of Object.keys(props)) {
      if (asciiToLowerCase(key) === "type") {
        typeCount++;
        const val = props[key];
        if (
          typeof val !== "string" ||
          CONTROL_CHAR_RE.test(val) ||
          asciiToLowerCase(val.trim()) === "radio"
        ) {
          stripInputName = true;
        }
      }
    }
    if (typeCount > 1 || stripInputName) {
      deleteAttributeCaseInsensitive(props, ["name"]);
    }
  }

  // Allowlist tabindex <= 0 (0 and negative integers) while stripping positive, invalid, or duplicate tabindex
  const tabIndexAttr = canonicalizeAttribute(props, "tabIndex", ["tabindex"]);
  if (tabIndexAttr.present) {
    if (tabIndexAttr.conflicted) {
      delete props.tabIndex;
    } else if (typeof tabIndexAttr.value === "number") {
      if (
        !Number.isSafeInteger(tabIndexAttr.value) ||
        tabIndexAttr.value > 0
      ) {
        delete props.tabIndex;
      } else {
        props.tabIndex = String(
          tabIndexAttr.value === 0 ? 0 : tabIndexAttr.value,
        );
      }
    } else if (typeof tabIndexAttr.value === "string") {
      const rawTab = tabIndexAttr.value.trim();
      if (
        CONTROL_CHAR_RE.test(tabIndexAttr.value) ||
        !/^[+-]?\d+$/.test(rawTab)
      ) {
        delete props.tabIndex;
      } else {
        const parsedTab = Number.parseInt(rawTab, 10);
        if (!Number.isSafeInteger(parsedTab) || parsedTab > 0) {
          delete props.tabIndex;
        } else {
          props.tabIndex = String(parsedTab === 0 ? 0 : parsedTab);
        }
      }
    } else {
      delete props.tabIndex;
    }
  }

  // Allowlist align on <td> / <th> to prevent CSS injection via downstream align-to-style transforms
  if (tagLower === "td" || tagLower === "th") {
    const alignAttr = canonicalizeAttribute(props, "align");
    if (alignAttr.present) {
      if (
        alignAttr.conflicted ||
        typeof alignAttr.value !== "string" ||
        CONTROL_CHAR_RE.test(alignAttr.value)
      ) {
        delete props.align;
      } else {
        const normalizedAlign = asciiToLowerCase(alignAttr.value.trim());
        if (ALLOWED_TABLE_CELL_ALIGN.has(normalizedAlign)) {
          props.align = normalizedAlign;
        } else {
          delete props.align;
        }
      }
    }
  }

  // Sanitize style attribute
  const styleAttr = canonicalizeAttribute(props, "style");
  if (styleAttr.present) {
    if (styleAttr.conflicted || typeof styleAttr.value !== "string") {
      delete props.style;
    } else {
      const cleanedCss = sanitizeCssValue(
        styleAttr.value,
        allowedImagePrefixes,
        defaultOrigin,
        allowDataImages,
        false,
      );
      if (!cleanedCss.trim()) {
        delete props.style;
      } else {
        props.style = cleanedCss;
      }
    }
  }

  // Lets the loops below skip specs that match no attribute. They never add an
  // attribute that a later spec matches, so a name missing here stays missing.
  const presentNames = new Set(
    Object.keys(props).map((key) => asciiToLowerCase(key)),
  );

  // Sanitize SVG presentation attributes that accept CSS url(...)
  for (const spec of SVG_PRESENTATION_SPECS) {
    if (!spec.lowerNames.some((name) => presentNames.has(name))) continue;
    if (skipAttrs.has(asciiToLowerCase(spec.canonical))) continue;
    const attr = canonicalizeAttribute(props, spec.canonical, spec.aliases);
    if (!attr.present) continue;
    if (attr.conflicted || typeof attr.value !== "string") {
      delete props[spec.canonical];
      continue;
    }
    const cleaned = sanitizeCssValue(
      attr.value,
      allowedImagePrefixes,
      defaultOrigin,
      allowDataImages,
      true,
    );
    if (!cleaned.trim()) {
      delete props[spec.canonical];
    } else {
      props[spec.canonical] = cleaned;
    }
  }

  // Sanitize all remaining URL-bearing attributes
  for (const spec of GENERIC_URL_SPECS) {
    if (!spec.lowerNames.some((name) => presentNames.has(name))) continue;
    const lower = asciiToLowerCase(spec.canonical);
    if (skipAttrs.has(lower)) continue;

    const attr = canonicalizeAttribute(props, spec.canonical, spec.aliases);
    if (!attr.present) continue;
    if (attr.conflicted) {
      delete props[spec.canonical];
      continue;
    }

    const isLinkAttr =
      spec.kind === "link" ||
      spec.kind === "link-http-only" ||
      (spec.kind === "auto-href" && NAVIGATIONAL_HREF_TAGS.has(tagLower));

    // Preserve safe same-document SVG #fragment references on SVG resource tags;
    // fail closed on control/format chars or malformed #-prefixed fragments so they never resolve against defaultOrigin
    if (
      spec.kind === "auto-href" &&
      SVG_FRAGMENT_HREF_TAGS.has(tagLower) &&
      typeof attr.value === "string"
    ) {
      if (hasControlChars(attr.value)) {
        delete props[spec.canonical];
        continue;
      }
      if (attr.value.trim().startsWith("#")) {
        const cleanFragment = attr.value.trim();
        if (SAFE_SVG_FRAGMENT_RE.test(cleanFragment)) {
          if (props[spec.canonical] !== cleanFragment && !Object.isFrozen(props)) {
            props[spec.canonical] = cleanFragment;
          }
        } else {
          delete props[spec.canonical];
        }
        continue;
      }
    }

    const isImageContext = !isLinkAttr;

    const httpOnly =
      spec.kind === "link-http-only" ||
      spec.kind === "image-http-only" ||
      (spec.kind === "auto-href" && !NAVIGATIONAL_HREF_TAGS.has(tagLower)) ||
      tagLower === "iframe" ||
      tagLower === "object" ||
      tagLower === "embed" ||
      tagLower === "link" ||
      tagLower === "use" ||
      tagLower === "mpath";

    const allowDataHere =
      allowDataImages &&
      (DATA_IMAGE_ATTRS_BY_TAG.get(tagLower)?.has(lower) ?? false);
    const allowBlobHere =
      allowBlob &&
      !httpOnly &&
      (BLOB_ATTRS_BY_TAG.get(tagLower)?.has(lower) ?? false);

    const transformed = transformUrl(
      attr.value,
      isImageContext ? allowedImagePrefixes : allowedLinkPrefixes,
      defaultOrigin,
      {
        isImage: isImageContext,
        httpOnly,
        allowDataImages: allowDataHere,
        allowBlob: allowBlobHere,
        allowedProtocols: isImageContext || httpOnly ? [] : allowedProtocols,
      },
    );

    if (transformed === null) {
      delete props[spec.canonical];
    } else {
      props[spec.canonical] = transformed;
      if (tagLower === "area" && spec.canonical === "href") {
        setSafeLinkTargetAndRel(props);
      }
    }
  }
}

export function processElementNode(
  node: Element,
  index: number,
  parent: ParentContainer | null,
  config: HardenConfig,
  inForeignContent: boolean,
  inMathML: boolean,
  inSvg: boolean,
  svgBrokenOut: SvgBreakoutState | null = null,
): VisitAction {
  const {
    defaultOrigin,
    allowedLinkPrefixes,
    allowedImagePrefixes,
    allowDataImages,
    allowBlob,
    allowedProtocols,
    blockedImageClass,
    blockedLinkClass,
    linkBlockPolicy,
    imageBlockPolicy,
  } = config;

  const removeOrNeutralizeElement = (): VisitAction => {
    if (parent && index >= 0 && !Object.isFrozen(parent.children)) {
      parent.children[index] = null;
      return "remove";
    }
    const neutralTag = inMathML ? "mrow" : inSvg ? "g" : "span";
    setPlainProperty(node, "tagName", neutralTag);
    setPlainProperty(node, "properties", {});
    setPlainProperty(node, "children", []);
    return "skip";
  };

  // Validate tagName once and materialize as a plain data property to block TOCTOU & breakout
  const rawTagName = safeGet(node, "tagName");
  if (
    typeof rawTagName !== "string" ||
    !VALID_HAST_TAG_NAME_RE.test(rawTagName)
  ) {
    return removeOrNeutralizeElement();
  }

  // Snapshot properties once into a plain data-property object to prevent TOCTOU
  // accessor getters, throwing getters/Proxies, and non-serializable exotic values
  const props = snapshotProperties(safeGet(node, "properties"));
  setPlainProperty(node, "tagName", rawTagName);
  setPlainProperty(node, "properties", props);
  const tagLower = asciiToLowerCase(rawTagName);

  // Per WHATWG HTML §13.2.6.5, certain HTML tags break out of foreign <svg> context;
  // mark the enclosing <svg> broken so subsequent <title> siblings/descendants are removed.
  if (inSvg && svgBrokenOut && HTML5_FOREIGN_BREAKOUT_TAGS.has(tagLower)) {
    svgBrokenOut.broken = true;
  }

  // Always remove <base>, <script>, <applet>, scripting-mode mXSS containers (<noscript>, <noembed>, <noframes>),
  // and HTML5 RAWTEXT/PLAINTEXT breakout containers (<xmp>, <plaintext>)
  if (
    tagLower === "base" ||
    tagLower === "script" ||
    tagLower === "applet" ||
    tagLower === "param" ||
    tagLower === "handler" ||
    tagLower === "listener" ||
    tagLower === "noscript" ||
    tagLower === "noembed" ||
    tagLower === "noframes" ||
    tagLower === "xmp" ||
    tagLower === "plaintext"
  ) {
    return removeOrNeutralizeElement();
  }

  // Block MathML Core clickable href/xlink:href (and any namespace-prefixed *:href) on <math> and descendants
  let mathOriginalHref: unknown;
  if (inMathML || tagLower === "math") {
    if (tagLower === "a") {
      for (const [k, v] of Object.entries(props)) {
        const lk = asciiToLowerCase(k);
        if (lk === "href" || lk === "xlinkhref" || lk === "xlink:href") {
          mathOriginalHref = v;
          break;
        }
      }
    }
    deleteAttributeCaseInsensitive(props, ["href", "xlinkHref", "xlink:href"]);
    if (!Object.isFrozen(props)) {
      for (const key of Object.keys(props)) {
        const lower = asciiToLowerCase(key);
        const localLower = lower.includes(":")
          ? lower.slice(lower.lastIndexOf(":") + 1)
          : lower;
        if (localLower === "href" || localLower === "xlinkhref") {
          delete props[key];
        }
      }
    }
  }

  // Handle <title> elements: remove HTML/MathML/foreignObject/desc <title> (preventing React 19
  // <head> hoisting and document title spoofing), preserving only plain-text <svg><title>
  if (tagLower === "title") {
    const rawTitleChildren = snapshotChildrenArray(safeGet(node, "children")) ?? [];
    const plainTextChildren: { type: "text"; value: string }[] = [];
    let hasOnlyPlainText = true;
    for (const child of rawTitleChildren) {
      if (!child || typeof child !== "object") {
        hasOnlyPlainText = false;
        break;
      }
      const cType = safeGet(child, "type");
      const cVal = safeGet(child, "value");
      if (cType !== "text" || typeof cVal !== "string") {
        hasOnlyPlainText = false;
        break;
      }
      plainTextChildren.push({ type: "text", value: cVal });
    }
    if (!inSvg || svgBrokenOut?.broken || !hasOnlyPlainText) {
      return removeOrNeutralizeElement();
    }
    setPlainProperty(node, "children", plainTextChildren);
    sanitizeSecondaryAttributes(props, tagLower, new Set(), config);
    return "skip";
  }

  // Handle dangerous <meta> elements (charset, itemprop, property, refresh, referrer,
  // robots, viewport, csrf-token, msapplication-*, content-type, x-ua-compatible, CSP, set-cookie, Link)
  if (tagLower === "meta") {
    const removeMeta = removeOrNeutralizeElement;

    // Fail closed on any colon-prefixed <meta> control attribute (e.g. ns:http-equiv, ns:name, ns:content)
    for (const key of Object.keys(props)) {
      const lower = asciiToLowerCase(key);
      if (!lower.includes(":")) continue;
      const localLower = lower.slice(lower.lastIndexOf(":") + 1);
      if (
        localLower === "http-equiv" ||
        localLower === "httpequiv" ||
        localLower === "name" ||
        localLower === "content" ||
        localLower === "charset" ||
        localLower === "itemprop" ||
        localLower === "property"
      ) {
        return removeMeta();
      }
    }

    const charsetAttr = canonicalizeAttribute(props, "charset");
    const itempropAttr = canonicalizeAttribute(props, "itemProp", ["itemprop"]);
    const propertyAttr = canonicalizeAttribute(props, "property");
    if (charsetAttr.present || itempropAttr.present || propertyAttr.present) {
      return removeMeta();
    }

    const nameAttr = canonicalizeAttribute(props, "name");
    if (nameAttr.present) {
      if (
        nameAttr.conflicted ||
        typeof nameAttr.value !== "string" ||
        CONTROL_CHAR_RE.test(nameAttr.value)
      ) {
        return removeMeta();
      }
      const nameStr = asciiToLowerCase(nameAttr.value.trim());
      if (
        nameStr === "referrer" ||
        nameStr === "robots" ||
        nameStr === "viewport" ||
        nameStr === "csrf-token" ||
        nameStr.startsWith("msapplication-")
      ) {
        return removeMeta();
      }
    }

    const equivAttr = canonicalizeAttribute(props, "httpEquiv", [
      "http-equiv",
    ]);
    if (equivAttr.present) {
      if (
        equivAttr.conflicted ||
        typeof equivAttr.value !== "string" ||
        CONTROL_CHAR_RE.test(equivAttr.value)
      ) {
        return removeMeta();
      }
      const equivStr = asciiToLowerCase(equivAttr.value.trim());
      if (
        equivStr === "link" ||
        equivStr === "content-type" ||
        equivStr === "x-ua-compatible" ||
        equivStr.includes("content-security-policy") ||
        equivStr.includes("set-cookie")
      ) {
        return removeMeta();
      }
      if (equivStr.includes("refresh")) {
        const contentAttr = canonicalizeAttribute(props, "content");
        const sanitizedContent =
          contentAttr.present &&
          !contentAttr.conflicted &&
          typeof contentAttr.value === "string"
            ? sanitizeMetaRefreshContent(
                contentAttr.value,
                allowedLinkPrefixes,
                defaultOrigin,
              )
            : null;
        if (sanitizedContent === null) {
          return removeMeta();
        }
        if (!Object.isFrozen(props)) {
          props.content = sanitizedContent;
        }
      }
    }
  }

  // Handle SMIL animation elements that can dynamically mutate URL/style/event/custom attributes
  if (SMIL_ANIMATION_TAGS.has(tagLower)) {
    const attrName = canonicalizeAttribute(props, "attributeName");
    let blockSmil = attrName.conflicted;
    if (!blockSmil && attrName.present) {
      if (
        typeof attrName.value !== "string" ||
        CONTROL_CHAR_RE.test(attrName.value) ||
        !VALID_SMIL_ATTR_NAME_RE.test(attrName.value.trim())
      ) {
        // Fail closed on non-string, control/format-obfuscated, or invalid attributeName
        blockSmil = true;
      } else {
        const targetAttr = asciiToLowerCase(attrName.value.trim());
        const localTarget = targetAttr.includes(":")
          ? targetAttr.slice(targetAttr.lastIndexOf(":") + 1)
          : targetAttr;
        if (
          SMIL_BLOCKED_ATTR_TARGETS.has(targetAttr) ||
          SMIL_BLOCKED_ATTR_TARGETS.has(localTarget) ||
          targetAttr.startsWith("on") ||
          localTarget.startsWith("on") ||
          targetAttr.startsWith("--") ||
          localTarget.startsWith("--")
        ) {
          blockSmil = true;
        }
      }
    }
    // Also inspect SMIL animation payload attributes (from/to/values/by) for URLs/schemes
    if (!blockSmil) {
      for (const valueAttrName of ["from", "to", "values", "by"] as const) {
        const valAttr = canonicalizeAttribute(props, valueAttrName);
        if (!valAttr.present) continue;
        if (valAttr.conflicted || typeof valAttr.value !== "string") {
          blockSmil = true;
          break;
        }
        const decodedVal = decodeCssToFixedPoint(valAttr.value);
        const strippedRaw = valAttr.value.replace(SMIL_STRIP_OBFUSCATION_RE, "");
        const strippedDecoded =
          decodedVal !== null
            ? decodedVal.replace(SMIL_STRIP_OBFUSCATION_RE, "")
            : "";
        if (
          decodedVal === null ||
          SMIL_DANGEROUS_VALUE_RE.test(valAttr.value) ||
          SMIL_DANGEROUS_VALUE_RE.test(decodedVal) ||
          SMIL_DANGEROUS_VALUE_RE.test(strippedRaw) ||
          SMIL_DANGEROUS_VALUE_RE.test(strippedDecoded)
        ) {
          blockSmil = true;
          break;
        }
      }
    }
    if (blockSmil) {
      return removeOrNeutralizeElement();
    }
  }

  // Handle <style> elements: remove inside foreign content (<svg>/<math>) to prevent DATA-state mXSS;
  // otherwise combine all text children (dropping comments) and sanitize as one CSS unit
  if (tagLower === "style") {
    if (inForeignContent) {
      return removeOrNeutralizeElement();
    }
    // Strip React 19 <head>-hoisting attributes (precedence, href) on <style>
    deleteAttributeCaseInsensitive(props, ["precedence", "href"]);
    sanitizeSecondaryAttributes(props, tagLower, new Set(), config);
    const styleChildren = snapshotChildrenArray(safeGet(node, "children"));
    if (styleChildren !== null) {
      const textParts: string[] = [];
      for (const child of styleChildren) {
        if (!child || typeof child !== "object") continue;
        if (safeGet(child, "type") === "text") {
          const val = safeGet(child, "value");
          if (typeof val === "string") {
            textParts.push(val);
          }
        }
      }
      const combinedCss = textParts.join("");
      const cleaned = sanitizeCssValue(
        combinedCss,
        allowedImagePrefixes,
        defaultOrigin,
        allowDataImages,
        false,
      );
      // Prevent HTML5 RAWTEXT </style> breakout, nested <style>, HTML comments, or residual @import after CSS decoding
      if (!cleaned || /<\s*\/|<!--|<style|@import(?=$|[^a-z0-9_-])/i.test(cleaned)) {
        setPlainProperty(node, "children", []);
      } else {
        setPlainProperty(node, "children", [{ type: "text", value: cleaned }]);
      }
    }
    return "skip";
  }

  if (tagLower === "a") {
    const hrefAttr = canonicalizeAttribute(props, "href");
    const xlinkAttr = canonicalizeAttribute(props, "xlinkHref", [
      "xlink:href",
    ]);
    const originalHref = hrefAttr.present
      ? hrefAttr.value
      : xlinkAttr.present
        ? xlinkAttr.value
        : mathOriginalHref;

    let primaryAttr: "href" | "xlinkHref" = "href";
    let transformedUrl: string | null = null;

    if (hrefAttr.present) {
      if (!hrefAttr.conflicted) {
        transformedUrl = transformUrl(
          hrefAttr.value,
          allowedLinkPrefixes,
          defaultOrigin,
          {
            isImage: false,
            allowDataImages: false,
            allowBlob,
            allowedProtocols,
          },
        );
      }
    } else if (xlinkAttr.present) {
      primaryAttr = "xlinkHref";
      if (!xlinkAttr.conflicted) {
        transformedUrl = transformUrl(
          xlinkAttr.value,
          allowedLinkPrefixes,
          defaultOrigin,
          {
            isImage: false,
            allowDataImages: false,
            allowBlob,
            allowedProtocols,
          },
        );
      }
    }

    if (transformedUrl === null) {
      if (parent && index >= 0 && !Object.isFrozen(parent.children)) {
        const replacementTag = inMathML ? "mrow" : inSvg ? "g" : "span";
        const result = resolveLinkBlockPolicy(
          node,
          linkBlockPolicy,
          blockedLinkClass,
          originalHref,
          replacementTag,
        );
        if (result.type === "remove") {
          parent.children[index] = null;
          return "remove";
        }
        parent.children[index] = result.element;
        // Descend into replacement <span> children iteratively so nested links/images are hardened
        return "continue";
      }
      // Rootless (or frozen-parent) blocked <a>: strip link attributes if writable and continue into children
      if (!Object.isFrozen(props)) {
        delete props.href;
        delete props.xlinkHref;
      }
      sanitizeSecondaryAttributes(
        props,
        tagLower,
        new Set(["href", "xlinkhref"]),
        config,
      );
      return "continue";
    } else {
      if (!Object.isFrozen(node)) {
        node.tagName = "a";
      }
      if (!Object.isFrozen(props)) {
        props[primaryAttr] = transformedUrl;
      }
      setSafeLinkTargetAndRel(props);

      if (primaryAttr === "href" && xlinkAttr.present && !Object.isFrozen(props)) {
        if (xlinkAttr.conflicted) {
          delete props.xlinkHref;
        } else {
          const transformedXlink = transformUrl(
            xlinkAttr.value,
            allowedLinkPrefixes,
            defaultOrigin,
            {
              isImage: false,
              allowDataImages: false,
              allowBlob,
              allowedProtocols,
            },
          );
          if (transformedXlink === null) {
            delete props.xlinkHref;
          } else {
            props.xlinkHref = transformedXlink;
          }
        }
      }

      sanitizeSecondaryAttributes(
        props,
        tagLower,
        new Set(["href", "xlinkhref"]),
        config,
      );
      return "continue";
    }
  }

  if (tagLower === "img") {
    const srcAttr = canonicalizeAttribute(props, "src");
    const transformedUrl = srcAttr.conflicted
      ? null
      : transformUrl(srcAttr.value, allowedImagePrefixes, defaultOrigin, {
          isImage: true,
          allowDataImages,
          allowBlob,
          allowedProtocols: [],
        });

    if (transformedUrl === null) {
      if (parent && index >= 0 && !Object.isFrozen(parent.children)) {
        const replacementTag = inMathML ? "mrow" : inSvg ? "g" : "span";
        const result = resolveImageBlockPolicy(
          node,
          imageBlockPolicy,
          blockedImageClass,
          replacementTag,
        );
        if (result.type === "remove") {
          parent.children[index] = null;
          return "remove";
        }
        parent.children[index] = result.element;
        return "skip";
      }
      // Rootless (or frozen-parent) blocked <img>: strip image attributes if writable
      if (!Object.isFrozen(props)) {
        delete props.src;
      }
      sanitizeSecondaryAttributes(props, tagLower, new Set(["src"]), config);
      return "continue";
    } else {
      if (!Object.isFrozen(node)) {
        node.tagName = "img";
      }
      if (!Object.isFrozen(props)) {
        props.src = transformedUrl;
      }
      sanitizeSecondaryAttributes(props, tagLower, new Set(["src"]), config);
      return "continue";
    }
  }

  // Strip React 19 <head>-hoisting precedence attribute on <link> and target/rel on <form>
  if (tagLower === "link") {
    deleteAttributeCaseInsensitive(props, ["precedence"]);
  } else if (tagLower === "form") {
    deleteAttributeCaseInsensitive(props, ["target", "rel"]);
  } else if (tagLower === "object" || tagLower === "embed") {
    // Restrict <object> and <embed> to explicit safe raster image MIME types so they
    // cannot instantiate unsandboxed HTML/SVG/PDF active browsing contexts
    deleteAttributeCaseInsensitive(props, [
      "codebase",
      "codeBase",
      "archive",
      "classid",
      "classId",
    ]);
    const typeAttr = canonicalizeAttribute(props, "type");
    let safeMimeType: string | null = null;
    if (
      typeAttr.present &&
      !typeAttr.conflicted &&
      typeof typeAttr.value === "string" &&
      !CONTROL_CHAR_RE.test(typeAttr.value)
    ) {
      const trimmedLowerType = asciiToLowerCase(typeAttr.value.trim());
      if (SAFE_OBJECT_EMBED_MIME_TYPES.has(trimmedLowerType)) {
        safeMimeType = trimmedLowerType;
      }
    }
    if (safeMimeType === null) {
      deleteAttributeCaseInsensitive(props, ["data", "src", "type"]);
    } else {
      props.type = safeMimeType;
    }
  }

  // All other HTML/SVG/MathML elements: sanitize any URL-bearing attributes
  sanitizeSecondaryAttributes(props, tagLower, new Set(), config);

  // Clear <iframe> fallback children so HTML5 RAWTEXT serialization cannot emit </iframe><script>,
  // and enforce sandbox="" isolation so embedded frames cannot execute scripts, share origin, or navigate _top
  if (tagLower === "iframe") {
    deleteAttributeCaseInsensitive(props, ["sandbox"]);
    setPlainProperty(props, "sandbox", "");
    setPlainProperty(node, "children", []);
    return "skip";
  }

  return "continue";
}

export function getNodeTagLower(node: unknown): string {
  if (!node || typeof node !== "object") return "";
  const el = node as { type?: string; tagName?: unknown; name?: unknown };
  if (el.type === "element" && typeof el.tagName === "string") {
    return asciiToLowerCase(el.tagName);
  }
  if (
    el.type &&
    MDX_JSX_ELEMENT_TYPES.has(el.type) &&
    typeof el.name === "string"
  ) {
    return asciiToLowerCase(el.name);
  }
  return "";
}

export function getAnnotationXmlEncoding(node: unknown): string {
  if (!node || typeof node !== "object") return "";
  const obj = node as {
    type?: string;
    properties?: Record<string, unknown>;
    attributes?: MdxJsxAttributeLike[];
  };
  let matchedValue = "";
  let count = 0;
  if (
    obj.type === "element" &&
    obj.properties &&
    typeof obj.properties === "object"
  ) {
    for (const [k, v] of Object.entries(obj.properties)) {
      if (asciiToLowerCase(k) === "encoding") {
        count++;
        if (count > 1 || typeof v !== "string") {
          return "";
        }
        matchedValue = asciiToLowerCase(v.trim());
      }
    }
  } else if (safeIsArray(obj.attributes)) {
    for (const attr of obj.attributes) {
      if (
        attr &&
        attr.type === "mdxJsxAttribute" &&
        typeof attr.name === "string" &&
        asciiToLowerCase(attr.name) === "encoding"
      ) {
        count++;
        if (count > 1 || typeof attr.value !== "string") {
          return "";
        }
        matchedValue = asciiToLowerCase(attr.value.trim());
      }
    }
  }
  return count === 1 ? matchedValue : "";
}

export function getLocalTagLower(node: unknown): string {
  const lower = getNodeTagLower(node);
  return lower.includes(":") ? lower.slice(lower.lastIndexOf(":") + 1) : lower;
}

export function getNodeNamespacePrefix(node: unknown): string {
  const lower = getNodeTagLower(node);
  return lower.includes(":") ? lower.slice(0, lower.lastIndexOf(":")) : "";
}

export function nextMathMLState(
  node: unknown,
  currentInMathML: boolean,
  currentInSvg = false,
): boolean {
  // Per WHATWG HTML §13.2.6.5, <math> directly inside <svg> (outside <foreignObject>/<desc>)
  // stays in the SVG namespace and does NOT enter MathML.
  if (currentInSvg) {
    return false;
  }
  const local = getLocalTagLower(node);
  const ns = getNodeNamespacePrefix(node);
  // Per WHATWG HTML §13.2.6.5, <annotation-xml> is an HTML integration point ONLY when
  // its encoding is text/html or application/xhtml+xml. <svg> directly inside <math>
  // remains in the MathML namespace and must NOT clear inMathML.
  if (local === "annotation-xml") {
    const encoding = getAnnotationXmlEncoding(node);
    if (encoding === "text/html" || encoding === "application/xhtml+xml") {
      return false;
    }
    return currentInMathML || ns === "math";
  }
  if (local === "math" || ns === "math") return true;
  return currentInMathML;
}

export function nextSvgState(
  node: unknown,
  currentInSvg: boolean,
  childInMathML: boolean,
): boolean {
  if (childInMathML) return false;
  const local = getLocalTagLower(node);
  const ns = getNodeNamespacePrefix(node);
  if (
    local === "foreignobject" ||
    local === "desc" ||
    HTML5_FOREIGN_BREAKOUT_TAGS.has(local)
  ) {
    return false;
  }
  if (local === "math") {
    return currentInSvg;
  }
  if (local === "svg" || ns === "svg") return true;
  return currentInSvg;
}

export function nextSvgBreakoutState(
  node: unknown,
  currentInSvg: boolean,
  childInSvg: boolean,
  currentBrokenOut: SvgBreakoutState | null,
): SvgBreakoutState | null {
  if (!childInSvg) return null;
  const local = getLocalTagLower(node);
  const ns = getNodeNamespacePrefix(node);
  if (!currentInSvg || local === "svg" || ns === "svg") {
    return { broken: false };
  }
  return currentBrokenOut ?? { broken: false };
}

export function isForeignContentTag(node: unknown): boolean {
  const local = getLocalTagLower(node);
  const ns = getNodeNamespacePrefix(node);
  return local === "svg" || local === "math" || ns === "svg" || ns === "math";
}
