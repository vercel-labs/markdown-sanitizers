import type { Element } from "hast";
import {
  type HardenConfig,
  type ParentContainer,
  type VisitAction,
  type SvgBreakoutState,
  MDX_EXPRESSION_TYPES,
  MDX_JSX_ELEMENT_TYPES,
  type MdxJsxAttributeLike,
  type MdxJsxElementLike,
  CONTROL_CHAR_RE,
  VALID_ATTR_NAME_RE,
  FORBIDDEN_PROTO_ATTRS_LOWER,
  asciiToLowerCase,
  safeGet,
  setPlainProperty,
  getArrayIterationPlan,
  safeIsArray,
  snapshotChildrenArray,
  safeStringifyValue,
} from "./utils.js";
import {
  VALID_HAST_TAG_NAME_RE,
  DOCUMENT_CLOBBERING_ID_TAGS,
  isAllowedColonAttribute,
  processElementNode,
} from "./elements.js";

export {
  MDX_EXPRESSION_TYPES,
  MDX_JSX_ELEMENT_TYPES,
  type MdxJsxAttributeLike,
  type MdxJsxElementLike,
};

export const VALID_MDX_JSX_NAME_RE =
  /^[a-zA-Z_$][a-zA-Z0-9_$-]*(?::[a-zA-Z_$][a-zA-Z0-9_$-]*|(?:\.[a-zA-Z_$][a-zA-Z0-9_$-]*)+)?$/;

export const MDX_SENSITIVE_ATTRS_LOWER = new Set([
  "href",
  "xlinkhref",
  "xlink:href",
  "src",
  "srcset",
  "imagesrcset",
  "srcdoc",
  "ping",
  "attributionsrc",
  "attribution-src",
  "poster",
  "action",
  "formaction",
  "data",
  "cite",
  "longdesc",
  "background",
  "codebase",
  "archive",
  "style",
  "xml:base",
  "xmlbase",
  "manifest",
  "dynsrc",
  "lowsrc",
  "classid",
  "profile",
  "referrerpolicy",
  "attributename",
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
  "httpequiv",
  "http-equiv",
  "content",
  "name",
  "target",
  "rel",
  "dangerouslysetinnerhtml",
  "__proto__",
  "constructor",
  "prototype",
  "offsetpath",
  "offset-path",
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
  "precedence",
  "charset",
  "itemprop",
  "property",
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
  "tabindex",
  "allow",
  "csp",
  "allowfullscreen",
  "browsingtopics",
  "adauctionheaders",
  "sandbox",
  "type",
  "anchor",
  "contenteditable",
  "align",
  "shadowroot",
  "shadowrootmode",
  "shadowrootclonable",
  "shadowrootdelegatesfocus",
  "shadowrootserializable",
  "shadowrootcustomelementregistry",
]);

export const MDX_FORBIDDEN_ATTRS_LOWER = new Set([
  ...FORBIDDEN_PROTO_ATTRS_LOWER,
  "dangerouslysetinnerhtml",
  "innerhtml",
  "outerhtml",
  "shadowrootmode",
  "shadowrootclonable",
  "shadowrootdelegatesfocus",
  "shadowrootserializable",
  "shadowrootcustomelementregistry",
]);

export function snapshotMdxAttributes(rawAttrs: unknown): MdxJsxAttributeLike[] {
  if (!safeIsArray(rawAttrs)) return [];
  const { len, indices } = getArrayIterationPlan(rawAttrs);
  const out: MdxJsxAttributeLike[] = [];
  const count = indices !== null ? indices.length : len;
  for (let i = 0; i < count; i++) {
    const arrIdx = indices !== null ? indices[i] : i;
    let raw: unknown;
    try {
      raw = rawAttrs[arrIdx];
    } catch {
      continue;
    }
    if (!raw || typeof raw !== "object") continue;
    const attrType = safeGet(raw, "type");
    if (attrType === "mdxJsxExpressionAttribute") {
      // Drop {...expr} spread attributes unconditionally
      continue;
    }
    if (attrType !== "mdxJsxAttribute") continue;
    const attrName = safeGet(raw, "name");
    if (typeof attrName !== "string") continue;
    const attrVal = safeGet(raw, "value");
    if (typeof attrVal === "string" || attrVal === null) {
      out.push({ type: "mdxJsxAttribute", name: attrName, value: attrVal });
    } else if (attrVal && typeof attrVal === "object") {
      // Snapshot expression value into a plain data object so getters cannot fire later
      const exprType = safeGet(attrVal, "type");
      const exprVal = safeGet(attrVal, "value");
      out.push({
        type: "mdxJsxAttribute",
        name: attrName,
        value: {
          type:
            typeof exprType === "string"
              ? exprType
              : "mdxJsxAttributeValueExpression",
          value: typeof exprVal === "string" ? exprVal : "",
        },
      });
    }
  }
  return out;
}

export function processMdxJsxNode(
  node: MdxJsxElementLike,
  index: number,
  parent: ParentContainer | null,
  config: HardenConfig,
  inForeignContent: boolean,
  inMathML: boolean,
  inSvg: boolean,
  svgBrokenOut: SvgBreakoutState | null = null,
): VisitAction {
  const removeOrNeutralizeMdx = (): VisitAction => {
    if (parent && index >= 0 && !Object.isFrozen(parent.children)) {
      parent.children[index] = null;
      return "remove";
    }
    setPlainProperty(node, "name", null);
    setPlainProperty(node, "attributes", []);
    setPlainProperty(node, "children", []);
    return "skip";
  };

  const rawName = safeGet(node, "name");
  // Allow null/undefined (MDX JSX fragments <>...</>); validate any provided name string
  if (
    rawName !== null &&
    rawName !== undefined &&
    (typeof rawName !== "string" || !VALID_MDX_JSX_NAME_RE.test(rawName))
  ) {
    return removeOrNeutralizeMdx();
  }

  setPlainProperty(node, "name", rawName ?? null);
  const tagLower = typeof rawName === "string" ? asciiToLowerCase(rawName) : "";
  const nsPrefix = tagLower.includes(":")
    ? tagLower.slice(0, tagLower.lastIndexOf(":"))
    : "";
  const localTag = tagLower.includes(":")
    ? tagLower.slice(tagLower.lastIndexOf(":") + 1)
    : tagLower;

  const effectiveInMathML = inMathML || nsPrefix === "math";
  const effectiveInSvg = !effectiveInMathML && (inSvg || nsPrefix === "svg");
  const effectiveInForeign =
    inForeignContent || nsPrefix === "svg" || nsPrefix === "math";

  // Remove dangerous HTML/scripting/RAWTEXT elements (including namespaced e.g. svg:script, xhtml:script)
  // and foreign-content <style> (including standalone <svg:style> and <math:style>)
  if (
    localTag === "base" ||
    localTag === "script" ||
    localTag === "applet" ||
    localTag === "param" ||
    localTag === "handler" ||
    localTag === "listener" ||
    localTag === "noscript" ||
    localTag === "noembed" ||
    localTag === "noframes" ||
    localTag === "xmp" ||
    localTag === "plaintext" ||
    (localTag === "style" && effectiveInForeign)
  ) {
    return removeOrNeutralizeMdx();
  }

  // Snapshot MDX attributes ONCE into fresh plain data objects, dropping expression spreads,
  // forbidden prototype/HTML attrs, duplicate case variants, and non-string sensitive expressions
  const rawAttrs = snapshotMdxAttributes(safeGet(node, "attributes"));
  const props: Record<string, unknown> = Object.create(null);
  const passthroughNonStringAttrs: MdxJsxAttributeLike[] = [];
  const booleanShorthandAttrs = new Set<string>();
  const seenAttrNamesLower = new Map<string, number>();

  for (const attr of rawAttrs) {
    if (typeof attr.name !== "string") continue;
    const lower = asciiToLowerCase(attr.name);
    seenAttrNamesLower.set(lower, (seenAttrNamesLower.get(lower) ?? 0) + 1);
  }

  for (const attr of rawAttrs) {
    if (typeof attr.name !== "string") continue;
    if (CONTROL_CHAR_RE.test(attr.name) || !VALID_ATTR_NAME_RE.test(attr.name)) {
      continue;
    }
    const lower = asciiToLowerCase(attr.name);
    const localLower = lower.includes(":")
      ? lower.slice(lower.lastIndexOf(":") + 1)
      : lower;

    // On <meta>, colon-prefixed control attributes (e.g. ns:http-equiv) remove <meta> fail-closed
    if (
      localTag === "meta" &&
      lower.includes(":") &&
      (localLower === "http-equiv" ||
        localLower === "httpequiv" ||
        localLower === "name" ||
        localLower === "content" ||
        localLower === "charset" ||
        localLower === "itemprop" ||
        localLower === "property")
    ) {
      return removeOrNeutralizeMdx();
    }

    // Unconditionally drop __proto__, constructor, prototype, and dangerouslySetInnerHTML (including namespaced)
    if (
      MDX_FORBIDDEN_ATTRS_LOWER.has(lower) ||
      MDX_FORBIDDEN_ATTRS_LOWER.has(localLower)
    ) {
      continue;
    }
    // Drop inline event handlers (including namespaced e.g. x:onClick and non-alpha on-xml/on1/on_foo)
    if (
      (lower.length > 2 && lower.startsWith("on")) ||
      (localLower.length > 2 && localLower.startsWith("on"))
    ) {
      continue;
    }
    // Drop non-href XLink attributes (xLinkActuate, xLinkShow, xLinkRole, etc.)
    if (
      lower.startsWith("xlink") &&
      lower !== "xlinkhref" &&
      lower !== "xlink:href"
    ) {
      continue;
    }
    // Drop non-XLink xmlnsXLink bindings
    if (
      lower === "xmlnsxlink" &&
      (typeof attr.value !== "string" ||
        asciiToLowerCase(attr.value.trim()) !== "http://www.w3.org/1999/xlink")
    ) {
      continue;
    }
    // Drop arbitrary colon-prefixed attributes except allowed xlink:href / xml:lang / xml:space / xmlns:xlink
    if (lower.includes(":") && !isAllowedColonAttribute(lower, attr.value)) {
      continue;
    }
    // Drop duplicate case-variant attributes fail-closed
    if ((seenAttrNamesLower.get(lower) ?? 0) > 1) {
      continue;
    }
    // Drop DOM-clobbering id (string, shorthand, or expression) on <object> / <embed>
    if (
      DOCUMENT_CLOBBERING_ID_TAGS.has(localTag) &&
      (lower === "id" || localLower === "id")
    ) {
      continue;
    }
    const isExprValue =
      typeof attr.value === "object" && attr.value !== null;
    if (isExprValue) {
      // Drop expression values on any URL/style/SMIL/event/meta attribute (including namespaced)
      if (
        MDX_SENSITIVE_ATTRS_LOWER.has(lower) ||
        MDX_SENSITIVE_ATTRS_LOWER.has(localLower) ||
        lower.startsWith("on") ||
        localLower.startsWith("on")
      ) {
        continue;
      }
      passthroughNonStringAttrs.push(attr);
      continue;
    }
    if (attr.value === null) {
      booleanShorthandAttrs.add(attr.name);
      props[attr.name] = true;
    } else {
      props[attr.name] = attr.value;
    }
  }

  // Delegate sanitization through processElementNode on a synthetic HAST wrapper
  const mdxChildren = snapshotChildrenArray(safeGet(node, "children")) ?? [];
  const syntheticElement: Element = {
    type: "element",
    tagName:
      localTag && VALID_HAST_TAG_NAME_RE.test(localTag) ? localTag : "div",
    properties: props as Element["properties"],
    children: mdxChildren as Element["children"],
  };

  // For standard HTML tags with special block policies (a, img, meta, style, SMIL)
  const tempContainer: ParentContainer = { children: [syntheticElement] };
  const action = processElementNode(
    syntheticElement,
    0,
    tempContainer,
    config,
    effectiveInForeign,
    effectiveInMathML,
    effectiveInSvg,
    svgBrokenOut,
  );

  if (action === "remove") {
    return removeOrNeutralizeMdx();
  }

  // If processElementNode replaced <a> or <img> with a blocked <span>/<g>/<mrow>, propagate replacement
  if (tempContainer.children[0] !== syntheticElement) {
    if (parent && index >= 0 && !Object.isFrozen(parent.children)) {
      parent.children[index] = tempContainer.children[0];
      return action;
    }
    setPlainProperty(node, "attributes", []);
    return action;
  }

  // Write sanitized plain attributes and children back onto the MDX JSX node
  const nextAttrs: MdxJsxAttributeLike[] = [...passthroughNonStringAttrs];
  for (const [k, v] of Object.entries(syntheticElement.properties ?? {})) {
    if (v === undefined) continue;
    nextAttrs.push({
      type: "mdxJsxAttribute",
      name: k,
      value:
        booleanShorthandAttrs.has(k) && v === true
          ? null
          : typeof v === "string" || v === null
            ? v
            : safeStringifyValue(v),
    });
  }
  setPlainProperty(node, "attributes", nextAttrs);
  if (localTag === "style" || localTag === "iframe" || localTag === "title") {
    setPlainProperty(node, "children", syntheticElement.children);
  } else {
    setPlainProperty(node, "children", mdxChildren);
  }

  return action;
}
