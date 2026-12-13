import {
  cloneChildrenArray,
  safeGetProp,
  safeIsArray,
  safeIsFrozen,
} from "./options";
import {
  asciiToLowerCase,
  filterSrcsetBlobCandidates,
  isBlobScheme,
  isValidBlobUrl,
} from "./url-policy";

const BLOB_URL_ATTRS = new Set([
  "href",
  "xlinkhref",
  "xlink:href",
  "src",
  "poster",
  "data",
  "action",
  "formaction",
  "cite",
]);

export function stripDisallowedBlobAttrs(node: any, allowBlob: boolean) {
  const properties = node?.properties;
  if (
    !properties ||
    typeof properties !== "object" ||
    safeIsFrozen(properties)
  ) {
    return;
  }

  const keys = Object.keys(properties);
  for (let i = 0; i < keys.length; i++) {
    const key = keys[i];
    const lowerKey = key.toLowerCase();
    const val = properties[key];

    if (lowerKey === "srcset" || lowerKey === "imagesrcset") {
      if (typeof val === "string") {
        const filtered = filterSrcsetBlobCandidates(val, allowBlob);
        if (filtered) {
          properties[key] = filtered;
        } else {
          delete properties[key];
        }
      }
      continue;
    }

    if (lowerKey === "ping" || lowerKey === "attributionsrc") {
      if (typeof val === "string") {
        const tokens = val
          .trim()
          .split(/\s+/)
          .filter(
            (token) =>
              token.length > 0 &&
              (!isBlobScheme(token) || (allowBlob && isValidBlobUrl(token))),
          );
        if (tokens.length > 0) {
          properties[key] = tokens.join(" ");
        } else {
          delete properties[key];
        }
      }
      continue;
    }

    if (BLOB_URL_ATTRS.has(lowerKey)) {
      if (
        typeof val === "string" &&
        isBlobScheme(val) &&
        !(allowBlob && isValidBlobUrl(val))
      ) {
        delete properties[key];
      }
    }
  }
}

const VALID_ATTR_NAME_RE = /^[a-zA-Z_:][a-zA-Z0-9_.:-]*$/;

export const FORBIDDEN_REACT_PROPS_LOWER = new Set([
  "dangerouslysetinnerhtml",
  "ref",
  "key",
  "innerhtml",
  "outerhtml",
  "children",
  "suppresshydrationwarning",
  "suppresscontenteditablewarning",
  "__self",
  "__source",
  "__proto__",
  "constructor",
  "prototype",
  "hasownproperty",
  "tostring",
  "valueof",
  "tolocalestring",
  "__definegetter__",
  "__definesetter__",
  "__lookupgetter__",
  "__lookupsetter__",
  "isprototypeof",
  "propertyisenumerable",
  "ismap",
  // Declarative Shadow DOM & legacy/unrecognized HTML attributes rejected by React 19
  "allowpaymentrequest",
  "allowusermedia",
  "alpha",
  "closedby",
  "colorspace",
  "dirname",
  "shadowroot",
  "shadowrootclonable",
  "shadowrootcustomelementregistry",
  "shadowrootdelegatesfocus",
  "shadowrootmode",
  "shadowrootserializable",
  "typemustmatch",
  "writingsuggestions",
  "alink",
  "bgcolor",
  "bordercolor",
  "bottommargin",
  "charoff",
  "codebase",
  "codetype",
  "compact",
  "declare",
  "hspace",
  "leftmargin",
  "longdesc",
  "noresize",
  "nohref",
  "noshade",
  "nowrap",
  "rightmargin",
  "topmargin",
  "valuetype",
  "valign",
  "vlink",
  "vspace",
  "allowtransparency",
  "exportparts",
  // Unrecognized SVG attributes rejected by React 19 (both hyphenated and camelCase-lowercased forms)
  "defaultaction",
  "focushighlight",
  "hatchcontentunits",
  "hatchunits",
  "horiz-origin-y",
  "horizoriginy",
  "initialvisibility",
  "mediacharacterencoding",
  "mediacontentencodings",
  "mediasize",
  "mediatime",
  "nav-down",
  "navdown",
  "nav-down-left",
  "navdownleft",
  "nav-down-right",
  "navdownright",
  "nav-left",
  "navleft",
  "nav-next",
  "navnext",
  "nav-prev",
  "navprev",
  "nav-right",
  "navright",
  "nav-up",
  "navup",
  "nav-up-left",
  "navupleft",
  "nav-up-right",
  "navupright",
  "playbackorder",
  "requiredfonts",
  "requiredformats",
  "snapshottime",
  "syncbehavior",
  "syncbehaviordefault",
  "syncmaster",
  "synctolerance",
  "synctolerancedefault",
  "timelinebegin",
  "transformbehavior",
  "contenteditable",
  "contentscripttype",
  "contentstyletype",
  "slot",
  "aria",
  "imagesrcset",
  "imagesizes",
  "anchor",
]);

const SAFE_TABLE_CELL_ALIGN = new Set([
  "left",
  "center",
  "right",
  "justify",
  "char",
]);

const DISALLOWED_IN_PARAGRAPH_TAGS = new Set([
  "p",
  "div",
  "table",
  "ul",
  "ol",
  "pre",
  "listing",
  "xmp",
  "plaintext",
  "blockquote",
  "h1",
  "h2",
  "h3",
  "h4",
  "h5",
  "h6",
  "hgroup",
  "hr",
  "form",
  "section",
  "article",
  "aside",
  "header",
  "footer",
  "nav",
  "main",
  "search",
  "address",
  "center",
  "dir",
  "menu",
  "details",
  "summary",
  "dialog",
  "dl",
  "dt",
  "dd",
  "li",
  "figure",
  "figcaption",
  "fieldset",
]);

const TABLE_INTERNAL_TAGS = new Set([
  "thead",
  "tbody",
  "tfoot",
  "tr",
  "td",
  "th",
  "caption",
  "colgroup",
  "col",
]);

const TABLE_STRUCTURAL_CONTAINERS = new Set([
  "table",
  "thead",
  "tbody",
  "tfoot",
  "tr",
  "colgroup",
]);

const TABLE_DIRECT_ALLOWED_TAGS = new Set([
  "caption",
  "colgroup",
  "thead",
  "tbody",
  "tfoot",
  "template",
]);

const TABLE_SECTION_DIRECT_ALLOWED_TAGS = new Set(["tr", "template"]);
const TABLE_ROW_DIRECT_ALLOWED_TAGS = new Set(["td", "th", "template"]);
const TABLE_COLGROUP_DIRECT_ALLOWED_TAGS = new Set(["col", "template"]);

const SELECT_AUTOCLOSE_TAGS = new Set([
  "select",
  "input",
  "textarea",
  "keygen",
]);

const RUBY_ANNOTATION_TAGS = new Set(["rt", "rp", "rb", "rtc"]);
const HEADING_TAGS = new Set(["h1", "h2", "h3", "h4", "h5", "h6"]);

const TABLE_ONLY_PROPS_LOWER = new Set([
  "colspan",
  "rowspan",
  "align",
  "valign",
  "span",
  "scope",
  "headers",
  "abbr",
  "axis",
  "char",
  "charoff",
]);

const FORM_ONLY_PROPS_LOWER = new Set([
  "action",
  "method",
  "enctype",
  "novalidate",
  "target",
  "acceptcharset",
  "accept-charset",
]);

const FOREIGN_CONTENT_FORM_CONTROL_TAGS = new Set([
  "select",
  "input",
  "textarea",
  "option",
  "optgroup",
]);

const FORM_CONTROL_PROPS_LOWER = new Set([
  "value",
  "defaultvalue",
  "checked",
  "defaultchecked",
  "multiple",
  "selected",
  "type",
  "placeholder",
  "readonly",
  "disabled",
  "required",
  "formaction",
  "name",
  "size",
  "rows",
  "cols",
]);

const FOREIGN_UNSAFE_HTML_ATTRS_LOWER = new Set([
  "accept-charset",
  "acceptcharset",
  "autocapitalize",
  "autocomplete",
  "autocorrect",
  "autosave",
  "cellpadding",
  "cellspacing",
  "charset",
  "controlslist",
  "datetime",
  "enctype",
  "enterkeyhint",
  "formenctype",
  "formmethod",
  "frameborder",
  "hreflang",
  "imagesizes",
  "imagesrcset",
  "inputmode",
  "itemid",
  "itemprop",
  "itemref",
  "itemtype",
  "marginheight",
  "marginwidth",
  "maxlength",
  "minlength",
  "spellcheck",
  "srclang",
  "fetchpriority",
  "colspan",
  "rowspan",
  "http-equiv",
  "httpequiv",
]);

const SVG_SMIL_ATTRIBUTE_NAME_TAGS = new Set([
  "animate",
  "set",
  "animatecolor",
  "animatetransform",
]);

const MATHML_TEXT_INTEGRATION_TAGS = new Set([
  "mi",
  "mo",
  "mn",
  "ms",
  "mtext",
]);

const HTML5_FOREIGN_BREAKOUT_TAGS = new Set([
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

const FONT_BREAKOUT_ATTRS_LOWER = new Set(["color", "face", "size"]);

function hasFontBreakoutAttr(node: any): boolean {
  const props = safeGetProp(node, "properties");
  if (!props || typeof props !== "object") {
    return false;
  }
  let keys: string[];
  try {
    keys = Object.keys(props);
  } catch {
    return false;
  }
  for (let i = 0; i < keys.length; i++) {
    if (FONT_BREAKOUT_ATTRS_LOWER.has(asciiToLowerCase(keys[i]))) {
      return true;
    }
  }
  return false;
}

const FORM_CLOBBERING_NAMES_LOWER = new Set([
  "nodename",
  "nodetype",
  "nodevalue",
  "ownerdocument",
  "attributes",
  "tagname",
  "localname",
  "namespaceuri",
  "parentnode",
  "parentelement",
  "firstchild",
  "lastchild",
  "nextsibling",
  "previoussibling",
  "childnodes",
  "children",
  "elements",
  "action",
  "method",
  "enctype",
  "encoding",
  "target",
  "submit",
  "reset",
  "checkvalidity",
  "reportvalidity",
  "requestsubmit",
  "length",
  "id",
  "name",
  "classname",
  "classlist",
  "style",
  "dataset",
  "innerhtml",
  "outerhtml",
  "textcontent",
  "getattribute",
  "setattribute",
  "removeattribute",
  "hasattribute",
  "queryselector",
  "queryselectorall",
  "matches",
  "closest",
  "contains",
  "comparedocumentposition",
  "addeventlistener",
  "removeeventlistener",
  "dispatchevent",
  "__proto__",
  "constructor",
  "prototype",
  "hasownproperty",
  "tostring",
  "valueof",
]);

const FORBIDDEN_REACT_STYLE_PROPS_LOWER = new Set([
  // Object.prototype keys that break React style diffing or mutate prototypes
  "hasownproperty",
  "__proto__",
  "constructor",
  "prototype",
  "tostring",
  "valueof",
  "tolocalestring",
  "isprototypeof",
  "propertyisenumerable",
  "__definegetter__",
  "__definesetter__",
  "__lookupgetter__",
  "__lookupsetter__",
  // CSSStyleDeclaration API / getter-only properties
  "csstext",
  "cssrules",
  "length",
  "parentrule",
  "setproperty",
  "removeproperty",
  "getpropertyvalue",
  "getpropertypriority",
  "getpropertycssvalue",
  "item",
]);

const VALID_CSS_STYLE_PROP_RE =
  /^(?:--[a-zA-Z0-9_-]+|-?[a-zA-Z][a-zA-Z0-9-]*)$/;

function isForbiddenReactStyleProp(rawProp: string): boolean {
  const trimmed = rawProp.trim();
  if (!trimmed || !VALID_CSS_STYLE_PROP_RE.test(trimmed)) {
    return true;
  }
  if (trimmed.startsWith("--")) {
    return false;
  }
  let lower = asciiToLowerCase(trimmed);
  if (FORBIDDEN_REACT_STYLE_PROPS_LOWER.has(lower)) {
    return true;
  }
  if (lower.startsWith("-ms-")) {
    lower = lower.slice(1);
  }
  const camel = lower.replace(/-([a-z])/g, (_, ch: string) =>
    String.fromCharCode(ch.charCodeAt(0) - 32),
  );
  const camelLower = asciiToLowerCase(camel);
  if (FORBIDDEN_REACT_STYLE_PROPS_LOWER.has(camelLower)) {
    return true;
  }
  const noDashes = lower.replace(/-/g, "");
  return FORBIDDEN_REACT_STYLE_PROPS_LOWER.has(noDashes);
}

const CSS_AT_IMPORT_RE = /@import(?=$|[^a-z0-9_-])/i;

function isSafeInlineStyleForParser(style: string): boolean {
  if (
    style.includes("/*") ||
    style.includes("*/") ||
    CSS_AT_IMPORT_RE.test(style)
  ) {
    return false;
  }
  const len = style.length;
  let quote: string | null = null;
  let parenDepth = 0;
  let declStart = 0;
  let seenColonInDecl = false;

  for (let i = 0; i < len; i++) {
    const ch = style[i];
    if (quote !== null) {
      if (
        ch === "\n" ||
        ch === "\r" ||
        ch === "\f" ||
        ch === "\u2028" ||
        ch === "\u2029"
      ) {
        return false;
      }
      if (ch === "\\") {
        if (i + 1 >= len) {
          return false;
        }
        const next = style[i + 1];
        if (
          next === "\n" ||
          next === "\r" ||
          next === "\f" ||
          next === "\u2028" ||
          next === "\u2029"
        ) {
          return false;
        }
        i++;
        continue;
      }
      if (ch === quote) {
        quote = null;
      }
      continue;
    }

    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === "(") {
      parenDepth++;
    } else if (ch === ")") {
      if (parenDepth === 0) {
        return false;
      }
      parenDepth--;
    } else if (ch === "{" || ch === "}") {
      return false;
    } else if (ch === ";") {
      if (parenDepth > 0) {
        return false;
      }
      declStart = i + 1;
      seenColonInDecl = false;
    } else if (ch === ":" && parenDepth === 0 && !seenColonInDecl) {
      seenColonInDecl = true;
      if (isForbiddenReactStyleProp(style.slice(declStart, i))) {
        return false;
      }
    }
  }

  return quote === null && parenDepth === 0;
}

export const NON_MUTABLE_INPUT_TYPES = new Set([
  "submit",
  "button",
  "reset",
  "hidden",
  "image",
]);

export const HTML_BOOLEAN_PROPS: Record<string, string> = {
  readonly: "readOnly",
  disabled: "disabled",
  required: "required",
  open: "open",
  hidden: "hidden",
  controls: "controls",
  loop: "loop",
  muted: "muted",
  playsinline: "playsInline",
  novalidate: "noValidate",
  reversed: "reversed",
  scoped: "scoped",
  seamless: "seamless",
  default: "default",
  allowfullscreen: "allowFullScreen",
  async: "async",
  defer: "defer",
  autoplay: "autoPlay",
  disablepictureinpicture: "disablePictureInPicture",
  disableremoteplayback: "disableRemotePlayback",
  formnovalidate: "formNoValidate",
  inert: "inert",
  itemscope: "itemScope",
  nomodule: "noModule",
  multiple: "multiple",
  credentialless: "credentialless",
};

export function parseHtmlBoolean(value: unknown): boolean {
  if (value === false || value == null) {
    return false;
  }
  if (value === true || value === "") {
    return true;
  }
  if (
    typeof value === "string" &&
    asciiToLowerCase(value.trim()) === "false"
  ) {
    return false;
  }
  return Boolean(value);
}

export const REACT_VOID_TAGS = new Set([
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
]);

const DOCUMENT_CLOBBER_NAME_TAGS = new Set([
  "img",
  "form",
  "embed",
  "object",
  "iframe",
  "details",
  "map",
  "a",
]);

const DOCUMENT_CLOBBER_ID_TAGS = new Set(["object", "embed", "map"]);

function isSafeTabIndexValue(value: unknown): boolean {
  if (typeof value === "number") {
    return Number.isSafeInteger(value) && value <= 0;
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!/^[+-]?\d+$/.test(trimmed)) {
      return false;
    }
    const parsed = Number(trimmed);
    return Number.isSafeInteger(parsed) && parsed <= 0;
  }
  return false;
}

export const SAFE_CUSTOM_ELEMENT_ATTRS = new Set([
  "id",
  "title",
  "role",
  "dir",
  "lang",
  "hidden",
]);

const SAFE_CUSTOM_ELEMENT_DATA_RE =
  /^(?:data-[a-z0-9-]+|data[A-Z][a-zA-Z0-9]*)$/;

export const SAFE_CAMEL_ARIA_PROPS = new Set([
  "ariaActiveDescendant",
  "ariaAtomic",
  "ariaAutoComplete",
  "ariaBrailleLabel",
  "ariaBrailleRoleDescription",
  "ariaBusy",
  "ariaChecked",
  "ariaColCount",
  "ariaColIndex",
  "ariaColIndexText",
  "ariaColSpan",
  "ariaControls",
  "ariaCurrent",
  "ariaDescribedBy",
  "ariaDescription",
  "ariaDetails",
  "ariaDisabled",
  "ariaDropEffect",
  "ariaErrorMessage",
  "ariaExpanded",
  "ariaFlowTo",
  "ariaGrabbed",
  "ariaHasPopup",
  "ariaHidden",
  "ariaInvalid",
  "ariaKeyShortcuts",
  "ariaLabel",
  "ariaLabelledBy",
  "ariaLevel",
  "ariaLive",
  "ariaModal",
  "ariaMultiLine",
  "ariaMultiSelectable",
  "ariaOrientation",
  "ariaOwns",
  "ariaPlaceholder",
  "ariaPosInSet",
  "ariaPressed",
  "ariaReadOnly",
  "ariaRelevant",
  "ariaRequired",
  "ariaRoleDescription",
  "ariaRowCount",
  "ariaRowIndex",
  "ariaRowIndexText",
  "ariaRowSpan",
  "ariaSelected",
  "ariaSetSize",
  "ariaSort",
  "ariaValueMax",
  "ariaValueMin",
  "ariaValueNow",
  "ariaValueText",
]);

export const SAFE_HYPHEN_ARIA_ATTRS = new Set(
  Array.from(
    SAFE_CAMEL_ARIA_PROPS,
    (prop) => `aria-${asciiToLowerCase(prop.slice(4))}`,
  ),
);

const SAFE_CAMEL_ARIA_PROPS_LOWER = new Set(
  Array.from(SAFE_CAMEL_ARIA_PROPS, (prop) => asciiToLowerCase(prop)),
);

export function isSafeCustomElementProp(
  propKey: string,
  allowHtmlOnlyAttrs: boolean,
): boolean {
  const lower = asciiToLowerCase(propKey);
  if (SAFE_CUSTOM_ELEMENT_ATTRS.has(lower)) {
    return true;
  }
  if (
    allowHtmlOnlyAttrs &&
    (lower === "class" || lower === "classname" || lower === "tabindex")
  ) {
    return true;
  }
  return (
    SAFE_CUSTOM_ELEMENT_DATA_RE.test(propKey) ||
    SAFE_CAMEL_ARIA_PROPS.has(propKey) ||
    SAFE_HYPHEN_ARIA_ATTRS.has(lower)
  );
}

function isPlainTextOnlyChildren(children: unknown): boolean {
  if (!safeIsArray(children)) {
    return true;
  }
  for (let i = 0; i < children.length; i++) {
    const child = children[i] as any;
    if (!child || typeof child !== "object" || child.type !== "text") {
      return false;
    }
  }
  return true;
}

function extractPlainTextChildren(children: unknown): string | null {
  if (!safeIsArray(children)) {
    return "";
  }
  const cloned = cloneChildrenArray(children);
  const parts: string[] = [];
  for (let i = 0; i < cloned.length; i++) {
    const item = cloned[i];
    if (!item || typeof item !== "object" || safeGetProp(item, "type") !== "text") {
      return null;
    }
    const rawVal = safeGetProp(item, "value");
    if (typeof rawVal === "string") {
      parts.push(rawVal);
    }
  }
  return normalizeLineEndings(parts.join(""));
}

function normalizeLineEndings(value: string): string {
  return value.indexOf("\r") === -1 ? value : value.replace(/\r\n?/g, "\n");
}

function materializeTableChildNode(
  item: any,
  slotChildren?: any[],
  slotIndex?: number,
): { node: any; isElement: boolean; tagLower: string } {
  if (!item || typeof item !== "object") {
    return { node: item, isElement: false, tagLower: "" };
  }
  const itemType = safeGetProp(item, "type");
  const hasTypeAccessor = isAccessorOrInheritedProp(item, "type");
  if (itemType !== "element") {
    if (hasTypeAccessor) {
      const materialized = { type: itemType };
      if (slotChildren && slotIndex !== undefined) {
        try {
          slotChildren[slotIndex] = materialized;
        } catch {
          // ignore read-only slot
        }
      }
      return { node: materialized, isElement: false, tagLower: "" };
    }
    return { node: item, isElement: false, tagLower: "" };
  }

  const rawTag = safeGetProp(item, "tagName");
  const hasTagAccessor = isAccessorOrInheritedProp(item, "tagName");
  if (typeof rawTag !== "string") {
    if (hasTypeAccessor || hasTagAccessor) {
      const materialized = {
        type: "element",
        tagName: "",
        properties: {},
        children: [],
      };
      if (slotChildren && slotIndex !== undefined) {
        try {
          slotChildren[slotIndex] = materialized;
        } catch {
          // ignore read-only slot
        }
      }
      return { node: materialized, isElement: false, tagLower: "" };
    }
    return { node: item, isElement: false, tagLower: "" };
  }

  let materialized = item;
  if (hasTypeAccessor || hasTagAccessor) {
    materialized = slotChildren && slotIndex !== undefined
      ? ensureMutableElement(slotChildren, slotIndex, item, itemType, rawTag)
      : ensureMutableElement([item], 0, item, itemType, rawTag);
  }
  return {
    node: materialized,
    isElement: true,
    tagLower: asciiToLowerCase(rawTag),
  };
}

function flattenDirectFormsInPlace(children: any[]): void {
  let nextChildren: any[] | null = null;
  let seenForms: WeakSet<object> | null = null;
  let workStack: any[] | null = null;

  for (let i = 0; i < children.length; i++) {
    let rawItem: any;
    try {
      rawItem = children[i];
    } catch {
      continue;
    }

    const snap = materializeTableChildNode(rawItem, children, i);
    const item = snap.node;

    if (!snap.isElement || snap.tagLower !== "form") {
      if (nextChildren) {
        nextChildren.push(item);
      }
      continue;
    }

    if (!nextChildren) {
      nextChildren = children.slice(0, i);
      seenForms = new WeakSet<object>();
      workStack = [];
    }

    if (
      (rawItem && typeof rawItem === "object" && seenForms!.has(rawItem)) ||
      seenForms!.has(item)
    ) {
      continue;
    }
    if (rawItem && typeof rawItem === "object") {
      seenForms!.add(rawItem);
    }
    seenForms!.add(item);

    const formChildren = safeGetProp(item, "children");
    if (safeIsArray(formChildren)) {
      const cloned = cloneChildrenArray(formChildren);
      for (let c = cloned.length - 1; c >= 0; c--) {
        workStack!.push(cloned[c]);
      }
    }

    while (workStack!.length > 0) {
      const rawCurrent = workStack!.pop();
      if (
        rawCurrent &&
        typeof rawCurrent === "object" &&
        seenForms!.has(rawCurrent)
      ) {
        continue;
      }
      const curSnap = materializeTableChildNode(rawCurrent);
      const curNode = curSnap.node;
      if (!curSnap.isElement || curSnap.tagLower !== "form") {
        nextChildren.push(curNode);
        continue;
      }
      if (seenForms!.has(curNode)) {
        continue;
      }
      if (rawCurrent && typeof rawCurrent === "object") {
        seenForms!.add(rawCurrent);
      }
      seenForms!.add(curNode);
      const nestedFormChildren = safeGetProp(curNode, "children");
      if (safeIsArray(nestedFormChildren)) {
        const cloned = cloneChildrenArray(nestedFormChildren);
        for (let c = cloned.length - 1; c >= 0; c--) {
          workStack!.push(cloned[c]);
        }
      }
    }
  }

  if (!nextChildren) {
    return;
  }

  children.length = 0;
  for (let i = 0; i < nextChildren.length; i++) {
    children.push(nextChildren[i]);
  }
}

function normalizeTableContainerChildren(
  parentTagLower: string,
  children: any[],
): void {
  const allowedTags =
    parentTagLower === "table"
      ? TABLE_DIRECT_ALLOWED_TAGS
      : parentTagLower === "thead" ||
          parentTagLower === "tbody" ||
          parentTagLower === "tfoot"
        ? TABLE_SECTION_DIRECT_ALLOWED_TAGS
        : parentTagLower === "tr"
          ? TABLE_ROW_DIRECT_ALLOWED_TAGS
          : parentTagLower === "colgroup"
            ? TABLE_COLGROUP_DIRECT_ALLOWED_TAGS
            : null;
  if (!allowedTags) {
    return;
  }

  const next: any[] = [];
  let changed = false;
  let pendingTbody: {
    type: "element";
    tagName: "tbody";
    properties: Record<string, unknown>;
    children: any[];
  } | null = null;

  for (let i = 0; i < children.length; i++) {
    let item: any;
    try {
      item = children[i];
    } catch {
      changed = true;
      continue;
    }
    if (!item || typeof item !== "object") {
      changed = true;
      continue;
    }
    const itemType = safeGetProp(item, "type");
    if (itemType !== "element") {
      changed = true;
      continue;
    }
    const rawTag = safeGetProp(item, "tagName");
    if (typeof rawTag !== "string") {
      changed = true;
      continue;
    }
    const itemTag = asciiToLowerCase(rawTag);
    if (
      isAccessorOrInheritedProp(item, "type") ||
      isAccessorOrInheritedProp(item, "tagName")
    ) {
      changed = true;
      item = ensureMutableElement(children, i, item, itemType, rawTag);
    }

    if (parentTagLower === "table" && itemTag === "tr") {
      changed = true;
      if (!pendingTbody) {
        pendingTbody = {
          type: "element",
          tagName: "tbody",
          properties: {},
          children: [],
        };
        next.push(pendingTbody);
      }
      pendingTbody.children.push(item);
      continue;
    }

    if (allowedTags.has(itemTag)) {
      pendingTbody = null;
      next.push(item);
    } else {
      changed = true;
    }
  }

  if (!changed) {
    return;
  }

  children.length = 0;
  for (let i = 0; i < next.length; i++) {
    children.push(next[i]);
  }
}

function collectDescendantText(rootChildren: unknown): string {
  if (!safeIsArray(rootChildren)) {
    return "";
  }
  const parts: string[] = [];
  const seen = new WeakSet<object>();
  const stack: any[] = [];
  const initial = cloneChildrenArray(rootChildren);
  for (let i = initial.length - 1; i >= 0; i--) {
    stack.push(initial[i]);
  }
  while (stack.length > 0) {
    const item = stack.pop();
    if (!item || typeof item !== "object" || seen.has(item)) {
      continue;
    }
    seen.add(item);
    const type = safeGetProp(item, "type");
    if (type === "text") {
      const val = safeGetProp(item, "value");
      if (typeof val === "string") {
        parts.push(val);
      }
      continue;
    }
    const subChildren = safeGetProp(item, "children");
    if (safeIsArray(subChildren)) {
      const cloned = cloneChildrenArray(subChildren);
      for (let i = cloned.length - 1; i >= 0; i--) {
        stack.push(cloned[i]);
      }
    }
  }
  return normalizeLineEndings(parts.join(""));
}

function rewriteElementTagName(
  children: any[],
  index: number,
  child: any,
  newTag: string,
  childrenMutable: boolean,
  propsToStrip?: Set<string>,
): any {
  let target = ensureMutableElement(children, index, child);
  if (isOwnPropertyWritable(target, "tagName")) {
    target.tagName = newTag;
  } else if (childrenMutable) {
    const rawProps = safeGetProp(target, "properties");
    const clonedProps =
      rawProps && typeof rawProps === "object"
        ? { ...(rawProps as Record<string, unknown>) }
        : {};
    target = {
      type: "element",
      tagName: newTag,
      properties: clonedProps,
      children: cloneChildrenArray(safeGetProp(target, "children")),
    };
    children[index] = target;
  }
  if (propsToStrip) {
    const props = safeGetProp(target, "properties");
    if (props && typeof props === "object" && !hasImmutableProperties(props)) {
      const keys = Object.keys(props);
      for (let k = 0; k < keys.length; k++) {
        if (propsToStrip.has(asciiToLowerCase(keys[k]))) {
          delete (props as any)[keys[k]];
        }
      }
    }
  }
  return target;
}

function isOwnPropertyWritable(obj: any, prop: string): boolean {
  if (!obj || typeof obj !== "object") {
    return false;
  }
  try {
    const desc = Object.getOwnPropertyDescriptor(obj, prop);
    if (!desc) {
      return Object.isExtensible(obj) && !(prop in obj);
    }
    return desc.writable === true && !desc.get && !desc.set;
  } catch {
    return false;
  }
}

function isAccessorOrInheritedProp(obj: any, prop: string): boolean {
  if (!obj || typeof obj !== "object") {
    return false;
  }
  try {
    const desc = Object.getOwnPropertyDescriptor(obj, prop);
    if (!desc) {
      return prop in obj;
    }
    return Boolean(desc.get || desc.set);
  } catch {
    return true;
  }
}

function hasImmutableProperties(obj: any): boolean {
  if (!obj || typeof obj !== "object") {
    return false;
  }
  try {
    if (
      safeIsFrozen(obj) ||
      Object.isSealed(obj) ||
      !Object.isExtensible(obj)
    ) {
      return true;
    }
    const keys = Object.keys(obj);
    for (let i = 0; i < keys.length; i++) {
      const desc = Object.getOwnPropertyDescriptor(obj, keys[i]);
      if (
        !desc ||
        !desc.configurable ||
        desc.writable !== true ||
        desc.get ||
        desc.set
      ) {
        return true;
      }
    }
    return false;
  } catch {
    return true;
  }
}

function isChildrenArrayNeedsCompaction(children: unknown): boolean {
  if (!safeIsArray(children)) {
    return false;
  }
  try {
    if (
      safeIsFrozen(children) ||
      Object.isSealed(children) ||
      !Object.isExtensible(children)
    ) {
      return true;
    }
    return children.length > 1024;
  } catch {
    return true;
  }
}

export function ensureMutableElement(
  children: any[],
  index: number,
  child: any,
  knownType?: unknown,
  knownTagName?: unknown,
): any {
  let needsChildClone = false;
  try {
    needsChildClone =
      safeIsFrozen(child) ||
      !Object.isExtensible(child) ||
      isAccessorOrInheritedProp(child, "type") ||
      isAccessorOrInheritedProp(child, "tagName") ||
      !isOwnPropertyWritable(child, "properties") ||
      !isOwnPropertyWritable(child, "children");
  } catch {
    needsChildClone = true;
  }

  if (needsChildClone) {
    try {
      if (
        safeIsFrozen(children) ||
        !isOwnPropertyWritable(children, String(index))
      ) {
        return child;
      }
    } catch {
      return child;
    }
    const rawProps = safeGetProp(child, "properties");
    const rawChildren = safeGetProp(child, "children");
    let clonedProps: any = rawProps;
    if (rawProps && typeof rawProps === "object") {
      try {
        clonedProps = { ...(rawProps as Record<string, unknown>) };
      } catch {
        clonedProps = {};
      }
    }
    const cloned: any = {
      type: knownType !== undefined ? knownType : safeGetProp(child, "type"),
      tagName:
        knownTagName !== undefined
          ? knownTagName
          : safeGetProp(child, "tagName"),
      properties: clonedProps,
      children: safeIsArray(rawChildren)
        ? cloneChildrenArray(rawChildren)
        : rawChildren,
    };
    const rawContent = safeGetProp(child, "content");
    if (rawContent !== undefined) {
      cloned.content = rawContent;
    }
    children[index] = cloned;
    return cloned;
  }

  const rawProps = safeGetProp(child, "properties");
  if (
    rawProps &&
    typeof rawProps === "object" &&
    hasImmutableProperties(rawProps)
  ) {
    try {
      child.properties = { ...(rawProps as Record<string, unknown>) };
    } catch {
      child.properties = {};
    }
  }
  const rawChildren = safeGetProp(child, "children");
  if (
    safeIsArray(rawChildren) &&
    isChildrenArrayNeedsCompaction(rawChildren)
  ) {
    child.children = cloneChildrenArray(rawChildren);
  }
  return child;
}

export function postHardenTreePlugin(options?: { allowBlob?: boolean }) {
  const allowBlob = Boolean(options?.allowBlob);
  return function transform(tree: any) {
    if (!tree || typeof tree !== "object") {
      return tree;
    }

    const rawType = safeGetProp(tree, "type");
    const root: any = {
      type: typeof rawType === "string" ? rawType : "root",
      children: cloneChildrenArray(safeGetProp(tree, "children")),
    };
    const rawData = safeGetProp(tree, "data");
    if (rawData !== undefined) {
      root.data = rawData;
    }
    const rawPosition = safeGetProp(tree, "position");
    if (rawPosition !== undefined) {
      root.position = rawPosition;
    }

    const visited = new WeakSet<object>();
    const stack: Array<{
      container: any;
      insideAnchor: boolean;
      insideParagraph: boolean;
      insideForm: boolean;
      insideTable: boolean;
      insideTableAncestor: boolean;
      insideForeignHtmlIntegration: boolean;
      directParentIsTableContainer: boolean;
      insideButton: boolean;
      insideLi: boolean;
      insideDtDd: boolean;
      insideRuby: boolean;
      insideRubyAnnotation: boolean;
      insideRtc: boolean;
      insideHeading: boolean;
      insideSelect: boolean;
      insideOptgroup: boolean;
      inSvgForTitle: boolean;
      inSvgNamespace: boolean;
      inMathML: boolean;
      inMathAncestor: boolean;
      inMathHtmlIntegrationPoint: boolean;
      inHtmlIntegrationPoint: boolean;
      inForeignContent: boolean;
    }> = [
      {
        container: root,
        insideAnchor: false,
        insideParagraph: false,
        insideForm: false,
        insideTable: false,
        insideTableAncestor: false,
        insideForeignHtmlIntegration: false,
        directParentIsTableContainer: false,
        insideButton: false,
        insideLi: false,
        insideDtDd: false,
        insideRuby: false,
        insideRubyAnnotation: false,
        insideRtc: false,
        insideHeading: false,
        insideSelect: false,
        insideOptgroup: false,
        inSvgForTitle: false,
        inSvgNamespace: false,
        inMathML: false,
        inMathAncestor: false,
        inMathHtmlIntegrationPoint: false,
        inHtmlIntegrationPoint: false,
        inForeignContent: false,
      },
    ];

    while (stack.length > 0) {
      const frame = stack.pop()!;
      const node = frame.container;
      if (!node || typeof node !== "object" || visited.has(node)) {
        continue;
      }
      visited.add(node);

      const rawNodeChildren = safeGetProp(node, "children");
      if (!safeIsArray(rawNodeChildren)) {
        continue;
      }
      let children: any[] = rawNodeChildren;
      if (isChildrenArrayNeedsCompaction(rawNodeChildren)) {
        const compacted = cloneChildrenArray(rawNodeChildren);
        if (isOwnPropertyWritable(node, "children")) {
          node.children = compacted;
        }
        children = compacted;
      }
      let childrenMutable = false;
      try {
        childrenMutable =
          !safeIsFrozen(children) &&
          !Object.isSealed(children) &&
          Object.isExtensible(children);
      } catch {
        childrenMutable = false;
      }

      const rawParentTag =
        safeGetProp(node, "type") === "element"
          ? safeGetProp(node, "tagName")
          : "";
      const parentTagLower =
        typeof rawParentTag === "string" ? asciiToLowerCase(rawParentTag) : "";

      if (frame.directParentIsTableContainer && childrenMutable) {
        flattenDirectFormsInPlace(children);
        normalizeTableContainerChildren(parentTagLower, children);
      }

      let hasRemovals = false;
      for (let i = 0; i < children.length; i++) {
        let child: any;
        try {
          child = children[i];
        } catch {
          continue;
        }
        if (!child || typeof child !== "object") {
          continue;
        }

        const childType = safeGetProp(child, "type");
        if (childType === "text") {
          const rawVal = safeGetProp(child, "value");
          if (
            frame.directParentIsTableContainer &&
            typeof rawVal === "string" &&
            /^\s*$/.test(rawVal)
          ) {
            if (childrenMutable) {
              children[i] = null;
              hasRemovals = true;
            }
            continue;
          }
          const hasTextAccessor =
            isAccessorOrInheritedProp(child, "type") ||
            isAccessorOrInheritedProp(child, "value");
          if (
            hasTextAccessor ||
            (typeof rawVal === "string" && rawVal.indexOf("\r") !== -1)
          ) {
            const normalized =
              typeof rawVal === "string"
                ? normalizeLineEndings(rawVal)
                : "";
            if (childrenMutable) {
              children[i] = { type: "text", value: normalized };
            } else if (isOwnPropertyWritable(child, "value")) {
              child.value = normalized;
            }
          }
          continue;
        }
        const isElement = childType === "element";
        const rawTagName = isElement ? safeGetProp(child, "tagName") : "";
        let tagName =
          typeof rawTagName === "string" ? asciiToLowerCase(rawTagName) : "";

        // Materialize accessor/inherited descriptors on element nodes using the already-read snapshot
        // so downstream consumers can never observe a TOCTOU getter returning a different tagName/type/properties
        if (
          isElement &&
          (isAccessorOrInheritedProp(child, "type") ||
            isAccessorOrInheritedProp(child, "tagName") ||
            isAccessorOrInheritedProp(child, "properties") ||
            isAccessorOrInheritedProp(child, "children"))
        ) {
          child = ensureMutableElement(children, i, child, childType, rawTagName);
          if (
            isAccessorOrInheritedProp(child, "tagName") &&
            Object.getOwnPropertyDescriptor(child, "tagName")?.configurable
          ) {
            try {
              Object.defineProperty(child, "tagName", {
                value: rawTagName,
                writable: true,
                enumerable: true,
                configurable: true,
              });
            } catch {
              // ignore non-redefinable fallback
            }
          }
          if (
            isAccessorOrInheritedProp(child, "type") &&
            Object.getOwnPropertyDescriptor(child, "type")?.configurable
          ) {
            try {
              Object.defineProperty(child, "type", {
                value: childType,
                writable: true,
                enumerable: true,
                configurable: true,
              });
            } catch {
              // ignore non-redefinable fallback
            }
          }
        }

        // Strip <meta> and <link> unconditionally to prevent React 19 <head> hoisting
        if (tagName === "meta" || tagName === "link") {
          if (childrenMutable) {
            children[i] = null;
            hasRemovals = true;
          }
          continue;
        }

        // Strip <style> inside foreign content (<svg>/<math>) and remove React 19 hoisting props on HTML <style>
        if (tagName === "style") {
          if (frame.inForeignContent) {
            if (childrenMutable) {
              children[i] = null;
              hasRemovals = true;
            }
            continue;
          }
          child = ensureMutableElement(children, i, child);
          const styleProps = safeGetProp(child, "properties");
          if (
            styleProps &&
            typeof styleProps === "object" &&
            !hasImmutableProperties(styleProps)
          ) {
            const styleKeys = Object.keys(styleProps);
            for (let k = 0; k < styleKeys.length; k++) {
              const propKey = styleKeys[k];
              const lowerProp = asciiToLowerCase(propKey);
              if (lowerProp === "precedence" || lowerProp === "href") {
                delete (styleProps as any)[propKey];
              }
            }
          }
          const styleChildren = safeGetProp(child, "children");
          if (safeIsArray(styleChildren) && isOwnPropertyWritable(child, "children")) {
            const styleText = collectDescendantText(styleChildren);
            if (/<\/?style/i.test(styleText) || CSS_AT_IMPORT_RE.test(styleText)) {
              child.children = [];
            } else {
              child.children = styleText
                ? [{ type: "text", value: styleText }]
                : [];
            }
          }
        }

        // Strip HTML <title> (prevents React 19 document-title hoisting) and any <svg><title> with non-text children
        if (tagName === "title") {
          const titleChildren = safeGetProp(child, "children");
          const titleText = frame.inSvgForTitle
            ? extractPlainTextChildren(titleChildren)
            : null;
          if (titleText === null) {
            if (childrenMutable) {
              children[i] = null;
              hasRemovals = true;
            }
            continue;
          }
          child = ensureMutableElement(children, i, child, childType, rawTagName);
          if (isOwnPropertyWritable(child, "children")) {
            child.children = titleText
              ? [{ type: "text", value: titleText }]
              : [];
          }
        }

        // Drop nested form controls that auto-close <select> / <optgroup> in HTML5 parsers
        if (
          isElement &&
          ((frame.insideSelect && SELECT_AUTOCLOSE_TAGS.has(tagName)) ||
            (frame.insideOptgroup && tagName === "optgroup"))
        ) {
          if (childrenMutable) {
            children[i] = null;
            hasRemovals = true;
          }
          continue;
        }

        const safeInlineTag = frame.inMathML
          ? "mrow"
          : frame.inSvgNamespace
            ? "g"
            : "span";

        // Rewrite HTML form controls inside <svg>/<math> (including descendants under a <math> ancestor, since React DOM's getChildNamespace keeps MATH_NAMESPACE across <svg><foreignObject>)
        if (
          isElement &&
          (frame.inMathML || frame.inMathAncestor || frame.inSvgNamespace) &&
          FOREIGN_CONTENT_FORM_CONTROL_TAGS.has(tagName)
        ) {
          child = rewriteElementTagName(
            children,
            i,
            child,
            safeInlineTag,
            childrenMutable,
            FORM_CONTROL_PROPS_LOWER,
          );
          tagName = safeInlineTag;
        }

        // Rewrite HTML5 §13.2.6.5 foreign-content breakout tags directly inside <svg>/<math> (outside HTML integration points)
        // so hastscript/rehype-raw selector artifacts (e.g. <svg><s#>) cannot break out of <svg>/<math> during browser hydration
        if (
          isElement &&
          (frame.inSvgNamespace || frame.inMathML) &&
          !frame.inHtmlIntegrationPoint &&
          (HTML5_FOREIGN_BREAKOUT_TAGS.has(tagName) ||
            (tagName === "font" && hasFontBreakoutAttr(child)))
        ) {
          child = rewriteElementTagName(
            children,
            i,
            child,
            safeInlineTag,
            childrenMutable,
            tagName === "font" ? FONT_BREAKOUT_ATTRS_LOWER : undefined,
          );
          tagName = safeInlineTag;
        }

        // Rewrite standalone <foreignObject> outside <svg> to prevent React 19 unknown-tag console.error
        if (isElement && tagName === "foreignobject" && !frame.inSvgNamespace) {
          child = rewriteElementTagName(
            children,
            i,
            child,
            safeInlineTag,
            childrenMutable,
          );
          tagName = safeInlineTag;
        }

        // Replace orphaned <rp>/<rt> outside <ruby>, invalid nested ruby annotations, and nested headings
        if (
          isElement &&
          ((!frame.insideRuby && (tagName === "rp" || tagName === "rt")) ||
            (frame.insideRubyAnnotation && RUBY_ANNOTATION_TAGS.has(tagName)) ||
            (frame.insideRtc && (tagName === "rb" || tagName === "rtc")) ||
            (frame.insideHeading && HEADING_TAGS.has(tagName)))
        ) {
          child = rewriteElementTagName(
            children,
            i,
            child,
            safeInlineTag,
            childrenMutable,
          );
          tagName = safeInlineTag;
        }

        // Replace nested <button>, <li>, or <dt>/<dd> across all namespaces when a matching HTML ancestor is open without an intervening list/container reset
        if (
          isElement &&
          ((tagName === "button" && frame.insideButton) ||
            (tagName === "li" && frame.insideLi) ||
            ((tagName === "dt" || tagName === "dd") && frame.insideDtDd))
        ) {
          child = rewriteElementTagName(
            children,
            i,
            child,
            safeInlineTag,
            childrenMutable,
            tagName === "button" ? FORM_CONTROL_PROPS_LOWER : undefined,
          );
          tagName = safeInlineTag;
        }

        // Replace orphaned table-internal elements outside <table> to prevent HTML5 parser drops and React 19 hydration mismatches
        if (isElement && !frame.insideTable && TABLE_INTERNAL_TAGS.has(tagName)) {
          if (tagName === "col") {
            if (childrenMutable) {
              children[i] = null;
              hasRemovals = true;
              continue;
            }
          }
          child = rewriteElementTagName(
            children,
            i,
            child,
            safeInlineTag,
            childrenMutable,
            TABLE_ONLY_PROPS_LOWER,
          );
          tagName = safeInlineTag;
        }

        // Work around browser HTML5 tree-builder insertion-mode loss when a nested <table> appears inside a foreign HTML integration point within an outer <table>
        if (
          isElement &&
          tagName === "table" &&
          frame.insideTableAncestor &&
          frame.insideForeignHtmlIntegration
        ) {
          const replacementTag = frame.insideParagraph ? "span" : "div";
          child = rewriteElementTagName(
            children,
            i,
            child,
            replacementTag,
            childrenMutable,
            TABLE_ONLY_PROPS_LOWER,
          );
          tagName = replacementTag;
        }

        // Flatten nested <form> inside <form> to prevent HTML5 parser ignoring inner <form> during React 19 hydration
        if (isElement && tagName === "form" && frame.insideForm) {
          const replacementTag = frame.inMathML
            ? "mrow"
            : frame.inSvgNamespace
              ? "g"
              : frame.insideParagraph
                ? "span"
                : "div";
          child = rewriteElementTagName(
            children,
            i,
            child,
            replacementTag,
            childrenMutable,
            FORM_ONLY_PROPS_LOWER,
          );
          tagName = replacementTag;
        }

        // Prevent nested <p> and block descendants inside <p> across all namespaces
        if (
          isElement &&
          frame.insideParagraph &&
          DISALLOWED_IN_PARAGRAPH_TAGS.has(tagName)
        ) {
          const blockChildren = safeGetProp(child, "children");
          const isEmptyParagraph =
            tagName === "p" &&
            (!safeIsArray(blockChildren) || blockChildren.length === 0);
          if (isEmptyParagraph && childrenMutable) {
            children[i] = null;
            hasRemovals = true;
            continue;
          }
          child = rewriteElementTagName(
            children,
            i,
            child,
            safeInlineTag,
            childrenMutable,
            tagName === "form" ? FORM_ONLY_PROPS_LOWER : undefined,
          );
          tagName = safeInlineTag;
        }

        const isAnchor = tagName === "a";
        const isSvgForeignObject =
          tagName === "foreignobject" && frame.inSvgNamespace;
        const resetHtmlNesting = isSvgForeignObject || tagName === "template";
        const childInsideParagraph = resetHtmlNesting
          ? false
          : tagName === "p"
            ? true
            : frame.insideParagraph;
        const childInsideForm = frame.insideForm || tagName === "form";
        const childInsideTable =
          tagName === "table"
            ? true
            : resetHtmlNesting ||
                tagName === "svg" ||
                tagName === "math" ||
                tagName === "td" ||
                tagName === "th" ||
                tagName === "caption"
              ? false
              : frame.insideTable;
        const childInsideTableAncestor =
          tagName === "template"
            ? false
            : frame.insideTableAncestor || tagName === "table";
        const childDirectParentIsTableContainer =
          TABLE_STRUCTURAL_CONTAINERS.has(tagName);
        const childInsideButton =
          tagName === "template"
            ? false
            : tagName === "button"
              ? true
              : frame.insideButton;
        const childInsideLi =
          tagName === "template" ||
          tagName === "ul" ||
          tagName === "ol" ||
          tagName === "menu"
            ? false
            : tagName === "li"
              ? true
              : frame.insideLi;
        const childInsideDtDd =
          tagName === "template" || tagName === "dl"
            ? false
            : tagName === "dt" || tagName === "dd"
              ? true
              : frame.insideDtDd;
        const childInsideRuby = resetHtmlNesting
          ? false
          : tagName === "ruby"
            ? true
            : frame.insideRuby;
        const childInsideRubyAnnotation =
          resetHtmlNesting || tagName === "ruby"
            ? false
            : tagName === "rt" || tagName === "rp" || tagName === "rb"
              ? true
              : frame.insideRubyAnnotation;
        const childInsideRtc =
          resetHtmlNesting || tagName === "ruby"
            ? false
            : tagName === "rtc"
              ? true
              : frame.insideRtc;
        const childInsideHeading = resetHtmlNesting
          ? false
          : HEADING_TAGS.has(tagName)
            ? true
            : frame.insideHeading;
        const childInsideSelect =
          tagName === "template"
            ? false
            : frame.insideSelect || tagName === "select";
        const childInsideOptgroup =
          tagName === "template"
            ? false
            : frame.insideOptgroup || tagName === "optgroup";
        const enteringSvgFromMathIntegration =
          tagName === "svg" &&
          frame.inMathML &&
          (frame.inMathHtmlIntegrationPoint ||
            parentTagLower === "annotation-xml");
        const childInMathML =
          tagName === "math" && !frame.inSvgNamespace
            ? true
            : enteringSvgFromMathIntegration
              ? false
              : frame.inMathML;
        const childInMathAncestor =
          tagName === "math" ? true : frame.inMathAncestor;
        let childInMathHtmlIntegrationPoint =
          tagName === "math" || tagName === "svg"
            ? false
            : frame.inMathML && MATHML_TEXT_INTEGRATION_TAGS.has(tagName)
              ? true
              : frame.inMathHtmlIntegrationPoint;
        let childInHtmlIntegrationPoint =
          tagName === "math" || tagName === "svg"
            ? false
            : (frame.inSvgNamespace && tagName === "desc") ||
                childInMathHtmlIntegrationPoint
              ? true
              : frame.inHtmlIntegrationPoint;
        let childInsideForeignHtmlIntegration =
          tagName === "template"
            ? false
            : frame.insideForeignHtmlIntegration ||
              isSvgForeignObject ||
              childInHtmlIntegrationPoint;
        const childInSvgForTitle = childInMathAncestor
          ? false
          : tagName === "svg"
            ? true
            : tagName === "foreignobject" ||
                tagName === "desc" ||
                tagName === "annotation-xml"
              ? false
              : frame.inSvgForTitle;
        const childInSvgNamespace = childInMathML
          ? false
          : tagName === "svg"
            ? true
            : tagName === "foreignobject"
              ? false
              : frame.inSvgNamespace;
        const childInForeignContent =
          tagName === "svg" || tagName === "math"
            ? true
            : frame.inForeignContent;

        if (isElement) {
          child = ensureMutableElement(children, i, child);

          const elemProps = safeGetProp(child, "properties");
          if (
            elemProps &&
            typeof elemProps === "object" &&
            !hasImmutableProperties(elemProps)
          ) {
            const isCustomElement = tagName.indexOf("-") !== -1;
            const isTableCell = tagName === "td" || tagName === "th";
            const allowCustomHtmlAttrs =
              !frame.inSvgNamespace && !childInMathML;
            const propKeys = Object.keys(elemProps);
            let annotationEncodingCount = 0;
            let styleKeyCount = 0;
            let tableCellAlignCount = 0;
            let tabIndexKeyCount = 0;
            const boolPropCounts: Record<string, number> = Object.create(null);
            for (let k = 0; k < propKeys.length; k++) {
              const lowerK = asciiToLowerCase(propKeys[k]);
              if (tagName === "annotation-xml" && lowerK === "encoding") {
                annotationEncodingCount++;
              }
              if (lowerK === "style") {
                styleKeyCount++;
              }
              if (isTableCell && lowerK === "align") {
                tableCellAlignCount++;
              }
              if (lowerK === "tabindex") {
                tabIndexKeyCount++;
              }
              if (
                !isCustomElement &&
                Object.prototype.hasOwnProperty.call(HTML_BOOLEAN_PROPS, lowerK)
              ) {
                boolPropCounts[lowerK] = (boolPropCounts[lowerK] || 0) + 1;
              }
            }
            for (let k = 0; k < propKeys.length; k++) {
              const propKey = propKeys[k];
              const lowerProp = asciiToLowerCase(propKey);
              const colonIdx = lowerProp.indexOf(":");
              const localLower =
                colonIdx !== -1 ? lowerProp.slice(colonIdx + 1) : lowerProp;
              if (
                !VALID_ATTR_NAME_RE.test(propKey) ||
                FORBIDDEN_REACT_PROPS_LOWER.has(lowerProp) ||
                (lowerProp.length > 2 && lowerProp.startsWith("on")) ||
                (localLower.length > 2 && localLower.startsWith("on"))
              ) {
                delete (elemProps as any)[propKey];
                continue;
              }
              if (
                (lowerProp === "name" &&
                  DOCUMENT_CLOBBER_NAME_TAGS.has(tagName)) ||
                (lowerProp === "id" && DOCUMENT_CLOBBER_ID_TAGS.has(tagName))
              ) {
                delete (elemProps as any)[propKey];
                continue;
              }
              if (lowerProp === "style") {
                const rawStyle = (elemProps as any)[propKey];
                delete (elemProps as any)[propKey];
                if (
                  !isCustomElement &&
                  !childInMathML &&
                  styleKeyCount === 1 &&
                  typeof rawStyle === "string" &&
                  isSafeInlineStyleForParser(rawStyle)
                ) {
                  (elemProps as any).style = rawStyle;
                }
                continue;
              }
              if (isTableCell && lowerProp === "align") {
                const rawAlign = (elemProps as any)[propKey];
                delete (elemProps as any)[propKey];
                if (tableCellAlignCount === 1 && typeof rawAlign === "string") {
                  const norm = asciiToLowerCase(rawAlign.trim());
                  if (SAFE_TABLE_CELL_ALIGN.has(norm)) {
                    (elemProps as any).align = norm;
                  }
                }
                continue;
              }
              if (
                frame.insideForm &&
                (lowerProp === "name" || lowerProp === "id")
              ) {
                const propVal = (elemProps as any)[propKey];
                if (
                  typeof propVal !== "string" ||
                  FORM_CLOBBERING_NAMES_LOWER.has(
                    asciiToLowerCase(propVal.trim()),
                  )
                ) {
                  delete (elemProps as any)[propKey];
                  continue;
                }
              }
              if (
                isCustomElement &&
                !isSafeCustomElementProp(propKey, allowCustomHtmlAttrs)
              ) {
                if (
                  tagName === "annotation-xml" &&
                  lowerProp === "encoding" &&
                  annotationEncodingCount === 1
                ) {
                  const encVal = (elemProps as any)[propKey];
                  if (typeof encVal === "string") {
                    const normalizedEnc = asciiToLowerCase(encVal.trim());
                    if (
                      normalizedEnc === "text/html" ||
                      normalizedEnc === "application/xhtml+xml"
                    ) {
                      if (propKey !== "encoding") {
                        delete (elemProps as any)[propKey];
                      }
                      (elemProps as any).encoding = normalizedEnc;
                      if (frame.inMathML) {
                        childInMathHtmlIntegrationPoint = true;
                        childInHtmlIntegrationPoint = true;
                        childInsideForeignHtmlIntegration = true;
                      }
                      continue;
                    }
                  }
                }
                delete (elemProps as any)[propKey];
                continue;
              }
              if (lowerProp === "tabindex") {
                const rawTabIndex = (elemProps as any)[propKey];
                if (
                  tabIndexKeyCount !== 1 ||
                  !isSafeTabIndexValue(rawTabIndex)
                ) {
                  delete (elemProps as any)[propKey];
                }
                continue;
              }
              if (
                (lowerProp.startsWith("aria-") &&
                  !SAFE_HYPHEN_ARIA_ATTRS.has(lowerProp)) ||
                (/^aria[A-Z]/.test(propKey) &&
                  !SAFE_CAMEL_ARIA_PROPS.has(propKey)) ||
                (!lowerProp.startsWith("aria-") &&
                  lowerProp.startsWith("aria") &&
                  lowerProp.length > 4 &&
                  !SAFE_CAMEL_ARIA_PROPS_LOWER.has(lowerProp))
              ) {
                delete (elemProps as any)[propKey];
                continue;
              }
              if (
                (childInSvgNamespace || childInMathML || frame.inMathAncestor) &&
                FOREIGN_UNSAFE_HTML_ATTRS_LOWER.has(lowerProp)
              ) {
                delete (elemProps as any)[propKey];
                continue;
              }
              if (
                !isCustomElement &&
                (lowerProp === "selected" ||
                  (lowerProp === "checked" && tagName !== "input") ||
                  (lowerProp === "multiple" &&
                    tagName !== "select" &&
                    tagName !== "input") ||
                  (lowerProp === "muted" &&
                    ((tagName !== "video" && tagName !== "audio") ||
                      frame.inSvgNamespace ||
                      frame.inMathML ||
                      frame.inMathAncestor)) ||
                  ((lowerProp === "srcset" || lowerProp === "sizes") &&
                    ((tagName !== "img" && tagName !== "source") ||
                      frame.inSvgNamespace ||
                      frame.inMathML ||
                      frame.inMathAncestor)) ||
                  (lowerProp === "action" && tagName !== "form") ||
                  (lowerProp === "formaction" &&
                    tagName !== "input" &&
                    tagName !== "button") ||
                  (lowerProp === "defaultvalue" &&
                    tagName !== "input" &&
                    tagName !== "select" &&
                    tagName !== "textarea") ||
                  (lowerProp === "defaultchecked" && tagName !== "input") ||
                  (lowerProp === "attributename" &&
                    (!frame.inSvgNamespace ||
                      !SVG_SMIL_ATTRIBUTE_NAME_TAGS.has(tagName))))
              ) {
                delete (elemProps as any)[propKey];
                continue;
              }
              if (
                !isCustomElement &&
                Object.prototype.hasOwnProperty.call(
                  HTML_BOOLEAN_PROPS,
                  lowerProp,
                )
              ) {
                const canonicalBoolKey = HTML_BOOLEAN_PROPS[lowerProp];
                const rawBoolVal = (elemProps as any)[propKey];
                delete (elemProps as any)[propKey];
                if (
                  boolPropCounts[lowerProp] === 1 &&
                  parseHtmlBoolean(rawBoolVal)
                ) {
                  (elemProps as any)[canonicalBoolKey] = true;
                }
              }
            }
          }

          // React 19 throws if void elements have children (e.g. <menuitem>x</menuitem> parsed as non-void by parse5)
          if (
            REACT_VOID_TAGS.has(tagName) &&
            isOwnPropertyWritable(child, "children")
          ) {
            child.children = [];
          }

          // React 19 form-element prop guards (<input>, <select>, <option>, <textarea>)
          if (
            tagName === "input" &&
            elemProps &&
            typeof elemProps === "object" &&
            !hasImmutableProperties(elemProps)
          ) {
            const inputKeys = Object.keys(elemProps);
            let isFileInput = false;
            let isRadioInput = false;
            let hasInvalidType = false;
            let isNonMutableType = false;
            let hasReadOnlyOrDisabled = false;
            let allowsFormAction = false;
            let typeKeyCount = 0;
            const valueKeys: string[] = [];
            const defaultValueKeys: string[] = [];
            const checkedKeys: string[] = [];
            const defaultCheckedKeys: string[] = [];
            const formActionKeys: string[] = [];
            const nameKeys: string[] = [];

            for (let k = 0; k < inputKeys.length; k++) {
              const propKey = inputKeys[k];
              const lowerProp = asciiToLowerCase(propKey);
              if (lowerProp === "type") {
                typeKeyCount++;
                const typeVal = (elemProps as any)[propKey];
                if (typeof typeVal === "string") {
                  const normalizedType = asciiToLowerCase(typeVal.trim());
                  if (normalizedType === "file") {
                    isFileInput = true;
                  } else if (normalizedType === "radio") {
                    isRadioInput = true;
                  } else if (NON_MUTABLE_INPUT_TYPES.has(normalizedType)) {
                    isNonMutableType = true;
                  }
                  if (
                    normalizedType === "submit" ||
                    normalizedType === "image"
                  ) {
                    allowsFormAction = true;
                  }
                } else {
                  hasInvalidType = true;
                }
              } else if (
                lowerProp === "readonly" ||
                lowerProp === "disabled"
              ) {
                const flagVal = (elemProps as any)[propKey];
                if (flagVal !== false && flagVal != null) {
                  hasReadOnlyOrDisabled = true;
                }
              } else if (lowerProp === "value") {
                valueKeys.push(propKey);
              } else if (lowerProp === "defaultvalue") {
                defaultValueKeys.push(propKey);
              } else if (lowerProp === "checked") {
                checkedKeys.push(propKey);
              } else if (lowerProp === "defaultchecked") {
                defaultCheckedKeys.push(propKey);
              } else if (lowerProp === "formaction") {
                formActionKeys.push(propKey);
              } else if (lowerProp === "name") {
                nameKeys.push(propKey);
              }
            }

            if (
              nameKeys.length > 0 &&
              (isRadioInput || typeKeyCount > 1 || hasInvalidType)
            ) {
              for (let k = 0; k < nameKeys.length; k++) {
                delete (elemProps as any)[nameKeys[k]];
              }
            }

            if (formActionKeys.length > 0 && !(typeKeyCount === 1 && allowsFormAction)) {
              for (let k = 0; k < formActionKeys.length; k++) {
                delete (elemProps as any)[formActionKeys[k]];
              }
            }

            if (isFileInput) {
              for (let k = 0; k < valueKeys.length; k++) {
                delete (elemProps as any)[valueKeys[k]];
              }
              for (let k = 0; k < defaultValueKeys.length; k++) {
                delete (elemProps as any)[defaultValueKeys[k]];
              }
            } else if (defaultValueKeys.length > 0 || valueKeys.length > 0) {
              const chosenDefaultVal =
                defaultValueKeys.length > 0
                  ? (elemProps as any)[defaultValueKeys[0]]
                  : undefined;
              const chosenVal =
                valueKeys.length > 0
                  ? (elemProps as any)[valueKeys[0]]
                  : undefined;
              for (let k = 0; k < valueKeys.length; k++) {
                delete (elemProps as any)[valueKeys[k]];
              }
              for (let k = 0; k < defaultValueKeys.length; k++) {
                delete (elemProps as any)[defaultValueKeys[k]];
              }
              if (defaultValueKeys.length > 0) {
                (elemProps as any).defaultValue = chosenDefaultVal;
              } else if (!isNonMutableType && !hasReadOnlyOrDisabled) {
                (elemProps as any).defaultValue = chosenVal;
              } else {
                (elemProps as any).value = chosenVal;
              }
            }

            if (defaultCheckedKeys.length > 0 || checkedKeys.length > 0) {
              const chosenDefaultChecked =
                defaultCheckedKeys.length > 0
                  ? (elemProps as any)[defaultCheckedKeys[0]]
                  : undefined;
              const chosenChecked =
                checkedKeys.length > 0
                  ? (elemProps as any)[checkedKeys[0]]
                  : undefined;
              for (let k = 0; k < checkedKeys.length; k++) {
                delete (elemProps as any)[checkedKeys[k]];
              }
              for (let k = 0; k < defaultCheckedKeys.length; k++) {
                delete (elemProps as any)[defaultCheckedKeys[k]];
              }
              if (!isNonMutableType) {
                if (defaultCheckedKeys.length > 0) {
                  if (parseHtmlBoolean(chosenDefaultChecked)) {
                    (elemProps as any).defaultChecked = true;
                  }
                } else if (!hasReadOnlyOrDisabled) {
                  if (parseHtmlBoolean(chosenChecked)) {
                    (elemProps as any).defaultChecked = true;
                  }
                } else if (parseHtmlBoolean(chosenChecked)) {
                  (elemProps as any).checked = true;
                }
              }
            }
          }

          if (
            tagName === "select" &&
            elemProps &&
            typeof elemProps === "object" &&
            !hasImmutableProperties(elemProps)
          ) {
            const selectKeys = Object.keys(elemProps);
            const multipleKeys: string[] = [];
            const valueKeys: string[] = [];
            const defaultValueKeys: string[] = [];

            for (let k = 0; k < selectKeys.length; k++) {
              const propKey = selectKeys[k];
              const lowerProp = asciiToLowerCase(propKey);
              if (lowerProp === "multiple") {
                multipleKeys.push(propKey);
              } else if (lowerProp === "value") {
                valueKeys.push(propKey);
              } else if (lowerProp === "defaultvalue") {
                defaultValueKeys.push(propKey);
              }
            }

            let isMultiple = false;
            if (multipleKeys.length > 0) {
              const firstMultVal = (elemProps as any)[multipleKeys[0]];
              for (let k = 0; k < multipleKeys.length; k++) {
                delete (elemProps as any)[multipleKeys[k]];
              }
              if (
                multipleKeys.length === 1 &&
                firstMultVal !== false &&
                firstMultVal != null &&
                !(
                  typeof firstMultVal === "string" &&
                  asciiToLowerCase(firstMultVal.trim()) === "false"
                )
              ) {
                isMultiple = true;
                (elemProps as any).multiple = true;
              }
            }

            if (valueKeys.length > 0 || defaultValueKeys.length > 0) {
              const chosenDefaultVal =
                defaultValueKeys.length > 0
                  ? (elemProps as any)[defaultValueKeys[0]]
                  : undefined;
              const chosenVal =
                valueKeys.length > 0
                  ? (elemProps as any)[valueKeys[0]]
                  : undefined;
              for (let k = 0; k < valueKeys.length; k++) {
                delete (elemProps as any)[valueKeys[k]];
              }
              for (let k = 0; k < defaultValueKeys.length; k++) {
                delete (elemProps as any)[defaultValueKeys[k]];
              }
              if (!isMultiple) {
                (elemProps as any).defaultValue =
                  defaultValueKeys.length > 0 ? chosenDefaultVal : chosenVal;
              }
            }
          }

          if (tagName === "option") {
            let hasStringValue = false;
            if (
              elemProps &&
              typeof elemProps === "object" &&
              !hasImmutableProperties(elemProps)
            ) {
              const optionKeys = Object.keys(elemProps);
              for (let k = 0; k < optionKeys.length; k++) {
                const propKey = optionKeys[k];
                const lowerOpt = asciiToLowerCase(propKey);
                if (lowerOpt === "selected") {
                  delete (elemProps as any)[propKey];
                } else if (
                  lowerOpt === "value" &&
                  typeof (elemProps as any)[propKey] === "string"
                ) {
                  hasStringValue = true;
                }
              }
            }
            const optionChildren = safeGetProp(child, "children");
            if (
              !hasStringValue &&
              safeIsArray(optionChildren) &&
              !isPlainTextOnlyChildren(optionChildren) &&
              isOwnPropertyWritable(child, "children")
            ) {
              const combinedText = collectDescendantText(optionChildren);
              child.children =
                combinedText.length > 0
                  ? [{ type: "text", value: combinedText }]
                  : [];
            }
          }

          // React 19 throws if <textarea> receives both value/defaultValue and children, or >1 children;
          // moving text children to defaultValue also eliminates React's textarea-children warning
          if (tagName === "textarea") {
            const childChildren = safeGetProp(child, "children");
            const hasChildren =
              safeIsArray(childChildren) && childChildren.length > 0;
            let taProps: any = elemProps;
            if (
              (!taProps || typeof taProps !== "object") &&
              hasChildren &&
              isOwnPropertyWritable(child, "properties")
            ) {
              taProps = {};
              child.properties = taProps;
            }
            const taPropsMutable =
              taProps &&
              typeof taProps === "object" &&
              !hasImmutableProperties(taProps);

            if (hasChildren) {
              if (taPropsMutable) {
                const taKeys = Object.keys(taProps);
                for (let k = 0; k < taKeys.length; k++) {
                  const propKey = taKeys[k];
                  const lowerProp = asciiToLowerCase(propKey);
                  if (lowerProp === "value" || lowerProp === "defaultvalue") {
                    delete taProps[propKey];
                  }
                }
              }
              if (isOwnPropertyWritable(child, "children")) {
                const compactedTa = cloneChildrenArray(childChildren);
                const textParts: string[] = [];
                for (let c = 0; c < compactedTa.length; c++) {
                  const grandChild = compactedTa[c];
                  if (
                    grandChild &&
                    typeof grandChild === "object" &&
                    safeGetProp(grandChild, "type") === "text"
                  ) {
                    const rawVal = safeGetProp(grandChild, "value");
                    if (typeof rawVal === "string") {
                      textParts.push(rawVal);
                    }
                  }
                }
                const combinedText = normalizeLineEndings(textParts.join(""));
                if (combinedText.length > 0 && taPropsMutable) {
                  taProps.defaultValue = combinedText;
                  child.children = [];
                } else {
                  child.children =
                    combinedText.length > 0
                      ? [{ type: "text", value: combinedText }]
                      : [];
                }
              }
            } else if (taPropsMutable) {
              const taKeys = Object.keys(taProps);
              const valueKeys: string[] = [];
              const defaultValueKeys: string[] = [];
              for (let k = 0; k < taKeys.length; k++) {
                const propKey = taKeys[k];
                const lowerProp = asciiToLowerCase(propKey);
                if (lowerProp === "value") {
                  valueKeys.push(propKey);
                } else if (lowerProp === "defaultvalue") {
                  defaultValueKeys.push(propKey);
                }
              }
              if (valueKeys.length > 0 || defaultValueKeys.length > 0) {
                const chosenDefaultVal =
                  defaultValueKeys.length > 0
                    ? taProps[defaultValueKeys[0]]
                    : undefined;
                const chosenVal =
                  valueKeys.length > 0 ? taProps[valueKeys[0]] : undefined;
                for (let k = 0; k < valueKeys.length; k++) {
                  delete taProps[valueKeys[k]];
                }
                for (let k = 0; k < defaultValueKeys.length; k++) {
                  delete taProps[defaultValueKeys[k]];
                }
                const chosenTaVal =
                  defaultValueKeys.length > 0 ? chosenDefaultVal : chosenVal;
                taProps.defaultValue =
                  typeof chosenTaVal === "string"
                    ? normalizeLineEndings(chosenTaVal)
                    : chosenTaVal;
              }
            }
          }

          // React 19 SSR only emits a compensating leading newline on <pre>/<listing> when children is a single string;
          // when multiple children start with a leading-newline text node, wrap it in <span> so HTML5 parsing does not strip it
          if (
            (tagName === "pre" || tagName === "listing") &&
            ((!frame.inSvgNamespace && !frame.inMathML) ||
              frame.inHtmlIntegrationPoint)
          ) {
            const preChildren = safeGetProp(child, "children");
            if (safeIsArray(preChildren) && preChildren.length > 1) {
              const first = preChildren[0];
              if (
                first &&
                typeof first === "object" &&
                safeGetProp(first, "type") === "text"
              ) {
                const firstVal = safeGetProp(first, "value");
                if (
                  typeof firstVal === "string" &&
                  firstVal.length > 0 &&
                  (firstVal.charCodeAt(0) === 10 ||
                    firstVal.charCodeAt(0) === 13)
                ) {
                  const wrappedFirst = {
                    type: "element",
                    tagName: "span",
                    properties: {},
                    children: [
                      { type: "text", value: normalizeLineEndings(firstVal) },
                    ],
                  };
                  if (
                    !safeIsFrozen(preChildren) &&
                    !Object.isSealed(preChildren) &&
                    isOwnPropertyWritable(preChildren, "0")
                  ) {
                    preChildren[0] = wrappedFirst;
                  } else if (isOwnPropertyWritable(child, "children")) {
                    const cloned = cloneChildrenArray(preChildren);
                    if (cloned.length > 0) {
                      cloned[0] = wrappedFirst;
                    }
                    child.children = cloned;
                  }
                }
              }
            }
          }

          stripDisallowedBlobAttrs(child, allowBlob);
        }

        if (tagName === "title") {
          continue;
        }

        if (isAnchor && frame.insideAnchor && childrenMutable) {
          const replacement = {
            type: "element",
            tagName: safeInlineTag,
            properties: {},
            children: cloneChildrenArray(safeGetProp(child, "children")),
          };
          children[i] = replacement;
          stack.push({
            container: replacement,
            insideAnchor: true,
            insideParagraph: childInsideParagraph,
            insideForm: childInsideForm,
            insideTable: childInsideTable,
            insideTableAncestor: childInsideTableAncestor,
            insideForeignHtmlIntegration: childInsideForeignHtmlIntegration,
            directParentIsTableContainer: childDirectParentIsTableContainer,
            insideButton: childInsideButton,
            insideLi: childInsideLi,
            insideDtDd: childInsideDtDd,
            insideRuby: childInsideRuby,
            insideRubyAnnotation: childInsideRubyAnnotation,
            insideRtc: childInsideRtc,
            insideHeading: childInsideHeading,
            insideSelect: childInsideSelect,
            insideOptgroup: childInsideOptgroup,
            inSvgForTitle: childInSvgForTitle,
            inSvgNamespace: childInSvgNamespace,
            inMathML: childInMathML,
            inMathAncestor: childInMathAncestor,
            inMathHtmlIntegrationPoint: childInMathHtmlIntegrationPoint,
            inHtmlIntegrationPoint: childInHtmlIntegrationPoint,
            inForeignContent: childInForeignContent,
          });
          continue;
        }

        const childContent = isElement ? safeGetProp(child, "content") : undefined;
        if (childContent && typeof childContent === "object") {
          stack.push({
            container: childContent,
            insideAnchor: frame.insideAnchor || isAnchor,
            insideParagraph: childInsideParagraph,
            insideForm: childInsideForm,
            insideTable: childInsideTable,
            insideTableAncestor: childInsideTableAncestor,
            insideForeignHtmlIntegration: childInsideForeignHtmlIntegration,
            directParentIsTableContainer: childDirectParentIsTableContainer,
            insideButton: childInsideButton,
            insideLi: childInsideLi,
            insideDtDd: childInsideDtDd,
            insideRuby: childInsideRuby,
            insideRubyAnnotation: childInsideRubyAnnotation,
            insideRtc: childInsideRtc,
            insideHeading: childInsideHeading,
            insideSelect: childInsideSelect,
            insideOptgroup: childInsideOptgroup,
            inSvgForTitle: childInSvgForTitle,
            inSvgNamespace: childInSvgNamespace,
            inMathML: childInMathML,
            inMathAncestor: childInMathAncestor,
            inMathHtmlIntegrationPoint: childInMathHtmlIntegrationPoint,
            inHtmlIntegrationPoint: childInHtmlIntegrationPoint,
            inForeignContent: childInForeignContent,
          });
        }

        const nextChildren = safeGetProp(child, "children");
        if (safeIsArray(nextChildren)) {
          let hasChildren = false;
          try {
            hasChildren = nextChildren.length > 0;
          } catch {
            hasChildren = false;
          }
          if (hasChildren) {
            stack.push({
              container: child,
              insideAnchor: frame.insideAnchor || isAnchor,
              insideParagraph: childInsideParagraph,
              insideForm: childInsideForm,
              insideTable: childInsideTable,
              insideTableAncestor: childInsideTableAncestor,
              insideForeignHtmlIntegration: childInsideForeignHtmlIntegration,
              directParentIsTableContainer: childDirectParentIsTableContainer,
              insideButton: childInsideButton,
              insideLi: childInsideLi,
              insideDtDd: childInsideDtDd,
              insideRuby: childInsideRuby,
              insideRubyAnnotation: childInsideRubyAnnotation,
              insideRtc: childInsideRtc,
              insideHeading: childInsideHeading,
              insideSelect: childInsideSelect,
              insideOptgroup: childInsideOptgroup,
              inSvgForTitle: childInSvgForTitle,
              inSvgNamespace: childInSvgNamespace,
              inMathML: childInMathML,
              inMathAncestor: childInMathAncestor,
              inMathHtmlIntegrationPoint: childInMathHtmlIntegrationPoint,
              inHtmlIntegrationPoint: childInHtmlIntegrationPoint,
              inForeignContent: childInForeignContent,
            });
          }
        }
      }

      if (hasRemovals) {
        let write = 0;
        for (let read = 0; read < children.length; read++) {
          if (children[read] !== null) {
            children[write++] = children[read];
          }
        }
        children.length = write;
      }
    }

    return root;
  };
}
