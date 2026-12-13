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
]);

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

export const SAFE_CUSTOM_ELEMENT_ATTRS = new Set([
  "id",
  "title",
  "role",
  "dir",
  "lang",
  "hidden",
  "slot",
]);

const SAFE_CUSTOM_ELEMENT_PREFIX_RE =
  /^(?:data-[a-z0-9-]+|data[A-Z][a-zA-Z0-9]*|aria-[a-z0-9-]+|aria[A-Z][a-zA-Z0-9]*)$/;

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
  return SAFE_CUSTOM_ELEMENT_PREFIX_RE.test(propKey);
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

function isOwnPropertyWritable(obj: any, prop: string): boolean {
  if (!obj || typeof obj !== "object") {
    return false;
  }
  try {
    const desc = Object.getOwnPropertyDescriptor(obj, prop);
    if (!desc) {
      return Object.isExtensible(obj);
    }
    return desc.writable === true && !desc.get && !desc.set;
  } catch {
    return false;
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

export function ensureMutableElement(children: any[], index: number, child: any): any {
  let needsChildClone = false;
  try {
    needsChildClone =
      safeIsFrozen(child) ||
      !Object.isExtensible(child) ||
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
      type: safeGetProp(child, "type"),
      tagName: safeGetProp(child, "tagName"),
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
      inSvgForTitle: boolean;
      inSvgNamespace: boolean;
      inMathML: boolean;
      inForeignContent: boolean;
    }> = [
      {
        container: root,
        insideAnchor: false,
        inSvgForTitle: false,
        inSvgNamespace: false,
        inMathML: false,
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
        const isElement = childType === "element";
        const rawTagName = isElement ? safeGetProp(child, "tagName") : "";
        const tagName =
          typeof rawTagName === "string" ? asciiToLowerCase(rawTagName) : "";

        // Strip <meta> and <link> unconditionally to prevent React 19 <head> hoisting
        if (tagName === "meta" || tagName === "link") {
          if (childrenMutable) {
            children.splice(i, 1);
            i--;
          }
          continue;
        }

        // Strip <style> inside foreign content (<svg>/<math>) and remove React 19 hoisting props on HTML <style>
        if (tagName === "style") {
          if (frame.inForeignContent) {
            if (childrenMutable) {
              children.splice(i, 1);
              i--;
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
        }

        // Strip HTML <title> (prevents React 19 document-title hoisting) and any <svg><title> with non-text children
        if (tagName === "title") {
          const titleChildren = safeGetProp(child, "children");
          if (!frame.inSvgForTitle || !isPlainTextOnlyChildren(titleChildren)) {
            if (childrenMutable) {
              children.splice(i, 1);
              i--;
            }
            continue;
          }
          if (safeIsArray(titleChildren) && titleChildren.length > 1) {
            child = ensureMutableElement(children, i, child);
            if (isOwnPropertyWritable(child, "children")) {
              const compactedTitle = cloneChildrenArray(child.children);
              const titleParts: string[] = [];
              for (let c = 0; c < compactedTitle.length; c++) {
                const grandChild = compactedTitle[c];
                if (
                  grandChild &&
                  typeof grandChild === "object" &&
                  typeof grandChild.value === "string"
                ) {
                  titleParts.push(grandChild.value);
                }
              }
              child.children = [{ type: "text", value: titleParts.join("") }];
            }
          }
        }

        const isAnchor = tagName === "a";
        const childInMathML = tagName === "math" ? true : frame.inMathML;
        const childInSvgForTitle = childInMathML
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
            const allowCustomHtmlAttrs =
              !frame.inSvgNamespace && !childInMathML;
            const propKeys = Object.keys(elemProps);
            let annotationEncodingCount = 0;
            const boolPropCounts: Record<string, number> = Object.create(null);
            for (let k = 0; k < propKeys.length; k++) {
              const lowerK = asciiToLowerCase(propKeys[k]);
              if (tagName === "annotation-xml" && lowerK === "encoding") {
                annotationEncodingCount++;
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
              if (
                !VALID_ATTR_NAME_RE.test(propKey) ||
                FORBIDDEN_REACT_PROPS_LOWER.has(lowerProp)
              ) {
                delete (elemProps as any)[propKey];
                continue;
              }
              if (childInMathML && lowerProp === "style") {
                delete (elemProps as any)[propKey];
                continue;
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
                      continue;
                    }
                  }
                }
                delete (elemProps as any)[propKey];
                continue;
              }
              if (
                !isCustomElement &&
                (lowerProp === "selected" ||
                  (lowerProp === "checked" && tagName !== "input"))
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
            let isNonMutableType = false;
            let hasReadOnlyOrDisabled = false;
            const valueKeys: string[] = [];
            const defaultValueKeys: string[] = [];
            const checkedKeys: string[] = [];
            const defaultCheckedKeys: string[] = [];

            for (let k = 0; k < inputKeys.length; k++) {
              const propKey = inputKeys[k];
              const lowerProp = asciiToLowerCase(propKey);
              if (lowerProp === "type") {
                const typeVal = (elemProps as any)[propKey];
                if (typeof typeVal === "string") {
                  const normalizedType = asciiToLowerCase(typeVal.trim());
                  if (normalizedType === "file") {
                    isFileInput = true;
                  } else if (NON_MUTABLE_INPUT_TYPES.has(normalizedType)) {
                    isNonMutableType = true;
                  }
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

          if (
            tagName === "option" &&
            elemProps &&
            typeof elemProps === "object" &&
            !hasImmutableProperties(elemProps)
          ) {
            const optionKeys = Object.keys(elemProps);
            for (let k = 0; k < optionKeys.length; k++) {
              const propKey = optionKeys[k];
              if (asciiToLowerCase(propKey) === "selected") {
                delete (elemProps as any)[propKey];
              }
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
                    grandChild.type === "text" &&
                    typeof grandChild.value === "string"
                  ) {
                    textParts.push(grandChild.value);
                  }
                }
                const combinedText = textParts.join("");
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
                taProps.defaultValue =
                  defaultValueKeys.length > 0 ? chosenDefaultVal : chosenVal;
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
            tagName: frame.inMathML
              ? "mrow"
              : frame.inSvgNamespace
                ? "g"
                : "span",
            properties: {},
            children: cloneChildrenArray(safeGetProp(child, "children")),
          };
          children[i] = replacement;
          stack.push({
            container: replacement,
            insideAnchor: true,
            inSvgForTitle: childInSvgForTitle,
            inSvgNamespace: childInSvgNamespace,
            inMathML: childInMathML,
            inForeignContent: childInForeignContent,
          });
          continue;
        }

        const childContent = isElement ? safeGetProp(child, "content") : undefined;
        if (childContent && typeof childContent === "object") {
          stack.push({
            container: childContent,
            insideAnchor: frame.insideAnchor || isAnchor,
            inSvgForTitle: childInSvgForTitle,
            inSvgNamespace: childInSvgNamespace,
            inMathML: childInMathML,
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
              inSvgForTitle: childInSvgForTitle,
              inSvgNamespace: childInSvgNamespace,
              inMathML: childInMathML,
              inForeignContent: childInForeignContent,
            });
          }
        }
      }
    }

    return root;
  };
}
