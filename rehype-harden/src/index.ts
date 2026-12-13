import type { Element, Nodes as HastNodes, Root as HastRoot } from "hast";
import {
  BlockPolicy,
  type BlockPolicyType,
  type LinkBlockPolicy,
  type ImageBlockPolicy,
  type HardenOptions,
  type HardenConfig,
  type ParentContainer,
  type SvgBreakoutState,
  asciiToLowerCase,
  safeGet,
  setPlainProperty,
  snapshotStringArrayOption,
  snapshotChildrenArray,
  snapshotProperties,
} from "./utils.js";
import {
  normalizeDefaultOrigin,
  normalizeAllowedProtocols,
} from "./url.js";
import {
  processElementNode,
  nextMathMLState,
  nextSvgState,
  nextSvgBreakoutState,
  isForeignContentTag,
} from "./elements.js";
import {
  MDX_EXPRESSION_TYPES,
  MDX_JSX_ELEMENT_TYPES,
  type MdxJsxElementLike,
  snapshotMdxAttributes,
  processMdxJsxNode,
} from "./mdx.js";

export {
  BlockPolicy,
  type BlockPolicyType,
  type LinkBlockPolicy,
  type ImageBlockPolicy,
  type HardenOptions,
};

const DEFAULT_BLOCKED_IMAGE_CLASS =
  "inline-block bg-gray-200 dark:bg-gray-700 text-gray-600 dark:text-gray-400 px-3 py-1 rounded text-sm";
const DEFAULT_BLOCKED_LINK_CLASS = "text-gray-500";
const VALID_BLOCK_POLICIES = new Set<string>([
  BlockPolicy.indicator,
  BlockPolicy.textOnly,
  BlockPolicy.remove,
]);

export function harden(options?: HardenOptions) {
  const opts =
    options !== null && options !== undefined && typeof options === "object"
      ? options
      : {};

  // Snapshot each option once via safeGet to prevent TOCTOU option getters,
  // string-iterable wildcard spreading, non-boolean truthiness, and exotic class values
  const validDefaultOrigin = normalizeDefaultOrigin(
    safeGet(opts, "defaultOrigin"),
  );
  const frozenLinkPrefixes = snapshotStringArrayOption(
    safeGet(opts, "allowedLinkPrefixes"),
  );
  const frozenImagePrefixes = snapshotStringArrayOption(
    safeGet(opts, "allowedImagePrefixes"),
  );
  const normalizedAllowedProtocols = normalizeAllowedProtocols(
    snapshotStringArrayOption(safeGet(opts, "allowedProtocols")),
  );

  const allowDataImages = safeGet(opts, "allowDataImages") === true;
  const rawAllowBlob = safeGet(opts, "allowBlob");
  const allowBlob = rawAllowBlob === undefined ? true : rawAllowBlob === true;

  const rawBlockedImageClass = safeGet(opts, "blockedImageClass");
  const blockedImageClass =
    typeof rawBlockedImageClass === "string"
      ? rawBlockedImageClass
      : DEFAULT_BLOCKED_IMAGE_CLASS;

  const rawBlockedLinkClass = safeGet(opts, "blockedLinkClass");
  const blockedLinkClass =
    typeof rawBlockedLinkClass === "string"
      ? rawBlockedLinkClass
      : DEFAULT_BLOCKED_LINK_CLASS;

  const rawLinkPolicy = safeGet(opts, "linkBlockPolicy");
  const linkBlockPolicy: BlockPolicyType =
    typeof rawLinkPolicy === "string" && VALID_BLOCK_POLICIES.has(rawLinkPolicy)
      ? (rawLinkPolicy as BlockPolicyType)
      : BlockPolicy.indicator;

  const rawImagePolicy = safeGet(opts, "imageBlockPolicy");
  const imageBlockPolicy: BlockPolicyType =
    typeof rawImagePolicy === "string" &&
    VALID_BLOCK_POLICIES.has(rawImagePolicy)
      ? (rawImagePolicy as BlockPolicyType)
      : BlockPolicy.indicator;

  // Only require defaultOrigin if we have specific prefixes (not wildcard only)
  const hasSpecificLinkPrefixes =
    frozenLinkPrefixes.length > 0 && !frozenLinkPrefixes.every((p) => p === "*");
  const hasSpecificImagePrefixes =
    frozenImagePrefixes.length > 0 &&
    !frozenImagePrefixes.every((p) => p === "*");

  if (
    !validDefaultOrigin &&
    (hasSpecificLinkPrefixes || hasSpecificImagePrefixes)
  ) {
    throw new Error(
      "defaultOrigin is required when allowedLinkPrefixes or allowedImagePrefixes are provided",
    );
  }

  const config: HardenConfig = {
    defaultOrigin: validDefaultOrigin,
    allowedLinkPrefixes: frozenLinkPrefixes,
    allowedImagePrefixes: frozenImagePrefixes,
    allowDataImages,
    allowBlob,
    allowedProtocols: normalizedAllowedProtocols,
    blockedImageClass,
    blockedLinkClass,
    linkBlockPolicy,
    imageBlockPolicy,
  };

  return (tree: HastRoot): HastRoot => {
    // Strip null/undefined children and materialize nodes in a single pass
    // (handles malformed streaming ASTs as well as frozen/Proxy/getter/TOCTOU nodes).
    return hardenTree(tree, config) as HastRoot;
  };
}

interface TraversalFrame {
  container: ParentContainer;
  index: number;
  hasRemovals: boolean;
  inForeignContent: boolean;
  inMathML: boolean;
  inSvg: boolean;
  svgBrokenOut: SvgBreakoutState | null;
}

function pushChildContainers(
  stack: TraversalFrame[],
  node: unknown,
  inForeignContent: boolean,
  inMathML: boolean,
  inSvg: boolean,
  svgBrokenOut: SvgBreakoutState | null,
  visited: WeakSet<object>,
): void {
  if (!node || typeof node !== "object") return;
  const obj = node as Record<string, unknown>;
  // Push <template>.content first so children are processed before template content (LIFO)
  const rawContent = safeGet(obj, "content");
  if (rawContent && typeof rawContent === "object" && !visited.has(rawContent)) {
    visited.add(rawContent);
    const contentChildren = snapshotChildrenArray(
      safeGet(rawContent, "children"),
    );
    if (contentChildren !== null) {
      const plainContent: ParentContainer & { type: "root" } = {
        type: "root",
        children: contentChildren,
      };
      visited.add(plainContent);
      setPlainProperty(obj, "content", plainContent);
      stack.push({
        container: plainContent,
        index: 0,
        hasRemovals: false,
        inForeignContent,
        inMathML,
        inSvg,
        svgBrokenOut,
      });
    }
  }
  if (!visited.has(obj)) {
    const rawChildren = safeGet(obj, "children");
    const plainChildren = snapshotChildrenArray(rawChildren);
    if (plainChildren !== null) {
      visited.add(obj);
      // Write materialized plain children array back onto container (handles getters & null stripping)
      const wroteBack = setPlainProperty(obj, "children", plainChildren);
      const container: ParentContainer = wroteBack
        ? (obj as unknown as ParentContainer)
        : { children: plainChildren };
      stack.push({
        container,
        index: 0,
        hasRemovals: false,
        inForeignContent,
        inMathML,
        inSvg,
        svgBrokenOut,
      });
    }
  }
}

function isPlainWritableDataKey(obj: object, key: string): boolean {
  const desc = Object.getOwnPropertyDescriptor(obj, key);
  if (!desc) return true;
  return "value" in desc && !desc.get && !desc.set && Boolean(desc.writable);
}

function canMutateRootInPlace(node: object): boolean {
  try {
    if (
      !Object.isExtensible(node) ||
      Object.getPrototypeOf(node) !== Object.prototype
    ) {
      return false;
    }
    for (const key of [
      "type",
      "tagName",
      "properties",
      "children",
      "content",
      "value",
      "name",
      "attributes",
    ]) {
      if (!isPlainWritableDataKey(node, key)) {
        return false;
      }
    }
    return true;
  } catch {
    return false;
  }
}

function materializeTemplateContent(
  rawContent: unknown,
): (ParentContainer & { type: "root" }) | null {
  if (!rawContent || typeof rawContent !== "object") return null;
  const contentChildren = snapshotChildrenArray(
    safeGet(rawContent, "children"),
  );
  if (contentChildren === null) return null;
  return { type: "root", children: contentChildren };
}

function hardenTree(tree: HastNodes, config: HardenConfig): HastNodes {
  const visited = new WeakSet<object>();
  const visitedContainers = new WeakSet<object>();
  const stack: TraversalFrame[] = [];

  if (!tree || typeof tree !== "object") {
    return tree;
  }

  // Always materialize a fresh plain root node (defeating Proxy-wrapped roots)
  // and return it; sync sanitized fields back onto `tree` when `canMutateRootInPlace(tree)`
  // holds so direct callers ignoring the return value continue to see the hardened tree.
  let rootNode: HastNodes;
  const rawRootType = safeGet(tree, "type");
  const rootType = typeof rawRootType === "string" ? rawRootType : "";
  const syncBack = canMutateRootInPlace(tree);

  if (
    rootType === "raw" ||
    rootType === "comment" ||
    (rootType && MDX_EXPRESSION_TYPES.has(rootType))
  ) {
    if (syncBack) {
      setPlainProperty(tree, "type", rootType);
      setPlainProperty(tree, "value", "");
    }
    return { type: "root", children: [] };
  }

  if (rootType === "text") {
    const rawVal = safeGet(tree, "value");
    const safeText = typeof rawVal === "string" ? rawVal : "";
    if (syncBack) {
      setPlainProperty(tree, "type", "text");
      setPlainProperty(tree, "value", safeText);
    }
    return { type: "text", value: safeText };
  }

  if (rootType && MDX_JSX_ELEMENT_TYPES.has(rootType)) {
    visitedContainers.add(tree);
    const rawName = safeGet(tree, "name");
    rootNode = {
      type: rootType,
      name: rawName === undefined ? null : rawName,
      attributes: snapshotMdxAttributes(safeGet(tree, "attributes")),
      children: snapshotChildrenArray(safeGet(tree, "children")) ?? [],
    } as unknown as HastNodes;
    const action = processMdxJsxNode(
      rootNode as unknown as MdxJsxElementLike,
      -1,
      null,
      config,
      false,
      false,
      false,
    );
    if (action === "continue") {
      const rootMathML = nextMathMLState(rootNode, false);
      const rootSvg = nextSvgState(rootNode, false, rootMathML);
      pushChildContainers(
        stack,
        rootNode,
        isForeignContentTag(rootNode),
        rootMathML,
        rootSvg,
        nextSvgBreakoutState(rootNode, false, rootSvg, null),
        visited,
      );
    }
  } else if (rootType === "element") {
    visitedContainers.add(tree);
    const rawTag = safeGet(tree, "tagName");
    const cloned: Record<string, unknown> = {
      type: "element",
      tagName: rawTag,
      properties: snapshotProperties(safeGet(tree, "properties")),
      children: snapshotChildrenArray(safeGet(tree, "children")) ?? [],
    };
    if (typeof rawTag === "string" && asciiToLowerCase(rawTag) === "template") {
      const plainContent = materializeTemplateContent(safeGet(tree, "content"));
      if (plainContent) {
        cloned.content = plainContent;
      }
    }
    rootNode = cloned as unknown as HastNodes;
    const action = processElementNode(
      rootNode as Element,
      -1,
      null,
      config,
      false,
      false,
      false,
      null,
    );
    if (action === "continue") {
      const rootMathML = nextMathMLState(rootNode, false);
      const rootSvg = nextSvgState(rootNode, false, rootMathML);
      pushChildContainers(
        stack,
        rootNode,
        isForeignContentTag(rootNode),
        rootMathML,
        rootSvg,
        nextSvgBreakoutState(rootNode, false, rootSvg, null),
        visited,
      );
    }
  } else {
    visitedContainers.add(tree);
    const plainChildren = snapshotChildrenArray(safeGet(tree, "children"));
    const rawVal = safeGet(tree, "value");
    const cloned: Record<string, unknown> = {
      type: rootType || "root",
    };
    if (plainChildren !== null) {
      cloned.children = plainChildren;
    }
    if (typeof rawVal === "string") {
      cloned.value = rawVal;
    }
    rootNode = cloned as unknown as HastNodes;
    pushChildContainers(stack, rootNode, false, false, false, null, visited);
  }

  while (stack.length > 0) {
    const frame = stack[stack.length - 1];
    if (frame.index >= frame.container.children.length) {
      if (frame.hasRemovals) {
        const children = frame.container.children;
        let writeIdx = 0;
        for (let r = 0; r < children.length; r++) {
          const kept = children[r];
          if (kept !== null) {
            children[writeIdx++] = kept;
          }
        }
        children.length = writeIdx;
      }
      stack.pop();
      continue;
    }

    const idx = frame.index;
    const node = frame.container.children[idx] as HastNodes;

    if (!node || typeof node !== "object") {
      frame.container.children[idx] = null;
      frame.hasRemovals = true;
      frame.index++;
      continue;
    }

    // Read node.type ONCE to defeat TOCTOU getters/Proxies
    const rawNodeType = safeGet(node, "type");
    const nodeType = typeof rawNodeType === "string" ? rawNodeType : "";

    // Drop unparsed HAST raw nodes, HTML comments (preventing comment mXSS breakouts),
    // and MDX expression/ESM nodes
    if (
      nodeType === "raw" ||
      nodeType === "comment" ||
      (nodeType && MDX_EXPRESSION_TYPES.has(nodeType))
    ) {
      frame.container.children[idx] = null;
      frame.hasRemovals = true;
      frame.index++;
      continue;
    }

    if (nodeType === "text") {
      const textVal = safeGet(node, "value");
      const safeText = typeof textVal === "string" ? textVal : "";
      frame.container.children[idx] = { type: "text", value: safeText };
      frame.index++;
      continue;
    }

    if (nodeType && MDX_JSX_ELEMENT_TYPES.has(nodeType)) {
      if (visitedContainers.has(node)) {
        frame.container.children[idx] = null;
        frame.hasRemovals = true;
        frame.index++;
        continue;
      }
      visitedContainers.add(node);
      // Unconditionally materialize into a fresh plain MDX JSX object
      const rawName = safeGet(node, "name");
      const targetMdx: MdxJsxElementLike = {
        type: nodeType,
        name: (rawName === undefined ? null : rawName) as string | null,
        attributes: snapshotMdxAttributes(safeGet(node, "attributes")),
        children: snapshotChildrenArray(safeGet(node, "children")) ?? [],
      };
      frame.container.children[idx] = targetMdx;
      const action = processMdxJsxNode(
        targetMdx,
        idx,
        frame.container,
        config,
        frame.inForeignContent,
        frame.inMathML,
        frame.inSvg,
        frame.svgBrokenOut,
      );
      if (action === "remove") {
        frame.container.children[idx] = null;
        frame.hasRemovals = true;
        frame.index++;
        continue;
      }
      frame.index++;
      if (action === "continue") {
        const current = frame.container.children[idx];
        const childForeign =
          frame.inForeignContent || isForeignContentTag(current);
        const childMathML = nextMathMLState(current, frame.inMathML, frame.inSvg);
        const childSvg = nextSvgState(current, frame.inSvg, childMathML);
        const childSvgBrokenOut = nextSvgBreakoutState(
          current,
          frame.inSvg,
          childSvg,
          frame.svgBrokenOut,
        );
        pushChildContainers(
          stack,
          current,
          childForeign,
          childMathML,
          childSvg,
          childSvgBrokenOut,
          visited,
        );
      }
      continue;
    }

    if (nodeType === "element") {
      if (visitedContainers.has(node)) {
        frame.container.children[idx] = null;
        frame.hasRemovals = true;
        frame.index++;
        continue;
      }
      visitedContainers.add(node);
      // Unconditionally materialize into a fresh plain HAST element object
      const rawTag = safeGet(node, "tagName");
      const cloned: Record<string, unknown> = {
        type: "element",
        tagName: rawTag,
        properties: snapshotProperties(safeGet(node, "properties")),
        children: snapshotChildrenArray(safeGet(node, "children")) ?? [],
      };
      if (typeof rawTag === "string" && asciiToLowerCase(rawTag) === "template") {
        const plainContent = materializeTemplateContent(safeGet(node, "content"));
        if (plainContent) {
          cloned.content = plainContent;
        }
      }
      const targetNode = cloned as unknown as Element;
      frame.container.children[idx] = targetNode;
      const action = processElementNode(
        targetNode,
        idx,
        frame.container,
        config,
        frame.inForeignContent,
        frame.inMathML,
        frame.inSvg,
        frame.svgBrokenOut,
      );
      if (action === "remove") {
        frame.container.children[idx] = null;
        frame.hasRemovals = true;
        frame.index++;
        continue;
      }
      frame.index++;
      if (action === "continue") {
        const current = frame.container.children[idx];
        const childForeign =
          frame.inForeignContent || isForeignContentTag(current);
        const childMathML = nextMathMLState(current, frame.inMathML, frame.inSvg);
        const childSvg = nextSvgState(current, frame.inSvg, childMathML);
        const childSvgBrokenOut = nextSvgBreakoutState(
          current,
          frame.inSvg,
          childSvg,
          frame.svgBrokenOut,
        );
        // Descend into the current node at idx (which may be a replacement <span>/<g>/<mrow>)
        pushChildContainers(
          stack,
          current,
          childForeign,
          childMathML,
          childSvg,
          childSvgBrokenOut,
          visited,
        );
      }
      continue;
    }

    // Unknown node type: unconditionally materialize into a fresh plain object
    if (visitedContainers.has(node)) {
      frame.container.children[idx] = null;
      frame.hasRemovals = true;
      frame.index++;
      continue;
    }
    const plainChildren = snapshotChildrenArray(safeGet(node, "children"));
    const rawVal = safeGet(node, "value");
    const clonedUnknown: Record<string, unknown> = {
      type: nodeType || "unknown",
    };
    if (plainChildren !== null) {
      visitedContainers.add(node);
      clonedUnknown.children = plainChildren;
    }
    if (typeof rawVal === "string") {
      clonedUnknown.value = rawVal;
    }
    frame.container.children[idx] = clonedUnknown;
    frame.index++;
    if (plainChildren !== null) {
      pushChildContainers(
        stack,
        clonedUnknown,
        frame.inForeignContent,
        frame.inMathML,
        frame.inSvg,
        frame.svgBrokenOut,
        visited,
      );
    }
  }

  if (syncBack) {
    const src = rootNode as unknown as Record<string, unknown>;
    for (const key of [
      "type",
      "tagName",
      "properties",
      "children",
      "content",
      "value",
      "name",
      "attributes",
    ]) {
      if (key in src) {
        setPlainProperty(tree, key, src[key]);
      } else if (key === "content" || key === "children") {
        try {
          if (key in (tree as object)) {
            delete (tree as unknown as Record<string, unknown>)[key];
          }
        } catch {
          // Ignore Proxy deleteProperty traps or non-configurable properties
        }
      }
    }
  }

  return rootNode;
}
