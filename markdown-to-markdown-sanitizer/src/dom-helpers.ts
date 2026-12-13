export interface DomLikeNode {
  nodeName: string;
  nodeType?: number;
  parentNode?: DomLikeNode | null;
  previousSibling?: DomLikeNode | null;
  nextSibling?: DomLikeNode | null;
  firstChild?: DomLikeNode | null;
  childNodes?: ArrayLike<DomLikeNode>;
  rows?: ArrayLike<DomLikeNode>;
  textContent?: string | null;
  nodeValue?: string | null;
  getAttribute?: (name: string) => string | null;
}

export const SAFE_FENCE_ANCESTORS = new Set(["BODY", "DIV", "BLOCKQUOTE"]);

export const TRANSPARENT_INLINE_TAGS = new Set([
  "SPAN",
  "SUB",
  "SUP",
  "INS",
  "Q",
  "TT",
  "SAMP",
  "KBD",
  "VAR",
  "DETAILS",
  "SUMMARY",
]);

export const HEADING_TAGS = new Set(["H1", "H2", "H3", "H4", "H5", "H6"]);

export function findAncestor(
  node: DomLikeNode | null | undefined,
  tagName: string,
): DomLikeNode | null {
  let current = node?.parentNode ?? null;
  while (current) {
    if (current.nodeName === tagName) {
      return current;
    }
    current = current.parentNode ?? null;
  }
  return null;
}

export function hasAncestor(
  node: DomLikeNode | null | undefined,
  tagNames: Set<string>,
): boolean {
  let current = node?.parentNode ?? null;
  while (current) {
    if (tagNames.has(current.nodeName)) {
      return true;
    }
    current = current.parentNode ?? null;
  }
  return false;
}

const firstDomRowCache = new WeakMap<DomLikeNode, DomLikeNode | null>();
const tableHeadingCache = new WeakMap<DomLikeNode, boolean>();

export function rowHasCells(tr: DomLikeNode): boolean {
  let cell = tr.firstChild ?? null;
  while (cell) {
    if (
      cell.nodeType === 1 &&
      (cell.nodeName === "TD" || cell.nodeName === "TH")
    ) {
      return true;
    }
    cell = cell.nextSibling ?? null;
  }
  return false;
}

export function sectionHasNonEmptyRow(section: DomLikeNode): boolean {
  let row = section.firstChild ?? null;
  while (row) {
    if (row.nodeType === 1 && row.nodeName === "TR" && rowHasCells(row)) {
      return true;
    }
    row = row.nextSibling ?? null;
  }
  return false;
}

function isFirstTbody(element: DomLikeNode): boolean {
  if (element.nodeName !== "TBODY") {
    return false;
  }
  let prev = element.previousSibling ?? null;
  while (prev) {
    if (prev.nodeType === 1) {
      const name = prev.nodeName;
      if (name === "CAPTION" || name === "COLGROUP") {
        prev = prev.previousSibling ?? null;
        continue;
      }
      if (
        (name === "THEAD" || name === "TBODY" || name === "TFOOT") &&
        !sectionHasNonEmptyRow(prev)
      ) {
        prev = prev.previousSibling ?? null;
        continue;
      }
      return false;
    }
    prev = prev.previousSibling ?? null;
  }
  return true;
}

export function getFirstDomRowOfTable(
  table: DomLikeNode | null,
): DomLikeNode | null {
  if (!table) {
    return null;
  }
  if (firstDomRowCache.has(table)) {
    return firstDomRowCache.get(table) ?? null;
  }
  let found: DomLikeNode | null = null;
  let child = table.firstChild ?? null;
  while (child && !found) {
    if (child.nodeType === 1) {
      if (child.nodeName === "TR" && rowHasCells(child)) {
        found = child;
        break;
      }
      if (
        child.nodeName === "THEAD" ||
        child.nodeName === "TBODY" ||
        child.nodeName === "TFOOT"
      ) {
        let row = child.firstChild ?? null;
        while (row) {
          if (row.nodeType === 1 && row.nodeName === "TR" && rowHasCells(row)) {
            found = row;
            break;
          }
          row = row.nextSibling ?? null;
        }
      }
    }
    child = child.nextSibling ?? null;
  }
  firstDomRowCache.set(table, found);
  return found;
}

export function isHeadingRow(tr: DomLikeNode | null | undefined): boolean {
  if (!tr || !tr.parentNode) {
    return false;
  }
  let hasAnyElementCell = false;
  let allTh = true;
  let cell = tr.firstChild ?? null;
  while (cell) {
    if (cell.nodeType === 1) {
      hasAnyElementCell = true;
      if (cell.nodeName !== "TH") {
        allTh = false;
      }
    }
    cell = cell.nextSibling ?? null;
  }
  if (!hasAnyElementCell) {
    return false;
  }
  const parentNode = tr.parentNode;
  const table =
    parentNode.nodeName === "TABLE" ? parentNode : parentNode.parentNode ?? null;
  if (!table || table.nodeName !== "TABLE") {
    return false;
  }
  if (getFirstDomRowOfTable(table) !== tr) {
    return false;
  }
  if (parentNode.nodeName === "THEAD") {
    return true;
  }
  if (parentNode.nodeName === "TABLE" || isFirstTbody(parentNode)) {
    return allTh;
  }
  return false;
}

export function tableHasHeadingRow(table: DomLikeNode | null): boolean {
  if (!table) {
    return false;
  }
  const cached = tableHeadingCache.get(table);
  if (cached !== undefined) {
    return cached;
  }
  const result = isHeadingRow(getFirstDomRowOfTable(table));
  tableHeadingCache.set(table, result);
  return result;
}

export function canUseFencedCodeBlock(
  node: DomLikeNode | null | undefined,
): boolean {
  let current = node?.parentNode ?? null;
  while (current && current.nodeType === 1) {
    if (current.nodeName === "BODY") {
      return true;
    }
    if (!SAFE_FENCE_ANCESTORS.has(current.nodeName)) {
      return false;
    }
    current = current.parentNode ?? null;
  }
  return true;
}

export function hasInlineCodeInDom(
  root: DomLikeNode | null | undefined,
): boolean {
  if (!root) {
    return false;
  }
  const stack: Array<{ node: DomLikeNode; inPre: boolean }> = [
    { node: root, inPre: false },
  ];
  while (stack.length > 0) {
    const item = stack.pop()!;
    let child = item.node.firstChild ?? null;
    while (child) {
      if (child.nodeType === 1) {
        if (child.nodeName === "PRE") {
          if (!canUseFencedCodeBlock(child)) {
            return true;
          }
          // Standalone fenced <pre> does not emit inline code spans
        } else if (child.nodeName === "CODE") {
          if (!item.inPre) {
            return true;
          }
        } else {
          stack.push({ node: child, inPre: item.inPre });
        }
      }
      child = child.nextSibling ?? null;
    }
  }
  return false;
}

export function isInsideHeadedTableCell(
  node: DomLikeNode | null | undefined,
): boolean {
  let inCell = false;
  let current = node?.parentNode ?? null;
  while (current) {
    if (current.nodeName === "TD" || current.nodeName === "TH") {
      inCell = true;
    } else if (current.nodeName === "TABLE" && inCell) {
      if (tableHasHeadingRow(current)) {
        return true;
      }
    }
    current = current.parentNode ?? null;
  }
  return false;
}

const VOID_OR_MEANINGFUL_TAGS = new Set([
  "IMG",
  "BR",
  "HR",
  "A",
  "TABLE",
  "THEAD",
  "TBODY",
  "TFOOT",
  "TR",
  "TD",
  "TH",
  "PRE",
]);

const BLANK_REMOVABLE_TAGS = new Set([
  "SPAN",
  "DIV",
  "INS",
  "SUB",
  "SUP",
  "Q",
  "TT",
  "SAMP",
  "KBD",
  "VAR",
  "DETAILS",
  "SUMMARY",
  "STRONG",
  "B",
  "EM",
  "I",
  "DEL",
  "S",
  "STRIKE",
  "CODE",
]);

const BLOCK_OR_BOUNDARY_TAGS = new Set([
  "BODY",
  "P",
  "DIV",
  "BLOCKQUOTE",
  "PRE",
  "H1",
  "H2",
  "H3",
  "H4",
  "H5",
  "H6",
  "UL",
  "OL",
  "LI",
  "TABLE",
  "THEAD",
  "TBODY",
  "TFOOT",
  "TR",
  "TD",
  "TH",
  "DL",
  "DT",
  "DD",
  "HR",
  "BR",
  "IMG",
]);

const DELIMITER_INLINE_TAGS = new Set(["STRONG", "B", "EM", "I", "A"]);
const STRIKETHROUGH_DOM_TAGS = new Set(["DEL", "S", "STRIKE"]);

function isMeaningfulElement(el: Element): boolean {
  if (el.nodeName === "IMG") {
    return Boolean((el.getAttribute("src") ?? "").trim());
  }
  if (el.nodeName === "A") {
    return Boolean((el.getAttribute("href") ?? "").trim());
  }
  return VOID_OR_MEANINGFUL_TAGS.has(el.nodeName);
}

const TRIMMING_DELIMITER_TAGS = new Set([
  "STRONG",
  "B",
  "EM",
  "I",
  "DEL",
  "S",
  "STRIKE",
]);

const STRONG_TAGS = new Set(["STRONG", "B"]);
const EM_TAGS = new Set(["EM", "I"]);

function getInlineFormattingGroup(
  tagName: string,
): "em" | "strong" | "del" | null {
  if (EM_TAGS.has(tagName)) return "em";
  if (STRONG_TAGS.has(tagName)) return "strong";
  if (STRIKETHROUGH_DOM_TAGS.has(tagName)) return "del";
  return null;
}

export function mergeAdjacentInlineFormattingSiblings(node: Node): void {
  let child = node.firstChild;
  while (child) {
    if (child.nodeType !== 1) {
      child = child.nextSibling;
      continue;
    }
    const el = child as Element;
    const tag = el.nodeName;
    if (tag === "PRE" || tag === "CODE") {
      child = child.nextSibling;
      continue;
    }
    const group = getInlineFormattingGroup(tag);
    if (group) {
      let next = el.nextSibling;
      while (
        next &&
        next.nodeType === 1 &&
        getInlineFormattingGroup(next.nodeName) === group
      ) {
        const nextEl = next as Element;
        const afterNext = nextEl.nextSibling;
        while (nextEl.firstChild) {
          el.appendChild(nextEl.firstChild);
        }
        node.removeChild(nextEl);
        next = afterNext;
      }
    }
    mergeAdjacentInlineFormattingSiblings(el);
    child = el.nextSibling;
  }
}

export function unwrapRedundantWrappers(
  node: Node,
  strongDepth = 0,
  emDepth = 0,
  inDel = false,
  maxSameKindDepth = 2,
  hoistTarget: Node[] | null = null,
): void {
  let child = node.firstChild;
  while (child) {
    const next = child.nextSibling;
    if (child.nodeType !== 1) {
      if (hoistTarget) {
        hoistTarget.push(child);
      }
      child = next;
      continue;
    }
    const el = child as Element;
    const tag = el.nodeName;
    if (tag === "PRE" || tag === "CODE") {
      if (hoistTarget) {
        hoistTarget.push(el);
      }
      child = next;
      continue;
    }

    const isStrong = STRONG_TAGS.has(tag);
    const isEm = EM_TAGS.has(tag);
    const isDel = STRIKETHROUGH_DOM_TAGS.has(tag);
    const isEmptyAnchor = tag === "A" && !(el.getAttribute("href") ?? "").trim();
    const shouldUnwrap =
      TRANSPARENT_INLINE_TAGS.has(tag) ||
      isEmptyAnchor ||
      (isStrong && strongDepth >= maxSameKindDepth) ||
      (isEm && emDepth >= maxSameKindDepth) ||
      (isDel && inDel);

    if (shouldUnwrap) {
      if (hoistTarget) {
        // Already inside an unwrapped ancestor: collect kept descendants without mutating inner DOM
        unwrapRedundantWrappers(
          el,
          strongDepth,
          emDepth,
          inDel,
          maxSameKindDepth,
          hoistTarget,
        );
      } else {
        // Outermost unwrapped ancestor: collect all kept descendants and hoist once in O(n)
        const hoisted: Node[] = [];
        unwrapRedundantWrappers(
          el,
          strongDepth,
          emDepth,
          inDel,
          maxSameKindDepth,
          hoisted,
        );
        for (let i = 0; i < hoisted.length; i++) {
          node.insertBefore(hoisted[i], el);
        }
        node.removeChild(el);
      }
    } else {
      if (hoistTarget) {
        hoistTarget.push(el);
      }
      unwrapRedundantWrappers(
        el,
        strongDepth + (isStrong ? 1 : 0),
        emDepth + (isEm ? 1 : 0),
        inDel || isDel,
        maxSameKindDepth,
        null,
      );
    }

    child = next;
  }
}

interface SubtreeInfo {
  hasNonWsText: boolean;
  hasMeaningful: boolean;
  hasMediaOrLink: boolean;
}

export function normalizeAndPruneSubtree(node: Node): SubtreeInfo {
  let hasNonWsText = false;
  let hasMeaningful = false;
  let hasMediaOrLink = false;

  const children = Array.from(node.childNodes);
  for (const child of children) {
    if (child.nodeType === 3) {
      if (/\S/.test(child.nodeValue ?? "")) {
        hasNonWsText = true;
      }
      continue;
    }
    if (child.nodeType !== 1) continue;

    const el = child as Element;
    const tag = el.nodeName;
    if (tag === "PRE") {
      hasMeaningful = true;
      hasMediaOrLink = true;
      continue;
    }

    const sub = normalizeAndPruneSubtree(el);

    if (tag === "IMG" && !(el.getAttribute("src") ?? "").trim()) {
      el.parentNode?.removeChild(el);
      continue;
    }

    if (
      TRIMMING_DELIMITER_TAGS.has(tag) &&
      !sub.hasNonWsText &&
      !sub.hasMediaOrLink
    ) {
      el.parentNode?.removeChild(el);
      continue;
    }

    if (tag === "OL" && el.hasAttribute("start")) {
      const startVal = Number((el.getAttribute("start") ?? "").trim());
      let liCount = 0;
      for (let i = 0; i < el.children.length; i++) {
        if (el.children[i].nodeName === "LI") {
          liCount++;
        }
      }
      if (
        !Number.isFinite(startVal) ||
        startVal < 0 ||
        startVal + Math.max(0, liCount - 1) > 999_999_999
      ) {
        el.removeAttribute("start");
      }
    }

    if (
      tag === "TABLE" &&
      !tableHasHeadingRow(el as unknown as DomLikeNode) &&
      !sub.hasNonWsText &&
      !sub.hasMediaOrLink
    ) {
      el.parentNode?.removeChild(el);
      continue;
    }

    if (
      BLANK_REMOVABLE_TAGS.has(tag) &&
      !sub.hasNonWsText &&
      !sub.hasMeaningful
    ) {
      el.parentNode?.removeChild(el);
      continue;
    }

    if (sub.hasNonWsText) hasNonWsText = true;
    if (sub.hasMeaningful || isMeaningfulElement(el)) hasMeaningful = true;
    const isMediaOrLink =
      tag === "HR" ||
      (tag === "IMG" && Boolean((el.getAttribute("src") ?? "").trim())) ||
      (tag === "A" && Boolean((el.getAttribute("href") ?? "").trim()));
    if (sub.hasMediaOrLink || isMediaOrLink) hasMediaOrLink = true;
  }

  return { hasNonWsText, hasMeaningful, hasMediaOrLink };
}

const DELIMITER_OPENING_TAGS = new Set([
  "IMG",
  "A",
  "EM",
  "I",
  "STRONG",
  "B",
  "DEL",
  "S",
  "STRIKE",
]);

function hasOddTrailingBackslashes(str: string): boolean {
  let count = 0;
  for (let i = str.length - 1; i >= 0 && str[i] === "\\"; i--) {
    count++;
  }
  return count % 2 === 1;
}

export function escapeTrailingBackslashesBeforeDelimiters(node: Node): void {
  const children = Array.from(node.childNodes);
  for (let i = 0; i < children.length; i++) {
    const child = children[i];
    if (child.nodeType === 3) {
      const val = child.nodeValue ?? "";
      if (hasOddTrailingBackslashes(val)) {
        const next = child.nextSibling;
        if (
          next &&
          next.nodeType === 1 &&
          DELIMITER_OPENING_TAGS.has(next.nodeName)
        ) {
          child.nodeValue = val + "\\";
        }
      }
    } else if (child.nodeType === 1) {
      const tag = child.nodeName;
      if (tag !== "PRE" && tag !== "CODE") {
        escapeTrailingBackslashesBeforeDelimiters(child);
      }
    }
  }
}

type InlineLeafState =
  | { kind: "none" }
  | { kind: "code" }
  | { kind: "text"; value: string };

export function separateAdjacentCodeNodes(
  root: Element,
  separateAfterTrailingBackslash: boolean,
): void {
  const ownerDocument = root.ownerDocument;
  if (!ownerDocument) return;

  let lastLeaf: InlineLeafState = { kind: "none" };

  const insertSpaceIfNeeded = (el: Element): void => {
    const needsSpace =
      lastLeaf.kind === "code" ||
      (lastLeaf.kind === "text" &&
        (lastLeaf.value.endsWith("`") ||
          lastLeaf.value.endsWith("~") ||
          (separateAfterTrailingBackslash && lastLeaf.value.endsWith("\\"))));
    if (needsSpace && el.parentNode) {
      el.parentNode.insertBefore(ownerDocument.createTextNode(" "), el);
    }
  };

  const walk = (container: Node, inStrikethrough: boolean): void => {
    const children = Array.from(container.childNodes);
    for (const child of children) {
      if (child.nodeType === 3) {
        const val = child.nodeValue ?? "";
        if (val.length > 0) {
          lastLeaf =
            lastLeaf.kind === "text"
              ? { kind: "text", value: lastLeaf.value + val }
              : { kind: "text", value: val };
        }
        continue;
      }

      if (child.nodeType !== 1) {
        continue;
      }

      const el = child as Element;
      const tag = el.nodeName;

      if (tag === "PRE") {
        if (!canUseFencedCodeBlock(el as unknown as DomLikeNode)) {
          insertSpaceIfNeeded(el);
          lastLeaf = { kind: "code" };
        } else {
          lastLeaf = { kind: "none" };
        }
        continue;
      }

      if (tag === "CODE") {
        insertSpaceIfNeeded(el);
        lastLeaf = { kind: "code" };
        continue;
      }

      if (STRIKETHROUGH_DOM_TAGS.has(tag)) {
        if (inStrikethrough) {
          walk(el, true);
        } else {
          lastLeaf = { kind: "none" };
          walk(el, true);
          lastLeaf = { kind: "none" };
        }
        continue;
      }

      if (BLOCK_OR_BOUNDARY_TAGS.has(tag) || DELIMITER_INLINE_TAGS.has(tag)) {
        lastLeaf = { kind: "none" };
        if (tag !== "IMG" && tag !== "BR" && tag !== "HR") {
          walk(el, inStrikethrough);
        }
        lastLeaf = { kind: "none" };
        continue;
      }

      // Transparent inline container (e.g. <span>, <ins>, <sub>, <details>, <summary>)
      walk(el, inStrikethrough);
    }
  };

  walk(root, false);
}
