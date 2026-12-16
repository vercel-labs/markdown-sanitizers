# markdown-to-markdown-sanitizer

## 1.1.7

### Patch Changes

- 05d2734: Strip fenced code block language identifiers that common Git platforms render/execute as diagrams, maps, 3D models, or math widgets by default (`mermaid`, `plantuml`, `geojson`, `topojson`, `stl`, `math`, `katex`, `latex`, `tex`, `svg`, and GitLab Kroki diagram formats — exported as `DEFAULT_BLOCKED_CODE_BLOCK_LANGUAGES`).

  Because third-party platforms execute these blocks instead of rendering them as inert code text, URLs embedded inside them can bypass `allowedImagePrefixes`, `allowedLinkPrefixes`, and `urlMaxLength`. By default, matching blocks are now emitted as plain untagged code blocks (` ``` `) while preserving their text content and leaving standard programming and markup languages untouched.

  Added an optional `allowedCodeBlockLanguages?: string[]` option for explicit control:

  - Omit to use the safe default above.
  - Pass an explicit list of language identifiers (case-insensitive) to allow only those languages (for example, `["typescript", "json", "mermaid"]`).
  - Pass `["*"]` to preserve all sanitized language identifiers (restoring previous behavior), or `[]` to strip all code block languages.

## 1.1.6

### Patch Changes

- f6573cd: Additional defense-in-depth hardening and expanded test coverage across URL normalization, CSS and DOM/MDX sanitization, Markdown serialization, and React 19 rendering consistency.

## 1.1.5

### Patch Changes

- 624c381: Add structured fuzzing suites across all packages and apply defense-in-depth hardening across URL normalization, CSS/DOM/MDX sanitization, Markdown serialization, and React 19 rendering, while splitting large source and test modules into focused files.

## 1.1.4

### Patch Changes

- ac4c72b: Additional hardening for DOM-to-Markdown serialization, URL normalization, dependency updates, and expanded test coverage.

## 1.1.3

### Patch Changes

- cf5b5bb: Allow non-malicious links starting with hash

## 1.1.2

### Patch Changes

- 20d14e4: fix: allow mailto links in standard configuration

## 1.1.1

### Patch Changes

- 9c62787: fix: publish configuration
