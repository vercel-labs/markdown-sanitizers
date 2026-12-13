# rehype-harden

## 1.1.12

### Patch Changes

- 3e8cf9e: Preserve safe document-relative URLs (such as `docs/guide.md`, `a.md#heading`, `?q=1`, `./a.md`, and `../b/c.md`) relative to the current page when wildcard prefixes are enabled without `defaultOrigin`.

## 1.1.11

### Patch Changes

- f6573cd: Additional defense-in-depth hardening and expanded test coverage across URL normalization, CSS and DOM/MDX sanitization, Markdown serialization, and React 19 rendering consistency.

## 1.1.10

### Patch Changes

- 624c381: Add structured fuzzing suites across all packages and apply defense-in-depth hardening across URL normalization, CSS/DOM/MDX sanitization, Markdown serialization, and React 19 rendering, while splitting large source and test modules into focused files.

## 1.1.9

### Patch Changes

- fc55664: Preserve the resolved path for relative URLs whose normalized pathname begins with an empty segment (for example `/.//foo/bar` or `/a/..//foo/bar`). These are now emitted as `/.//foo/bar` so that they keep resolving to the same path on the same origin.

## 1.1.8

### Patch Changes

- 8364805: Add configurable block policies for links and images (indicator, text-only, remove)
- 6143737: Handle undefined/null nodes in AST children from streaming markdown parsers

## 1.1.7

### Patch Changes

- 9644f0f: Allow relative URLs

## 1.1.6

### Patch Changes

- 10e0fba: Declare rehype-harden as type: module
- f3cecdc: unist-util-visit declared as a dependency in rehype-harden
- ce4e3a7: Add support for blob prefix urls
- 4f54409: Add support for allowedProtocols

## 1.1.5

### Patch Changes

- 7f33ff3: Allow for anchor links without specifying a default origin

## 1.1.4

### Patch Changes

- d110a86: Add allowDataImages prop
- cf5b5bb: Allow non-malicious links starting with hash

## 1.1.3

### Patch Changes

- 29b9d68: fix: correct typos in comments for clarity
- 20d14e4: fix: allow mailto links in standard configuration

## 1.1.2

### Patch Changes

- 9c62787: fix: publish configuration

## 1.1.1

### Patch Changes

- dc959d1: chore: Fix README title

## 1.1.0

### Minor Changes

- 4228f02: feat: Use a rehype plugin to run sanitization logic
