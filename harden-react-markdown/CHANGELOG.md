# harden-react-markdown

## 1.1.12

### Patch Changes

- Updated dependencies [3e8cf9e]
  - rehype-harden@1.1.12

## 1.1.11

### Patch Changes

- f6573cd: Additional defense-in-depth hardening and expanded test coverage across URL normalization, CSS and DOM/MDX sanitization, Markdown serialization, and React 19 rendering consistency.
- Updated dependencies [f6573cd]
  - rehype-harden@1.1.11

## 1.1.10

### Patch Changes

- 624c381: Add structured fuzzing suites across all packages and apply defense-in-depth hardening across URL normalization, CSS/DOM/MDX sanitization, Markdown serialization, and React 19 rendering, while splitting large source and test modules into focused files.
- Updated dependencies [624c381]
  - rehype-harden@1.1.10

## 1.1.9

### Patch Changes

- fc55664: Preserve the resolved path for relative URLs whose normalized pathname begins with an empty segment (for example `/.//foo/bar` or `/a/..//foo/bar`). These are now emitted as `/.//foo/bar` so that they keep resolving to the same path on the same origin.
- Updated dependencies [fc55664]
  - rehype-harden@1.1.9

## 1.1.8

### Patch Changes

- 8364805: Add configurable block policies for links and images (indicator, text-only, remove)
- Updated dependencies [8364805]
- Updated dependencies [6143737]
  - rehype-harden@1.1.8

## 1.1.7

### Patch Changes

- Updated dependencies [9644f0f]
  - rehype-harden@1.1.7

## 1.1.6

### Patch Changes

- 10e0fba: Declare rehype-harden as type: module
- f3cecdc: unist-util-visit declared as a dependency in rehype-harden
- ce4e3a7: Add support for blob prefix urls
- 4f54409: Add support for allowedProtocols
- e00c8c6: Ensure `harden` plugin comes at the end so that additional nodes coming from plugins like rehype-raw are also sanitized.
- Updated dependencies [10e0fba]
- Updated dependencies [f3cecdc]
- Updated dependencies [ce4e3a7]
- Updated dependencies [4f54409]
  - rehype-harden@1.1.6

## 1.1.5

### Patch Changes

- Updated dependencies [7f33ff3]
  - rehype-harden@1.1.5

## 1.1.4

### Patch Changes

- d110a86: Add allowDataImages prop
- cf5b5bb: Allow non-malicious links starting with hash
- Updated dependencies [d110a86]
- Updated dependencies [cf5b5bb]
  - rehype-harden@1.1.4

## 1.1.3

### Patch Changes

- 20d14e4: fix: allow mailto links in standard configuration
- Updated dependencies [29b9d68]
- Updated dependencies [20d14e4]
  - rehype-harden@1.1.3

## 1.1.2

### Patch Changes

- 9c62787: fix: publish configuration
- Updated dependencies [9c62787]
  - rehype-harden@1.1.2

## 1.1.1

### Patch Changes

- Updated dependencies [dc959d1]
  - rehype-harden@1.1.1

## 1.1.0

### Minor Changes

- 4228f02: feat: Use a rehype plugin to run sanitization logic

### Patch Changes

- Updated dependencies [4228f02]
  - rehype-harden@1.1.0
