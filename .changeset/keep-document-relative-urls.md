---
"rehype-harden": patch
---

Preserve safe document-relative URLs (such as `docs/guide.md`, `a.md#heading`, `?q=1`, `./a.md`, and `../b/c.md`) relative to the current page when wildcard prefixes are enabled without `defaultOrigin`.
