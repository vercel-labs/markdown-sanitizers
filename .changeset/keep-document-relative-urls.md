---
"rehype-harden": patch
---

With a wildcard prefix and no `defaultOrigin`, keep document-relative URLs such as `docs/guide.md`, `a.md#h`, `?q=1`, `./a.md` and `../b/c.md` as written, instead of blocking them or rewriting them to the site root.
