---
"markdown-to-markdown-sanitizer": patch
---

Strip fenced code block language identifiers that common Git platforms render/execute as diagrams, maps, 3D models, or math widgets by default (`mermaid`, `plantuml`, `geojson`, `topojson`, `stl`, `math`, `katex`, `latex`, `tex`, `svg`, and GitLab Kroki diagram formats — exported as `DEFAULT_BLOCKED_CODE_BLOCK_LANGUAGES`).

Because third-party platforms execute these blocks instead of rendering them as inert code text, URLs embedded inside them can bypass `allowedImagePrefixes`, `allowedLinkPrefixes`, and `urlMaxLength`. By default, matching blocks are now emitted as plain untagged code blocks (```` ``` ````) while preserving their text content and leaving standard programming and markup languages untouched.

Added an optional `allowedCodeBlockLanguages?: string[]` option for explicit control:
- Omit to use the safe default above.
- Pass an explicit list of language identifiers (case-insensitive) to allow only those languages (for example, `["typescript", "json", "mermaid"]`).
- Pass `["*"]` to preserve all sanitized language identifiers (restoring previous behavior), or `[]` to strip all code block languages.
