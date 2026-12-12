# Reference Link and Autolink Edge Cases

## Reference links across block boundaries
[click here][ref1]

> [ref1]: https://evil.com/in-blockquote

- [click list][ref2]
  [ref2]: https://evil.com/in-list

## Collapsed, shortcut, and case-insensitive references
[Ref Three][]
[REF THREE]
[ref three]: https://evil.com/case-fold "Title"

[multi
line
ref]: https://evil.com/multiline

Use [multi
line
ref].

## Duplicate and shadowed reference definitions
[dup]: https://example.com/safe
[dup]: https://evil.com/shadow

[Link to dup][dup]

[dup2]: https://evil.com/first
[dup2]: https://example.com/second

[Link to dup2][dup2]

## Autolinks and bare URLs
<https://evil.com/autolink>
<http://evil.com/http-auto>
<ftp://evil.com/ftp-auto>
<javascript:alert(1)>
<data:text/html,<script>alert(1)</script>>

Plain bare URL https://evil.com/bare and www.evil.com/www-bare.

## Nested brackets and link-in-link attempts
[[inner](https://evil.com/inner)](https://example.com/outer)
[![img](https://evil.com/nested.png)](https://example.com/wrap)
[![safe-img](https://images.com/ok.png)](https://evil.com/wrap-bad)
[text [bracket] more](https://evil.com/brackets)
[text (paren)](https://evil.com/path(1)end)
[text](<https://evil.com/angle path>)
![img](<https://evil.com/angle img.png>)
