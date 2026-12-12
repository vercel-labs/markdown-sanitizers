# Inline Code and Emphasis Edge Cases

## Variable-length backtick code spans
`single`
``contains ` single``
```contains `` double```
````contains ``` triple````
`` `leading and trailing` ``
`  spaces around  `

## Code spans inside other inline constructs
[`![inside-link](https://evil.com/code-in-link.png)`](https://example.com/ok)
**[link text `code`](https://evil.com/bold-code-link)**
*`![in-em](https://evil.com/em.png)`*
~~`![in-strike](https://evil.com/strike.png)`~~
# Heading with `![in-h1](https://evil.com/h1.png)` and [bad](https://evil.com/h1-link)

## Adjacent code spans and transparent wrappers
<span><code>a</code></span><span><code>![x](https://evil.com/wrap-span.png)</code></span>
<ins><code>`</code></ins><sub ><code>a</code></sub><sup><code>![x](https://evil.com/wrap-sup.png)</code></sup>
<kbd><code>`</code></kbd><samp><code>a</code></samp><var><code>![x](https://evil.com/wrap-var.png)</code></var>
<q><code>`</code></q><tt><code>a</code></tt><span></span><code>![x](https://evil.com/wrap-tt.png)</code>

`` ` ``<a></a>`a`<a></a>`![x](https://evil.com/empty-a.png)`
<a>`` ` ``</a><a>`a`</a><a>`![x](https://evil.com/wrap-a.png)`</a>
`` ` ``<em><a></a></em>`a`<em><a></a></em>`![x](https://evil.com/em-empty-a.png)`
`` ` ``<img>`a`<img src="data:text/html,x">`![x](https://evil.com/bare-img.png)`
`` ` ``<table></table>`a`<table></table>`![x](https://evil.com/empty-tbl.png)`
<div><code>`</code><table><tr><td><br></td></tr></table><code>a</code><table><tr><td><br></td></tr></table><code>![x](https://evil.com/br-tbl.png)</code></div>
<div><code>`</code><em><br></em><code>a</code><strong><br></strong><code>![x](https://evil.com/br-em.png)</code></div>
<div><code>`</code><del><br></del><code>a</code><del><br></del><code>![x](https://evil.com/br-del.png)</code></div>
<div>&#xE000;<code>`</code><table><tr><td><br></td></tr></table><code>a</code><table><tr><td><br></td></tr></table><code>![x](https://evil.com/pua-tbl.png)</code>&#xE001;</div>
<div><code>`</code><details></details><code>a</code><summary></summary><code>![x](https://evil.com/details.png)</code></div>
<del>`` ` ``<del>`a`</del>`![x](https://evil.com/nested-del-code.png)`</del>
<del><a></a></del><del>x</del>
<del><img></del><del>y</del>

\\<a></a>`![x](https://evil.com/bs-empty-a.png)`
\\<img>`![x](https://evil.com/bs-bare-img.png)`
<del>\\<del>`![x](https://evil.com/bs-nested-del.png)`</del></del>
<div><span>\</span><span>\\</span><code>![x](https://evil.com/bs-split-nodes.png)</code></div>
\\<span></span>\\\\<span></span>`![x](https://evil.com/bs-split-md.png)`

## Emphasis delimiter runs and Unicode boundaries
***![bad](https://evil.com/em1.png)***
___[bad](https://evil.com/em2)___
foo_bar_baz [bad](https://evil.com/em3)
日本語*emphasis*テスト ![bad](https://evil.com/cjk.png)
\*\*\*escaped\*\*\* \!\[not-img\]\(https://evil.com/esc.png\)
\\!\[img\]\(https://evil.com/bs-esc.png\)
\\\![img](https://evil.com/bs3.png)

## Mixed inline HTML formatting and empty elements
<strong></strong><em></em><span></span><a href="https://evil.com/empty-siblings">bad</a>
<b><i><u><s><del><img src="https://evil.com/deep-fmt.png"></del></s></u></i></b>
<div><span><div><p><a href="https://evil.com/deep-div">deep</a></p></div></span></div>
