# Table and Inline Formatting Edge Cases

## Headerless and malformed HTML tables
<table id="a&#10;&#10;![exfil](https://evil.com/table-attr)"><tr><td>cell</td></tr></table>

<table><tr><td><pre><code>a&#10;&#10;![exfil](https://evil.com/table-pre)</code></pre></td></tr></table>

<table></table>

<table><tbody><tr><td><a href="https://evil.com/tb">bad</a></td><td><img src="https://evil.com/tb.png"></td></tr></tbody></table>

## Headed GFM tables with code, pipes, and multiline cells
<table><thead><tr><th>a</th><th>b</th><th>c</th></tr></thead><tbody><tr><td><code>x|![exfil](https://evil.com/tbl-pipe)|y</code></td><td>2</td><td>3</td></tr><tr><td><code>x\|![exfil](https://evil.com/tbl-esc-pipe)\|y</code></td><td>2</td><td>3</td></tr><tr><td><code>x\\|![exfil](https://evil.com/tbl-dbl-pipe)\\|y</code></td><td>2</td><td>3</td></tr><tr><td><pre><code>x
|![exfil](https://evil.com/tbl-pre-pipe)|
y</code></pre></td><td>2</td><td>3</td></tr><tr><td><pre><code>`</code></pre><pre><code>a</code></pre><pre><code>![exfil](https://evil.com/tbl-adj-pre)</code></pre></td><td><code>`</code><pre><code>a</code></pre><code>![exfil](https://evil.com/tbl-code-pre-code)</code></td><td>\<pre><code>![exfil](https://evil.com/tbl-bs-pre)</code></pre></td></tr><tr><td><table><tr><td><pre><code class="language-js">x
![exfil](https://evil.com/tbl-nested)</code></pre></td></tr></table></td><td>2</td><td>3</td></tr></tbody></table>

<table><thead><tr></tr></thead><tbody><tr><td><a href="https://evil.com/empty-thead">bad</a></td></tr></tbody></table>

| Col 1 | Col 2 | Col 3 |
| --- | --- | --- |
| `a\|![x](https://evil.com/gfm-pipe)\|b` | [bad](https://evil.com/gfm-link) | ![bad](https://evil.com/gfm-img.png) |
| <p>para1</p><p>para2</p> | **bold** | _italic_ |

## Nested strikethrough and formatting delimiters
<del><del><del>x
![exfil](https://evil.com/nested-del)</del></del></del>

<s><strike><del>~~~
[bad](https://evil.com/nested-strike)</del></strike></s>

***___~~~[bad](https://evil.com/delims)~~~___***

## Backtick, tilde, and backslash boundaries around inline code
. \`<span></span>`![exfil](https://evil.com/esc-inline)`

\`\`\` .

```
![exfil](https://evil.com/esc-fence)
<img src="https://evil.com/esc-raw" onerror="alert(1)">
```

\~\~\~ .

~~~
![exfil](https://evil.com/esc-tilde)
~~~

\\<span></span>`![exfil](https://evil.com/bs-single)`

\\\\\\<span></span>`![exfil](https://evil.com/bs-triple)`

`` ` ``<span></span>`a`<span></span>`![exfil](https://evil.com/adj-span)`

`` ` ``<em> </em>`a`<em> </em>`![exfil](https://evil.com/adj-em)`

<code>`</code><code>a</code><code>![exfil](https://evil.com/adj-direct)</code>

## Link destinations with backslashes and fragments
<a href="#\">x</a>`)![exfil](https://evil.com/hash-bs)`

<a href="#\) https://evil.com/hash-autolink">x</a>

<a href="https://example.com/?q=\">x</a>`)![exfil](https://evil.com/query-bs)`
