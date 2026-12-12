# Blockquote, List, and Nesting Edge Cases

## Lazy blockquote continuations
> Quoted line
![lazy](https://evil.com/lazy-quote.png)
[lazy link](https://evil.com/lazy-quote)

> > Nested quote
> > <img src="https://evil.com/nested-quote.png" onerror="alert(1)">

## Lists with embedded blocks and unusual markers
1. First item
   > Blockquote inside list with ![img](https://evil.com/list-quote.png)

   ```
   code in list
   ```

999999999. Large start number with [link](https://evil.com/large-ol)

<ol start="10" reversed value="5">
  <li value="99"><a href="https://evil.com/ol-html">Ordered HTML link</a></li>
</ol>

- Item 1
+ Item 2 with ![bad](https://evil.com/plus-list.png)
* Item 3 with [bad](https://evil.com/star-list)

## Setext headings and thematic breaks mixed with links
[Setext link](https://evil.com/setext)
===

![Setext img](https://evil.com/setext.png)
---

***
---
___

## Definition lists and details/summary elements
<dl>
  <dt>Term with <a href="https://evil.com/dt">bad link</a></dt>
  <dd>Definition with <img src="https://evil.com/dd.png" alt="dd"></dd>
</dl>

<details open>
  <summary>Click <a href="https://evil.com/summary">here</a></summary>
  <p>Hidden <img src="https://evil.com/details.png" onerror="alert(1)"></p>
</details>

<q cite="https://evil.com/cite">Quoted text</q>
<blockquote cite="https://evil.com/bq-cite"><p>Blockquote cite</p></blockquote>
