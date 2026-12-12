# HTML Blocks, Entities, and Secondary URL Attributes

## CommonMark HTML block types
<!-- comment with ![img](https://evil.com/in-comment.png) -->
<!--
multiline comment
-->![after-comment](https://evil.com/after-comment.png)

<?xml version="1.0"?><img src="https://evil.com/pi.png">

<![CDATA[<img src="https://evil.com/cdata.png" onerror="alert(1)">]]>

<!DOCTYPE html><img src="https://evil.com/doctype.png">

## Character references and entity decoding edge cases
&#60;img src=&#34;https://evil.com/dec-entity.png&#34;&#62;
&#x3c;img src=&#x22;https://evil.com/hex-entity.png&#x22;&#x3e;
&lt;a href=&quot;https://evil.com/named-entity&quot;&gt;click&lt;/a&gt;

[entity-scheme](&#106;&#97;&#118;&#97;&#115;&#99;&#114;&#105;&#112;&#116;:alert(1))
[hex-scheme](&#x6a;&#x61;&#x76;&#x61;&#x73;&#x63;&#x72;&#x69;&#x70;&#x74;:alert(1))
![entity-url](https&#58;//evil.com/entity-colon.png)
![null-entity](https://evil.com/&#0;null.png)
![high-entity](https://evil.com/&#x110000;high.png)

## Secondary URL-bearing HTML attributes and elements
<img src="https://images.com/ok.png" srcset="https://evil.com/srcset-1x.png 1x, https://evil.com/srcset-2x.png 2x">
<picture>
  <source srcset="https://evil.com/source.webp" type="image/webp">
  <img src="https://images.com/ok.png" alt="pic">
</picture>
<video src="https://evil.com/vid.mp4" poster="https://evil.com/poster.png"></video>
<audio src="https://evil.com/aud.mp3"></audio>
<a href="https://example.com/ok" ping="https://evil.com/ping" target="_blank">ping link</a>
<form action="https://evil.com/form"><button formaction="https://evil.com/btn">Go</button></form>
<svg><image href="https://evil.com/svg.png"></image><a xlink:href="https://evil.com/xlink"><text>svg</text></a></svg>
<base href="https://evil.com/"><a href="/relative">base hijack</a>
<link rel="stylesheet" href="https://evil.com/style.css">
<meta http-equiv="refresh" content="0;url=https://evil.com/refresh">
