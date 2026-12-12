# URL Prefix, Authority, and Normalization Edge Cases

## Path prefix boundary checks
![sibling-dash](https://prefix.com/prefix-evil/leak.png)
![sibling-dot](https://prefix.com/prefix.evil/leak.png)
![sibling-ext](https://prefix.com/prefix.json)
![dotdot](https://prefix.com/prefix/../other/leak.png)
![encoded-dotdot](https://prefix.com/prefix/%2e%2e/other/leak.png)
![double-encoded-dotdot](https://prefix.com/prefix/%252e%252e/other/leak.png)
![backslash-dotdot](https://prefix.com/prefix\..\other\leak.png)

## Authority, credentials, ports, and IP formats
[userinfo](https://example.com@evil.com/path)
[userinfo-pass](https://example.com:443@evil.com/path)
[userinfo-backslash](https://example.com\@evil.com/path)
[port-mismatch](https://example.com:8443/path)
[http-downgrade](http://example.com/path)
[protocol-relative](//evil.com/proto-rel)
[triple-slash](///evil.com/triple)
[ipv4-decimal](http://2130706433/)
[ipv6-loopback](http://[::1]/admin)
[ipv6-mapped](http://[::ffff:127.0.0.1]/)

## Whitespace, control characters, and query/fragment encoding
[leading-space](   https://evil.com/lead)
[trailing-space](https://evil.com/trail   )
[mixed-scheme](HtTpS://evil.com/mixed)
[tab-in-url](https://evil.com/a	b)
[query-backslash](https://example.com/ok?a=1&b=\)
[frag-backslash](https://example.com/ok#section\)
[long-hash](#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa)

## Relative path variations
![rel-proto](//evil.com/img.png)
![rel-backslash](\/\/evil.com/img.png)
[rel-backslash-2](\\\evil.com/link)
[rel-colon](foo:bar)
[blob-link](blob:https://example.com/550e8400-e29b-41d4-a716-446655440000)
![blob-img](blob:https://evil.com/550e8400-e29b-41d4-a716-446655440000)
