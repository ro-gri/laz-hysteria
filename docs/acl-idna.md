# IDNA matching in ACLs

The domain matchers normalize both configured patterns and requested names using
`golang.org/x/net/idna.Lookup` (non-transitional UTS #46 lookup mapping). This
covers Punycode, Unicode, NFC, case and compatibility mappings, including
fullwidth letters and Unicode label separators. It does not conflate distinct
names such as `faß.de` and `fass.de`.

This applies to `domain(...)`, `suffix(...)`, their two-argument forms, domain
patterns in `legacy(...)` and legacy text rules, and GeoSite Full/RootDomain
entries. GeoSite attributes, suffix boundaries, rule order, protocols, ports and
hijack addresses retain their meanings. Complete wildcard labels are normalized
normally; labels containing `*` use lookup mappings without DNS label validation
because a wildcard is a pattern, not a DNS label. Wildcards continue matching
Unicode characters, including across label boundaries as before.

`dst.host`, arbitrary expressions, GeoSite Plain and Regex entries keep their
existing literal semantics. Their contents are not silently rewritten. Failed
IDNA validation falls back to the existing lowercase/trailing-dot matching of
non-DNS names; partially mapped erroneous names are not used. GeoSite normalizes
the requested domain once per lookup, rather than once per record.

LazGate can supply ordinary ACLs and original GeoSite files. No generated regex
variants, preprocessing proxy or intermediate runtime configuration is needed.
The first intended release is `app/v2.0.1+hy.2.14.0`.

## Checks

From the repository root:

```sh
GOWORK=off go -C extras test -race ./outbounds/acl
GOWORK=off go -C extras test ./outbounds/acl -run '^$' -fuzz '^FuzzIDNALookupEquivalence$' -fuzztime=25s -parallel=2
```

The standalone fixture `extras/outbounds/acl/testdata/idna-binary/main.go` runs a
real Hysteria server and client over loopback, with a temporary self-signed TLS
certificate and TCP echo target. It accepts a Hysteria executable, a JSON server
configuration and a temporary directory. The configuration must contain ordinary
rules (no LazGate adapter):

```json
{"acl":{"rules":[{"legacy":"direct(suffix:xn--e1afmkfd.xn--p1ai,tcp,127.0.0.1)"},{"legacy":"direct(xn--bcher-kva.example,tcp,127.0.0.1)"},{"legacy":"direct(example.com,tcp,127.0.0.1)"},{"outbound":"reject"}]}}
```

Build the executable from this checkout and run the fixture from `extras`:

```sh
go build -trimpath -o /tmp/hysteria-idna ./app
# Save the JSON above to /tmp/idna-fixture/source.json; directory must exist.
GOWORK=off go -C extras run ./outbounds/acl/testdata/idna-binary /tmp/hysteria-idna /tmp/idna-fixture/source.json /tmp/idna-fixture
```

The fixture checks Unicode/Punycode, mixed labels, decomposed Unicode, fullwidth
letters, separators and a negative suffix-boundary case. It does not contact a
public ACME service or use a deployed VPN node.
