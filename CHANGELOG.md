# Changelog

## Laz Hysteria v2.0.1+hy.2.14.0

### Fixed

- Apply IDNA lookup normalization to both configured domain patterns and requested names in `domain`, `suffix`, domain-based `legacy` rules, and GeoSite Full/RootDomain records. Unicode, Punycode, decomposed Unicode, fullwidth characters, and Unicode label separators now select the same ACL route for equivalent domain names.
- Preserve wildcard behavior, domain boundaries, GeoSite attributes, rule priority, protocol/port conditions, and hijack destinations. Arbitrary expressions and GeoSite Plain/Regex records retain their literal semantics.

### Added

- IDNA regression and fuzz tests, plus a loopback integration fixture that exercises the Hysteria binary without configuration preprocessing.
- Documentation of native IDNA matching in [ACL IDNA](docs/acl-idna.md).

## Upstream Hysteria

https://v2.hysteria.network/docs/Changelog/
