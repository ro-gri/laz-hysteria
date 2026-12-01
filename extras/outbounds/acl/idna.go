package acl

import (
	"strings"

	"golang.org/x/net/idna"
)

// Domain matchers use UTS #46 lookup mapping on BOTH the requested name and
// the pattern. Unlike raw Punycode decoding, this includes case, width,
// compatibility characters, normalization and Unicode label separators.
// Keep the Unicode form so '*' continues to match Unicode characters rather
// than characters in an encoded xn-- label.
func normalizeDomain(value string) string {
	if mapped, err := idna.Lookup.ToUnicode(value); err == nil {
		return normalizeHost(mapped)
	}
	// Retain legacy matching for non-DNS names (for example underscores). Do not
	// use a partially mapped result after an IDNA validation error.
	return normalizeHost(value)
}

// A wildcard label is a pattern, not a DNS label: '*' and incomplete label
// boundaries cannot pass DNS validation. Use the same lookup mappings, with
// label validation disabled, only for those labels. Complete labels still go
// through the regular profile, including Punycode decoding.
var wildcardDomainProfile = idna.New(idna.MapForLookup(), idna.StrictDomainName(false), idna.ValidateLabels(false))
var domainSeparators = strings.NewReplacer("。", ".", "．", ".", "｡", ".")

func normalizeDomainPattern(pattern string) string {
	if !strings.Contains(pattern, "*") {
		return normalizeDomain(pattern)
	}
	labels := strings.Split(domainSeparators.Replace(pattern), ".")
	for i, label := range labels {
		if strings.Contains(label, "*") {
			if mapped, err := wildcardDomainProfile.ToUnicode(label); err == nil {
				labels[i] = mapped
			}
		} else {
			labels[i] = normalizeDomain(label)
		}
	}
	return normalizeHost(strings.Join(labels, "."))
}
