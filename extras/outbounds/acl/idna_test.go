package acl

import (
	"net"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/apernet/hysteria/extras/v2/outbounds/acl/v2geo"
	"golang.org/x/net/idna"
)

var idnaGroups = [][]string{
	{"example.com", "EXAMPLE.COM.", "ｅｘａｍｐｌｅ.com", "ＥＸＡＭＰＬＥ．ＣＯＭ。", "example。com", "example．com", "example｡com", "exam\u00adple.com"},
	{"пример.рф", "xn--e1afmkfd.xn--p1ai", "ПРИМЕР.РФ.", "пример.xn--p1ai", "xn--e1afmkfd.рф", "пример。рф。"},
	{"bücher.example", "bu\u0308cher.example", "xn--bcher-kva.example", "ＢÜＣＨＥＲ.example"},
	{"ffi.example", "ﬃ.example"},
	{"kelvin.example", "Kelvin.example"},
}

func TestIDNALookupDomainExpressions(t *testing.T) {
	for _, group := range idnaGroups {
		for _, pattern := range group {
			for _, host := range group {
				for _, match := range []string{
					"domain(" + strconv.Quote(pattern) + ")",
					"domain(" + strconv.Quote(pattern) + ", dst)",
					"domain(" + strconv.Quote(pattern) + ", " + strconv.Quote(host) + ")",
					"suffix(" + strconv.Quote(pattern) + ")",
					"suffix(" + strconv.Quote(pattern) + ", dst.host)",
					"legacy(" + strconv.Quote(pattern) + ")",
					"legacy(" + strconv.Quote("suffix:"+pattern) + ")",
				} {
					engine, err := Compile([]Rule{{Outbound: "selected", Match: match}, {Outbound: "fallback"}}, map[string]string{"selected": "selected", "fallback": "fallback"}, 32, nil)
					if err != nil {
						t.Fatalf("%s: %v", match, err)
					}
					got, _ := engine.Match(&Request{Host: host, Port: 443, Proto: ProtocolTCP})
					if got != "selected" {
						t.Fatalf("%s did not match %q", match, host)
					}
				}
			}
		}
	}
}

func TestIDNAWildcardsAndSuffixBoundaries(t *testing.T) {
	for _, pattern := range []string{"*.xn--p1ai", "*.рф", "*.РФ。", "*.ｃｏｍ", "ｅｘａｍｐｌｅ*.com", "*bücher.example"} {
		m := compileDomainMatcher(pattern)
		var hosts []string
		switch pattern {
		case "*.ｃｏｍ":
			hosts = []string{"example.com", "ｅｘａｍｐｌｅ。ＣＯＭ"}
		case "ｅｘａｍｐｌｅ*.com":
			hosts = []string{"example1.com", "ｅｘａｍｐｌｅ２.com"}
		case "*bücher.example":
			hosts = []string{"bücher.example", "xn--bcher-kva.example", "bu\u0308cher.example"}
		default:
			hosts = []string{"example.рф", "example.xn--p1ai", "example。рф。"}
		}
		for _, host := range hosts {
			if !m.Match(HostInfo{Name: host}) {
				t.Errorf("%q did not match %q", pattern, host)
			}
		}
	}
	for _, group := range idnaGroups {
		full := compileDomainMatcher(group[0])
		suffix, _ := compileSuffixMatcher(group[0])
		for _, host := range group {
			host = strings.TrimRight(domainSeparators.Replace(host), ".")
			if full.Match(HostInfo{Name: "www." + host}) {
				t.Fatal("full matcher accepted subdomain")
			}
			if !suffix.Match(HostInfo{Name: "www。" + host}) {
				t.Fatal("suffix matcher rejected subdomain")
			}
			for _, outside := range []string{host + ".evil", host + "。evil", "not" + host} {
				if full.Match(HostInfo{Name: outside}) || suffix.Match(HostInfo{Name: outside}) {
					t.Fatal("escaped domain boundary", outside)
				}
			}
		}
	}
	// Non-transitional lookup must not conflate distinct registered names.
	if compileDomainMatcher("fass.de").Match(HostInfo{Name: "faß.de"}) {
		t.Fatal("transitional sharp-s mapping changed routing")
	}
}

func TestIDNAGeoSiteDomainRecords(t *testing.T) {
	for _, kind := range []v2geo.Domain_Type{v2geo.Domain_Full, v2geo.Domain_RootDomain} {
		for _, group := range idnaGroups {
			for _, pattern := range group {
				site := &v2geo.GeoSite{Domain: []*v2geo.Domain{{Type: kind, Value: pattern, Attribute: []*v2geo.Domain_Attribute{{Key: "selected"}}}}}
				matcher, err := newGeositeMatcher(site, []string{"selected"})
				if err != nil {
					t.Fatal(err)
				}
				missingAttr, err := newGeositeMatcher(site, []string{"other"})
				if err != nil {
					t.Fatal(err)
				}
				for _, host := range group {
					if !matcher.Match(HostInfo{Name: host}) {
						t.Fatalf("geosite %v %q did not match %q", kind, pattern, host)
					}
					if missingAttr.Match(HostInfo{Name: host}) {
						t.Fatal("lost geosite attribute filter")
					}
					if matcher.Match(HostInfo{Name: "www。" + host}) != (kind == v2geo.Domain_RootDomain) {
						t.Fatal("wrong full/root behavior")
					}
					host = strings.TrimRight(domainSeparators.Replace(host), ".")
					if matcher.Match(HostInfo{Name: host + "。evil"}) || matcher.Match(HostInfo{Name: "not" + host}) {
						t.Fatal("geosite boundary escaped")
					}
				}
			}
		}
	}
}

func TestIDNADoesNotRewriteLiteralExpressionsOrGeoSiteRegex(t *testing.T) {
	host := "ｅｘａｍｐｌｅ.com"
	for _, record := range []geositeDomain{
		{Type: geositeDomainPlain, Value: "example"},
		{Type: geositeDomainRegex, Regex: regexp.MustCompile(`^example\.com$`)},
	} {
		m := &geositeMatcher{Domains: []geositeDomain{record}}
		if m.Match(HostInfo{Name: host}) {
			t.Fatal("plain/regex semantics changed")
		}
		if !m.Match(HostInfo{Name: "example.com"}) {
			t.Fatal("plain/regex lost original match")
		}
	}
	engine, err := Compile([]Rule{{Outbound: "selected", Match: `dst.host == "example.com"`}, {Outbound: "fallback"}}, map[string]string{"selected": "selected", "fallback": "fallback"}, 32, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := engine.Match(&Request{Host: host}); got != "fallback" {
		t.Fatal("raw dst.host was rewritten")
	}
}

func TestIDNALegacyOrderingPortsAndHijack(t *testing.T) {
	rules, err := TranslateText("selected(suffix:example.com,tcp/440-450,127.0.0.1)\nfallback(all)", "fixture")
	if err != nil {
		t.Fatal(err)
	}
	engine, err := Compile(rules, map[string]string{"selected": "selected", "fallback": "fallback"}, 32, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		port  uint16
		proto Protocol
		want  string
	}{{443, ProtocolTCP, "selected"}, {451, ProtocolTCP, "fallback"}, {443, ProtocolUDP, "fallback"}} {
		got, hijack := engine.Match(&Request{Host: "ｅｘａｍｐｌｅ。com", Port: tc.port, Proto: tc.proto})
		if got != tc.want || got == "selected" && !hijack.Equal(net.ParseIP("127.0.0.1")) {
			t.Fatal(got, hijack)
		}
	}
}

func FuzzIDNALookupEquivalence(f *testing.F) {
	for _, group := range idnaGroups {
		for _, host := range group {
			f.Add(host)
		}
	}
	f.Fuzz(func(t *testing.T, host string) {
		if strings.Contains(host, "*") {
			return
		}
		ascii, err := idna.Lookup.ToASCII(host)
		if err != nil || ascii == "" {
			return
		}
		unicode, err := idna.Lookup.ToUnicode(ascii)
		if err != nil {
			return
		}
		if normalizeDomain(host) != normalizeDomain(unicode) {
			t.Fatalf("IDNA equivalents differ: %q and %q", host, unicode)
		}
	})
}
