package collect

import "strings"

// shortcut: this table is maintained by hand and covers only common CAs. Replace it with
// data from the Common CA Database (CCADB) before the first release. An issuer that is
// not listed gives an "unknown" result, never a false failure.
var caaIdentifiersByIssuer = []struct {
	issuerFragment string
	identifiers    []any
}{
	{"let's encrypt", []any{"letsencrypt.org"}},
	{"google trust services", []any{"pki.goog"}},
	{"digicert", []any{
		"digicert.com", "digicert.ne.jp", "symantec.com", "geotrust.com",
		"rapidssl.com", "thawte.com", "digitalcertvalidation.com",
	}},
	{"sectigo", []any{"sectigo.com", "comodoca.com", "comodo.com", "usertrust.com"}},
	{"amazon", []any{"amazon.com", "amazontrust.com", "awstrust.com", "amazonaws.com"}},
	{"globalsign", []any{"globalsign.com"}},
	{"godaddy", []any{"godaddy.com", "starfieldtech.com"}},
	{"starfield", []any{"godaddy.com", "starfieldtech.com"}},
	{"entrust", []any{"entrust.net"}},
	{"buypass", []any{"buypass.com"}},
}

func caaIdentifiersForIssuer(issuer string) []any {
	lowered := strings.ToLower(issuer)
	for _, entry := range caaIdentifiersByIssuer {
		if strings.Contains(lowered, entry.issuerFragment) {
			return entry.identifiers
		}
	}
	return nil
}
