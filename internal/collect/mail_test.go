package collect

// Goal: MTA-STS policy parsing and mx matching decide whether mail is refused, so both
// must follow RFC 8461 exactly.
// Method: tables of policy files and of mail server names against mx patterns.

import "testing"

func TestParseMTASTSPolicy(t *testing.T) {
	valid := "version: STSv1\r\nmode: enforce\r\nmx: mail.example.com\r\nmx: *.example.net\r\n" +
		"max_age: 86400\r\n"
	fields, err := parseMTASTSPolicy([]byte(valid))
	if err != nil {
		t.Fatalf("valid policy rejected: %v", err)
	}
	if len(fields["mx"]) != 2 || fields["mode"][0] != "enforce" {
		t.Errorf("got %v", fields)
	}
	invalid := map[string]string{
		"wrong version": "version: STSv2\nmode: enforce\n",
		"unknown mode":  "version: STSv1\nmode: strict\n",
		"two modes":     "version: STSv1\nmode: enforce\nmode: none\n",
	}
	for name, body := range invalid {
		if _, err := parseMTASTSPolicy([]byte(body)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestMXListed(t *testing.T) {
	patterns := []string{"mail.example.com", "*.example.net"}
	tests := map[string]bool{
		"mail.example.com":  true,
		"mx1.example.net":   true,
		"example.net":       false,
		"a.mx1.example.net": false,
		"other.example.com": false,
	}
	for name, want := range tests {
		if got := mxListed(name, patterns); got != want {
			t.Errorf("%s: got %v, want %v", name, got, want)
		}
	}
}
