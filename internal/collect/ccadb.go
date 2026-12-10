package collect

import (
	_ "embed"
	"encoding/base64"
	"encoding/json"
)

// ccadbJSON is written by cmd/ccadb-sync. Refresh it with: docker buildx bake ccadb
//
//go:embed ccadb.json
var ccadbJSON []byte

var caTable = func() (table struct {
	Owners  map[string][]any  `json:"owners"`
	Issuers map[string]string `json:"issuers"`
}) {
	if err := json.Unmarshal(ccadbJSON, &table); err != nil {
		panic("embedded ccadb.json is invalid: " + err.Error())
	}
	return table
}()

// lookupCA returns the CCADB name of the CA whose key is authorityKeyID, and the domains
// that CA accepts in CAA records.
func lookupCA(authorityKeyID []byte) (string, []any, bool) {
	owner, known := caTable.Issuers[base64.StdEncoding.EncodeToString(authorityKeyID)]
	if !known {
		return "", nil, false
	}
	return owner, caTable.Owners[owner], true
}
