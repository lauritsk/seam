// Ccadb-sync downloads certificate authority data from the Common CA Database (CCADB) and
// prints the table seam uses to find the CAA domains of a certificate's issuer.
//
// The table maps the Subject Key Identifier of every unrevoked CA certificate to the CA
// that operates it, and each CA to the domains it accepts in CAA records. A certificate
// names its issuer's Subject Key Identifier, so seam can identify the issuing CA even when
// a server leaves the intermediate certificate out of its chain.
//
// Refresh the table with:
//
//	docker buildx bake ccadb
package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	caaDomainsURL   = "https://ccadb.my.salesforce-sites.com/ccadb/AllCAAIdentifiersReportCSV"
	certificatesURL = "https://ccadb.my.salesforce-sites.com/ccadb/AllCertificateRecordsCSVFormatv4"
	maxReportSize   = 64 << 20
)

type table struct {
	Owners  map[string][]string `json:"owners"`
	Issuers map[string]string   `json:"issuers"`
}

func main() {
	if err := run(os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "ccadb-sync:", err)
		os.Exit(1)
	}
}

func run(w io.Writer) error {
	caaRows, err := fetchReport(caaDomainsURL)
	if err != nil {
		return err
	}
	certificateRows, err := fetchReport(certificatesURL)
	if err != nil {
		return err
	}
	result := table{Owners: map[string][]string{}, Issuers: map[string]string{}}
	for _, row := range caaRows {
		var domains []string
		for _, domain := range strings.Split(row["Recognized CAA Domains"], ",") {
			// A trailing comma in the report would otherwise add an empty domain.
			if domain = strings.ToLower(strings.TrimSpace(domain)); domain != "" {
				domains = append(domains, domain)
			}
		}
		result.Owners[row["CA Owner / Intermediate Certificate Name"]] = domains
	}
	for _, row := range certificateRows {
		if status := row["Revocation Status"]; status == "Revoked" || status == "Parent Cert Revoked" {
			continue
		}
		owner := row["Subordinate CA Owner"]
		if _, known := result.Owners[owner]; !known {
			owner = row["CA Owner"]
		}
		keyID := row["Subject Key Identifier"]
		if _, known := result.Owners[owner]; known && keyID != "" {
			result.Issuers[keyID] = owner
		}
	}
	if len(result.Owners) == 0 || len(result.Issuers) == 0 {
		return fmt.Errorf("the reports produced an empty table")
	}
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "\t")
	return encoder.Encode(result)
}

// fetchReport downloads a CCADB CSV report and returns its rows keyed by column name.
func fetchReport(url string) ([]map[string]string, error) {
	client := &http.Client{Timeout: 2 * time.Minute}
	response, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, response.Status)
	}
	reader := csv.NewReader(io.LimitReader(response.Body, maxReportSize))
	reader.FieldsPerRecord = -1
	records, err := reader.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", url, err)
	}
	if len(records) < 2 {
		return nil, fmt.Errorf("%s: the report has no rows", url)
	}
	header := records[0]
	rows := make([]map[string]string, 0, len(records)-1)
	for _, record := range records[1:] {
		row := map[string]string{}
		for index, value := range record {
			row[header[index]] = value
		}
		rows = append(rows, row)
	}
	return rows, nil
}
