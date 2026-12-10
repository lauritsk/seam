// Package checks holds seam's built-in checks and embeds them into the binary.
//
// Each check is a directory named after the check's ID. It contains a check.yaml file and
// a fixtures directory of small test graphs that show the check passing, failing, and
// being unable to decide. The check package documents the file format, and its tests run
// every fixture.
package checks

import "embed"

// Files holds every built-in check.yaml file, ready to pass to check.Load.
//
//go:embed */check.yaml
var Files embed.FS
