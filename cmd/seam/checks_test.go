package main

// Goal: custom checks run alongside the built-in ones but can never replace one.
// Method: load a temporary directory holding a new check, then one reusing a built-in ID.

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadChecks(t *testing.T) {
	writeCheck := func(directory string, id string) {
		text := "id: " + id + "\nversion: 1\ntitle: t\nseverity: low\nwhen: 'true'\n" +
			"explain: e\nfinding_key: [h]\nmatch:\n  - { var: h, type: Hostname }\n"
		path := filepath.Join(directory, id, "check.yaml")
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	builtIn, err := loadChecks("")
	if err != nil {
		t.Fatal(err)
	}

	custom := t.TempDir()
	writeCheck(custom, "my-check")
	loaded, err := loadChecks(custom)
	if err != nil || len(loaded) != len(builtIn)+1 {
		t.Errorf("got %d checks and %v, want %d", len(loaded), err, len(builtIn)+1)
	}

	clashing := t.TempDir()
	writeCheck(clashing, builtIn[0].ID)
	if _, err := loadChecks(clashing); err == nil {
		t.Error("a check reusing a built-in ID was accepted")
	}
}
