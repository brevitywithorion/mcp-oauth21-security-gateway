package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHandleFlagsCheckPolicy(t *testing.T) {
	t.Parallel()

	t.Run("valid policy exits 0 without env or database", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		handled, code := handleFlags([]string{"-check-policy", "../../configs/policy.example.json"}, &stdout, &stderr)
		if !handled || code != 0 {
			t.Fatalf("handleFlags(valid) = (%v, %d), stderr=%q, want (true, 0)", handled, code, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("unexpected stderr: %q", stderr.String())
		}
	})

	t.Run("invalid policy prints error and exits 1", func(t *testing.T) {
		t.Parallel()
		invalidPath := filepath.Join(t.TempDir(), "bad-policy.json")
		if err := os.WriteFile(invalidPath, []byte(`{"version":"1.0"}`), 0o600); err != nil {
			t.Fatalf("WriteFile() error = %v", err)
		}
		var stdout, stderr bytes.Buffer
		handled, code := handleFlags([]string{"-check-policy", invalidPath}, &stdout, &stderr)
		if !handled || code != 1 {
			t.Fatalf("handleFlags(invalid) = (%v, %d), want (true, 1)", handled, code)
		}
		if !strings.Contains(stderr.String(), "schema validation") {
			t.Fatalf("stderr = %q, want schema validation error", stderr.String())
		}
	})

	t.Run("missing file prints error and exits 1", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		handled, code := handleFlags([]string{"-check-policy", filepath.Join(t.TempDir(), "missing.json")}, &stdout, &stderr)
		if !handled || code != 1 {
			t.Fatalf("handleFlags(missing) = (%v, %d), want (true, 1)", handled, code)
		}
		if stderr.Len() == 0 {
			t.Fatal("expected error output on stderr for missing policy file")
		}
	})

	t.Run("empty path prints error and exits 1", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		handled, code := handleFlags([]string{"-check-policy="}, &stdout, &stderr)
		if !handled || code != 1 {
			t.Fatalf("handleFlags(empty) = (%v, %d), want (true, 1)", handled, code)
		}
		if !strings.Contains(stderr.String(), "path is required") {
			t.Fatalf("stderr = %q, want path is required error", stderr.String())
		}
	})

	t.Run("version flag prints version and exits 0", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		handled, code := handleFlags([]string{"-version"}, &stdout, &stderr)
		if !handled || code != 0 {
			t.Fatalf("handleFlags(-version) = (%v, %d), want (true, 0)", handled, code)
		}
		if strings.TrimSpace(stdout.String()) != version {
			t.Fatalf("stdout = %q, want %q", stdout.String(), version)
		}
	})

	t.Run("no flags continues to server startup", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		handled, code := handleFlags(nil, &stdout, &stderr)
		if handled || code != 0 {
			t.Fatalf("handleFlags(nil) = (%v, %d), want (false, 0)", handled, code)
		}
	})
}
