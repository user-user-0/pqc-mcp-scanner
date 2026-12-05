package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanner_ScanTestdata(t *testing.T) {
	t.Parallel()

	testdataDir := filepath.Join("..", "..", "testdata")
	s := NewDefault()

	report, err := s.Scan(context.Background(), testdataDir)
	if err != nil {
		t.Fatalf("Scan(%q) returned unexpected error: %v", testdataDir, err)
	}

	if report.Summary.FilesScanned < 4 {
		t.Fatalf("expected at least 4 scanned files, got %d", report.Summary.FilesScanned)
	}
	if report.Summary.QuantumReady {
		t.Fatalf("expected QuantumReady=false on testdata with vulnerable primitives")
	}
	if report.Summary.TotalFindings != len(report.Findings) || report.Summary.TotalFindings == 0 {
		t.Fatalf("unexpected finding count: summary=%d len=%d", report.Summary.TotalFindings, len(report.Findings))
	}

	foundRules := make(map[string]bool, len(report.Findings))
	prevRank := SeverityRank(SeverityCritical) + 1
	for _, f := range report.Findings {
		foundRules[f.RuleID] = true
		rank := SeverityRank(f.Severity)
		if rank > prevRank {
			t.Fatalf("findings not sorted by descending severity: %s after rank %d", f.Severity, prevRank)
		}
		prevRank = rank
	}

	expectedRules := []string{
		"PQC-RSA-001",
		"PQC-RSA-002",
		"PQC-RSA-003",
		"PQC-ECDSA-001",
		"PQC-ECDSA-002",
		"PQC-KEX-001",
		"PQC-KEX-002",
		"PQC-HASH-001",
		"PQC-HASH-002",
		"PQC-CFG-001",
	}
	for _, ruleID := range expectedRules {
		if !foundRules[ruleID] {
			t.Errorf("expected rule %s to trigger on testdata, but it did not", ruleID)
		}
	}

	// Ensure hybrid X25519MLKEM768 lines are excluded from classical-only KEX/CFG rules.
	for _, f := range report.Findings {
		if strings.Contains(f.Match, "X25519MLKEM768") {
			t.Errorf("hybrid X25519MLKEM768 line should not be flagged (got rule %s: %s)", f.RuleID, f.Match)
		}
	}
}

func TestScanner_SkipsIgnoredDirsAndBinaryFiles(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()

	ignoredFiles := map[string][]byte{
		filepath.Join(".git", "config"):       []byte("rsa.GenerateKey"),
		filepath.Join("vendor", "legacy.go"):  []byte("package vendor\nimport \"crypto/sha1\""),
		filepath.Join("node_modules", "a.js"): []byte("createHash('md5')"),
		"binary.png":                          {0x89, 'P', 'N', 'G', 0x00, 'R', 'S', 'A'},
		"raw.bin":                             append([]byte("rsa.GenerateKey"), 0x00, 0x01, 0x02),
	}
	for rel, content := range ignoredFiles {
		full := filepath.Join(tmp, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", full, err)
		}
		if err := os.WriteFile(full, content, 0o600); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
	}

	cleanFile := filepath.Join(tmp, "clean.go")
	if err := os.WriteFile(cleanFile, []byte("package main\nconst group = \"X25519MLKEM768\"\n"), 0o600); err != nil {
		t.Fatalf("write clean file: %v", err)
	}

	report, err := NewDefault().Scan(context.Background(), tmp)
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	if report.Summary.FilesScanned != 1 {
		t.Fatalf("expected exactly 1 scanned file (clean.go), got %d", report.Summary.FilesScanned)
	}
	if report.Summary.FilesSkipped < 2 {
		t.Fatalf("expected binary files to be skipped, got files_skipped=%d", report.Summary.FilesSkipped)
	}
	if report.Summary.TotalFindings != 0 || !report.Summary.QuantumReady {
		t.Fatalf("expected 0 findings and QuantumReady=true, got findings=%d ready=%v",
			report.Summary.TotalFindings, report.Summary.QuantumReady)
	}
}

func TestScanner_MinSeverityFilter(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	sample := filepath.Join(tmp, "mixed.go")
	content := `package main
import (
	"crypto/md5"
	"crypto/rsa"
)
var _ = md5.New
var _ = rsa.GenerateKey
`
	if err := os.WriteFile(sample, []byte(content), 0o600); err != nil {
		t.Fatalf("write sample: %v", err)
	}

	cfg := DefaultConfig()
	cfg.MinSeverity = SeverityCritical

	report, err := New(cfg).Scan(context.Background(), tmp)
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	if report.Summary.TotalFindings == 0 {
		t.Fatal("expected at least 1 CRITICAL finding")
	}
	for _, f := range report.Findings {
		if f.Severity != SeverityCritical {
			t.Fatalf("expected only CRITICAL findings, got %s (%s)", f.Severity, f.RuleID)
		}
	}
}

func TestScanner_SingleFileAndMissingPath(t *testing.T) {
	t.Parallel()

	s := NewDefault()
	certPath := filepath.Join("..", "..", "testdata", "cert.pem")
	report, err := s.Scan(context.Background(), certPath)
	if err != nil {
		t.Fatalf("single-file scan failed: %v", err)
	}
	if report.Summary.FilesScanned != 1 || report.Summary.TotalFindings != 2 {
		t.Fatalf("expected 1 file and 2 PEM findings, got files=%d findings=%d",
			report.Summary.FilesScanned, report.Summary.TotalFindings)
	}

	if _, err := s.Scan(context.Background(), filepath.Join(t.TempDir(), "does-not-exist")); err == nil {
		t.Fatal("expected error when scanning nonexistent path")
	}
}

func TestReport_Formatting(t *testing.T) {
	t.Parallel()

	report, err := NewDefault().Scan(context.Background(), filepath.Join("..", "..", "testdata", "cert.pem"))
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}

	jsonBytes, err := report.FormatJSON(true)
	if err != nil {
		t.Fatalf("FormatJSON failed: %v", err)
	}
	var decoded Report
	if err := json.Unmarshal(jsonBytes, &decoded); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if decoded.Summary.TotalFindings != report.Summary.TotalFindings {
		t.Fatalf("decoded summary mismatch: got %d want %d", decoded.Summary.TotalFindings, report.Summary.TotalFindings)
	}

	var textBuf bytes.Buffer
	if err := report.FormatText(&textBuf); err != nil {
		t.Fatalf("FormatText failed: %v", err)
	}
	text := textBuf.String()
	for _, want := range []string{"PQC Migration Readiness Report", "ACTION REQUIRED", "ML-DSA-65", "PQC-RSA-002"} {
		if !strings.Contains(text, want) {
			t.Errorf("expected text report to contain %q", want)
		}
	}
}
