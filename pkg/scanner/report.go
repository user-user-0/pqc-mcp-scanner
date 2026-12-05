package scanner

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

// Severity represents the migration urgency of a detected cryptographic primitive.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
)

// SeverityRank returns a numeric weight for deterministic descending severity sorting.
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// CryptoCategory groups findings by cryptographic function.
type CryptoCategory string

const (
	CategoryKeyExchange    CryptoCategory = "key-exchange"
	CategorySignature      CryptoCategory = "signature"
	CategoryHash           CryptoCategory = "hash"
	CategoryKeyMaterial    CryptoCategory = "key-material"
	CategoryProtocolConfig CryptoCategory = "protocol-config"
)

// Finding describes a single quantum-vulnerable or deprecated cryptographic usage.
type Finding struct {
	RuleID         string         `json:"rule_id"`
	RuleName       string         `json:"rule_name"`
	Severity       Severity       `json:"severity"`
	Category       CryptoCategory `json:"category"`
	Primitive      string         `json:"primitive"`
	File           string         `json:"file"`
	Line           int            `json:"line"`
	Column         int            `json:"column"`
	Match          string         `json:"match"`
	Description    string         `json:"description"`
	Recommendation string         `json:"recommendation"`
	NISTStandard   string         `json:"nist_standard"`
}

// Summary aggregates scan metrics and risk distributions.
type Summary struct {
	FilesScanned  int              `json:"files_scanned"`
	FilesSkipped  int              `json:"files_skipped"`
	TotalFindings int              `json:"total_findings"`
	BySeverity    map[Severity]int `json:"by_severity"`
	ByPrimitive   map[string]int   `json:"by_primitive"`
	QuantumReady  bool             `json:"quantum_ready"`
}

// ScanError captures a non-fatal error encountered while reading a specific file.
type ScanError struct {
	File  string `json:"file"`
	Error string `json:"error"`
}

// Report is the complete output produced by a repository scan.
type Report struct {
	Target     string      `json:"target"`
	ScannedAt  time.Time   `json:"scanned_at"`
	DurationMS int64       `json:"duration_ms"`
	Summary    Summary     `json:"summary"`
	Findings   []Finding   `json:"findings"`
	Errors     []ScanError `json:"errors,omitempty"`
}

// NewReport initializes a Report with empty, non-nil collections.
func NewReport(target string) *Report {
	return &Report{
		Target:    target,
		ScannedAt: time.Now().UTC(),
		Findings:  []Finding{},
		Summary: Summary{
			BySeverity: map[Severity]int{
				SeverityCritical: 0,
				SeverityHigh:     0,
				SeverityMedium:   0,
				SeverityLow:      0,
			},
			ByPrimitive: map[string]int{},
		},
	}
}

// Finalize sorts findings deterministically and computes summary totals.
func (r *Report) Finalize(filesScanned, filesSkipped int, duration time.Duration) {
	r.DurationMS = duration.Milliseconds()
	r.Summary.FilesScanned = filesScanned
	r.Summary.FilesSkipped = filesSkipped
	r.Summary.TotalFindings = len(r.Findings)

	r.Summary.BySeverity = map[Severity]int{
		SeverityCritical: 0,
		SeverityHigh:     0,
		SeverityMedium:   0,
		SeverityLow:      0,
	}
	r.Summary.ByPrimitive = map[string]int{}

	sort.Slice(r.Findings, func(i, j int) bool {
		ri := SeverityRank(r.Findings[i].Severity)
		rj := SeverityRank(r.Findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if r.Findings[i].File != r.Findings[j].File {
			return r.Findings[i].File < r.Findings[j].File
		}
		if r.Findings[i].Line != r.Findings[j].Line {
			return r.Findings[i].Line < r.Findings[j].Line
		}
		if r.Findings[i].Column != r.Findings[j].Column {
			return r.Findings[i].Column < r.Findings[j].Column
		}
		return r.Findings[i].RuleID < r.Findings[j].RuleID
	})

	blockingIssues := 0
	for _, f := range r.Findings {
		r.Summary.BySeverity[f.Severity]++
		r.Summary.ByPrimitive[f.Primitive]++
		if f.Severity == SeverityCritical || f.Severity == SeverityHigh || f.Severity == SeverityMedium {
			blockingIssues++
		}
	}
	r.Summary.QuantumReady = blockingIssues == 0
}

// FormatJSON serializes the report into JSON bytes.
func (r *Report) FormatJSON(pretty bool) ([]byte, error) {
	if pretty {
		return json.MarshalIndent(r, "", "  ")
	}
	return json.Marshal(r)
}

// FormatText writes a human-readable security audit report to w.
func (r *Report) FormatText(w io.Writer) error {
	divider := strings.Repeat("=", 72)
	subDivider := strings.Repeat("-", 72)

	if _, err := fmt.Fprintf(w, "%s\n", divider); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "PQC Migration Readiness Report\n"); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "%s\n", divider); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "Target:         %s\n", r.Target); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "Scanned At:     %s\n", r.ScannedAt.Format(time.RFC3339)); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "Duration:       %d ms\n", r.DurationMS); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "Files Scanned:  %d (skipped: %d)\n", r.Summary.FilesScanned, r.Summary.FilesSkipped); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "Total Findings: %d\n", r.Summary.TotalFindings); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "Severity:       CRITICAL=%d  HIGH=%d  MEDIUM=%d  LOW=%d\n",
		r.Summary.BySeverity[SeverityCritical],
		r.Summary.BySeverity[SeverityHigh],
		r.Summary.BySeverity[SeverityMedium],
		r.Summary.BySeverity[SeverityLow],
	); err != nil {
		return err
	}

	status := "ACTION REQUIRED (Quantum-vulnerable primitives detected)"
	if r.Summary.QuantumReady {
		status = "READY (No blocking quantum-vulnerable primitives found)"
	}
	if _, err := fmt.Fprintf(w, "PQC Status:     %s\n\n", status); err != nil {
		return err
	}

	if len(r.Findings) == 0 {
		_, err := fmt.Fprintf(w, "No quantum-vulnerable cryptographic patterns were detected.\n")
		return err
	}

	for idx, f := range r.Findings {
		if _, err := fmt.Fprintf(w, "[%d] [%s] %s (%s)\n", idx+1, f.Severity, f.RuleName, f.RuleID); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "    Location:       %s:%d:%d\n", f.File, f.Line, f.Column); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "    Primitive:      %s (%s)\n", f.Primitive, f.Category); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "    Snippet:        %s\n", f.Match); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "    Risk:           %s\n", f.Description); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "    Migration:      %s\n", f.Recommendation); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "    NIST Standard:  %s\n", f.NISTStandard); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "%s\n", subDivider); err != nil {
			return err
		}
	}

	if len(r.Errors) > 0 {
		if _, err := fmt.Fprintf(w, "\nNon-fatal scan errors (%d):\n", len(r.Errors)); err != nil {
			return err
		}
		for _, scanErr := range r.Errors {
			if _, err := fmt.Fprintf(w, "  - %s: %s\n", scanErr.File, scanErr.Error); err != nil {
				return err
			}
		}
	}

	return nil
}
