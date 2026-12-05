package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/user-user-0/pqc-mcp-scanner/pkg/scanner"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pqc-scan", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		targetPath     string
		format         string
		prettyJSON     bool
		minSeverityRaw string
		failOnFindings bool
		timeout        time.Duration
	)

	fs.StringVar(&targetPath, "path", "", "Path to repository directory or file to scan (defaults to positional arg or '.')")
	fs.StringVar(&format, "format", "text", "Output format: text or json")
	fs.BoolVar(&prettyJSON, "pretty", true, "Pretty-print JSON output when --format=json")
	fs.StringVar(&minSeverityRaw, "min-severity", "", "Minimum severity threshold: CRITICAL, HIGH, MEDIUM, LOW")
	fs.BoolVar(&failOnFindings, "fail-on-findings", false, "Exit with code 2 when blocking quantum-vulnerable findings are detected")
	fs.DurationVar(&timeout, "timeout", 2*time.Minute, "Maximum scan duration")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: pqc-scan [flags] [path]\n\n")
		fmt.Fprintf(stderr, "Scans source code and configuration files for quantum-vulnerable cryptographic primitives.\n\nFlags:\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 1
	}

	if targetPath == "" {
		if fs.NArg() > 0 {
			targetPath = fs.Arg(0)
		} else {
			targetPath = "."
		}
	}

	format = strings.ToLower(strings.TrimSpace(format))
	if format != "text" && format != "json" {
		fmt.Fprintf(stderr, "error: unsupported format %q (expected text or json)\n", format)
		return 1
	}

	cfg := scanner.DefaultConfig()
	if strings.TrimSpace(minSeverityRaw) != "" {
		sev, err := scanner.ParseSeverity(minSeverityRaw)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		cfg.MinSeverity = sev
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	s := scanner.New(cfg)
	report, err := s.Scan(ctx, targetPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: scan failed: %v\n", err)
		return 1
	}

	switch format {
	case "json":
		payload, err := report.FormatJSON(prettyJSON)
		if err != nil {
			fmt.Fprintf(stderr, "error: marshal JSON report: %v\n", err)
			return 1
		}
		if _, err := fmt.Fprintln(stdout, string(payload)); err != nil {
			fmt.Fprintf(stderr, "error: write output: %v\n", err)
			return 1
		}
	case "text":
		if err := report.FormatText(stdout); err != nil {
			fmt.Fprintf(stderr, "error: write report: %v\n", err)
			return 1
		}
	}

	if failOnFindings && !report.Summary.QuantumReady {
		return 2
	}
	return 0
}
