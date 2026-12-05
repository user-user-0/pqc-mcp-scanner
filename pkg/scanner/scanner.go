package scanner

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultMaxFileSize  int64 = 2 * 1024 * 1024 // 2 MiB
	defaultMaxLineBytes int   = 1024 * 1024     // 1 MiB
	binaryProbeBytes    int   = 8192
)

// Config controls how the repository scanner traverses files and applies rules.
type Config struct {
	Rules          []Rule
	SkipDirs       map[string]bool
	SkipExtensions map[string]bool
	MaxFileSize    int64
	MinSeverity    Severity
}

// DefaultConfig returns production defaults suitable for source repositories.
func DefaultConfig() Config {
	return Config{
		Rules:          DefaultRules(),
		SkipDirs:       defaultSkipDirs(),
		SkipExtensions: defaultSkipExtensions(),
		MaxFileSize:    defaultMaxFileSize,
	}
}

func defaultSkipDirs() map[string]bool {
	return map[string]bool{
		".git":         true,
		".hg":          true,
		".svn":         true,
		"vendor":       true,
		"node_modules": true,
		".idea":        true,
		".vscode":      true,
		"dist":         true,
		"build":        true,
		"target":       true,
		"__pycache__":  true,
		".venv":        true,
		"venv":         true,
	}
}

func defaultSkipExtensions() map[string]bool {
	return map[string]bool{
		".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true,
		".ico": true, ".svg": false, ".bmp": true, ".tiff": true,
		".pdf": true, ".zip": true, ".tar": true, ".gz": true, ".bz2": true,
		".xz": true, ".7z": true, ".rar": true, ".jar": true, ".war": true,
		".exe": true, ".dll": true, ".so": true, ".dylib": true, ".a": true,
		".o": true, ".obj": true, ".bin": true, ".wasm": true, ".class": true,
		".pyc": true, ".pyo": true,
		".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
		".mp3": true, ".mp4": true, ".mov": true, ".avi": true, ".mkv": true,
		".sqlite": true, ".db": true, ".lock": true,
	}
}

// ParseSeverity validates and normalizes a severity string.
func ParseSeverity(raw string) (Severity, error) {
	switch Severity(strings.ToUpper(strings.TrimSpace(raw))) {
	case SeverityCritical:
		return SeverityCritical, nil
	case SeverityHigh:
		return SeverityHigh, nil
	case SeverityMedium:
		return SeverityMedium, nil
	case SeverityLow:
		return SeverityLow, nil
	default:
		return "", fmt.Errorf("invalid severity %q (expected CRITICAL, HIGH, MEDIUM, or LOW)", raw)
	}
}

// Scanner walks target paths and evaluates PQC migration rules.
type Scanner struct {
	cfg Config
}

// New constructs a Scanner using cfg, filling unset fields with safe defaults.
func New(cfg Config) *Scanner {
	if len(cfg.Rules) == 0 {
		cfg.Rules = DefaultRules()
	}
	if cfg.SkipDirs == nil {
		cfg.SkipDirs = defaultSkipDirs()
	}
	if cfg.SkipExtensions == nil {
		cfg.SkipExtensions = defaultSkipExtensions()
	}
	if cfg.MaxFileSize <= 0 {
		cfg.MaxFileSize = defaultMaxFileSize
	}
	return &Scanner{cfg: cfg}
}

// NewDefault constructs a Scanner with DefaultConfig.
func NewDefault() *Scanner {
	return New(DefaultConfig())
}

// Scan inspects targetPath (a directory or regular file) and produces a Report.
func (s *Scanner) Scan(ctx context.Context, targetPath string) (*Report, error) {
	if strings.TrimSpace(targetPath) == "" {
		return nil, errors.New("target path cannot be empty")
	}

	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return nil, fmt.Errorf("resolve target path %q: %w", targetPath, err)
	}

	info, err := os.Stat(absTarget)
	if err != nil {
		return nil, fmt.Errorf("stat target %q: %w", absTarget, err)
	}

	start := time.Now()
	report := NewReport(absTarget)

	var filesScanned int
	var filesSkipped int

	if !info.IsDir() {
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("target %q is not a regular file or directory", absTarget)
		}
		scanned, err := s.scanFile(ctx, absTarget, filepath.Base(absTarget), info.Size(), report)
		if err != nil {
			return nil, err
		}
		if scanned {
			filesScanned++
		} else {
			filesSkipped++
		}
		report.Finalize(filesScanned, filesSkipped, time.Since(start))
		return report, nil
	}

	walkErr := filepath.WalkDir(absTarget, func(path string, d fs.DirEntry, entryErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if entryErr != nil {
			rel, relErr := filepath.Rel(absTarget, path)
			if relErr != nil {
				rel = path
			}
			report.Errors = append(report.Errors, ScanError{
				File:  filepath.ToSlash(rel),
				Error: entryErr.Error(),
			})
			filesSkipped++
			return nil
		}

		if d.IsDir() {
			if path != absTarget && s.cfg.SkipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}

		// Skip symlinks and special device files to avoid loops or escaping target root.
		if d.Type()&fs.ModeSymlink != 0 || !d.Type().IsRegular() {
			filesSkipped++
			return nil
		}

		rel, err := filepath.Rel(absTarget, path)
		if err != nil {
			rel = path
		}
		relSlash := filepath.ToSlash(rel)

		fileInfo, err := d.Info()
		if err != nil {
			report.Errors = append(report.Errors, ScanError{
				File:  relSlash,
				Error: err.Error(),
			})
			filesSkipped++
			return nil
		}

		scanned, err := s.scanFile(ctx, path, relSlash, fileInfo.Size(), report)
		if err != nil {
			return err
		}
		if scanned {
			filesScanned++
		} else {
			filesSkipped++
		}
		return nil
	})

	if walkErr != nil {
		return nil, fmt.Errorf("walk %q: %w", absTarget, walkErr)
	}

	report.Finalize(filesScanned, filesSkipped, time.Since(start))
	return report, nil
}

func (s *Scanner) scanFile(ctx context.Context, absPath, relPath string, size int64, report *Report) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}

	if size > s.cfg.MaxFileSize {
		return false, nil
	}

	ext := strings.ToLower(filepath.Ext(absPath))
	if skip, exists := s.cfg.SkipExtensions[ext]; exists && skip {
		return false, nil
	}

	rules := s.rulesForExt(ext)
	if len(rules) == 0 {
		return false, nil
	}

	f, err := os.Open(absPath)
	if err != nil {
		report.Errors = append(report.Errors, ScanError{
			File:  relPath,
			Error: err.Error(),
		})
		return false, nil
	}
	defer f.Close()

	sample := make([]byte, binaryProbeBytes)
	n, err := io.ReadFull(f, sample)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		report.Errors = append(report.Errors, ScanError{
			File:  relPath,
			Error: err.Error(),
		})
		return false, nil
	}
	sample = sample[:n]

	if n == 0 {
		return true, nil
	}
	if isBinarySample(sample) {
		return false, nil
	}

	reader := io.MultiReader(bytes.NewReader(sample), f)
	lineScanner := bufio.NewScanner(reader)
	lineScanner.Buffer(make([]byte, 0, 64*1024), defaultMaxLineBytes)

	lineNum := 0
	for lineScanner.Scan() {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		lineNum++
		line := lineScanner.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}

		for _, rule := range rules {
			match, col, ok := rule.MatchesLine(line)
			if !ok {
				continue
			}
			report.Findings = append(report.Findings, Finding{
				RuleID:         rule.ID,
				RuleName:       rule.Name,
				Severity:       rule.Severity,
				Category:       rule.Category,
				Primitive:      rule.Primitive,
				File:           relPath,
				Line:           lineNum,
				Column:         col,
				Match:          match,
				Description:    rule.Description,
				Recommendation: rule.Recommendation,
				NISTStandard:   rule.NISTStandard,
			})
		}
	}

	if err := lineScanner.Err(); err != nil {
		report.Errors = append(report.Errors, ScanError{
			File:  relPath,
			Error: err.Error(),
		})
		return false, nil
	}

	return true, nil
}

func (s *Scanner) rulesForExt(ext string) []Rule {
	minRank := SeverityRank(s.cfg.MinSeverity)
	applicable := make([]Rule, 0, len(s.cfg.Rules))
	for _, r := range s.cfg.Rules {
		if minRank > 0 && SeverityRank(r.Severity) < minRank {
			continue
		}
		if r.AppliesToExtension(ext) {
			applicable = append(applicable, r)
		}
	}
	return applicable
}

func isBinarySample(sample []byte) bool {
	if bytes.IndexByte(sample, 0) >= 0 {
		return true
	}
	controlCount := 0
	for _, b := range sample {
		if b < 0x20 && b != '\t' && b != '\n' && b != '\r' && b != '\f' {
			controlCount++
		}
	}
	return len(sample) > 0 && (controlCount*10) > len(sample)
}
