package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/user-user-0/pqc-mcp-scanner/pkg/scanner"
)

const (
	toolScanPQCRisks = "scan_pqc_risks"
	maxRPCMessage    = 4 * 1024 * 1024 // 4 MiB
	defaultScanWait  = 2 * time.Minute
)

type scanToolArgs struct {
	Path        string `json:"path"`
	MinSeverity string `json:"min_severity,omitempty"`
}

// Server implements a stdio Model Context Protocol (MCP) server over JSON-RPC 2.0.
type Server struct {
	in      io.Reader
	out     io.Writer
	errOut  io.Writer
	scanner *scanner.Scanner
	writeMu sync.Mutex
}

// NewServer creates a new MCP Server bound to the provided I/O streams and scanner.
func NewServer(in io.Reader, out io.Writer, errOut io.Writer, s *scanner.Scanner) *Server {
	if s == nil {
		s = scanner.NewDefault()
	}
	return &Server{
		in:      in,
		out:     out,
		errOut:  errOut,
		scanner: s,
	}
}

// Serve reads newline-delimited JSON-RPC 2.0 requests from stdin until EOF or ctx cancellation.
func (s *Server) Serve(ctx context.Context) error {
	lineScanner := bufio.NewScanner(s.in)
	lineScanner.Buffer(make([]byte, 0, 64*1024), maxRPCMessage)

	for lineScanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}

		rawLine := bytes.TrimSpace(lineScanner.Bytes())
		if len(rawLine) == 0 {
			continue
		}

		if err := s.handleRawMessage(ctx, rawLine); err != nil {
			s.logErr("failed to write response: %v", err)
			return err
		}
	}

	if err := lineScanner.Err(); err != nil {
		return fmt.Errorf("read stdin: %w", err)
	}
	return nil
}

func (s *Server) handleRawMessage(ctx context.Context, raw []byte) error {
	var req Request
	if err := json.Unmarshal(raw, &req); err != nil {
		return s.writeError(json.RawMessage("null"), ErrCodeParse, "parse error: invalid JSON", err.Error())
	}

	if req.JSONRPC != JSONRPCVersion {
		id := req.ID
		if isEmptyOrNullID(id) {
			id = json.RawMessage("null")
		}
		return s.writeError(id, ErrCodeInvalidRequest, "invalid request: jsonrpc must be '2.0'", nil)
	}

	if strings.TrimSpace(req.Method) == "" {
		id := req.ID
		if isEmptyOrNullID(id) {
			id = json.RawMessage("null")
		}
		return s.writeError(id, ErrCodeInvalidRequest, "invalid request: missing method", nil)
	}

	// JSON-RPC 2.0 notifications have no ID and must not receive a response.
	if isEmptyOrNullID(req.ID) {
		s.handleNotification(req.Method)
		return nil
	}

	switch req.Method {
	case "initialize":
		return s.handleInitialize(req)
	case "ping":
		return s.writeResult(req.ID, map[string]any{})
	case "tools/list":
		return s.handleToolsList(req)
	case "tools/call":
		return s.handleToolsCall(ctx, req)
	default:
		return s.writeError(req.ID, ErrCodeMethodNotFound, fmt.Sprintf("method not found: %s", req.Method), nil)
	}
}

func (s *Server) handleNotification(method string) {
	switch method {
	case "notifications/initialized", "notifications/cancelled":
		// Expected lifecycle notifications; no response required.
	default:
		s.logErr("ignoring unknown notification %q", method)
	}
}

func (s *Server) handleInitialize(req Request) error {
	if len(bytes.TrimSpace(req.Params)) > 0 {
		var params InitializeParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return s.writeError(req.ID, ErrCodeInvalidParams, "invalid initialize params", err.Error())
		}
	}

	result := InitializeResult{
		ProtocolVersion: MCPProtocolVersion,
		Capabilities: ServerCapabilities{
			Tools: &ToolsCapability{
				ListChanged: false,
			},
		},
		ServerInfo: Implementation{
			Name:    ServerName,
			Version: ServerVersion,
		},
		Instructions: "Use scan_pqc_risks to audit repositories for quantum-vulnerable cryptography (RSA, ECDSA, Ed25519, ECDH/X25519, DSA, DH, MD5, SHA-1) and generate NIST PQC migration patches (ML-KEM-768, ML-DSA-65, X25519MLKEM768).",
	}
	return s.writeResult(req.ID, result)
}

func (s *Server) handleToolsList(req Request) error {
	tools := []Tool{
		{
			Name:        toolScanPQCRisks,
			Description: "Scans a local repository directory or file for quantum-vulnerable cryptographic primitives (RSA, ECDSA, Ed25519, ECDH/X25519 without hybrid protection, DSA, DH, MD5, SHA-1) and returns structured findings with NIST PQC migration recommendations (ML-KEM-768, ML-DSA-65, X25519MLKEM768).",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"path": map[string]any{
						"type":        "string",
						"description": "Absolute or relative path to the target directory or file to scan.",
					},
					"min_severity": map[string]any{
						"type":        "string",
						"description": "Optional minimum severity filter (CRITICAL, HIGH, MEDIUM, or LOW).",
						"enum":        []string{"CRITICAL", "HIGH", "MEDIUM", "LOW"},
					},
				},
				"required": []string{"path"},
			},
		},
	}

	return s.writeResult(req.ID, ListToolsResult{Tools: tools})
}

func (s *Server) handleToolsCall(ctx context.Context, req Request) error {
	var params CallToolParams
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return s.writeError(req.ID, ErrCodeInvalidParams, "invalid tools/call params", err.Error())
	}

	if params.Name != toolScanPQCRisks {
		return s.writeError(req.ID, ErrCodeInvalidParams, fmt.Sprintf("unknown tool: %s", params.Name), nil)
	}

	var args scanToolArgs
	if len(bytes.TrimSpace(params.Arguments)) > 0 {
		if err := json.Unmarshal(params.Arguments, &args); err != nil {
			return s.writeError(req.ID, ErrCodeInvalidParams, "invalid tool arguments", err.Error())
		}
	}

	if strings.TrimSpace(args.Path) == "" {
		return s.writeToolError(req.ID, "argument 'path' is required and cannot be empty")
	}

	activeScanner := s.scanner
	if strings.TrimSpace(args.MinSeverity) != "" {
		sev, err := scanner.ParseSeverity(args.MinSeverity)
		if err != nil {
			return s.writeToolError(req.ID, err.Error())
		}
		cfg := scanner.DefaultConfig()
		cfg.MinSeverity = sev
		activeScanner = scanner.New(cfg)
	}

	scanCtx, cancel := context.WithTimeout(ctx, defaultScanWait)
	defer cancel()

	report, err := activeScanner.Scan(scanCtx, args.Path)
	if err != nil {
		return s.writeToolError(req.ID, fmt.Sprintf("scan failed: %v", err))
	}

	payload, err := report.FormatJSON(true)
	if err != nil {
		return s.writeError(req.ID, ErrCodeInternal, "failed to serialize scan report", err.Error())
	}

	return s.writeResult(req.ID, CallToolResult{
		Content: []ToolContent{
			{
				Type: "text",
				Text: string(payload),
			},
		},
		IsError: false,
	})
}

func (s *Server) writeToolError(id json.RawMessage, message string) error {
	return s.writeResult(id, CallToolResult{
		Content: []ToolContent{
			{
				Type: "text",
				Text: message,
			},
		},
		IsError: true,
	})
}

func (s *Server) writeResult(id json.RawMessage, result any) error {
	return s.writeResponse(Response{
		JSONRPC: JSONRPCVersion,
		ID:      id,
		Result:  result,
	})
}

func (s *Server) writeError(id json.RawMessage, code int, message string, data any) error {
	return s.writeResponse(Response{
		JSONRPC: JSONRPCVersion,
		ID:      id,
		Error: &RPCError{
			Code:    code,
			Message: message,
			Data:    data,
		},
	})
}

func (s *Server) writeResponse(resp Response) error {
	data, err := json.Marshal(resp)
	if err != nil {
		return fmt.Errorf("marshal response: %w", err)
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if _, err := s.out.Write(append(data, '\n')); err != nil {
		return fmt.Errorf("write response: %w", err)
	}
	return nil
}

func (s *Server) logErr(format string, args ...any) {
	if s.errOut == nil {
		return
	}
	_, _ = fmt.Fprintf(s.errOut, "[pqc-mcp] "+format+"\n", args...)
}

func isEmptyOrNullID(id json.RawMessage) bool {
	trimmed := bytes.TrimSpace(id)
	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null"))
}
