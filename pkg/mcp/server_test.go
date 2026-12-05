package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/user-user-0/pqc-mcp-scanner/pkg/scanner"
)

func TestServer_LifecycleAndScanTool(t *testing.T) {
	t.Parallel()

	testdataDir, err := filepath.Abs(filepath.Join("..", "..", "testdata"))
	if err != nil {
		t.Fatalf("resolve testdata: %v", err)
	}

	callPayload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      0,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "scan_pqc_risks",
			"arguments": map[string]any{
				"path": testdataDir,
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"grok-build","version":"1.0.0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":"list-1","method":"tools/list"}`,
		string(callPayload),
	}, "\n") + "\n"

	var outBuf bytes.Buffer
	var errBuf bytes.Buffer
	srv := NewServer(strings.NewReader(input), &outBuf, &errBuf, scanner.NewDefault())

	if err := srv.Serve(context.Background()); err != nil {
		t.Fatalf("Serve failed: %v (stderr: %s)", err, errBuf.String())
	}

	lines := strings.Split(strings.TrimSpace(outBuf.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 responses (notifications must produce none), got %d:\n%s", len(lines), outBuf.String())
	}

	// 1. Validate initialize response.
	var initResp struct {
		JSONRPC string           `json:"jsonrpc"`
		ID      int              `json:"id"`
		Result  InitializeResult `json:"result"`
		Error   *RPCError        `json:"error"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &initResp); err != nil {
		t.Fatalf("unmarshal initialize response: %v", err)
	}
	if initResp.Error != nil || initResp.ID != 1 {
		t.Fatalf("unexpected initialize error/id: id=%d err=%+v", initResp.ID, initResp.Error)
	}
	if initResp.Result.ProtocolVersion != MCPProtocolVersion || initResp.Result.ServerInfo.Name != ServerName {
		t.Fatalf("unexpected initialize result: %+v", initResp.Result)
	}

	// 2. Validate tools/list response.
	var listResp struct {
		ID     string          `json:"id"`
		Result ListToolsResult `json:"result"`
		Error  *RPCError       `json:"error"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &listResp); err != nil {
		t.Fatalf("unmarshal tools/list response: %v", err)
	}
	if listResp.Error != nil || listResp.ID != "list-1" {
		t.Fatalf("unexpected tools/list error/id: id=%q err=%+v", listResp.ID, listResp.Error)
	}
	if len(listResp.Result.Tools) != 1 || listResp.Result.Tools[0].Name != "scan_pqc_risks" {
		t.Fatalf("unexpected tools list: %+v", listResp.Result.Tools)
	}

	// 3. Validate tools/call response (including integer ID 0).
	var callResp struct {
		ID     int            `json:"id"`
		Result CallToolResult `json:"result"`
		Error  *RPCError      `json:"error"`
	}
	if err := json.Unmarshal([]byte(lines[2]), &callResp); err != nil {
		t.Fatalf("unmarshal tools/call response: %v", err)
	}
	if callResp.Error != nil || callResp.ID != 0 {
		t.Fatalf("unexpected tools/call error/id: id=%d err=%+v", callResp.ID, callResp.Error)
	}
	if callResp.Result.IsError || len(callResp.Result.Content) != 1 {
		t.Fatalf("unexpected CallToolResult: %+v", callResp.Result)
	}

	var report scanner.Report
	if err := json.Unmarshal([]byte(callResp.Result.Content[0].Text), &report); err != nil {
		t.Fatalf("unmarshal embedded scanner report: %v", err)
	}
	if report.Summary.TotalFindings == 0 || report.Summary.QuantumReady {
		t.Fatalf("expected non-zero findings and QuantumReady=false, got %+v", report.Summary)
	}
}

func TestServer_ErrorHandling(t *testing.T) {
	t.Parallel()

	input := strings.Join([]string{
		`{not-valid-json`,
		`{"jsonrpc":"2.0","id":2,"method":"unknown/method"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nonexistent_tool","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"scan_pqc_risks","arguments":{"path":""}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"scan_pqc_risks","arguments":{"path":"/path/that/does/not/exist/pqc"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"ping"}`,
	}, "\n") + "\n"

	var outBuf bytes.Buffer
	var errBuf bytes.Buffer
	srv := NewServer(strings.NewReader(input), &outBuf, &errBuf, scanner.NewDefault())

	if err := srv.Serve(context.Background()); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(outBuf.String()), "\n")
	if len(lines) != 6 {
		t.Fatalf("expected 6 responses, got %d:\n%s", len(lines), outBuf.String())
	}

	checkRPCError := func(line string, wantCode int) {
		t.Helper()
		var resp Response
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			t.Fatalf("unmarshal response %q: %v", line, err)
		}
		if resp.Error == nil || resp.Error.Code != wantCode {
			t.Fatalf("expected RPC error code %d, got %+v (line: %s)", wantCode, resp.Error, line)
		}
	}

	checkRPCError(lines[0], ErrCodeParse)
	checkRPCError(lines[1], ErrCodeMethodNotFound)
	checkRPCError(lines[2], ErrCodeInvalidParams)

	// Tool validation & runtime failures return CallToolResult{IsError: true} so the LLM can self-correct.
	for _, idx := range []int{3, 4} {
		var resp struct {
			Result CallToolResult `json:"result"`
			Error  *RPCError      `json:"error"`
		}
		if err := json.Unmarshal([]byte(lines[idx]), &resp); err != nil {
			t.Fatalf("unmarshal tool error line %d: %v", idx, err)
		}
		if resp.Error != nil || !resp.Result.IsError {
			t.Fatalf("expected IsError=true on line %d, got err=%+v result=%+v", idx, resp.Error, resp.Result)
		}
	}

	// Ping must succeed with empty result.
	var pingResp Response
	if err := json.Unmarshal([]byte(lines[5]), &pingResp); err != nil {
		t.Fatalf("unmarshal ping response: %v", err)
	}
	if pingResp.Error != nil {
		t.Fatalf("expected ping to succeed, got %+v", pingResp.Error)
	}
}
