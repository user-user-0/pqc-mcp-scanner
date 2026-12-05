package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"

	"github.com/user-user-0/pqc-mcp-scanner/pkg/mcp"
	"github.com/user-user-0/pqc-mcp-scanner/pkg/scanner"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("pqc-mcp", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var showVersion bool
	fs.BoolVar(&showVersion, "version", false, "Print MCP server version and exit")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}

	if showVersion {
		fmt.Printf("%s %s (MCP %s)\n", mcp.ServerName, mcp.ServerVersion, mcp.MCPProtocolVersion)
		return 0
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	srv := mcp.NewServer(os.Stdin, os.Stdout, os.Stderr, scanner.NewDefault())
	if err := srv.Serve(ctx); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(os.Stderr, "[pqc-mcp] fatal error: %v\n", err)
		return 1
	}
	return 0
}
