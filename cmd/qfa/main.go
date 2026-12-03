// Command qfa is a small MCP client for qfa-server, for humans and scripts.
//
//	qfa tools
//	qfa call vm_create '{"image":"debian12","wait_for_serial":"login:"}'
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type bearer struct {
	token string
	base  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.base.RoundTrip(r)
}

func main() {
	url := flag.String("url", envOr("QFA_URL", "http://127.0.0.1:7700/mcp"), "qfa-server MCP endpoint")
	timeout := flag.Duration("timeout", 30*time.Minute, "overall timeout")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage:\n  qfa [flags] tools\n  qfa [flags] call <tool> [json-args | - (read JSON from stdin)]\n\nflags:\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() < 1 {
		flag.Usage()
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	hc := &http.Client{}
	if tok := os.Getenv("QFA_TOKEN"); tok != "" {
		hc.Transport = bearer{token: tok, base: http.DefaultTransport}
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "qfa-cli", Version: "0.1.0"}, nil)
	sess, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: *url, HTTPClient: hc}, nil)
	if err != nil {
		fail(err)
	}
	defer sess.Close()

	switch flag.Arg(0) {
	case "tools":
		res, err := sess.ListTools(ctx, nil)
		if err != nil {
			fail(err)
		}
		for _, t := range res.Tools {
			fmt.Printf("%-18s %s\n", t.Name, t.Description)
		}
	case "call":
		if flag.NArg() < 2 {
			flag.Usage()
			os.Exit(2)
		}
		args := map[string]any{}
		if flag.NArg() > 2 {
			raw := []byte(flag.Arg(2))
			if flag.Arg(2) == "-" { // large arguments (e.g. base64 file content)
				var err error
				if raw, err = io.ReadAll(os.Stdin); err != nil {
					fail(err)
				}
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				fail(fmt.Errorf("arguments must be a JSON object: %w", err))
			}
		}
		res, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: flag.Arg(1), Arguments: args})
		if err != nil {
			fail(err)
		}
		printResult(res)
		if res.IsError {
			os.Exit(1)
		}
	default:
		flag.Usage()
		os.Exit(2)
	}
}

func printResult(res *mcp.CallToolResult) {
	if res.StructuredContent != nil {
		b, _ := json.MarshalIndent(res.StructuredContent, "", "  ")
		fmt.Println(string(b))
		return
	}
	for _, c := range res.Content {
		switch v := c.(type) {
		case *mcp.TextContent:
			fmt.Println(v.Text)
		case *mcp.ImageContent:
			name := fmt.Sprintf("qfa-screen-%d.png", time.Now().Unix())
			if err := os.WriteFile(name, v.Data, 0o644); err != nil {
				fail(err)
			}
			fmt.Printf("image (%s, %d bytes) saved to %s\n", v.MIMEType, len(v.Data), name)
		default:
			b, _ := json.Marshal(v)
			fmt.Println(string(b))
		}
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "qfa:", err)
	os.Exit(1)
}
