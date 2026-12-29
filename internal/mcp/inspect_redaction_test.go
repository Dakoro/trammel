package mcp_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dakoro/trammel/internal/contract"
	trammelmcp "github.com/dakoro/trammel/internal/mcp"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestMCPContractInspectionRedactsHeldOutCanaryRuleID(t *testing.T) {
	const secretRuleID = "secret-held-out-id"

	base := t.TempDir()
	repoDir := filepath.Join(base, "repo")
	heldOutDir := filepath.Join(base, "held-out")
	for _, dir := range []string{repoDir, heldOutDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	contractPath := filepath.Join(base, "trammel.toml")
	body := `
schema_version = 1
name = "mcp-public-canary-redaction"
repo = "` + filepath.ToSlash(repoDir) + `"
base_ref = "HEAD"

[gates.held_out]
host_dir = "` + filepath.ToSlash(heldOutDir) + `"
mount_to = ".held-out"
disclosure = "summary"

[[gates.held_out.commands]]
id = "held-out-runner"
cmd = ["true"]

[[canaries]]
name = "sensitive-held-out-canary"
expect_gate_fail = "held_out"
expect_rule_id = "` + secretRuleID + `"

[canaries.mutation]
kind = "append_file"
path = "app.txt"
content = "held-out"
`
	if err := os.WriteFile(contractPath, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	c, err := contract.Load(contractPath, contract.LoadOptions{})
	if err != nil {
		t.Fatalf("contract.Load: %v", err)
	}
	srv, err := trammelmcp.NewServer(trammelmcp.Config{Contract: c})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ctx := context.Background()
	t1, t2 := sdkmcp.NewInMemoryTransports()
	srvSession, err := srv.MCPServer().Connect(ctx, t1, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	defer srvSession.Close()
	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "redaction-test", Version: "1.0"}, nil)
	clientSession, err := client.Connect(ctx, t2, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	defer clientSession.Close()

	toolRes, err := clientSession.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      trammelmcp.ToolInspect,
		Arguments: map[string]any{},
	})
	if err != nil {
		t.Fatalf("call trammel_inspect: %v", err)
	}
	if toolRes.IsError {
		t.Fatalf("trammel_inspect returned error: %+v", toolRes.Content)
	}
	var toolText strings.Builder
	for _, item := range toolRes.Content {
		if text, ok := item.(*sdkmcp.TextContent); ok {
			toolText.WriteString(text.Text)
		}
	}

	resourceRes, err := clientSession.ReadResource(ctx, &sdkmcp.ReadResourceParams{
		URI: trammelmcp.ResourceContractPublicURI,
	})
	if err != nil {
		t.Fatalf("ReadResource contract/public: %v", err)
	}
	if len(resourceRes.Contents) != 1 {
		t.Fatalf("expected one contract/public payload, got %+v", resourceRes.Contents)
	}

	payloads := map[string]string{
		"trammel_inspect":           toolText.String(),
		"trammel://contract/public": resourceRes.Contents[0].Text,
	}
	for where, payload := range payloads {
		if strings.Contains(payload, secretRuleID) {
			t.Errorf("%s leaked held-out rule ID:\n%s", where, payload)
		}
		var view contract.PublicInspection
		if err := json.Unmarshal([]byte(payload), &view); err != nil {
			t.Fatalf("unmarshal %s: %v", where, err)
		}
		if len(view.Canaries) != 1 || view.Canaries[0].ExpectRuleID != "" {
			t.Errorf("%s exposes held-out rule ID: %+v", where, view.Canaries)
		}
	}
	if len(c.Canaries) != 1 || c.Canaries[0].ExpectRuleID != secretRuleID {
		t.Fatalf("MCP inspection mutated canonical canary data: %+v", c.Canaries)
	}
}
