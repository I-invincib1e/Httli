package collections

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestImportCurlCommand_AutoSanitizesSecretsAndBuildsSkill(t *testing.T) {
	tmpDir := setupLocalCollectionDir(t)

	curlSnippet := `curl -X POST 'https://api.example.com/v1/chat/completions?api_key=q_secret' \
  -H 'Authorization: Bearer sk-live-secret' \
  -H 'X-API-Key: api_secret_123' \
  -H 'Content-Type: application/json' \
  -d '{"stream":true,"password":"raw_pw","model":"gpt-4o"}'`

	placeholders, err := ImportCurlCommand("ai/chat", curlSnippet)
	if err != nil {
		t.Fatalf("ImportCurlCommand failed: %v", err)
	}
	if len(placeholders) < 4 {
		t.Fatalf("expected sanitized placeholders, got %v", placeholders)
	}

	colBytes, err := os.ReadFile(filepath.Join(tmpDir, ".httli", "collections.json"))
	if err != nil {
		t.Fatal(err)
	}
	colStr := string(colBytes)
	for _, secret := range []string{"sk-live-secret", "api_secret_123", "raw_pw", "q_secret"} {
		if strings.Contains(colStr, secret) {
			t.Fatalf("collections.json leaked literal secret %q:\n%s", secret, colStr)
		}
	}

	cfg, err := GetRequest("ai/chat")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Method != "POST" || !cfg.Stream || cfg.BearerToken != "{{API_TOKEN}}" {
		t.Errorf("unexpected imported config: %+v", cfg)
	}

	skillMD, err := BuildSkillMarkdown("")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(skillMD, "ai/chat") || !strings.Contains(skillMD, "--shape") || !strings.Contains(skillMD, "API_TOKEN") {
		t.Errorf("unexpected skill markdown:\n%s", skillMD)
	}
}

func TestImportCurlCommand_GetFlagAppendsQueryParams(t *testing.T) {
	setupLocalCollectionDir(t)

	placeholders, err := ImportCurlCommand("users/search", `curl -G https://api.example.com/users -d "q=alice" -d "api_key=raw_q_secret"`)
	if err != nil {
		t.Fatalf("ImportCurlCommand -G failed: %v", err)
	}
	if len(placeholders) != 1 || placeholders[0] != "API_KEY" {
		t.Fatalf("expected [API_KEY], got %v", placeholders)
	}
	cfg, err := GetRequest("users/search")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Method != "GET" || cfg.Body != "" || cfg.URL != "https://api.example.com/users?q=alice&api_key={{API_KEY}}" {
		t.Errorf("unexpected -G config: %+v", cfg)
	}
}
