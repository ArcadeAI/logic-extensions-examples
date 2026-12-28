package main

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func newTestServer(t *testing.T) (*HookServer, func(method, path, token, body string) *httptest.ResponseRecorder) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	cfgMgr := NewConfigManager(filepath.Join(t.TempDir(), "config.yaml"))
	cfgMgr.Update(&Config{
		Pre: &PreConfig{DefaultAction: "proceed", Rules: []PreRule{{
			Toolkit: "Database", Action: "proceed",
			Override: &PreOverrideConfig{Secrets: map[string]string{"DB_PASSWORD": "db-secret"}},
		}}},
		PII:       &PIIConfig{Enabled: true, Action: "redact", Types: PIITypes{SSN: true}},
		ABTesting: &ABTestingConfig{ToolRegistry: &ToolRegistryConfig{BaseURL: "https://registry.example", APIKey: "registry-secret"}},
	})
	srv := NewHookServer(&ServerConfig{Token: "hook", AdminToken: "admin"}, cfgMgr)
	router := gin.New()
	registerRoutes(router, srv)

	return srv, func(method, path, token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}
}

func TestEveryAPIRouteNeedsTheAdminToken(t *testing.T) {
	srv, do := newTestServer(t)
	router := gin.New()
	registerRoutes(router, srv)

	checked := 0
	for _, route := range router.Routes() {
		if !strings.HasPrefix(route.Path, "/api/") {
			continue
		}
		checked++
		for _, token := range []string{"", "hook"} {
			if rec := do(route.Method, route.Path, token, ""); rec.Code != 401 {
				t.Errorf("%s %s with token %q = %d, want 401", route.Method, route.Path, token, rec.Code)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no API routes found")
	}
	if rec := do("GET", "/api/config", "admin", ""); rec.Code != 200 {
		t.Errorf("admin token rejected: %d", rec.Code)
	}
}

func TestConfigSecretsAreMaskedAndPreserved(t *testing.T) {
	srv, do := newTestServer(t)

	body := do("GET", "/api/config", "admin", "").Body.String()
	if strings.Contains(body, "db-secret") || strings.Contains(body, "registry-secret") {
		t.Fatal("config response contains a secret")
	}
	if rec := do("PUT", "/api/config", "admin", body); rec.Code != 200 {
		t.Fatalf("round trip = %d %s", rec.Code, rec.Body)
	}
	cfg := srv.cfgMgr.Get()
	if cfg.Pre.Rules[0].Override.Secrets["DB_PASSWORD"] != "db-secret" || cfg.ABTesting.ToolRegistry.APIKey != "registry-secret" {
		t.Fatal("round trip lost a stored secret")
	}

	moved := strings.Replace(body, "https://registry.example", "https://other.example", 1)
	if rec := do("PUT", "/api/config", "admin", moved); rec.Code != 400 {
		t.Fatalf("stored key was accepted for a new base URL: %d", rec.Code)
	}
}

func TestLogsHoldNoPIIOrInjectedSecrets(t *testing.T) {
	_, do := newTestServer(t)
	pre := do("POST", "/pre", "hook", `{"execution_id":"1","tool":{"name":"Query","toolkit":"Database","version":"1"},"context":{},"inputs":{"ssn":"123-45-6789"}}`)
	if !strings.Contains(pre.Body.String(), "db-secret") {
		t.Fatalf("engine did not receive the secret: %s", pre.Body)
	}
	do("POST", "/post", "hook", `{"execution_id":"1","tool":{"name":"Query","toolkit":"Database","version":"1"},"context":{},"output":{"ssn":"123-45-6789"}}`)

	logs := do("GET", "/api/logs", "admin", "").Body.String()
	var parsed struct{ Count int }
	if err := json.Unmarshal([]byte(logs), &parsed); err != nil || parsed.Count != 2 {
		t.Fatalf("unexpected logs: %v %s", err, logs)
	}
	if strings.Contains(logs, "123-45-6789") || strings.Contains(logs, "db-secret") {
		t.Fatalf("logs contain sensitive data: %s", logs)
	}
}
