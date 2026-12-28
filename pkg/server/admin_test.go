package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestAdminMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tests := []struct {
		name, token, auth, contentType, body string
		want                                 int
	}{
		{"no token configured", "", "", "application/json", "{}", 200},
		{"missing token", "admin", "", "application/json", "{}", 401},
		{"wrong token", "admin", "Bearer hook", "application/json", "{}", 401},
		{"missing scheme", "admin", "admin", "application/json", "{}", 401},
		{"valid token", "admin", "Bearer admin", "application/json; charset=utf-8", "{}", 200},
		{"cross-site body type", "", "", "text/plain", "{}", 415},
		{"no content type", "", "", "", "{}", 415},
		{"no body", "admin", "Bearer admin", "", "", 200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			router := gin.New()
			router.POST("/", RequireBearer(tt.token), RequireJSON(), func(c *gin.Context) { c.Status(http.StatusOK) })
			req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tt.body))
			req.Header.Set("Authorization", tt.auth)
			req.Header.Set("Content-Type", tt.contentType)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d", rec.Code, tt.want)
			}
		})
	}
}

func TestSecretMasker(t *testing.T) {
	m := NewSecretMasker()
	masked := m.Mask("s3cret")
	if strings.Contains(masked, "s3cret") {
		t.Fatal("placeholder contains the secret")
	}
	if got, err := m.Unmask(masked, []string{"other", "s3cret"}); err != nil || got != "s3cret" {
		t.Fatalf("Unmask = %q, %v", got, err)
	}
	if got, err := m.Unmask("new-value", nil); err != nil || got != "new-value" {
		t.Fatalf("new value = %q, %v", got, err)
	}
	if _, err := m.Unmask(masked, []string{"other"}); err == nil {
		t.Fatal("unknown placeholder was accepted")
	}
}
