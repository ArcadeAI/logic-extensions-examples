package main

import (
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestAdminRoutesNeedTheAdminToken(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	srv := NewTestServer(&ServerConfig{Token: "hook", AdminToken: "admin"})
	registerRoutes(router, srv)

	for _, route := range [][2]string{{"GET", "/_config"}, {"PUT", "/_config"}, {"POST", "/_config"}, {"GET", "/_logs"}, {"DELETE", "/_logs"}, {"GET", "/_status"}} {
		for token, wantDenied := range map[string]bool{"": true, "hook": true, "admin": false} {
			req := httptest.NewRequest(route[0], route[1], nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if denied := rec.Code == 401; denied != wantDenied {
				t.Errorf("%s %s with token %q = %d", route[0], route[1], token, rec.Code)
			}
		}
	}
}
