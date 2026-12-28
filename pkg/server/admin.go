package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"mime"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// maskPrefix marks a secret that was masked before being returned to a client.
const maskPrefix = "masked:"

// ErrUnknownMask is returned when a masked placeholder matches no current secret.
var ErrUnknownMask = errors.New("masked secret does not match a stored value; enter the secret again")

// AdminToken returns the token that protects the admin routes: adminToken when
// it is set, otherwise the hook token. Empty means the routes are open.
func AdminToken(adminToken, hookToken string) string {
	if adminToken != "" {
		return adminToken
	}
	return hookToken
}

// RequireBearer rejects requests that do not carry the given bearer token.
// An empty token disables the check.
func RequireBearer(token string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if token == "" {
			return
		}
		got, ok := strings.CutPrefix(c.GetHeader("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid or missing admin bearer token"})
		}
	}
}

// RequireJSON rejects request bodies that are not application/json. Browsers can
// send other types, such as text/plain, across sites without a preflight request.
func RequireJSON() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.ContentLength == 0 {
			return
		}
		mediaType, _, err := mime.ParseMediaType(c.GetHeader("Content-Type"))
		if err != nil || mediaType != "application/json" {
			c.AbortWithStatusJSON(http.StatusUnsupportedMediaType, gin.H{"error": "Content-Type must be application/json"})
		}
	}
}

// SecretMasker replaces secrets with placeholders that reveal nothing about the
// value, and turns the placeholders back into secrets when a client sends a
// config back. Placeholders are only valid for the life of the process.
type SecretMasker struct {
	key []byte
}

// NewSecretMasker creates a masker with a random key.
func NewSecretMasker() *SecretMasker {
	key := make([]byte, sha256.Size)
	if _, err := rand.Read(key); err != nil {
		panic(err)
	}
	return &SecretMasker{key: key}
}

// Mask returns the placeholder for a secret. Empty values stay empty.
func (m *SecretMasker) Mask(secret string) string {
	if secret == "" {
		return ""
	}
	mac := hmac.New(sha256.New, m.key)
	mac.Write([]byte(secret))
	return maskPrefix + hex.EncodeToString(mac.Sum(nil))
}

// Unmask returns the stored secret a placeholder stands for. Values that are not
// placeholders are new secrets and are returned unchanged.
func (m *SecretMasker) Unmask(value string, stored []string) (string, error) {
	if !strings.HasPrefix(value, maskPrefix) {
		return value, nil
	}
	for _, s := range stored {
		if s != "" && hmac.Equal([]byte(value), []byte(m.Mask(s))) {
			return s, nil
		}
	}
	return "", ErrUnknownMask
}

// MaskMap returns a copy of a name-to-secret map with every value masked.
func (m *SecretMasker) MaskMap(secrets map[string]string) map[string]string {
	if secrets == nil {
		return nil
	}
	masked := make(map[string]string, len(secrets))
	for name, value := range secrets {
		masked[name] = m.Mask(value)
	}
	return masked
}

// ForLog returns a copy of a pre-hook result with injected secrets masked, so
// the request log never holds them.
func (m *SecretMasker) ForLog(result *PreHookResult) *PreHookResult {
	if result == nil || result.Override == nil || result.Override.Secrets == nil {
		return result
	}
	masked := make([]map[string]string, len(*result.Override.Secrets))
	for i, secrets := range *result.Override.Secrets {
		masked[i] = m.MaskMap(secrets)
	}
	override := *result.Override
	override.Secrets = &masked
	logged := *result
	logged.Override = &override
	return &logged
}
