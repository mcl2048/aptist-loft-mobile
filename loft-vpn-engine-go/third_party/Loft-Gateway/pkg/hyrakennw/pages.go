package hyrakennw

import (
	"net/http"
	"strings"
)

// Carrier rejection and the public decoy API retain their fixed semantics.
// A Pages handler receives only ordinary browser requests, and never a bearer
// token, Upgrade, or business target. Its parent owns the page and policy.
func servePageFallback(handler http.Handler, w http.ResponseWriter, r *http.Request, carrierPath string) bool {
	if handler == nil || (r.Method != http.MethodGet && r.Method != http.MethodHead) || r.URL.Path == carrierPath || strings.HasPrefix(r.URL.Path, "/api/v1/") || r.Header.Get("Upgrade") != "" || r.Header.Get("Authorization") != "" || len(r.Header.Values("Early-Data")) != 0 {
		return false
	}
	handler.ServeHTTP(w, r)
	return true
}
