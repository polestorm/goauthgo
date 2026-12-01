// Command demo is the demonstration application of goauthgo: a server-rendered net/http application with local
// accounts that the end-to-end tests and the OWASP ZAP scan run against (criteria K3 and K8, ADR 0001).
//
// Stage 0 has only the skeleton: a public page, a health check and a place for the pages that need a session.
// Those pages answer 501 until the stage that builds them (docs/roadmap.md). Requests that change state already go
// through net/http.CrossOriginProtection, so a cross-site POST is refused from the first version.
//
// Usage:
//
//	go run ./cmd/demo -addr 127.0.0.1:8080
//
// The demo keeps everything in memory and is not meant to be deployed.
package main

import (
	"flag"
	"html/template"
	"log"
	"net/http"
	"time"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "address to listen on")
	flag.Parse()
	srv := &http.Server{
		Addr:              *addr,
		Handler:           newHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	log.Printf("goauthgo demo listening on http://%s", *addr)
	log.Fatal(srv.ListenAndServe())
}

// pendingRoutes to strony, które powstaną w kolejnych etapach; do tego czasu odpowiadają 501 z numerem etapu.
var pendingRoutes = []struct {
	pattern string
	stage   int
}{
	{"GET /login", 3},
	{"POST /login", 3},
	{"POST /logout", 3},
	{"GET /account", 4},
	{"POST /account/password", 4},
	{"POST /account/totp", 6},
	{"POST /reset", 7},
	{"POST /sign", 8},
}

var homePage = template.Must(template.New("home").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>goauthgo demo</title>
</head>
<body>
<h1>goauthgo demo</h1>
<p>Skeleton of the demonstration application. Signing in arrives with stage 3.</p>
<ul>
{{range .}}<li><code>{{.Pattern}}</code>: stage {{.Stage}}</li>
{{end}}</ul>
</body>
</html>
`))

// newHandler buduje całą aplikację: trasy, nagłówki odpowiedzi i ochronę przed żądaniami z innej witryny.
func newHandler() http.Handler {
	mux := http.NewServeMux()
	type row struct {
		Pattern string
		Stage   int
	}
	var rows []row
	for _, r := range pendingRoutes {
		rows = append(rows, row{r.pattern, r.stage})
		mux.HandleFunc(r.pattern, func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "not implemented yet", http.StatusNotImplemented)
		})
	}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := homePage.Execute(w, rows); err != nil {
			log.Printf("home page: %v", err)
		}
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte("ok\n"))
	})
	return securityHeaders(http.NewCrossOriginProtection().Handler(mux))
}

// securityHeaders ustawia nagłówki, bez których skan ZAP zgłasza ostrzeżenia; czy taki pośrednik trafi do
// biblioteki, rozstrzyga pytanie otwarte 4.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}
