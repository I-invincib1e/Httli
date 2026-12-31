package server

import (
	"embed"
	"io/fs"
	"net/http"
	"strings"
)

//go:embed ui/*
var embeddedUIFS embed.FS

const uiCSP = "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"

func (s *Server) serveWebUI(w http.ResponseWriter, r *http.Request) bool {
	if s.disableWebUI {
		return false
	}

	var assetPath, contentType, cacheControl string
	switch r.URL.Path {
	case "/", "/ui", "/ui/":
		assetPath = "ui/index.html"
		contentType = "text/html; charset=utf-8"
		cacheControl = "no-store"
	case "/ui/app.css":
		assetPath = "ui/app.css"
		contentType = "text/css; charset=utf-8"
		cacheControl = "no-cache"
	case "/ui/app.js":
		assetPath = "ui/app.js"
		contentType = "application/javascript; charset=utf-8"
		cacheControl = "no-cache"
	default:
		return false
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		s.methodNotAllowed(w, http.MethodGet, http.MethodHead)
		return true
	}

	data, err := fs.ReadFile(embeddedUIFS, assetPath)
	if err != nil {
		s.writeError(w, http.StatusNotFound, "not_found", "ui asset not found")
		return true
	}

	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("Content-Security-Policy", uiCSP)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", cacheControl)

	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
	return true
}

func isUIPrefix(path string) bool {
	return path == "/" || path == "/ui" || strings.HasPrefix(path, "/ui/")
}
