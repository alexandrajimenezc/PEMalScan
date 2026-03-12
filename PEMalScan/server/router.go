package server

import (
	"net/http"
)

// NewRouter configura todas las rutas de la aplicación.
func NewRouter(cacheDir, uiDir string) http.Handler {
	mux := http.NewServeMux()

	// API Endpoints
	mux.HandleFunc("/api/results", HandleResults(cacheDir))
	mux.HandleFunc("/api/stats", HandleStats(cacheDir))

	// Static Files
	mux.Handle("/", http.FileServer(http.Dir(uiDir)))

	return mux
}
