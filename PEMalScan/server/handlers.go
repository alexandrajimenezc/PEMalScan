package server

import (
	"encoding/json"
	"net/http"

	"binary_analizer/internal/cache"
	"binary_analizer/internal/models"
)

// statsResponse es la respuesta del endpoint /api/stats.
type statsResponse struct {
	ScannedAt string                  `json:"scanned_at"`
	Root      string                  `json:"root"`
	Total     int                     `json:"total_binaries"`
	TopDLLs   []models.FrequencyEntry `json:"top_dlls"`
	TopFuncs  []models.FrequencyEntry `json:"top_functions"`
}

// HandleResults entrega el JSON completo de los resultados escaneados.
func HandleResults(cacheDir string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		result, err := cache.Load(cacheDir)
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, result)
	}
}

// HandleStats entrega un resumen estadístico de los resultados.
func HandleStats(cacheDir string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		result, err := cache.Load(cacheDir)
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, statsResponse{
			ScannedAt: result.ScannedAt,
			Root:      result.Root,
			Total:     len(result.Binaries),
			TopDLLs:   result.TopDLLs,
			TopFuncs:  result.TopFuncs,
		})
	}
}

// writeJSON serializa v como JSON con cabeceras correctas.
func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(v)
}
