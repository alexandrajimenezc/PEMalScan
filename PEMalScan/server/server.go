package server

import (
	"fmt"
	"net/http"
)

// Start levanta el servidor HTTP en addr (ej: ":8080").
// Sirve la API REST y los archivos estáticos de uiDir.
func Start(addr, cacheDir, uiDir string) error {
	router := NewRouter(cacheDir, uiDir)

	fmt.Printf("Servidor iniciado en http://localhost%s\n", addr)
	return http.ListenAndServe(addr, router)
}
