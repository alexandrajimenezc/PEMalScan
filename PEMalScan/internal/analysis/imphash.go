package analysis

import (
	"crypto/md5"
	"fmt"
	"strings"

	"binary_analizer/internal/models"
)

// CalculateImphash genera un hash MD5 de los imports siguiendo la convención de Mandiant/FireEye.
// El formato es: lib_name.func_name,lib_name.func_name... todo en minúsculas y separado por comas.
func CalculateImphash(imports []models.DLLInfo) string {
	var parts []string

	for _, dll := range imports {
		dllBase := strings.ToLower(strings.TrimSuffix(dll.Name, filepathExt(dll.Name)))
		for _, fn := range dll.Functions {
			parts = append(parts, fmt.Sprintf("%s.%s", dllBase, strings.ToLower(fn)))
		}
	}

	if len(parts) == 0 {
		return ""
	}

	importString := strings.Join(parts, ",")
	hash := md5.Sum([]byte(importString))
	return fmt.Sprintf("%x", hash)
}

func filepathExt(path string) string {
	for i := len(path) - 1; i >= 0 && path[i] != '.'; i-- {
		if path[i] == '/' || path[i] == '\\' {
			return ""
		}
	}
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '.' {
			return path[i:]
		}
	}
	return ""
}
