package analysis

import (
	"binary_analizer/internal/models"
)

// CompareScans compara el escaneo actual con uno anterior para marcar estados.
func CompareScans(current []models.BinaryInfo, old []models.BinaryInfo) []models.BinaryInfo {
	if len(old) == 0 {
		for i := range current {
			current[i].Status = "new"
		}
		return current
	}

	// Mapa para búsqueda rápida por ruta
	oldMap := make(map[string]models.BinaryInfo)
	for _, b := range old {
		oldMap[b.Path] = b
	}

	for i := range current {
		oldBin, exists := oldMap[current[i].Path]
		if !exists {
			current[i].Status = "new"
		} else {
			// Comparamos imphash y risk_score para detectar cambios
			if current[i].Imphash != oldBin.Imphash || current[i].RiskScore != oldBin.RiskScore {
				current[i].Status = "modified"
			} else {
				current[i].Status = "unchanged"
			}
		}
	}

	return current
}
