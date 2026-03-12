package analysis

import (
	"math"
)

// CalculateEntropy calcula la entropía de Shannon para un trozo de datos.
// Retorna un valor entre 0.0 y 8.0.
func CalculateEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}

	frequencies := make([]int, 256)
	for _, b := range data {
		frequencies[b]++
	}

	var entropy float64
	for _, count := range frequencies {
		if count == 0 {
			continue
		}
		p := float64(count) / float64(len(data))
		entropy -= p * math.Log2(p)
	}

	return entropy
}
