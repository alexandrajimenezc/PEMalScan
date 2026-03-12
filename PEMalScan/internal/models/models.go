package models

// DLLInfo representa una librería importada junto con las funciones que usa.
type DLLInfo struct {
	Name      string   `json:"name"`
	Functions []string `json:"functions"`
}

// SectionInfo contiene datos de entropía para una sección del PE.
type SectionInfo struct {
	Name    string  `json:"name"`
	Entropy float64 `json:"entropy"` // 0.0 - 8.0
	Size    uint32  `json:"size"`
}

// ThreatCombo representa un conjunto de APIs sospechosas encontradas.
type ThreatCombo struct {
	Name     string   `json:"name"`
	Severity string   `json:"severity"`
	Matched  []string `json:"matched"`
}

// BinaryInfo contiene toda la información de un EXE o DLL analizado.
type BinaryInfo struct {
	Path           string              `json:"path"`
	Name           string              `json:"name"`
	Type           string              `json:"type"`    // "exe" | "dll"
	Running        bool                `json:"running"` // true si el proceso está activo
	Imports        []DLLInfo           `json:"imports"`
	Sections       []SectionInfo       `json:"sections"`
	CategorizedStr map[string][]string `json:"categorized_strings"`
	ThreatCombos   []ThreatCombo       `json:"threat_combos"`
	PEAnomalies    []string            `json:"pe_anomalies"`
	IsSigned       bool                `json:"is_signed"`
	Imphash        string              `json:"imphash"`
	BehaviorTags   []string            `json:"behavior_tags"`
	IsMicrosoft    bool                `json:"is_microsoft"`
	IsDotNet       bool                `json:"is_dotnet"`
	RiskScore      int                 `json:"risk_score"`
	RiskLevel      string              `json:"risk_level"` // CLEAN, LOW, MEDIUM, HIGH, CRITICAL
	Status         string              `json:"status"`     // "new", "modified", "unchanged"
}

// FrequencyEntry es un par nombre-conteo para rankings de DLLs o funciones.
type FrequencyEntry struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// ScanResult es el objeto raíz que se serializa al cache JSON.
type ScanResult struct {
	ScannedAt string           `json:"scanned_at"` // RFC3339
	Root      string           `json:"root"`
	Binaries  []BinaryInfo     `json:"binaries"`
	TopDLLs   []FrequencyEntry `json:"top_dlls"`      // DLLs más usadas entre todos los binarios
	TopFuncs  []FrequencyEntry `json:"top_functions"` // Funciones más usadas globalmente
}
