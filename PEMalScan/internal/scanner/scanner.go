package scanner

import (
	"debug/pe"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"binary_analizer/internal/analysis"
	"binary_analizer/internal/models"
	"binary_analizer/internal/process"
)

// Scan recorre root buscando .exe y .dll, extrae sus imports PE y realiza
// un análisis de malware para calcular el nivel de riesgo.
func Scan(root string) (models.ScanResult, error) {
	fmt.Printf("Escaneando: %s\n", root)

	running := process.RunningProcesses()

	var binaries []models.BinaryInfo
	dllFreq := make(map[string]int)
	funcFreq := make(map[string]int)

	count := 0
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}

		if info.IsDir() {
			return nil
		}

		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".exe" && ext != ".dll" {
			return nil
		}

		// 1. Abrir PE primero (solo lee cabeceras, muy rápido)
		peFile, err := pe.Open(path)
		if err != nil {
			return nil
		}
		defer peFile.Close()

		count++
		if count%100 == 0 {
			fmt.Printf("... analizando binario #%d: %s\n", count, filepath.Base(path))
		}

		// ── Análisis de Malware ──────────────────────────────
		riskScore := 0

		// 2. Solo leer el archivo si es necesario y con límites
		// Para entropía real necesitamos los datos del archivo
		f, err := os.Open(path)
		if err != nil {
			return nil
		}
		defer f.Close()

		// 1. Entropía por secciones
		sections := make([]models.SectionInfo, 0, len(peFile.Sections))
		highEntropyFound := false
		for _, sec := range peFile.Sections {
			// Solo leemos la sección específica
			secData := make([]byte, sec.Size)
			f.ReadAt(secData, int64(sec.Offset))

			entropy := analysis.CalculateEntropy(secData)
			if entropy > 7.2 {
				highEntropyFound = true
			}
			sections = append(sections, models.SectionInfo{
				Name:    strings.TrimRight(sec.Name, "\x00"),
				Entropy: entropy,
				Size:    sec.Size,
			})
		}
		if highEntropyFound {
			riskScore += 25
		}

		// 3. Strings sospechosas (Limitamos a los primeros 5MB para performance)
		limit := int64(5 * 1024 * 1024)
		if info.Size() < limit {
			limit = info.Size()
		}
		data := make([]byte, limit)
		f.ReadAt(data, 0)

		categorizedStr := analysis.CategorizeStrings(data)
		if len(categorizedStr) > 0 {
			riskScore += 10
		}

		// 4. Imports y Combos
		symbols, _ := peFile.ImportedSymbols()
		dllFuncs := make(map[string][]string)
		dllOrder := []string{}

		for _, sym := range symbols {
			parts := strings.SplitN(sym, ":", 2)
			if len(parts) != 2 {
				continue
			}
			dll, fn := parts[0], parts[1]

			if _, exists := dllFuncs[dll]; !exists {
				dllOrder = append(dllOrder, dll)
				dllFuncs[dll] = []string{}
			}
			dllFuncs[dll] = append(dllFuncs[dll], fn)
			funcFreq[fn]++
		}

		for _, dll := range dllOrder {
			dllFreq[dll]++
		}

		imports := make([]models.DLLInfo, 0, len(dllOrder))
		for _, dll := range dllOrder {
			imports = append(imports, models.DLLInfo{
				Name:      dll,
				Functions: dllFuncs[dll],
			})
		}

		threatCombos, behaviorTags, comboPoints := analysis.DetectCombos(imports)
		riskScore += comboPoints

		// 5. Imphash
		imphash := analysis.CalculateImphash(imports)

		// 5. Anomalías PE
		peAnomalies, anomalyPoints := analysis.DetectAnomalies(peFile)
		riskScore += anomalyPoints

		// 6. Firma Digital
		isSigned := analysis.IsFileSigned(path)

		// 7. Identificar si es binario de Windows (Microsoft)
		// Heurística: Si está firmado Y está en C:\Windows o C:\Program Files
		isMicrosoft := false
		if isSigned {
			lowerPath := strings.ToLower(path)
			if strings.Contains(lowerPath, "c:\\windows\\") || strings.Contains(lowerPath, "c:\\program files\\") {
				isMicrosoft = true
			}
		}

		if !isSigned && !isMicrosoft {
			riskScore += 5
		}

		baseName := strings.ToLower(filepath.Base(path))

		// 8. Detección de Masquerading / DLL Side-loading
		// Si es una DLL con nombre de sistema pero fuera de carpetas de Windows
		systemDlls := map[string]bool{
			"kernel32.dll": true, "user32.dll": true, "gdi32.dll": true,
			"shell32.dll": true, "advapi32.dll": true, "wininet.dll": true,
			"ws2_32.dll": true, "version.dll": true, "crypt32.dll": true,
			"ntdll.dll": true, "shlwapi.dll": true, "urlmon.dll": true,
			"imm32.dll": true, "winhttp.dll": true,
		}
		if ext == ".dll" && systemDlls[baseName] {
			lowerPath := strings.ToLower(path)
			if !strings.Contains(lowerPath, "c:\\windows\\") {
				peAnomalies = append(peAnomalies, "Potential Masquerading: System DLL name outside Windows folder")
				riskScore += 40
			}
		}

		fileType := strings.TrimPrefix(ext, ".")

		// 8. Detectar si es .NET (Managed Code)
		// El CLR Header está en el DataDirectory[14] de las cabeceras opcionales.
		isDotNet := false
		if peFile.OptionalHeader != nil {
			var clrDir pe.DataDirectory
			switch h := peFile.OptionalHeader.(type) {
			case *pe.OptionalHeader32:
				clrDir = h.DataDirectory[14]
			case *pe.OptionalHeader64:
				clrDir = h.DataDirectory[14]
			}
			if clrDir.VirtualAddress != 0 && clrDir.Size != 0 {
				isDotNet = true
			}
		}

		binaries = append(binaries, models.BinaryInfo{
			Path:           path,
			Name:           filepath.Base(path),
			Type:           fileType,
			Running:        running[baseName],
			Imports:        imports,
			Sections:       sections,
			CategorizedStr: categorizedStr,
			ThreatCombos:   threatCombos,
			PEAnomalies:    peAnomalies,
			IsSigned:       isSigned,
			Imphash:        imphash,
			BehaviorTags:   behaviorTags,
			IsMicrosoft:    isMicrosoft,
			IsDotNet:       isDotNet,
			RiskScore:      riskScore,
			RiskLevel:      analysis.GetRiskLevel(riskScore),
		})

		return nil
	})

	if err != nil {
		return models.ScanResult{}, err
	}

	return models.ScanResult{
		ScannedAt: time.Now().Format(time.RFC3339),
		Root:      root,
		Binaries:  binaries,
		TopDLLs:   topN(dllFreq, 30),
		TopFuncs:  topN(funcFreq, 30),
	}, nil
}

func topN(freq map[string]int, n int) []models.FrequencyEntry {
	entries := make([]models.FrequencyEntry, 0, len(freq))
	for name, count := range freq {
		entries = append(entries, models.FrequencyEntry{Name: name, Count: count})
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Count > entries[j].Count
	})
	if len(entries) > n {
		entries = entries[:n]
	}
	return entries
}
