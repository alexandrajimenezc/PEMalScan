package analysis

import (
	"debug/pe"
	"strings"
	"time"
)

// DetectAnomalies analiza las cabeceras del PE en busca de anomalías comunes.
func DetectAnomalies(peFile *pe.File) ([]string, int) {
	var anomalies []string
	points := 0

	// 1. Número de secciones sospechoso
	if len(peFile.Sections) == 0 {
		anomalies = append(anomalies, "Zero sections (unusual)")
		points += 20
	} else if len(peFile.Sections) > 12 {
		anomalies = append(anomalies, "High number of sections (>12)")
		points += 10
	}

	// 2. Nombres de secciones no estándar
	stdSections := map[string]bool{
		".text": true, ".data": true, ".rdata": true, ".bss": true,
		".idata": true, ".edata": true, ".rsrc": true, ".reloc": true,
		".didat": true, "CODE": true, "DATA": true,
	}

	for _, sec := range peFile.Sections {
		name := strings.TrimRight(sec.Name, "\x00")
		if !strings.HasPrefix(name, "/") && !stdSections[name] {
			// Muchos packers usan nombres raros o vacíos
			anomalies = append(anomalies, "Non-standard section name: "+name)
			points += 5
		}

		// 3. Secciones sospechosas (ej: .text escribible o secciones RWX)
		// IMAGE_SCN_MEM_WRITE = 0x80000000, IMAGE_SCN_MEM_EXECUTE = 0x20000000
		isWrite := (sec.Characteristics & 0x80000000) != 0
		isExec := (sec.Characteristics & 0x20000000) != 0

		if name == ".text" && isWrite {
			anomalies = append(anomalies, "Executable section (.text) is writable")
			points += 25
		}

		if isWrite && isExec {
			anomalies = append(anomalies, "RWX Section detected (Write + Execute): "+name)
			points += 50 // Muy sospechoso, técnica clásica de inyección/unpacker
		}
	}

	// 4. Timestamp sospechoso
	ts := int64(peFile.FileHeader.TimeDateStamp)
	if ts == 0 {
		anomalies = append(anomalies, "PE timestamp is zero (indicates potential wiping/masquerading)")
		points += 10
	} else {
		fileTime := time.Unix(ts, 0)
		now := time.Now()
		if fileTime.After(now.Add(24 * time.Hour)) {
			anomalies = append(anomalies, "PE timestamp is in the future (Time-stomping)")
			points += 15
		} else if fileTime.Before(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)) {
			anomalies = append(anomalies, "PE timestamp is very old (<2000)")
			points += 5
		}
	}

	// 5. Entry Point fuera de la sección de código (.text)
	var ep uint32
	switch h := peFile.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		ep = h.AddressOfEntryPoint
	case *pe.OptionalHeader64:
		ep = h.AddressOfEntryPoint
	}

	if ep != 0 {
		foundInText := false
		for _, sec := range peFile.Sections {
			name := strings.TrimRight(sec.Name, "\x00")
			if name == ".text" {
				if ep >= sec.VirtualAddress && ep < sec.VirtualAddress+sec.VirtualSize {
					foundInText = true
				}
				break
			}
		}
		if !foundInText && len(peFile.Sections) > 0 {
			anomalies = append(anomalies, "Entry point is outside .text section (potential packer/loader)")
			points += 30
		}
	}

	return anomalies, points
}
