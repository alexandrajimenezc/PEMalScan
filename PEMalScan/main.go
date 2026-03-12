package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"binary_analizer/internal/analysis"
	"binary_analizer/internal/cache"
	"binary_analizer/internal/scanner"
	"binary_analizer/server"
)

func PrintBanner() {
	banner1 := strings.Join([]string{
		"   ,-.----.                       ____                                                                      ",
		"\\    /  \\      ,---,.        ,'  , `.             ,--,     .--.--.                                       ",
		"|   :    \\   ,'  .' |     ,-+-,.' _ |           ,--.'|    /  /    '.                                     ",
		"|   |  .\\ :,---.'   |  ,-+-. ;   , ||           |  | :   |  :  /`. /                              ,---,  ",
		".   :  |: ||   |   .' ,--.'|'   |  ;|           :  : '   ;  |  |--`                           ,-+-. /  | ",
		"|   |   \\ ::   :  |-,|   |  ,', |  ':  ,--.--.  |  ' |   |  :  ;_       ,---.     ,--.--.    ,--.'|'   | ",
		"|   : .   /:   |  ;/||   | /  | |  || /       \\ '  | |    \\  \\    `.   /     \\   /       \\  |   |  ,\"' | ",
		";   | |`-' |   :   .''   | :  | :  |,.--.  .-. ||  | :     `----.   \\ /    / '  .--.  .-. | |   | /  | | ",
		"|   | ;    |   |  |-,;   . |  ; |--'  \\__\\/: . .'  : |__   __ \\  \\  |.    ' /    \\__\\/: . . |   | |  | | ",
		":   ' |    '   :  ;/||   : |  | ,     ,\" .--.; ||  | '.'| /  /`--'  /'   ; :__   ,\" .--.; | |   | |  |/  ",
		":   : :    |   |    \\|   : '  |/     /  /  ,.  |;  :    ;'--'.     / '   | '.'| /  /  ,.  | |   | |--'   ",
		"|   | :    |   :   .';   | |`-'     ;  :   .'   \\  ,   /   `--'---'  |   :    :;  :   .'   \\|   |/       ",
		"`---'.|    |   | ,'  |   ;/         |  ,     .-./---`-'               \\   \\  / |  ,     .-./'---'        ",
		"  `---`    `----'    '---'           `--`---'                          `----'   `--`---'                    ",
	}, "\n")

	banner2 := strings.Join([]string{
		"    _____  _________              ________               __     ________.__       .__   ",
		"  / ___ \\/   _____/ ____ ___.__./  _____/  ____   ____ |  | __/  _____/|__|______|  |  ",
		" / / ._\\ \\_____  \\ /  _ <   |  /   \\  ____/ __ \\_/ __ \\|  |/ /   \\  ___|  \\_  __ \\  |  ",
		"<  \\_____/        (  <_> )___  \\    \\_\\  \\  ___/\\  ___/|    <\\    \\_\\  \\  ||  | \\/  |__",
		" \\_____\\/_______  /\\____// ____|\\______  /\\___  >\\___  >__|_ \\\\______  /__||__|  |____/",
		"                \\/       \\/            \\/     \\/     \\/     \\/       \\/                 ",
	}, "\n")

	fmt.Println(banner1)
	fmt.Println(banner2)
	fmt.Println("   >> LinkedIn: https://www.linkedin.com/in/alexandra-jimenez-4b6459167/")
	fmt.Println()
}

func main() {
	PrintBanner()
	// ── Flags ──────────────────────────────────────────────────────────────
	doScan := flag.Bool("scan", false, "Escanear binarios y guardar en cache")
	doUI := flag.Bool("ui", false, "Levantar servidor web con la UI")
	doClean := flag.Bool("clean", false, "Borrar los archivos de cache almacenados")
	root := flag.String("root", `C:\Windows\System32`, "Directorio raíz a escanear")
	port := flag.String("port", ":8080", "Puerto del servidor (ej: :8080)")
	flag.Parse()

	if *doClean {
		fmt.Println("🧹 Limpiando caché de escaneos...")
		os.Remove(filepath.Join("cache", "scan_result.json"))
		os.Remove(filepath.Join("cache", "scan_result.old.json"))
		fmt.Println("✅ Caché eliminada.")
		os.Exit(0)
	}

	if !*doScan && !*doUI {
		fmt.Println("🛡️  PEMalScan - Advanced PE Malware Hunter & Attack Surface Analyzer")
		fmt.Println("======================================================================")
		fmt.Println("Uso:")
		fmt.Println("  PEMalScan.exe --scan            Escanear System32 y guardar cache")
		fmt.Println("  PEMalScan.exe --scan --root X   Escanear un directorio o archivo específico")
		fmt.Println("  PEMalScan.exe --ui              Levantar Dashboard visual en http://localhost:8080")
		fmt.Println("  PEMalScan.exe --scan --ui       Realizar escaneo y luego abrir el Dashboard")
		fmt.Println()
		fmt.Println("Opciones:")
		flag.PrintDefaults()
		os.Exit(0)
	}

	// Rutas base: cache/ y ui/ relativos al directorio de trabajo actual.
	// os.Getwd() funciona tanto con `go run .` como con el binario compilado
	// (siempre que se ejecute desde la raíz del proyecto).
	baseDir, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error obteniendo directorio actual: %v\n", err)
		os.Exit(1)
	}
	cacheDir := filepath.Join(baseDir, "cache")
	uiDir := filepath.Join(baseDir, "ui")

	// ── Modo scan ──────────────────────────────────────────────────────────
	if *doScan {
		fmt.Printf("→ Iniciando escaneo en: %s\n", *root)

		result, err := scanner.Scan(*root)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error al escanear: %v\n", err)
			os.Exit(1)
		}

		// --- Análisis Diferencial ---
		oldResult, err := cache.LoadOld(cacheDir)
		if err == nil {
			fmt.Println("→ Comparando con escaneo anterior...")
			result.Binaries = analysis.CompareScans(result.Binaries, oldResult.Binaries)
		} else {
			// Si no hay viejo, todos son nuevos
			for i := range result.Binaries {
				result.Binaries[i].Status = "new"
			}
		}

		if err := cache.Save(result, cacheDir); err != nil {
			fmt.Fprintf(os.Stderr, "Error al guardar cache: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("✓ %d binarios analizados\n", len(result.Binaries))
		fmt.Printf("✓ Cache guardado en: %s\n", filepath.Join(cacheDir, "scan_result.json"))
	}

	// ── Modo UI ────────────────────────────────────────────────────────────
	if *doUI {
		if err := server.Start(*port, cacheDir, uiDir); err != nil {
			fmt.Fprintf(os.Stderr, "Error en servidor: %v\n", err)
			os.Exit(1)
		}
	}
}
