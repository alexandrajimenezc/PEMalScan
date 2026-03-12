package analysis

import (
	"regexp"
)

var suspiciousPatterns = []struct {
	Name    string
	Pattern *regexp.Regexp
}{
	{"URL", regexp.MustCompile(`https?://[^\s"'<>]{5,}`)},
	{"IP Address", regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)},
	{"Registry Path", regexp.MustCompile(`(?i)HKEY_(CURRENT_USER|LOCAL_MACHINE|USERS|CLASSES_ROOT)`)},
	{"Shell Command", regexp.MustCompile(`(?i)(cmd\.exe|powershell\.exe|wscript\.exe|cscript\.exe)`)},
	{"Sensitive Path", regexp.MustCompile(`(?i)([a-z]:\\(windows|temp|users\\[^\\]+\\appdata)\\[^\s"']+)`)},
}

// CategorizeStrings busca patrones sospechosos y los agrupa por categoría.
func CategorizeStrings(data []byte) map[string][]string {
	// Extraer strings ASCII básicas de longitud >= 6
	re := regexp.MustCompile(`[\x20-\x7E]{6,}`)
	matches := re.FindAll(data, -1)

	results := make(map[string][]string)
	unique := make(map[string]bool)
	count := 0

	for _, m := range matches {
		s := string(m)
		if unique[s] {
			continue
		}

		matched := false
		for _, p := range suspiciousPatterns {
			if p.Pattern.MatchString(s) {
				results[p.Name] = append(results[p.Name], s)
				unique[s] = true
				matched = true
				count++
				break
			}
		}

		if !matched && len(s) < 100 {
			// Podríamos guardar algunas genéricas si son interesantes,
			// pero por ahora nos enfocamos en las categorías.
		}

		if count > 60 { // Límite total
			break
		}
	}

	return results
}
