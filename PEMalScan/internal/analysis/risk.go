package analysis

func GetRiskLevel(score int) string {
	switch {
	case score == 0:
		return "CLEAN"
	case score <= 20:
		return "LOW"
	case score <= 50:
		return "MEDIUM"
	case score <= 80:
		return "HIGH"
	default:
		return "CRITICAL"
	}
}
