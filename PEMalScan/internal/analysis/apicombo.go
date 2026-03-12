package analysis

import (
	"binary_analizer/internal/models"
	"strings"
)

type comboDef struct {
	Name     string
	APIs     []string
	Severity string
	Points   int
}

var combos = []comboDef{
	{
		Name:     "Process Injection",
		APIs:     []string{"VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread", "OpenProcess", "VirtualAllocEx", "QueueUserAPC", "NtCreateThreadEx", "SetThreadContext", "ResumeThread"},
		Severity: "CRITICAL",
		Points:   60,
	},
	{
		Name:     "Network Communication",
		APIs:     []string{"InternetOpenW", "InternetOpenA", "WinHttpSendRequest", "WSAStartup", "connect", "send", "HttpSendRequestW", "InternetConnectW", "gethostbyname", "socket", "DnsQuery_A", "DnsQuery_W", "inet_pton", "inet_ntop", "GetAdaptersAddresses"},
		Severity: "HIGH",
		Points:   25,
	},
	{
		Name:     "Keylogging / Hooking",
		APIs:     []string{"SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetForegroundWindow", "CallNextHookEx", "MapVirtualKeyA"},
		Severity: "HIGH",
		Points:   35,
	},
	{
		Name:     "Persistence (Registry/Service)",
		APIs:     []string{"RegSetValueExA", "RegSetValueExW", "CreateServiceA", "CreateServiceW", "StartServiceA", "ControlService"},
		Severity: "MEDIUM",
		Points:   30,
	},
	{
		Name:     "Screen Capture",
		APIs:     []string{"GetDC", "BitBlt", "CreateCompatibleDC", "GetWindowDC", "PrintWindow"},
		Severity: "MEDIUM",
		Points:   20,
	},
	{
		Name:     "Ransomware Primitives (File/Crypto)",
		APIs:     []string{"CryptEncrypt", "CryptDecrypt", "FindFirstFileW", "FindNextFileW", "MoveFileW", "WriteFile"},
		Severity: "HIGH",
		Points:   40,
	},
	{
		Name:     "Process Hollowing / Injection",
		APIs:     []string{"CreateProcessA", "CreateProcessW", "NtUnmapViewOfSection", "VirtualAllocEx", "WriteProcessMemory", "SetThreadContext", "ResumeThread", "NtCreateThreadEx", "NtWriteVirtualMemory", "NtMapViewOfSection"},
		Severity: "CRITICAL",
		Points:   80,
	},
	{
		Name:     "Reflective / Manual Mapping",
		APIs:     []string{"GetProcAddress", "LoadLibraryA", "LoadLibraryW", "VirtualAlloc", "VirtualProtect", "RtlMoveMemory", "LdrLoadDll", "NtAllocateVirtualMemory", "NtProtectVirtualMemory"},
		Severity: "HIGH",
		Points:   50,
	},
	{
		Name:     "Anti-Debug / Anti-VM",
		APIs:     []string{"IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "GetTickCount", "OutputDebugStringW", "QueryPerformanceCounter", "EnumVideoDrivers", "NtQuerySystemInformation"},
		Severity: "MEDIUM",
		Points:   15,
	},
}

// DetectCombos analiza las funciones importadas y detecta combinaciones peligrosas.
func DetectCombos(binaryImports []models.DLLInfo) ([]models.ThreatCombo, []string, int) {
	allFuncs := make(map[string]bool)
	for _, dll := range binaryImports {
		for _, fn := range dll.Functions {
			allFuncs[strings.ToLower(fn)] = true
		}
	}

	var detected []models.ThreatCombo
	var tags []string
	totalPoints := 0

	foundCategories := make(map[string]bool)

	for _, c := range combos {
		var matched []string
		for _, api := range c.APIs {
			if allFuncs[strings.ToLower(api)] {
				matched = append(matched, api)
			}
		}

		if len(matched) >= 2 || (len(matched) >= 1 && (c.Name == "Anti-Debug / Anti-VM" || c.Name == "Keylogging / Hooking")) {
			detected = append(detected, models.ThreatCombo{
				Name:     c.Name,
				Severity: c.Severity,
				Matched:  matched,
			})
			totalPoints += c.Points
			foundCategories[c.Name] = true
		}
	}

	// Clasificación conductual (Heurística simple)
	if foundCategories["Process Injection"] && foundCategories["Network Communication"] {
		tags = append(tags, "Backdoor / RAT")
	}
	if foundCategories["Process Injection"] && !foundCategories["Network Communication"] {
		tags = append(tags, "Loader / Dropper")
	}
	if foundCategories["Keylogging / Hooking"] {
		tags = append(tags, "Spyware / Infostealer")
	}
	if foundCategories["Ransomware Primitives (File/Crypto)"] && len(detected) >= 2 {
		tags = append(tags, "Potential Ransomware")
	}
	if foundCategories["Network Communication"] && !foundCategories["Process Injection"] {
		tags = append(tags, "Downloader")
	}

	return detected, tags, totalPoints
}
