package process

import (
	"strings"
	"syscall"
	"unsafe"
)

// PROCESSENTRY32 es la estructura que Windows llena por cada proceso del snapshot.
// Debe definirse manualmente: Go no la expone de forma nativa.
type PROCESSENTRY32 struct {
	dwSize              uint32
	cntUsage            uint32
	th32ProcessID       uint32
	th32DefaultHeapID   uintptr
	th32ModuleID        uint32
	cntThreads          uint32
	th32ParentProcessID uint32
	pcPriClassBase      int32
	dwFlags             uint32
	szExeFile           [syscall.MAX_PATH]uint16 // nombre del ejecutable en UTF-16
}

// RunningProcesses devuelve un set (map[nombre → true]) con los nombres en minúsculas
// de todos los procesos activos en el sistema en este momento.
// Usa CreateToolhelp32Snapshot de kernel32.dll (Windows API nativa).
func RunningProcesses() map[string]bool {
	running := make(map[string]bool)

	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	createSnapshot := kernel32.NewProc("CreateToolhelp32Snapshot")
	process32First := kernel32.NewProc("Process32FirstW") // W = versión Unicode
	process32Next := kernel32.NewProc("Process32NextW")

	// TH32CS_SNAPPROCESS = 0x2: captura solo procesos (no hilos, módulos, etc.)
	snapshot, _, _ := createSnapshot.Call(0x00000002, 0)
	if snapshot == uintptr(syscall.InvalidHandle) {
		return running
	}
	defer syscall.CloseHandle(syscall.Handle(snapshot))

	var entry PROCESSENTRY32
	// Windows requiere que dwSize esté relleno antes de llamar a Process32First
	entry.dwSize = uint32(unsafe.Sizeof(entry))

	ret, _, _ := process32First.Call(snapshot, uintptr(unsafe.Pointer(&entry)))
	for ret != 0 {
		name := syscall.UTF16ToString(entry.szExeFile[:])
		running[strings.ToLower(name)] = true
		ret, _, _ = process32Next.Call(snapshot, uintptr(unsafe.Pointer(&entry)))
	}

	return running
}
