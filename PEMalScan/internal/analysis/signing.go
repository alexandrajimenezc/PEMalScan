package analysis

import (
	"syscall"
	"unsafe"
)

var (
	wintrust           = syscall.NewLazyDLL("wintrust.dll")
	winVerifyTrustProc = wintrust.NewProc("WinVerifyTrust")
)

// WINTRUST_DATA structure for WinVerifyTrust
type WINTRUST_DATA struct {
	CbStruct            uint32
	PPolicyCallbackData uintptr
	PSIPClientData      uintptr
	DwUIChoice          uint32
	DwUnionChoice       uint32
	PFileData           uintptr // Pointer to WINTRUST_FILE_INFO
	DwStateAction       uint32
	HWVTStateData       uintptr
	PwszURLReference    uintptr
	DwProvFlags         uint32
	DwUIContext         uint32
	PSignatureSettings  uintptr
}

type WINTRUST_FILE_INFO struct {
	CbStruct       uint32
	PpcwszFilePath *uint16
	HFile          syscall.Handle
	PGKnownSubject uintptr
}

// IsFileSigned verifica si un archivo tiene una firma digital válida en Windows.
func IsFileSigned(path string) bool {
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return false
	}

	fileInfo := WINTRUST_FILE_INFO{
		CbStruct:       uint32(unsafe.Sizeof(WINTRUST_FILE_INFO{})),
		PpcwszFilePath: pathPtr,
		HFile:          0,
		PGKnownSubject: 0,
	}

	data := WINTRUST_DATA{
		CbStruct:      uint32(unsafe.Sizeof(WINTRUST_DATA{})),
		DwUIChoice:    2, // WTD_UI_NONE
		DwUnionChoice: 1, // WTD_CHOICE_FILE
		PFileData:     uintptr(unsafe.Pointer(&fileInfo)),
		DwStateAction: 1, // WTD_STATEACTION_VERIFY
	}

	// WINTRUST_ACTION_GENERIC_VERIFY_V2 GUID
	policyGUID := syscall.GUID{
		Data1: 0x00aac56b,
		Data2: 0xcd44,
		Data3: 0x11d0,
		Data4: [8]byte{0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0x68, 0x09, 0xd0},
	}

	ret, _, _ := winVerifyTrustProc.Call(
		0,
		uintptr(unsafe.Pointer(&policyGUID)),
		uintptr(unsafe.Pointer(&data)),
	)

	// Liberar estado
	data.DwStateAction = 2 // WTD_STATEACTION_CLOSE
	winVerifyTrustProc.Call(
		0,
		uintptr(unsafe.Pointer(&policyGUID)),
		uintptr(unsafe.Pointer(&data)),
	)

	return ret == 0
}
