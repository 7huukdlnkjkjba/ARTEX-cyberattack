// Command childpeb prints the ImagePathName and CommandLine fields of its own
// PEB ProcessParameters. Used by the Windows session test to prove that the
// suspended child's PEB was rewritten before it started running.
package main

import (
	"fmt"
	"syscall"
	"unsafe"
)

type unicodeString struct {
	Length        uint16
	MaximumLength uint16
	_             uint32
	Buffer        uintptr
}

type pbi struct {
	ExitStatus                   uintptr
	PebBaseAddress               uintptr
	AffinityMask                 uintptr
	BasePriority                 uintptr
	UniqueProcessID              uintptr
	InheritedFromUniqueProcessID uintptr
}

var ntdll = syscall.NewLazyDLL("ntdll.dll")

func readUS(p uintptr) string {
	us := (*unicodeString)(unsafe.Pointer(p))
	if us.Buffer == 0 || us.Length == 0 {
		return ""
	}
	buf := make([]uint16, us.Length/2)
	copy(buf, unsafe.Slice((*uint16)(unsafe.Pointer(us.Buffer)), us.Length/2))
	return syscall.UTF16ToString(buf)
}

func main() {
	var info pbi
	var retLen uint32
	st, _, _ := ntdll.NewProc("NtQueryInformationProcess").Call(^uintptr(0), 0,
		uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info), uintptr(unsafe.Pointer(&retLen)))
	if st != 0 || info.PebBaseAddress == 0 {
		fmt.Printf("ERR=0x%x\n", st)
		return
	}
	params := *(*uintptr)(unsafe.Pointer(info.PebBaseAddress + 0x20))
	fmt.Printf("PARAMS=0x%x\n", params)
	for _, off := range []uintptr{0x50, 0x60, 0x70, 0x80} {
		us := (*unicodeString)(unsafe.Pointer(params + off))
		fmt.Printf("RAW[0x%x] len=%d max=%d buf=0x%x val=%q\n", off, us.Length, us.MaximumLength, us.Buffer, readUS(params+off))
	}
	fmt.Printf("IMAGEPATH=%s\n", readUS(params+0x60))
	fmt.Printf("CMDLINE=%s\n", readUS(params+0x70))
}
