package antiforensics

import "runtime"

// Result holds the outcome of a single technique application.
type Result struct {
	Technique  string `json:"technique"`
	Mode       string `json:"mode,omitempty"`
	Applied    bool   `json:"applied"`
	Detail     string `json:"detail,omitempty"`
	Observable string `json:"observable,omitempty"`
}

// IsWindows reports whether the runtime is Windows.
func IsWindows() bool { return runtime.GOOS == "windows" }

// IsLinux reports whether the runtime is Linux.
func IsLinux() bool { return runtime.GOOS == "linux" }
