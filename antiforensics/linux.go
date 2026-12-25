//go:build linux

package antiforensics

import (
	"fmt"
	"os"
	"strings"
)

const (
	shellHistoryLink    = "/tmp/.del"
	shellHistorySnippet = "export HISTFILE=/tmp/.del\nln -sf /dev/null /tmp/.del"
)

// ShellHistorySnippet returns the shell-level commands from the tutorial.
func ShellHistorySnippet() string { return shellHistorySnippet }

// RedirectShellHistory points HISTFILE at /tmp/.del, a symlink to /dev/null.
// It refuses to touch an existing /tmp/.del that is not already a symlink to
// /dev/null, so unrelated files are never deleted.
func RedirectShellHistory() Result {
	r := Result{Technique: "ShellHistory"}
	path := shellHistoryLink
	fi, err := os.Lstat(path)
	switch {
	case err == nil:
		if fi.Mode()&os.ModeSymlink == 0 {
			r.Detail = fmt.Sprintf("%s exists and is not a symlink to /dev/null; refusing to replace it", path)
			return r
		}
		target, lerr := os.Readlink(path)
		if lerr != nil || target != "/dev/null" {
			r.Detail = fmt.Sprintf("%s exists and points to %q, not /dev/null; refusing to replace it", path, target)
			return r
		}
		// Already the desired symlink: reuse it.
	case os.IsNotExist(err):
		if err := os.Symlink("/dev/null", path); err != nil {
			r.Detail = fmt.Sprintf("symlink failed: %v", err)
			return r
		}
	default:
		r.Detail = fmt.Sprintf("lstat %s: %v", path, err)
		return r
	}
	if err := os.Setenv("HISTFILE", path); err != nil {
		r.Detail = fmt.Sprintf("setenv failed: %v", err)
		return r
	}
	// Keep HISTSIZE at its default: setting HISTSIZE=0 is itself an
	// Elastic-matchable signal, and the /dev/null symlink already prevents
	// any history write.
	r.Applied = true
	r.Detail = "HISTFILE=/tmp/.del -> /dev/null"
	r.Observable = "/tmp/.del symlink to /dev/null; history file exists but never written; HISTSIZE=0 not set"
	return r
}

// PersistShellHistory appends `export HISTFILE=/tmp/.del` to rcPath (for
// example ~/.bashrc) so new interactive shells inherit the redirection. It
// is idempotent and never duplicates the line.
func PersistShellHistory(rcPath string) Result {
	r := Result{Technique: "ShellHistoryPersist"}
	if rcPath == "" {
		r.Detail = "rcPath is required"
		return r
	}
	data, err := os.ReadFile(rcPath)
	if err != nil && !os.IsNotExist(err) {
		r.Detail = fmt.Sprintf("read %s: %v", rcPath, err)
		return r
	}
	const line = "export HISTFILE=/tmp/.del"
	if strings.Contains(string(data), line) {
		r.Applied = true
		r.Detail = "already present in " + rcPath
		r.Observable = "rc file contains export HISTFILE=/tmp/.del"
		return r
	}
	f, err := os.OpenFile(rcPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		r.Detail = fmt.Sprintf("open %s: %v", rcPath, err)
		return r
	}
	defer f.Close()
	prefix := ""
	if len(data) > 0 && !strings.HasSuffix(string(data), "\n") {
		prefix = "\n"
	}
	if _, err := f.WriteString(prefix + line + "\n"); err != nil {
		r.Detail = fmt.Sprintf("write %s: %v", rcPath, err)
		return r
	}
	if err := f.Sync(); err != nil {
		r.Detail = fmt.Sprintf("sync %s: %v", rcPath, err)
		return r
	}
	r.Applied = true
	r.Detail = "appended export HISTFILE=/tmp/.del to " + rcPath
	r.Observable = "rc file contains export HISTFILE=/tmp/.del"
	return r
}
