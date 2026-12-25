package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/Autumn-27/artex/antiforensics"
)

// antiforensicsSessionEnabled is opt-in: Deploy patches ETW/AMSI in the server
// process (Windows) or needs a libbpf loader (Linux), so it is not enabled for
// every exploit_run unless explicitly requested.
func antiforensicsSessionEnabled() bool {
	return os.Getenv("ARTEX_AF_SESSION") == "1"
}

// runExploitCommand runs one exploit interpreter invocation. When
// ARTEX_AF_SESSION=1 it goes through antiforensics.Deploy/Wrap/Close; otherwise
// it keeps the previous plain exec.CommandContext behaviour.
func runExploitCommand(ctx context.Context, bin string, args []string, dir string) (stdout, stderr string, exitCode int, timedOut bool) {
	if antiforensicsSessionEnabled() {
		cfg := antiforensics.Config{
			Platform:     runtime.GOOS,
			SpoofImage:   os.Getenv("ARTEX_AF_SPOOF_IMAGE"),
			SpoofCmdline: os.Getenv("ARTEX_AF_SPOOF_CMDLINE"),
			LoaderPath:   os.Getenv("ARTEX_AF_LOADER"),
		}
		sess, err := antiforensics.Deploy(cfg)
		if err != nil {
			return "", fmt.Sprintf("antiforensics deploy failed: %v", err), -1, false
		}
		out, errOut, code, runErr := sess.Run(ctx, bin, args, antiforensics.RunOptions{Dir: dir})
		closed := sess.Close()
		_ = closed
		timedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
		exitCode = code
		if runErr != nil {
			if timedOut || exitCode == 0 {
				exitCode = -1
			}
			if len(errOut) == 0 {
				errOut = []byte(runErr.Error())
			}
		}
		return string(out), string(errOut), exitCode, timedOut
	}

	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	var out, errBuf strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errBuf
	runErr := cmd.Run()
	timedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			exitCode = -1
		}
		if exitCode == 0 || timedOut {
			exitCode = -1
		}
	}
	return out.String(), errBuf.String(), exitCode, timedOut
}
