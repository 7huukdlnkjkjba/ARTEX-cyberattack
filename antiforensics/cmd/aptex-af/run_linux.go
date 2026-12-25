//go:build linux

package main

import (
	"fmt"
	"os"

	"github.com/Autumn-27/artex/antiforensics"
)

func printUsage() {
	fmt.Fprint(os.Stderr, `aptex-af (linux) — antiforensics deployment CLI

Usage:
  aptex-af history
  aptex-af history-persist <rcPath>
  aptex-af snippet
  aptex-af filter <path> <keyword> [keyword ...]
  aptex-af filter-backup <path> <backupPath> <keyword> [keyword ...]
  aptex-af filter-keep-mtime <path> <keyword> [keyword ...]
`)
}

func run(cmd string, args []string) int {
	switch cmd {
	case "history":
		r := antiforensics.RedirectShellHistory()
		return emit(r, r.Applied)
	case "history-persist":
		if len(args) < 1 {
			fmt.Fprintln(os.Stderr, "history-persist requires <rcPath>")
			return 2
		}
		r := antiforensics.PersistShellHistory(args[0])
		return emit(r, r.Applied)
	case "snippet":
		fmt.Println(antiforensics.ShellHistorySnippet())
		return 0
	case "filter":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "filter requires <path> <keyword>...")
			return 2
		}
		r := antiforensics.FilterLogInPlace(args[0], args[1:])
		return emit(r, r.Applied)
	case "filter-backup":
		if len(args) < 3 {
			fmt.Fprintln(os.Stderr, "filter-backup requires <path> <backupPath> <keyword>...")
			return 2
		}
		r := antiforensics.FilterLogInPlaceBackup(args[0], args[2:], args[1])
		return emit(r, r.Applied)
	case "filter-keep-mtime":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "filter-keep-mtime requires <path> <keyword>...")
			return 2
		}
		r := antiforensics.FilterLogInPlaceKeepMtime(args[0], args[1:])
		return emit(r, r.Applied)
	default:
		printUsage()
		return 2
	}
}
