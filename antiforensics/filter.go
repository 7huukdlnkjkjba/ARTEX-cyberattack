package antiforensics

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"time"
)

const (
	filterChunkSize  = 64 * 1024
	filterWriteBatch = 32 * 1024
)

// FilterLogInPlace rewrites a log file in place (same inode, no rename, no
// truncate-at-open): read -> filter -> seek(0) -> write survivors -> truncate.
//
// The file is processed in chunks so memory use stays bounded regardless of
// log size. The rewrite is not crash-atomic; use FilterLogInPlaceBackup when
// the original must survive an interrupted write.
func FilterLogInPlace(path string, dropKeywords []string) Result {
	return filterLogInPlace(path, dropKeywords, "", false)
}

// FilterLogInPlaceBackup copies path to backupPath before filtering, so an
// interrupted rewrite can be recovered from the backup.
func FilterLogInPlaceBackup(path string, dropKeywords []string, backupPath string) Result {
	if backupPath == "" {
		return Result{Technique: "LogFilter", Detail: "backupPath is required"}
	}
	if err := copyFile(path, backupPath); err != nil {
		return Result{Technique: "LogFilter", Detail: fmt.Sprintf("backup failed: %v", err)}
	}
	return filterLogInPlace(path, dropKeywords, backupPath, false)
}

// FilterLogInPlaceKeepMtime restores the original modification time after the
// in-place rewrite. ctime still changes and remains observable.
func FilterLogInPlaceKeepMtime(path string, dropKeywords []string) Result {
	return filterLogInPlace(path, dropKeywords, "", true)
}

func filterLogInPlace(path string, dropKeywords []string, backupPath string, keepMtime bool) Result {
	r := Result{Technique: "LogFilter"}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		r.Detail = fmt.Sprintf("open failed: %v", err)
		return r
	}
	defer f.Close()

	var modTime time.Time
	if keepMtime {
		fi, serr := f.Stat()
		if serr != nil {
			r.Detail = fmt.Sprintf("stat failed: %v", serr)
			return r
		}
		modTime = fi.ModTime()
	}

	buf := make([]byte, filterChunkSize)
	outBuf := make([]byte, 0, filterWriteBatch)
	var carry []byte
	var readOff, writeOff int64
	linesIn, linesKept := 0, 0

	flush := func() error {
		if len(outBuf) == 0 {
			return nil
		}
		if _, werr := f.WriteAt(outBuf, writeOff); werr != nil {
			return werr
		}
		writeOff += int64(len(outBuf))
		outBuf = outBuf[:0]
		return nil
	}
	emit := func(line []byte) error {
		if keepLine(line, dropKeywords) {
			linesKept++
			outBuf = append(outBuf, line...)
			if len(outBuf) >= filterWriteBatch {
				return flush()
			}
		}
		return nil
	}

	for {
		n, rerr := f.ReadAt(buf, readOff)
		if n > 0 {
			readOff += int64(n)
			data := buf[:n]

			// Complete the carried partial line first.
			if len(carry) > 0 {
				if idx := bytes.IndexByte(data, '\n'); idx >= 0 {
					carry = append(carry, data[:idx+1]...)
					linesIn++
					if werr := emit(carry); werr != nil {
						r.Detail = fmt.Sprintf("write failed: %v", werr)
						return r
					}
					carry = carry[:0]
					data = data[idx+1:]
				} else {
					carry = append(carry, data...)
					data = nil
				}
			}

			// Emit complete lines from the chunk.
			start := 0
			for i := 0; i < len(data); i++ {
				if data[i] != '\n' {
					continue
				}
				line := data[start : i+1]
				linesIn++
				if werr := emit(line); werr != nil {
					r.Detail = fmt.Sprintf("write failed: %v", werr)
					return r
				}
				start = i + 1
			}
			if start < len(data) {
				carry = append(carry, data[start:]...)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			r.Detail = fmt.Sprintf("read failed: %v", rerr)
			return r
		}
	}

	// Trailing line without a terminator.
	if len(carry) > 0 {
		linesIn++
		if werr := emit(carry); werr != nil {
			r.Detail = fmt.Sprintf("write failed: %v", werr)
			return r
		}
	}
	if werr := flush(); werr != nil {
		r.Detail = fmt.Sprintf("write failed: %v", werr)
		return r
	}
	if terr := f.Truncate(writeOff); terr != nil {
		r.Detail = fmt.Sprintf("truncate failed: %v", terr)
		return r
	}
	if serr := f.Sync(); serr != nil {
		r.Detail = fmt.Sprintf("sync failed: %v", serr)
		return r
	}
	if keepMtime {
		if cerr := os.Chtimes(path, modTime, modTime); cerr != nil {
			r.Detail = fmt.Sprintf("chtimes failed: %v", cerr)
			return r
		}
	}

	r.Applied = true
	r.Detail = fmt.Sprintf("filtered %s: %d -> %d lines", path, linesIn, linesKept)
	if backupPath != "" {
		r.Detail += "; backup at " + backupPath
	}
	r.Observable = "append-only file shrinkage is core signal; inode/ctime change without login"
	return r
}

func keepLine(line []byte, dropKeywords []string) bool {
	for _, kw := range dropKeywords {
		if kw != "" && bytes.Contains(line, []byte(kw)) {
			return false
		}
	}
	return true
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
