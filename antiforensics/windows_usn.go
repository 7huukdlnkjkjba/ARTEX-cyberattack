//go:build windows

package antiforensics

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
)

// PatchUSNJournalFile rewrites matching USN_RECORD_V2 entries in a regular
// file (offline journal copy, tests).
func PatchUSNJournalFile(path string, mftRef uint64) Result {
	r := Result{Technique: "USNJournal"}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		r.Detail = fmt.Sprintf("open %s: %v", path, err)
		return r
	}
	defer f.Close()
	n, err := PatchUSNJournalStream(f, mftRef)
	if err != nil {
		r.Detail = err.Error()
		return r
	}
	r.Applied = true
	r.Detail = fmt.Sprintf("rewrote %d USN record(s) in %s", n, path)
	r.Observable = "USN record timestamps inconsistent with $SI/$FN; journal deletion is itself abnormal"
	return r
}

// PatchUSNJournal opens \\.\X:\$Extend\$UsnJrnl:$J and patches matching
// records in place. Requires an elevated handle to the volume.
func PatchUSNJournal(volume string, mftRef uint64) Result {
	r := Result{Technique: "USNJournal"}
	if len(volume) != 1 || volume[0] < 'A' || volume[0] > 'Z' {
		r.Detail = fmt.Sprintf("invalid volume %q (want a drive letter such as C)", volume)
		return r
	}
	path := `\\.\` + volume + `:\$Extend\$UsnJrnl:$J`
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		r.Detail = fmt.Sprintf("open %s: %v", path, err)
		return r
	}
	defer f.Close()
	n, err := PatchUSNJournalStream(f, mftRef)
	if err != nil {
		r.Detail = err.Error()
		return r
	}
	r.Applied = true
	r.Detail = fmt.Sprintf("rewrote %d USN record(s) in %s", n, path)
	r.Observable = "USN record timestamps inconsistent with $SI/$FN; journal deletion is itself abnormal"
	return r
}

// PatchUSNJournalStream walks USN_RECORD_V2 entries in a stream and rewrites
// matching records in place. Records spanning chunk boundaries are carried
// over. RecordLength is preserved so the chain remains walkable.
func PatchUSNJournalStream(f *os.File, mftRef uint64) (int, error) {
	const (
		mftMask   = 0x0000FFFFFFFFFFFF
		chunk     = 1 << 20
		maxRecLen = 1 << 20
	)
	target := mftRef & mftMask
	buf := make([]byte, chunk)
	var pending []byte
	var pendingOff int64
	readOff := int64(0)
	patched := 0

	for {
		n, err := f.ReadAt(buf, readOff)
		if n > 0 {
			readOff += int64(n)
			pending = append(pending, buf[:n]...)
			pos := 0
			for pos+4 <= len(pending) {
				recLen := int(binary.LittleEndian.Uint32(pending[pos:]))
				if recLen == 0 {
					return patched, fmt.Errorf("zero-length USN record at offset %d", pendingOff+int64(pos))
				}
				if recLen < usnRecordV2HeaderSize || recLen > maxRecLen {
					return patched, fmt.Errorf("invalid USN record length %d at offset %d", recLen, pendingOff+int64(pos))
				}
				if pos+recLen > len(pending) {
					break // incomplete record, wait for more data
				}
				rec := pending[pos : pos+recLen]
				if binary.LittleEndian.Uint16(rec[4:]) == 2 {
					ref := binary.LittleEndian.Uint64(rec[8:])
					if ref&mftMask == target {
						binary.LittleEndian.PutUint16(rec[4:], 0)
						binary.LittleEndian.PutUint16(rec[6:], 0)
						binary.LittleEndian.PutUint64(rec[8:], 0)
						if _, werr := f.WriteAt(rec, pendingOff+int64(pos)); werr != nil {
							return patched, fmt.Errorf("write USN record at %d: %w", pendingOff+int64(pos), werr)
						}
						patched++
					}
				}
				pos += recLen
			}
			if pos > 0 {
				remaining := len(pending) - pos
				copy(pending, pending[pos:])
				pending = pending[:remaining]
				pendingOff += int64(pos)
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return patched, err
		}
	}
	return patched, nil
}
