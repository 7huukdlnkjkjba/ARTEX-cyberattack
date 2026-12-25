package antiforensics

import (
	"encoding/binary"
	"fmt"
	"unicode/utf16"
)

const usnRecordV2HeaderSize = 0x3C

// USNRecordV2 mirrors the on-disk USN_RECORD_V2 structure.
type USNRecordV2 struct {
	Offset                    int
	RecordLength              uint32
	MajorVersion              uint16
	MinorVersion              uint16
	FileReferenceNumber       uint64
	ParentFileReferenceNumber uint64
	Usn                       uint64
	TimeStamp                 uint64
	Reason                    uint32
	SourceInfo                uint32
	SecurityId                uint32
	FileAttributes            uint32
	FileNameLength            uint16
	FileNameOffset            uint16
	FileName                  string
}

// ParseUSNRecords parses consecutive USN_RECORD_V2 entries from data.
func ParseUSNRecords(data []byte) ([]USNRecordV2, error) {
	var out []USNRecordV2
	off := 0
	for off+4 <= len(data) {
		recLen := int(binary.LittleEndian.Uint32(data[off:]))
		if recLen == 0 {
			break
		}
		if recLen < usnRecordV2HeaderSize || off+recLen > len(data) {
			return out, fmt.Errorf("invalid USN record length %d at offset %d", recLen, off)
		}
		rec := data[off : off+recLen]
		r := USNRecordV2{
			Offset:                    off,
			RecordLength:              uint32(recLen),
			MajorVersion:              binary.LittleEndian.Uint16(rec[4:]),
			MinorVersion:              binary.LittleEndian.Uint16(rec[6:]),
			FileReferenceNumber:       binary.LittleEndian.Uint64(rec[8:]),
			ParentFileReferenceNumber: binary.LittleEndian.Uint64(rec[16:]),
			Usn:                       binary.LittleEndian.Uint64(rec[24:]),
			TimeStamp:                 binary.LittleEndian.Uint64(rec[32:]),
			Reason:                    binary.LittleEndian.Uint32(rec[40:]),
			SourceInfo:                binary.LittleEndian.Uint32(rec[44:]),
			SecurityId:                binary.LittleEndian.Uint32(rec[48:]),
			FileAttributes:            binary.LittleEndian.Uint32(rec[52:]),
			FileNameLength:            binary.LittleEndian.Uint16(rec[56:]),
			FileNameOffset:            binary.LittleEndian.Uint16(rec[58:]),
		}
		if r.MajorVersion == 2 {
			fo, fl := int(r.FileNameOffset), int(r.FileNameLength)
			if fo >= usnRecordV2HeaderSize && fo+fl <= len(rec) {
				r.FileName = utf16Decode(rec[fo : fo+fl])
			}
		}
		out = append(out, r)
		off += recLen
	}
	return out, nil
}

// PatchUSNRecords marks every USN_RECORD_V2 whose MFT entry number (low 48
// bits of FileReferenceNumber) equals mftRef as invalid: MajorVersion and
// MinorVersion are zeroed and FileReferenceNumber is cleared, while
// RecordLength is left intact so the record chain still walks past it.
// It returns the number of records rewritten.
func PatchUSNRecords(data []byte, mftRef uint64) (int, error) {
	const mftMask = 0x0000FFFFFFFFFFFF
	target := mftRef & mftMask
	patched := 0
	off := 0
	for off+4 <= len(data) {
		recLen := int(binary.LittleEndian.Uint32(data[off:]))
		if recLen == 0 {
			break
		}
		if recLen < usnRecordV2HeaderSize || off+recLen > len(data) {
			return patched, fmt.Errorf("invalid USN record length %d at offset %d", recLen, off)
		}
		rec := data[off : off+recLen]
		if binary.LittleEndian.Uint16(rec[4:]) == 2 {
			ref := binary.LittleEndian.Uint64(rec[8:])
			if ref&mftMask == target {
				binary.LittleEndian.PutUint16(rec[4:], 0)
				binary.LittleEndian.PutUint16(rec[6:], 0)
				binary.LittleEndian.PutUint64(rec[8:], 0)
				patched++
			}
		}
		off += recLen
	}
	return patched, nil
}

// BuildUSNRecordV2 builds a synthetic USN_RECORD_V2 entry for tests and
// fixtures.
func BuildUSNRecordV2(mftRef, parentRef, usn uint64, ts uint32, reason uint32, name string) []byte {
	u16 := utf16.Encode([]rune(name))
	nameBytes := len(u16) * 2
	recLen := usnRecordV2HeaderSize + nameBytes
	if pad := recLen % 8; pad != 0 {
		recLen += 8 - pad
	}
	b := make([]byte, recLen)
	binary.LittleEndian.PutUint32(b[0:], uint32(recLen))
	binary.LittleEndian.PutUint16(b[4:], 2)
	binary.LittleEndian.PutUint16(b[6:], 0)
	binary.LittleEndian.PutUint64(b[8:], mftRef)
	binary.LittleEndian.PutUint64(b[16:], parentRef)
	binary.LittleEndian.PutUint64(b[24:], usn)
	binary.LittleEndian.PutUint64(b[32:], uint64(ts))
	binary.LittleEndian.PutUint32(b[40:], reason)
	binary.LittleEndian.PutUint32(b[52:], 0x20)
	binary.LittleEndian.PutUint16(b[56:], uint16(nameBytes))
	binary.LittleEndian.PutUint16(b[58:], usnRecordV2HeaderSize)
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(b[usnRecordV2HeaderSize+i*2:], v)
	}
	return b
}

func utf16Decode(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	return string(utf16.Decode(u))
}
