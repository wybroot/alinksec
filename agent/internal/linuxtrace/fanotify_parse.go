package linuxtrace

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"path"
	"strconv"
	"strings"
)

const (
	fanEventMetadataLen = 24
	fanEventVersion     = 3

	fanInfoTypeDFIDName = 2
	fanInfoTypePIDFD    = 4
	fanInfoHeaderLen    = 4
	fanInfoFIDMinLen    = 20 // header(4) + fsid(8) + handle_bytes(4) + handle_type(4)
	fanInfoPIDFDLen     = 8  // header(4) + pidfd(4)

	fanMaskQOverflow = 0x4000
	fanMaskMoveFrom  = 0x0040
	fanMaskMoveTo    = 0x0080
	fanMaskDelete    = 0x0200
)

type parsedFanEvent struct {
	Mask        uint64
	FD          int32
	PID         int32
	HasDFID     bool
	FSID        [2]int32
	HandleType  int32
	HandleBytes []byte
	Name        string
	HasPIDFD    bool
	PIDFD       int32
}

// parseFanotifyBuffer decodes little-endian fanotify_event_metadata records and
// their variable-length DFID_NAME and PIDFD info extensions.
func parseFanotifyBuffer(buf []byte) ([]parsedFanEvent, error) {
	var events []parsedFanEvent
	offset := 0
	for offset < len(buf) {
		if len(buf)-offset < fanEventMetadataLen {
			return nil, fmt.Errorf("truncated fanotify metadata at offset %d", offset)
		}
		rec := buf[offset:]
		eventLen := binary.LittleEndian.Uint32(rec[0:4])
		vers := rec[4]
		metaLen := binary.LittleEndian.Uint16(rec[6:8])
		mask := binary.LittleEndian.Uint64(rec[8:16])
		fd := int32(binary.LittleEndian.Uint32(rec[16:20]))
		pid := int32(binary.LittleEndian.Uint32(rec[20:24]))

		if vers != fanEventVersion {
			return nil, fmt.Errorf("unsupported fanotify version %d", vers)
		}
		if int(metaLen) < fanEventMetadataLen || int(eventLen) < int(metaLen) || int(eventLen) > len(rec) {
			return nil, fmt.Errorf("invalid fanotify lengths event=%d meta=%d avail=%d", eventLen, metaLen, len(rec))
		}

		ev := parsedFanEvent{
			Mask:  mask,
			FD:    fd,
			PID:   pid,
			PIDFD: -1,
		}

		infoOffset := int(metaLen)
		for infoOffset < int(eventLen) {
			if int(eventLen)-infoOffset < fanInfoHeaderLen {
				return nil, fmt.Errorf("truncated fanotify info header at %d", infoOffset)
			}
			info := rec[infoOffset:int(eventLen)]
			infoType := info[0]
			infoLen := int(binary.LittleEndian.Uint16(info[2:4]))
			if infoLen < fanInfoHeaderLen || infoLen > len(info) {
				return nil, fmt.Errorf("invalid fanotify info length %d", infoLen)
			}
			chunk := info[:infoLen]
			switch infoType {
			case fanInfoTypeDFIDName:
				if infoLen < fanInfoFIDMinLen {
					return nil, fmt.Errorf("truncated DFID_NAME record len=%d", infoLen)
				}
				fsid0 := int32(binary.LittleEndian.Uint32(chunk[4:8]))
				fsid1 := int32(binary.LittleEndian.Uint32(chunk[8:12]))
				handleLen := int(binary.LittleEndian.Uint32(chunk[12:16]))
				handleType := int32(binary.LittleEndian.Uint32(chunk[16:20]))
				if handleLen <= 0 || fanInfoFIDMinLen+handleLen > infoLen {
					return nil, fmt.Errorf("invalid file_handle size %d in len %d", handleLen, infoLen)
				}
				handleBytes := append([]byte(nil), chunk[20:20+handleLen]...)
				rawName := chunk[20+handleLen:]
				if nul := bytes.IndexByte(rawName, 0); nul >= 0 {
					rawName = rawName[:nul]
				}
				ev.HasDFID = true
				ev.FSID = [2]int32{fsid0, fsid1}
				ev.HandleType = handleType
				ev.HandleBytes = handleBytes
				ev.Name = string(rawName)
			case fanInfoTypePIDFD:
				if infoLen < fanInfoPIDFDLen {
					return nil, fmt.Errorf("truncated PIDFD record len=%d", infoLen)
				}
				ev.HasPIDFD = true
				ev.PIDFD = int32(binary.LittleEndian.Uint32(chunk[4:8]))
			}
			infoOffset += infoLen
		}

		events = append(events, ev)
		offset += int(eventLen)
	}
	return events, nil
}

// parseProcStatStartTime extracts field 22 (starttime in clock ticks) from
// /proc/<pid>/stat, finding the last ')' so comm names with spaces/parens work.
func parseProcStatStartTime(statContent string) (uint64, error) {
	rparen := strings.LastIndexByte(statContent, ')')
	if rparen < 0 || rparen+2 >= len(statContent) {
		return 0, fmt.Errorf("invalid /proc/pid/stat format")
	}
	fields := strings.Fields(statContent[rparen+1:])
	// Field 3 (state) is index 0 after ')'; field 22 (starttime) is index 19.
	if len(fields) <= 19 {
		return 0, fmt.Errorf("missing starttime field in /proc/pid/stat")
	}
	startTime, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || startTime == 0 {
		return 0, fmt.Errorf("invalid starttime value %q", fields[19])
	}
	return startTime, nil
}

func fanOperation(mask uint64) string {
	switch {
	case mask&(fanMaskMoveFrom|fanMaskMoveTo) != 0:
		return "rename"
	case mask&fanMaskDelete != 0:
		return "delete"
	default:
		return "write"
	}
}

func isProtectedSystemExe(exe string) bool {
	cleaned := path.Clean(strings.TrimSuffix(strings.TrimSpace(exe), " (deleted)"))
	switch cleaned {
	case "/sbin/init", "/lib/systemd/systemd", "/usr/lib/systemd/systemd":
		return true
	default:
		return false
	}
}
