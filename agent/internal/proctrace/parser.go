package proctrace

import (
	"encoding/binary"
	"time"
)

const (
	cnIdxProc uint32 = 0x1
	cnValProc uint32 = 0x1

	procCnMcastListen uint32 = 1
	procCnMcastIgnore uint32 = 2

	procEventNone uint32 = 0x00000000
	procEventFork uint32 = 0x00000001
	procEventExec uint32 = 0x00000002

	nlmsgError uint16 = 0x2
	nlmsgDone  uint16 = 0x3

	nlmsgHdrLen = 16
	cnMsgHdrLen = 20
)

// buildProcConnectorOp constructs a Linux netlink connector control message (nlmsghdr + cn_msg + op).
func buildProcConnectorOp(pid uint32, seq uint32, op uint32) []byte {
	const totalLen = nlmsgHdrLen + cnMsgHdrLen + 4
	pkt := make([]byte, totalLen)
	// nlmsghdr
	binary.LittleEndian.PutUint32(pkt[0:4], totalLen)
	binary.LittleEndian.PutUint16(pkt[4:6], nlmsgDone)
	binary.LittleEndian.PutUint16(pkt[6:8], 0)
	binary.LittleEndian.PutUint32(pkt[8:12], seq)
	binary.LittleEndian.PutUint32(pkt[12:16], pid)
	// cn_msg
	cn := pkt[nlmsgHdrLen:]
	binary.LittleEndian.PutUint32(cn[0:4], cnIdxProc)
	binary.LittleEndian.PutUint32(cn[4:8], cnValProc)
	binary.LittleEndian.PutUint32(cn[8:12], seq)
	binary.LittleEndian.PutUint32(cn[12:16], 0)
	binary.LittleEndian.PutUint16(cn[16:18], 4)
	binary.LittleEndian.PutUint16(cn[18:20], 0)
	// enum proc_cn_mcast_op
	binary.LittleEndian.PutUint32(cn[20:24], op)
	return pkt
}

// parseProcConnectorPacket parses one or more aligned netlink connector messages from buf.
func parseProcConnectorPacket(buf []byte, now time.Time) (events []Event, ackErr uint32, isAck bool) {
	offset := 0
	for offset+nlmsgHdrLen <= len(buf) {
		msgLen := int(binary.LittleEndian.Uint32(buf[offset : offset+4]))
		if msgLen < nlmsgHdrLen || offset+msgLen > len(buf) {
			break
		}
		msgType := binary.LittleEndian.Uint16(buf[offset+4 : offset+6])
		if msgType == nlmsgError && msgLen >= nlmsgHdrLen+4 {
			errCode := int32(binary.LittleEndian.Uint32(buf[offset+nlmsgHdrLen : offset+nlmsgHdrLen+4]))
			isAck = true
			if errCode < 0 {
				ackErr = uint32(-errCode)
			} else {
				ackErr = uint32(errCode)
			}
		} else if msgType == nlmsgDone && msgLen >= nlmsgHdrLen+cnMsgHdrLen {
			cn := buf[offset+nlmsgHdrLen : offset+msgLen]
			idx := binary.LittleEndian.Uint32(cn[0:4])
			val := binary.LittleEndian.Uint32(cn[4:8])
			cnLen := int(binary.LittleEndian.Uint16(cn[16:18]))
			if idx == cnIdxProc && val == cnValProc && cnLen >= 20 && cnMsgHdrLen+cnLen <= len(cn) {
				pe := cn[cnMsgHdrLen : cnMsgHdrLen+cnLen]
				what := binary.LittleEndian.Uint32(pe[0:4])
				switch what {
				case procEventNone:
					isAck = true
					ackErr = binary.LittleEndian.Uint32(pe[16:20])
				case procEventExec:
					if len(pe) >= 24 {
						pid := binary.LittleEndian.Uint32(pe[16:20])
						tgid := binary.LittleEndian.Uint32(pe[20:24])
						if tgid == 0 {
							tgid = pid
						}
						if tgid > 0 {
							events = append(events, Event{
								PID:       int32(tgid),
								Timestamp: now,
								Source:    "netlink_proc",
							})
						}
					}
				}
			}
		}
		aligned := (msgLen + 3) &^ 3
		if aligned <= 0 {
			break
		}
		offset += aligned
	}
	return events, ackErr, isAck
}
