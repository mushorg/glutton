package smb

import (
	"encoding/binary"
	"fmt"
)

// Parse-only SMB 3.1.1 negotiate / session-bind fields. The honeypot still
// answers SMB 2.0.2; these annotations record what a client offered so
// analysts can see AES-GMAC, Multichannel, and session-bind probes related to
// CVE-2026-126983. Offering GMAC is normal for current Windows and Samba
// clients; it is not itself an exploit.

const (
	smb2NegotiateReqSize     = 36
	smb2SessionSetupReqMin   = 4 // StructureSize (2) + Flags (1) + SecurityMode (1)
	smb2Dialect311           = 0x0311
	smb2ContextSigning       = 0x0008
	smb2SessionFlagBinding   = 0x01
	maxSMB2Dialects          = 16
	maxSMB2NegotiateContexts = 16
	maxSMB2SigningAlgs       = 8
)

// SMB2NegotiateInfo is the parse-only annotation of an SMB2 NEGOTIATE request.
type SMB2NegotiateInfo struct {
	Dialects          []string
	SigningAlgorithms []string
	Capabilities      []string
}

// ParseSMB2Negotiate reads dialects, capabilities, and (when dialect 3.1.1 is
// offered) signing algorithms from an SMB2 NEGOTIATE PDU. ok is false when
// the PDU is not a NEGOTIATE or the fixed body is truncated.
func ParseSMB2Negotiate(pdu []byte) (SMB2NegotiateInfo, bool) {
	cmd, parsed := SMB2Command(pdu)
	if !parsed || cmd != SMB2CmdNegotiate {
		return SMB2NegotiateInfo{}, false
	}
	if len(pdu) < smb2HeaderSize+smb2NegotiateReqSize {
		return SMB2NegotiateInfo{}, false
	}
	body := pdu[smb2HeaderSize:]
	if binary.LittleEndian.Uint16(body[0:2]) != smb2NegotiateReqSize {
		return SMB2NegotiateInfo{}, false
	}
	count := int(binary.LittleEndian.Uint16(body[2:4]))
	if count == 0 {
		return SMB2NegotiateInfo{}, false
	}
	if count > maxSMB2Dialects {
		count = maxSMB2Dialects
	}
	need := smb2NegotiateReqSize + count*2
	if len(body) < need {
		return SMB2NegotiateInfo{}, false
	}

	info := SMB2NegotiateInfo{
		Capabilities: smb2CapabilityNames(binary.LittleEndian.Uint32(body[8:12])),
	}
	offered311 := false
	for i := 0; i < count; i++ {
		d := binary.LittleEndian.Uint16(body[smb2NegotiateReqSize+i*2:])
		info.Dialects = append(info.Dialects, smb2DialectName(d))
		if d == smb2Dialect311 {
			offered311 = true
		}
	}
	if offered311 {
		info.SigningAlgorithms = parseSMB2SigningAlgorithms(pdu, body)
	}
	return info, true
}

// ParseSMB2SessionFlags returns named SESSION_SETUP request flags. An empty
// slice means the PDU is not a SESSION_SETUP, is truncated, or has no flags.
func ParseSMB2SessionFlags(pdu []byte) []string {
	cmd, parsed := SMB2Command(pdu)
	if !parsed || cmd != SMB2CmdSessionSetup {
		return nil
	}
	if len(pdu) < smb2HeaderSize+smb2SessionSetupReqMin {
		return nil
	}
	flags := pdu[smb2HeaderSize+2]
	if flags&smb2SessionFlagBinding == 0 {
		return nil
	}
	return []string{"BINDING"}
}

func parseSMB2SigningAlgorithms(pdu, body []byte) []string {
	ctxCount := int(binary.LittleEndian.Uint16(body[32:34]))
	ctxOff := int(binary.LittleEndian.Uint32(body[28:32]))
	if ctxCount == 0 || ctxOff < smb2HeaderSize+smb2NegotiateReqSize || ctxOff >= len(pdu) {
		return nil
	}
	if ctxCount > maxSMB2NegotiateContexts {
		ctxCount = maxSMB2NegotiateContexts
	}
	off := ctxOff
	for i := 0; i < ctxCount && off+8 <= len(pdu); i++ {
		ctype := binary.LittleEndian.Uint16(pdu[off : off+2])
		dlen := int(binary.LittleEndian.Uint16(pdu[off+2 : off+4]))
		dataStart := off + 8
		dataEnd := dataStart + dlen
		if dlen < 0 || dataEnd > len(pdu) {
			return nil
		}
		if ctype == smb2ContextSigning {
			return parseSMB2SigningContext(pdu[dataStart:dataEnd])
		}
		// Contexts are 8-byte aligned except the last.
		next := dataEnd
		if pad := next % 8; pad != 0 {
			next += 8 - pad
		}
		if next <= off {
			return nil
		}
		off = next
	}
	return nil
}

func parseSMB2SigningContext(data []byte) []string {
	if len(data) < 2 {
		return nil
	}
	n := int(binary.LittleEndian.Uint16(data[0:2]))
	if n == 0 {
		return nil
	}
	if n > maxSMB2SigningAlgs {
		n = maxSMB2SigningAlgs
	}
	if len(data) < 2+n*2 {
		n = (len(data) - 2) / 2
	}
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		id := binary.LittleEndian.Uint16(data[2+i*2:])
		out = append(out, smb2SigningAlgName(id))
	}
	return out
}

func smb2DialectName(d uint16) string {
	switch d {
	case 0x0202:
		return "2.0.2"
	case 0x0210:
		return "2.1"
	case 0x02FF:
		return "2.wildcard"
	case 0x0300:
		return "3.0"
	case 0x0302:
		return "3.0.2"
	case 0x0311:
		return "3.1.1"
	default:
		return fmt.Sprintf("0x%04x", d)
	}
}

func smb2SigningAlgName(id uint16) string {
	switch id {
	case 0x0000:
		return "HMAC-SHA256"
	case 0x0001:
		return "AES-CMAC"
	case 0x0002:
		return "AES-GMAC"
	default:
		return fmt.Sprintf("0x%04x", id)
	}
}

func smb2CapabilityNames(caps uint32) []string {
	if caps == 0 {
		return nil
	}
	names := []struct {
		bit  uint32
		name string
	}{
		{0x00000001, "DFS"},
		{0x00000002, "LEASING"},
		{0x00000004, "LARGE_MTU"},
		{0x00000008, "MULTI_CHANNEL"},
		{0x00000010, "PERSISTENT_HANDLES"},
		{0x00000020, "DIRECTORY_LEASING"},
		{0x00000040, "ENCRYPTION"},
	}
	var out []string
	rest := caps
	for _, n := range names {
		if caps&n.bit != 0 {
			out = append(out, n.name)
			rest &^= n.bit
		}
	}
	if rest != 0 {
		out = append(out, fmt.Sprintf("0x%08x", rest))
	}
	return out
}

// describeSMB2 annotates an SMB2 read frame. The command name is always set
// when known; negotiate / session-bind fields are filled only when parsed.
func describeSMB2(pdu []byte, name string) Event {
	ev := Event{Command: name}
	if info, ok := ParseSMB2Negotiate(pdu); ok {
		ev.Dialects = info.Dialects
		ev.SigningAlgorithms = info.SigningAlgorithms
		ev.Capabilities = info.Capabilities
	}
	ev.SessionFlags = ParseSMB2SessionFlags(pdu)
	return ev
}
