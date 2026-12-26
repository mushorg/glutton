// Package jdwp parses Java Debug Wire Protocol packets and builds the replies
// a debug-agent virtual machine sends to a debugger.
package jdwp

import (
	"encoding/binary"
	"fmt"
)

// Handshake is the 14-byte string the debugger sends, and the agent echoes
// back, before any packet.
const Handshake = "JDWP-Handshake"

// HeaderLen is the size of a packet header: length, id, flags and two command
// bytes, or the two-byte error code of a reply.
const HeaderLen = 11

// MaxPacket caps the length a client may declare, so a bogus length cannot
// make the handler wait for gigabytes.
const MaxPacket = 8192

// ReplyFlag is set in the flags byte of a reply packet.
const ReplyFlag = 0x80

// CommandVirtualMachine is the VirtualMachine command set; CmdVersion is its
// Version command, the first one every debugger sends.
const (
	CommandVirtualMachine = 1
	CmdVersion            = 1
)

// ErrorNone and ErrNotImplemented are JDWP error codes carried by replies.
const (
	ErrorNone         uint16 = 0
	ErrNotImplemented uint16 = 99
)

// Header is the fixed prefix of a packet.
type Header struct {
	Length     uint32
	ID         uint32
	Flags      uint8
	CommandSet uint8
	Command    uint8
}

// ParseHeader parses a packet header. ok is false for a short header or a
// declared length that leaves no room for the header or exceeds MaxPacket.
func ParseHeader(b []byte) (h Header, ok bool) {
	if len(b) < HeaderLen {
		return Header{}, false
	}
	h.Length = binary.BigEndian.Uint32(b[0:4])
	h.ID = binary.BigEndian.Uint32(b[4:8])
	h.Flags = b[8]
	h.CommandSet = b[9]
	h.Command = b[10]
	if h.Length < HeaderLen || h.Length > MaxPacket {
		return Header{}, false
	}
	return h, true
}

// IsCommand reports whether the packet is a command sent by the debugger.
func (h Header) IsCommand() bool {
	return h.Flags&ReplyFlag == 0
}

// Name returns the command name recorded on the read frame: `version` for the
// VirtualMachine/Version command, `cmd-<set>-<cmd>` for any other one.
func (h Header) Name() string {
	if h.CommandSet == CommandVirtualMachine && h.Command == CmdVersion {
		return "version"
	}
	return fmt.Sprintf("cmd-%d-%d", h.CommandSet, h.Command)
}

// BuildReply builds a reply packet with the given error code and data.
func BuildReply(id uint32, errorCode uint16, data []byte) []byte {
	b := make([]byte, HeaderLen+len(data))
	binary.BigEndian.PutUint32(b[0:4], uint32(HeaderLen+len(data)))
	binary.BigEndian.PutUint32(b[4:8], id)
	b[8] = ReplyFlag
	binary.BigEndian.PutUint16(b[9:11], errorCode)
	copy(b[HeaderLen:], data)
	return b
}

// appendString appends a JDWP string: its UTF-8 byte count and the bytes.
func appendString(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

// BuildVersionReply builds the reply to VirtualMachine/Version: the protocol
// description, the JDWP version and the name and version of the virtual
// machine the honeypot pretends to be.
func BuildVersionReply(id uint32) []byte {
	data := make([]byte, 0, 128)
	data = appendString(data, "Java Debug Wire Protocol (Reference Implementation) version 1.9.0")
	data = binary.BigEndian.AppendUint32(data, 1) // jdwpMajor
	data = binary.BigEndian.AppendUint32(data, 9) // jdwpMinor
	data = appendString(data, "21.0.2")
	data = appendString(data, "OpenJDK 64-Bit Server VM")
	return BuildReply(id, ErrorNone, data)
}
