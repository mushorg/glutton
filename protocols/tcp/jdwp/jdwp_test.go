package jdwp

import (
	"encoding/binary"
	"testing"
)

func command(id uint32, commandSet, command uint8) []byte {
	b := make([]byte, HeaderLen)
	binary.BigEndian.PutUint32(b[0:4], HeaderLen)
	binary.BigEndian.PutUint32(b[4:8], id)
	b[9], b[10] = commandSet, command
	return b
}

func TestParseHeader(t *testing.T) {
	h, ok := ParseHeader(command(0x01020304, 1, 1))
	if !ok {
		t.Fatal("a well-formed header must parse")
	}
	if h.Length != HeaderLen || h.ID != 0x01020304 || h.Flags != 0 || h.CommandSet != 1 || h.Command != 1 {
		t.Fatalf("unexpected header %+v", h)
	}
	if !h.IsCommand() {
		t.Error("a packet without the reply flag is a command")
	}
	if h.Name() != "version" {
		t.Errorf("VirtualMachine/Version name = %q, want %q", h.Name(), "version")
	}
	if _, ok := ParseHeader(nil); ok {
		t.Error("an empty header must not parse")
	}
	if _, ok := ParseHeader(command(1, 1, 1)[:HeaderLen-1]); ok {
		t.Error("a header shorter than 11 bytes must not parse")
	}
	if _, ok := ParseHeader(command(1, 1, 7)[:2]); ok {
		t.Error("a header cut to two bytes must not parse")
	}
	if _, ok := ParseHeader(BuildReply(1, ErrorNone, make([]byte, MaxPacket))); ok {
		t.Error("a packet over MaxPacket must not parse")
	}
	other, ok := ParseHeader(command(7, 9, 8))
	if !ok || other.Name() != "cmd-9-8" {
		t.Errorf("other command = %q, %v", other.Name(), ok)
	}
	reply, ok := ParseHeader(BuildReply(7, ErrNotImplemented, nil))
	if !ok || reply.IsCommand() {
		t.Errorf("a reply must not be a command: %+v %v", reply, ok)
	}
}

func TestBuildReply(t *testing.T) {
	reply := BuildReply(0x01020304, ErrNotImplemented, []byte("ab"))
	want := []byte{0, 0, 0, 13, 1, 2, 3, 4, ReplyFlag, 0, 99, 'a', 'b'}
	if string(reply) != string(want) {
		t.Fatalf("BuildReply() = % x, want % x", reply, want)
	}
}

func TestBuildVersionReply(t *testing.T) {
	reply := BuildVersionReply(42)
	h, ok := ParseHeader(reply)
	if !ok || h.IsCommand() || h.ID != 42 || int(h.Length) != len(reply) {
		t.Fatalf("unexpected reply header %+v, ok=%v", h, ok)
	}
	if binary.BigEndian.Uint16(reply[9:11]) != ErrorNone {
		t.Error("the version reply carries no error")
	}
	data := reply[HeaderLen:]
	readString := func() string {
		n := int(binary.BigEndian.Uint32(data[:4]))
		s := string(data[4 : 4+n])
		data = data[4+n:]
		return s
	}
	if got := readString(); got != "Java Debug Wire Protocol (Reference Implementation) version 1.9.0" {
		t.Errorf("description = %q", got)
	}
	if major, minor := binary.BigEndian.Uint32(data[:4]), binary.BigEndian.Uint32(data[4:8]); major != 1 || minor != 9 {
		t.Errorf("jdwp version = %d.%d", major, minor)
	}
	data = data[8:]
	if vmVersion, vmName := readString(), readString(); vmVersion != "21.0.2" || vmName != "OpenJDK 64-Bit Server VM" {
		t.Errorf("vm = %q %q", vmVersion, vmName)
	}
	if len(data) != 0 {
		t.Errorf("%d bytes left over", len(data))
	}
}
