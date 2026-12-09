package tcp

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/mushorg/glutton/connection"
	"github.com/mushorg/glutton/protocols/tcp/jdwp"
	"github.com/stretchr/testify/require"
)

func runJDWP(t *testing.T, send func(c net.Conn)) (producedTCP, []byte) {
	t.Helper()
	client, serverConn := net.Pipe()
	defer client.Close()
	hp := newFakeHoneypot()
	done := make(chan error, 1)
	go func() {
		done <- HandleJDWP(context.Background(), serverConn, connection.Metadata{}, &recordingLogger{}, hp)
	}()
	require.NoError(t, client.SetDeadline(time.Now().Add(2*time.Second)))
	send(client)
	resp, _ := io.ReadAll(client)
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not finish")
	}
	produced := waitProduced(t, hp)
	select {
	case extra := <-hp.produced:
		t.Fatalf("expected a single produced event, got another: %+v", extra)
	default:
	}
	return produced, resp
}

// jdwpCommand builds a command packet with no body.
func jdwpCommand(id uint32, commandSet, command uint8) []byte {
	b := make([]byte, jdwp.HeaderLen)
	binary.BigEndian.PutUint32(b[0:4], jdwp.HeaderLen)
	binary.BigEndian.PutUint32(b[4:8], id)
	b[9], b[10] = commandSet, command
	return b
}

// jdwpHandshake sends the handshake and reads the echo. net.Pipe is
// synchronous, so the echo has to be read before a command is sent.
func jdwpHandshake(t *testing.T, c net.Conn) {
	t.Helper()
	_, err := c.Write([]byte(jdwp.Handshake))
	require.NoError(t, err)
	echo := make([]byte, len(jdwp.Handshake))
	_, err = io.ReadFull(c, echo)
	require.NoError(t, err)
	require.Equal(t, jdwp.Handshake, string(echo))
}

// jdwpExchange sends one command and returns the reply packet.
func jdwpExchange(t *testing.T, c net.Conn, cmd []byte) []byte {
	t.Helper()
	_, err := c.Write(cmd)
	require.NoError(t, err)
	header := make([]byte, jdwp.HeaderLen)
	_, err = io.ReadFull(c, header)
	require.NoError(t, err)
	reply := make([]byte, binary.BigEndian.Uint32(header[:4]))
	copy(reply, header)
	_, err = io.ReadFull(c, reply[jdwp.HeaderLen:])
	require.NoError(t, err)
	return reply
}

func TestHandleJDWPVersion(t *testing.T) {
	cmd := jdwpCommand(0x01020304, 1, 1)
	produced, resp := runJDWP(t, func(c net.Conn) {
		jdwpHandshake(t, c)
		require.Equal(t, jdwp.BuildVersionReply(0x01020304), jdwpExchange(t, c, cmd))
		require.NoError(t, c.Close())
	})
	require.Empty(t, resp)
	require.Equal(t, "jdwp", produced.protocol)
	require.Equal(t, []byte(jdwp.Handshake), produced.payload)
	require.Equal(t, []parsedJDWP{
		{Direction: "read", Command: "handshake", Payload: []byte(jdwp.Handshake)},
		{Direction: "write", Command: "handshake", Status: "handshake", Payload: []byte(jdwp.Handshake)},
		{Direction: "read", Command: "version", ID: 0x01020304, Payload: cmd},
		{Direction: "write", Command: "version", Status: "version", ID: 0x01020304, Payload: jdwp.BuildVersionReply(0x01020304)},
	}, produced.decoded)
	require.Equal(t, connection.EndClientClose, produced.endReason)
}

func TestHandleJDWPOtherCommand(t *testing.T) {
	runJDWP(t, func(c net.Conn) {
		jdwpHandshake(t, c)
		require.Equal(t, jdwp.BuildReply(7, jdwp.ErrNotImplemented, nil), jdwpExchange(t, c, jdwpCommand(7, 1, 7)))
		require.NoError(t, c.Close())
	})
}

func TestHandleJDWPNotJDWP(t *testing.T) {
	greeting := []byte("GET / HTTP/1.0")
	produced, resp := runJDWP(t, func(c net.Conn) {
		_, err := c.Write(greeting)
		require.NoError(t, err)
	})
	require.Empty(t, resp)
	require.Equal(t, []parsedJDWP{
		{Direction: "read", Payload: greeting},
	}, produced.decoded)
}

func TestHandleJDWPBadLength(t *testing.T) {
	// A declared length below the header size must not be trusted.
	cmd := jdwpCommand(1, 1, 1)
	binary.BigEndian.PutUint32(cmd[0:4], 2)
	produced, resp := runJDWP(t, func(c net.Conn) {
		jdwpHandshake(t, c)
		_, err := c.Write(cmd)
		require.NoError(t, err)
	})
	require.Empty(t, resp)
	events := produced.decoded.([]parsedJDWP)
	require.Len(t, events, 3)
	require.Equal(t, parsedJDWP{Direction: "read", Payload: cmd, Truncated: true}, events[2])
}

func TestHandleJDWPTruncatedPacket(t *testing.T) {
	// The header announces 20 bytes, but only four body bytes arrive.
	cmd := jdwpCommand(1, 1, 1)
	binary.BigEndian.PutUint32(cmd[0:4], 20)
	packet := append(cmd, 1, 2, 3, 4)
	produced, resp := runJDWP(t, func(c net.Conn) {
		jdwpHandshake(t, c)
		_, err := c.Write(packet)
		require.NoError(t, err)
		require.NoError(t, c.Close())
	})
	require.Empty(t, resp)
	events := produced.decoded.([]parsedJDWP)
	require.Len(t, events, 3)
	require.Equal(t, parsedJDWP{Direction: "read", Command: "version", ID: 1, Payload: packet, Truncated: true}, events[2])
}

func TestHandleJDWPMaxPackets(t *testing.T) {
	produced, resp := runJDWP(t, func(c net.Conn) {
		jdwpHandshake(t, c)
		cmd := jdwpCommand(1, 1, 7)
		want := jdwp.BuildReply(1, jdwp.ErrNotImplemented, nil)
		for i := 0; i < maxJDWPPackets; i++ {
			binary.BigEndian.PutUint32(cmd[4:8], uint32(i+1))
			binary.BigEndian.PutUint32(want[4:8], uint32(i+1))
			require.Equal(t, want, jdwpExchange(t, c, cmd))
		}
		require.NoError(t, c.Close())
	})
	require.Empty(t, resp)
	events := produced.decoded.([]parsedJDWP)
	require.Len(t, events, 2+2*maxJDWPPackets)
	require.Equal(t, "cmd-1-7", events[len(events)-1].Command)
	require.Equal(t, connection.EndMaxFrames, produced.endReason)
}
