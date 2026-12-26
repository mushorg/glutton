package tcp

import (
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"

	"github.com/mushorg/glutton/connection"
	"github.com/mushorg/glutton/producer"
	"github.com/mushorg/glutton/protocols/helpers"
	"github.com/mushorg/glutton/protocols/interfaces"
	"github.com/mushorg/glutton/protocols/tcp/jdwp"
)

// maxJDWPPackets bounds the commands answered on one connection; a debugger
// or an exploit sends a few, and the recorded ones are what matters.
const maxJDWPPackets = 8

type parsedJDWP struct {
	Direction string `json:"direction,omitempty"` // "read" (from attacker) or "write" (from honeypot)
	Command   string `json:"command,omitempty"`   // "handshake", "version", or "cmd-<set>-<cmd>"
	Status    string `json:"status,omitempty"`    // "handshake", "version" or "not-implemented" on writes
	ID        uint32 `json:"id,omitempty"`        // packet id, echoed by the reply
	Payload   []byte `json:"payload,omitempty"`   // raw bytes as seen on the wire
	Truncated bool   `json:"truncated,omitempty"` // the packet or the handshake was cut short
}

// HandleJDWP takes a net.Conn and plays the Java Debug Wire Protocol agent on
// tcp/5000. It answers the handshake and the VirtualMachine/Version command,
// and answers every other command with a NOT_IMPLEMENTED error, so that a
// debugger or an exploit keeps talking while its commands are recorded.
// Anything other than the handshake closes the connection without a reply.
func HandleJDWP(ctx context.Context, conn net.Conn, md connection.Metadata, logger interfaces.Logger, h interfaces.Honeypot) error {
	events := []parsedJDWP{}
	endReason := connection.EndHandlerClose
	defer func() {
		md.EndReason = endReason
		if err := h.ProduceTCP("jdwp", conn, md, helpers.FirstOrEmpty[parsedJDWP](events).Payload, events); err != nil {
			logger.Error("Failed to produce message", slog.String("protocol", "jdwp"), producer.ErrAttr(err))
		}
		if err := conn.Close(); err != nil {
			logger.Debug("Failed to close jdwp connection", slog.String("protocol", "jdwp"), producer.ErrAttr(err))
		}
	}()

	if err := h.UpdateConnectionTimeout(ctx, conn); err != nil {
		logger.Debug("Failed to set connection timeout", slog.String("protocol", "jdwp"), producer.ErrAttr(err))
		endReason = connection.EndTimeout
		return nil
	}

	greeting := make([]byte, len(jdwp.Handshake))
	n, err := io.ReadFull(conn, greeting)
	if n == 0 {
		if err != nil {
			logger.Debug("Failed to read data", slog.String("protocol", "jdwp"), producer.ErrAttr(err))
			endReason = connection.EndReasonFromRead(err)
		}
		return nil
	}
	frame := parsedJDWP{Direction: "read", Payload: append([]byte(nil), greeting[:n]...), Truncated: n < len(jdwp.Handshake)}
	if string(greeting[:n]) != jdwp.Handshake {
		events = append(events, frame)
		logger.Debug("Not a JDWP handshake", slog.String("protocol", "jdwp"), slog.Int("bytes", n))
		return nil
	}
	frame.Command = "handshake"
	events = append(events, frame)

	if _, werr := conn.Write([]byte(jdwp.Handshake)); werr != nil {
		logger.Debug("Failed to write response", slog.String("protocol", "jdwp"), producer.ErrAttr(werr))
		endReason = connection.EndWriteError
		return nil
	}
	events = append(events, parsedJDWP{Direction: "write", Command: "handshake", Status: "handshake", Payload: []byte(jdwp.Handshake)})

	for i := 0; i < maxJDWPPackets; i++ {
		if err := h.UpdateConnectionTimeout(ctx, conn); err != nil {
			logger.Debug("Failed to set connection timeout", slog.String("protocol", "jdwp"), producer.ErrAttr(err))
			endReason = connection.EndTimeout
			return nil
		}
		packet, err := readJDWPPacket(conn)
		if len(packet) == 0 {
			if err != nil {
				logger.Debug("Failed to read data", slog.String("protocol", "jdwp"), producer.ErrAttr(err))
				endReason = connection.EndReasonFromRead(err)
			}
			return nil
		}
		header, ok := jdwp.ParseHeader(packet)
		if !ok || !header.IsCommand() {
			events = append(events, parsedJDWP{Direction: "read", Payload: packet, Truncated: true})
			logger.Debug("Not a JDWP command", slog.String("protocol", "jdwp"), slog.Int("bytes", len(packet)))
			return nil
		}
		frame := parsedJDWP{Direction: "read", Command: header.Name(), ID: header.ID, Payload: packet, Truncated: len(packet) < int(header.Length)}
		events = append(events, frame)
		if frame.Truncated {
			return nil
		}

		var reply []byte
		status := "not-implemented"
		if frame.Command == "version" {
			reply, status = jdwp.BuildVersionReply(header.ID), "version"
		} else {
			reply = jdwp.BuildReply(header.ID, jdwp.ErrNotImplemented, nil)
		}
		if _, werr := conn.Write(reply); werr != nil {
			logger.Debug("Failed to write response", slog.String("protocol", "jdwp"), producer.ErrAttr(werr))
			endReason = connection.EndWriteError
			return nil
		}
		events = append(events, parsedJDWP{Direction: "write", Command: frame.Command, Status: status, ID: header.ID, Payload: reply})
		if err != nil {
			logger.Debug("Failed to read data", slog.String("protocol", "jdwp"), producer.ErrAttr(err))
			endReason = connection.EndReasonFromRead(err)
			return nil
		}
	}
	endReason = connection.EndMaxFrames
	return nil
}

// readJDWPPacket reads one packet: the header, then the body its length field
// announces. A packet cut short by the end of the stream is returned together
// with the read error.
func readJDWPPacket(conn net.Conn) ([]byte, error) {
	header := make([]byte, jdwp.HeaderLen)
	n, err := io.ReadFull(conn, header)
	if n == 0 {
		return nil, err
	}
	if n < jdwp.HeaderLen {
		return header[:n], err
	}
	length := binary.BigEndian.Uint32(header[:4])
	if length < jdwp.HeaderLen || length > jdwp.MaxPacket {
		return header, nil
	}
	packet := make([]byte, length)
	copy(packet, header)
	m, err := io.ReadFull(conn, packet[jdwp.HeaderLen:])
	// Only the bytes that arrived are returned, so a short read stays short.
	return packet[:jdwp.HeaderLen+m], err
}
