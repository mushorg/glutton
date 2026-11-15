package banners

import (
	"encoding/binary"
	"math/rand/v2"
)

// OpenFlow controller (tcp/6653, legacy tcp/6633). Every message starts with
// the 8-byte ofp_header: version, type, length (whole message, big endian)
// and xid (OpenFlow Switch Specification 1.3.x §A.1). A switch opens the
// connection and both sides send OFPT_HELLO; the controller then asks for the
// switch's features (§6.3.1, §7.3.1). Shodan sends a bare 1.3 HELLO
// (04 00 00 08 ff ff ff ff) and a random reply gives the sensor away.
//
// The persona is a controller speaking 1.0 and 1.3 (Ryu and ONOS default to
// these): its HELLO carries an OFPHET_VERSIONBITMAP element (§A.5.1) and is
// followed by an OFPT_FEATURES_REQUEST in the negotiated version. A switch
// offering no common version gets OFPT_ERROR HELLO_FAILED/INCOMPATIBLE and the
// controller hangs up (§6.3.1). ECHO_REQUESTs are answered with an
// ECHO_REPLY carrying the same xid and body; other messages need no answer.

const (
	ofpHeaderLen = 8

	ofptHello           = 0
	ofptError           = 1
	ofptEchoRequest     = 2
	ofptEchoReply       = 3
	ofptFeaturesRequest = 5
	ofptMaxType         = 29 // OFPT_REQUESTFORWARD (1.5)

	ofpVersionMin = 0x01 // 1.0
	ofpVersionMax = 0x06 // 1.5
	ofpVersion10  = 0x01
	ofpVersion13  = 0x04

	ofphetVersionBitmap = 1
	// ofpSupported is the controller's version bitmap: bit n set means wire
	// version n is supported (1.0 and 1.3).
	ofpSupported = 1<<ofpVersion10 | 1<<ofpVersion13
)

// openflowXID picks the xid of the controller's first message; it is replaced
// in tests for stable bytes.
var openflowXID = rand.Uint32

type ofpMessage struct {
	version, typ byte
	xid          uint32
	body         []byte
}

// parseOpenFlow splits data into complete OpenFlow messages. It fails unless
// the messages cover data exactly and each has a known version and type.
func parseOpenFlow(data []byte) ([]ofpMessage, bool) {
	var msgs []ofpMessage
	for len(data) > 0 {
		if len(data) < ofpHeaderLen {
			return nil, false
		}
		length := int(binary.BigEndian.Uint16(data[2:4]))
		if data[0] < ofpVersionMin || data[0] > ofpVersionMax || data[1] > ofptMaxType ||
			length < ofpHeaderLen || length > len(data) {
			return nil, false
		}
		msgs = append(msgs, ofpMessage{
			version: data[0],
			typ:     data[1],
			xid:     binary.BigEndian.Uint32(data[4:8]),
			body:    data[ofpHeaderLen:length],
		})
		data = data[length:]
	}
	return msgs, len(msgs) > 0
}

func ofpAppend(dst []byte, version, typ byte, xid uint32, body []byte) []byte {
	dst = append(dst, version, typ)
	dst = binary.BigEndian.AppendUint16(dst, uint16(ofpHeaderLen+len(body)))
	dst = binary.BigEndian.AppendUint32(dst, xid)
	return append(dst, body...)
}

// ofpPeerBitmap returns the versions a HELLO offers: its version bitmap
// element if present, else every version up to the header version.
func ofpPeerBitmap(m ofpMessage) uint32 {
	for b := m.body; len(b) >= 4; {
		typ := binary.BigEndian.Uint16(b[0:2])
		length := int(binary.BigEndian.Uint16(b[2:4]))
		if length < 4 || length > len(b) {
			break
		}
		if typ == ofphetVersionBitmap && length >= 8 {
			return binary.BigEndian.Uint32(b[4:8])
		}
		// elements are padded to a multiple of 8 bytes
		padded := (length + 7) / 8 * 8
		if padded > len(b) {
			break
		}
		b = b[padded:]
	}
	return 1<<(uint32(m.version)+1) - 2
}

// ofpNegotiate returns the highest version both sides support, or 0.
func ofpNegotiate(m ofpMessage) byte {
	common := ofpPeerBitmap(m) & ofpSupported
	for v := byte(ofpVersionMax); v >= ofpVersionMin; v-- {
		if common&(1<<v) != 0 {
			return v
		}
	}
	return 0
}

// openflowHello is the controller's HELLO: header version 1.3 plus a version
// bitmap element (type 1, length 8, bitmap 0x00000012).
func openflowHello(xid uint32) []byte {
	elem := []byte{0x00, ofphetVersionBitmap, 0x00, 0x08, 0x00, 0x00, 0x00, ofpSupported}
	return ofpAppend(nil, ofpVersion13, ofptHello, xid, elem)
}

// openflowReply answers a read made only of complete OpenFlow messages that
// includes a HELLO or an ECHO_REQUEST. Reads without either are left to the
// port response, so short binary probes on other ports are not claimed.
func openflowReply(data []byte) (Response, bool) {
	msgs, ok := parseOpenFlow(data)
	if !ok {
		return Response{}, false
	}
	var reply []byte
	name := ""
	answered := false
	for _, m := range msgs {
		switch m.typ {
		case ofptHello:
			answered = true
			if name == "" {
				name = "openflow-hello"
			}
			xid := openflowXID()
			reply = append(reply, openflowHello(xid)...)
			version := ofpNegotiate(m)
			if version == 0 {
				// HELLO_FAILED (type 0) / INCOMPATIBLE (code 0), data is
				// an ASCII reason (§A.4.4)
				body := append([]byte{0, 0, 0, 0}, "Incompatible OpenFlow version"...)
				reply = ofpAppend(reply, m.version, ofptError, m.xid, body)
				return Response{Name: "openflow-hello-failed", Data: reply, Close: true}, true
			}
			reply = ofpAppend(reply, version, ofptFeaturesRequest, xid+1, nil)
		case ofptEchoRequest:
			answered = true
			if name == "" {
				name = "openflow-echo"
			}
			reply = ofpAppend(reply, m.version, ofptEchoReply, m.xid, m.body)
		}
	}
	if !answered {
		return Response{}, false
	}
	return Response{Name: name, Data: reply}, true
}
