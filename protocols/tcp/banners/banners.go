// Package banners holds canned service responses for the catch-all TCP
// handler, so connections to ports without a dedicated handler get a reply
// shaped like the real service instead of random bytes. The per-port
// responses come from honeytrap (github.com/armedpot/honeytrap/etc/responses,
// mushorg/glutton#53); a few payload signatures cover client-first protocols
// that show up on any port. The package does no I/O.
package banners

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/rand/v2"
	"strconv"
	"time"

	"github.com/mushorg/glutton/protocols/helpers"
	"github.com/mushorg/glutton/protocols/tcp/pop3"
	"github.com/mushorg/glutton/protocols/tcp/ssh"
)

// Response is a canned reply.
type Response struct {
	Name        string // recorded as the write frame status
	Data        []byte
	ServerFirst bool // sent on connect, before reading
	// GreetWhenIdle sends the response on connect only if the client stays
	// silent for a short wait, so ports shared with client-first protocols
	// (HTTP on 4444) still route those clients by their first bytes.
	GreetWhenIdle bool
	// Silent means the client's bytes get no reply, as a real service does
	// with input it cannot parse.
	Silent bool
	// NoReply means the client's bytes get no reply but the connection stays
	// open for its next message, as a peer does with one that needs no answer.
	NoReply bool
	// Close means the service hangs up after this reply (HTTP sends
	// Connection: close), so no further client messages are answered.
	Close bool
	// Once means the port response only answers the first client message;
	// the catch-all ends the session on the next one instead of replaying it
	// (a TDS PRELOGIN reply sent back to a LOGIN7 fingerprints the sensor).
	Once bool
	// Username and Password are a credential guess parsed from the client
	// bytes (a KMP login PIN, an AMI Login), recorded in plaintext on the
	// read frame.
	Username string
	Password string
	// FollowUpEach means the follow-up to a server-first greeting answers
	// every client message, not only the first (AMI keeps reading messages
	// after rejecting one).
	FollowUpEach bool
}

// now is replaced in tests for a stable HTTP Date header.
var now = time.Now

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

var (
	sshBanner  = []byte(ssh.ServerVersion + "\r\n")
	pop3Banner = []byte(pop3.Greeting)
	rfbBanner  = []byte("RFB 003.008\n")

	// cmd.exe prompt of a Windows Server 2003 bind shell, matching the IIS 6.0
	// persona on port 80. Adapted from honeytrap 4444_tcp (an XP prompt with
	// bare LFs that nmap does not recognize); CRLF line endings make nmap -sV
	// report bindshell "Microsoft Windows cmd.exe".
	cmdShellBanner = []byte("Microsoft Windows [Version 5.2.3790]\r\n" +
		"(C) Copyright 1985-2003 Microsoft Corp.\r\n\r\n" +
		"C:\\WINDOWS\\system32>")

	// RWhois (RFC 2167 §3.1) greeting of Network Solutions' reference rwhoisd
	// 1.5.9.6, the server behind nmap-services' rwhois on tcp/4321. nmap
	// match: whois p/rwhois/ v/$2/ h/$1/. The host name is made up.
	rwhoisBanner = []byte("%rwhois V-1.5:003fff:00 rwhois.corp-net.local (by Network Solutions, Inc. V-1.5.9.6)\r\n")

	// NetBIOS positive session response (honeytrap 139_tcp).
	netbiosSession = []byte{0x82, 0x00, 0x00, 0x00}
	// TDS pre-login response (honeytrap 1433_tcp).
	mssqlPrelogin = mustHex(
		"0401002500000100000015000601001b000102001c000103001d0000ff080001" +
			"3700000200")
	// Radmin handshake reply (honeytrap 4899_tcp).
	radminReply = mustHex(
		"0100000025000000100800000008000000000000000000000000000000000000" +
			"0000000000000000000000000000")
	// AJP13 SEND_HEADERS 404 + body + END_RESPONSE from Tomcat (honeytrap 8009_tcp).
	ajp404 = mustHex(
		"414200360401940003343034000003a0010017746578742f68746d6c3b636861" +
			"727365743d7574662d3800a0020002656e00a003000337313300414202cd0302" +
			"c93c21646f63747970652068746d6c3e3c68746d6c206c616e673d22656e223e" +
			"3c686561643e3c7469746c653e48545450205374617475732034303420e28093" +
			"204e6f7420466f756e643c2f7469746c653e3c7374796c6520747970653d2274" +
			"6578742f637373223e626f6479207b666f6e742d66616d696c793a5461686f6d" +
			"612c417269616c2c73616e732d73657269663b7d2068312c2068322c2068332c" +
			"2062207b636f6c6f723a77686974653b6261636b67726f756e642d636f6c6f72" +
			"3a233532354437363b7d206831207b666f6e742d73697a653a323270783b7d20" +
			"6832207b666f6e742d73697a653a313670783b7d206833207b666f6e742d7369" +
			"7a653a313470783b7d2070207b666f6e742d73697a653a313270783b7d206120" +
			"7b636f6c6f723a626c61636b3b7d202e6c696e65207b6865696768743a317078" +
			"3b6261636b67726f756e642d636f6c6f723a233532354437363b626f72646572" +
			"3a6e6f6e653b7d3c2f7374796c653e3c2f686561643e3c626f64793e3c68313e" +
			"48545450205374617475732034303420e28093204e6f7420466f756e643c2f68" +
			"313e3c687220636c6173733d226c696e6522202f3e3c703e3c623e547970653c" +
			"2f623e20537461747573205265706f72743c2f703e3c703e3c623e4d65737361" +
			"67653c2f623e204e6f7420666f756e643c2f703e3c703e3c623e446573637269" +
			"7074696f6e3c2f623e20546865206f726967696e207365727665722064696420" +
			"6e6f742066696e6420612063757272656e7420726570726573656e746174696f" +
			"6e20666f722074686520746172676574207265736f75726365206f7220697320" +
			"6e6f742077696c6c696e6720746f20646973636c6f73652074686174206f6e65" +
			"206578697374732e3c2f703e3c687220636c6173733d226c696e6522202f3e3c" +
			"68333e41706163686520546f6d6361742f392e302e33303c2f68333e3c2f626f" +
			"64793e3c2f68746d6c3e00414200020501")

	// TLS fatal handshake_failure alert.
	tlsAlert = []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}

	// HTTP/2 client connection preface (RFC 9113 §3.4), sent first by h2c
	// prior-knowledge clients.
	h2Preface = []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	// nginx-style HTTP/2 server reply, all on stream 0:
	//   SETTINGS       MAX_CONCURRENT_STREAMS=128, INITIAL_WINDOW_SIZE=65536,
	//                  MAX_FRAME_SIZE=16777215
	//   WINDOW_UPDATE  connection window +2147418112
	//   SETTINGS ACK   for the client's SETTINGS
	//   GOAWAY         last stream 0, NO_ERROR (the catch-all closes after one write)
	h2Reply = mustHex(
		"000012040000000000" + "000300000080" + "000400010000" + "000500ffffff" +
			"000004080000000000" + "7fff0000" +
			"000000040100000000" +
			"000008070000000000" + "0000000000000000")
)

// h2SettingsAck is an empty SETTINGS frame with the ACK flag on stream 0.
var h2SettingsAck = []byte{0, 0, 0, 4, 1, 0, 0, 0, 0}

// h2SettingsFrame reports whether data is a complete h2 SETTINGS frame on
// stream 0 (the client's follow-up to the preface) and whether it is an ACK.
func h2SettingsFrame(data []byte) (ack, ok bool) {
	if len(data) < 9 || data[3] != 4 || data[5]|data[6]|data[7]|data[8] != 0 {
		return false, false
	}
	n := int(data[0])<<16 | int(data[1])<<8 | int(data[2])
	if n%6 != 0 || len(data) != 9+n {
		return false, false
	}
	return data[4]&1 != 0, true
}

// isH2GoAway reports whether data is exactly one HTTP/2 GOAWAY frame (RFC
// 9113 6.8): type 0x7, no flags, stream 0, a payload of at least the 8-byte
// last-stream-id and error code.
func isH2GoAway(data []byte) bool {
	if len(data) < 17 || data[3] != 7 || data[4] != 0 || data[5]&0x7f|data[6]|data[7]|data[8] != 0 {
		return false
	}
	n := int(data[0])<<16 | int(data[1])<<8 | int(data[2])
	return n >= 8 && len(data) == 9+n
}

// x11Reason is Xorg's refusal for a client without authorization; nmap
// reports it as "X11 (access denied)".
const x11Reason = "No protocol specified\n"

// isX11Setup reports whether data starts with an X11 connection setup
// request: byte order 'l' (little-endian) or 'B' (big-endian), an unused zero
// byte and protocol major version 11. It returns the client's byte order.
func isX11Setup(data []byte) (binary.ByteOrder, bool) {
	if len(data) < 12 || data[1] != 0 {
		return nil, false
	}
	var order binary.ByteOrder
	switch data[0] {
	case 'l':
		order = binary.LittleEndian
	case 'B':
		order = binary.BigEndian
	default:
		return nil, false
	}
	if order.Uint16(data[2:4]) != 11 {
		return nil, false
	}
	return order, true
}

// x11Failed builds an X11 connection setup Failed reply in the client's byte
// order: status 0, reason length, protocol 11.0, additional length in 4-byte
// units, then the reason padded to a multiple of four.
func x11Failed(order binary.ByteOrder, reason string) []byte {
	padded := (len(reason) + 3) &^ 3
	b := make([]byte, 8+padded)
	b[1] = byte(len(reason))
	order.PutUint16(b[2:4], 11)
	order.PutUint16(b[6:8], uint16(padded/4))
	copy(b[8:], reason)
	return b
}

// httpResponse is honeytrap's IIS 6.0 reply (80_tcp) with CRLF line endings,
// a current Date and a Content-Length matching the body.
func httpResponse() []byte {
	body := "<HTML>\r\n<BODY>\r\n</BODY>\r\n</HTML>\r\n"
	return []byte("HTTP/1.1 200 OK\r\n" +
		"Connection: close\r\n" +
		"Date: " + now().UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT") + "\r\n" +
		"Server: Microsoft-IIS/6.0\r\n" +
		"X-Powered-By: ASP.NET\r\n" +
		"X-AspNet-Version: 2.0.50727\r\n" +
		"Accept-Ranges: bytes\r\n" +
		"Content-Length: " + strconv.Itoa(len(body)) + "\r\n" +
		"Cache-Control: private\r\n" +
		"Content-Type: text/html; charset=utf-8\r\n" +
		"\r\n" + body)
}

// statsdStart is when the fake statsd management console came up; uptime and
// graphite.last_exception count from it, so they differ per sensor run.
var statsdStart = now().Add(-(37*time.Hour + 12*time.Minute))

// statsdStats is the Etsy statsd management console (mgmt_port 8126) reply to
// "stats": uptime, the base message stats and the graphite backend status, with
// last_* values as seconds since the event, terminated by "END\n\n".
func statsdStats() []byte {
	t := now()
	uptime := int64(t.Sub(statsdStart).Seconds())
	s := t.Unix()
	return []byte("uptime: " + strconv.FormatInt(uptime, 10) + "\n" +
		"messages.last_msg_seen: " + strconv.FormatInt(s%7, 10) + "\n" +
		"messages.bad_lines_seen: 0\n" +
		"graphite.last_flush: " + strconv.FormatInt(s%10, 10) + "\n" +
		"graphite.last_exception: " + strconv.FormatInt(uptime, 10) + "\n" +
		"graphite.flush_time: " + strconv.FormatInt(s%4, 10) + "\n" +
		"graphite.flush_length: " + strconv.FormatInt(1400+s%300, 10) + "\n" +
		"END\n\n")
}

// rfc868Epoch is the Unix time of the RFC 868 epoch, 1900-01-01T00:00:00Z.
const rfc868Epoch = -2208988800

// timeReply is the RFC 868 time server reply: the seconds since 1900 as a
// 32-bit big-endian number (it wraps in 2036, as the protocol does). nmap
// match: time m|^[\xd5-\xef]...$|s i/32 bits/.
func timeReply() []byte {
	return binary.BigEndian.AppendUint32(nil, uint32(now().Unix()-rfc868Epoch))
}

// ForPort returns the canned response for a destination port.
func ForPort(port uint16) (Response, bool) {
	switch port {
	case 37:
		// RFC 868 time server: sends the time on connect and closes, whatever
		// the client sends. Clients that speak first (scanners send CRLF
		// pairs) get it as the reply so their bytes are recorded and Spicy
		// still routes HTTP; silent clients (nmap's NULL probe) after the
		// idle wait
		return Response{Name: "time", Data: timeReply(), GreetWhenIdle: true, Close: true}, true
	case 22, 2222:
		return Response{Name: "ssh", Data: sshBanner, ServerFirst: true}, true
	case 110:
		return Response{Name: "pop3", Data: pop3Banner, ServerFirst: true}, true
	case 5900:
		return Response{Name: "rfb", Data: rfbBanner, ServerFirst: true}, true
	case 4222:
		// nats-server greets with INFO on connect; the client's reply is
		// answered by NATSFollowUp
		return Response{Name: "nats-info", Data: natsInfo(), ServerFirst: true}, true
	case 61616:
		// the ActiveMQ broker sends its WireFormatInfo on connect; the
		// client's reply is answered by OpenWireFollowUp
		return Response{Name: "openwire-wireformat", Data: openwireWireFormatInfo, ServerFirst: true}, true
	case 80:
		return Response{Name: "http", Data: httpResponse(), Close: true}, true
	case 135:
		// rpcss drops a connection whose first bytes are not a DCE/RPC PDU;
		// binds and requests are routed to the dcerpc handler
		return Response{Name: "dcerpc", Silent: true}, true
	case 139:
		return Response{Name: "netbios-session", Data: netbiosSession}, true
	case 1433:
		return Response{Name: "mssql-prelogin", Data: mssqlPrelogin, Once: true}, true
	case 4899:
		return Response{Name: "radmin", Data: radminReply}, true
	case 8009:
		return Response{Name: "ajp-404", Data: ajp404}, true
	case 8126:
		return Response{Name: "statsd-stats", Data: statsdStats()}, true
	case 4444:
		return Response{Name: "cmd-shell", Data: cmdShellBanner, GreetWhenIdle: true}, true
	case 4321:
		// rwhoisd greets on connect. Clients that speak first (a scanner
		// sends "TST"-prefixed frames to 4321 and 4444) get the greeting as
		// the reply, once, instead of random bytes; HTTP is still rerouted
		// by the Spicy peek
		return Response{Name: "rwhois", Data: rwhoisBanner, GreetWhenIdle: true, Once: true}, true
	case 49:
		// tac_plus disconnects without a reply on a bad header; AUTHEN
		// STARTs are matched in ForPayload
		return Response{Name: "tacacs", Silent: true}, true
	case 389:
		// LDAP servers drop input that is not an LDAPMessage they answer
		return Response{Name: "ldap", Silent: true}, true
	case 8333:
		// bitcoind disconnects a peer whose first bytes are not its network magic
		return Response{Name: "bitcoin", Silent: true}, true
	case 9333:
		// litecoind drops a peer whose first bytes are not its network magic
		return Response{Name: "litecoin", Silent: true}, true
	case 22556:
		// dogecoind drops a peer whose first bytes are not its network magic
		return Response{Name: "dogecoin", Silent: true}, true
	case 1911:
		// a Niagara station drops a connection that does not open with a Fox
		// hello; the hello itself is matched in ForPayload
		return Response{Name: "niagara-fox", Silent: true}, true
	case 2404:
		// IEC 60870-5-104: U-format frames are matched in ForPayload; I-format
		// ASDUs (general interrogation) need a session, so record them and keep
		// the connection open rather than sending random bytes
		return Response{Name: "iec104", NoReply: true}, true
	case 6633, 6653:
		// OpenFlow controller: HELLO and ECHO_REQUEST are matched in
		// ForPayload; a switch's other messages (FEATURES_REPLY, PACKET_IN)
		// get no reply and the connection stays open
		return Response{Name: "openflow", NoReply: true}, true
	case 1200, 2455:
		// CODESYS V2 runtime: the discovery query is matched in ForPayload
		return Response{Name: "codesys", Silent: true}, true
	case 3551:
		// apcupsd ignores input that is not a NIS command; "status" is
		// matched in ForPayload
		return Response{Name: "apcupsd", Silent: true}, true
	case 21379:
		// MatrikonOPC Tunneller default port. The server-side component's
		// reply framing is not public, so record the hello and its follow-ups
		// without answering rather than sending random bytes.
		return Response{Name: "opc-tunneller", NoReply: true}, true
	case 9998:
		// Idera up.time agent (nmap service uptime-agent). The agent reads one
		// newline-terminated command ("ver", "sysinfo", ...); scanners send
		// "sysinfo" with no terminator and wait, as they would on a real agent
		// still waiting for the end of the line. Record it unanswered and keep
		// the connection open rather than sending random bytes.
		return Response{Name: "uptime-agent", NoReply: true}, true
	case 162:
		// SNMP trap receiver over TCP (nmap-services snmptrap, RFC 3430).
		// A receiver never answers a Trap and reads BER messages until the
		// peer is done, so scanners' bare newline gets no reply and the
		// connection stays open rather than getting random bytes.
		return Response{Name: "snmptrap", NoReply: true}, true
	case 30005:
		// No registered service (nmap-services "unknown"), and the product
		// behind it is unconfirmed. Research scanners send a bare newline,
		// which HTTP-style listeners skip (RFC 9112 §2.2) while they wait for
		// a request, so record it unanswered and keep the connection open
		// rather than sending random bytes. HTTP requests are still rerouted
		// by the Spicy peek.
		return Response{Name: "port-30005", NoReply: true}, true
	case 8024:
		// No registered service (not in nmap-services), and the product
		// behind it is unconfirmed. The only traffic seen is one scanner's
		// own "TST" probe ("TST " 00 00 00 CRLF CRLF, the framing it also
		// sends to 4321 and 4444), which matches no nmap probe. A service
		// that does not speak that framing waits for more input instead of
		// answering, so record it unanswered and keep the connection open
		// rather than sending random bytes. HTTP requests are still rerouted
		// by the Spicy peek.
		return Response{Name: "port-8024", NoReply: true}, true
	case 989:
		// ftps-data (nmap-services): FTP data over implicit TLS. A TLS
		// listener waits for a full 5-byte record header, so the research
		// scanners' bare newline gets no reply; record it unanswered and keep
		// the connection open rather than sending random bytes. A ClientHello
		// is still terminated by the catch-all before this entry applies.
		return Response{Name: "ftps-data", NoReply: true}, true
	case 988, 4449, 8092:
		// No common service (nmap-services "unknown" for 988/8092, only the
		// rarely open IANA "privatewire" for 4449, with no nmap match lines),
		// and the product behind any of them is unconfirmed. The only traffic
		// seen is the research scanners' bare newline; answering it with
		// random bytes of different lengths per port gives the sensor away,
		// so record it unanswered and keep the connection open. HTTP requests
		// are still rerouted by the Spicy peek.
		return Response{Name: "port-" + strconv.Itoa(int(port)), NoReply: true}, true
	case 50070:
		// Hadoop 2.x HDFS NameNode web UI (dfs.namenode.http-address default),
		// served by Jetty 6. Research scanners send a bare newline, which Jetty
		// skips (RFC 9112 §2.2) while it waits for a request line, so record it
		// unanswered and keep the connection open rather than sending random
		// bytes. HTTP requests (WebHDFS, /jmx) are still rerouted by the Spicy
		// peek.
		return Response{Name: "hadoop-namenode", NoReply: true}, true
	case 8581:
		// Homebridge Config UI X web UI (its default port; not in
		// nmap-services), served by Node.js. Research scanners send a bare
		// newline, which Node's HTTP parser skips (RFC 9112 §2.2) while it
		// waits for a request line, so record it unanswered and keep the
		// connection open rather than sending random bytes. HTTP requests are
		// still rerouted by the Spicy peek.
		return Response{Name: "homebridge-ui", NoReply: true}, true
	case 7777:
		// Oracle HTTP Server (Apache-based) default listen port in Oracle
		// Application Server / Fusion Middleware. Research scanners send a
		// bare newline, which Apache skips (RFC 9112 §2.2) while it waits for
		// a request line, so record it unanswered and keep the connection
		// open rather than sending random bytes. HTTP requests are still
		// rerouted by the Spicy peek.
		return Response{Name: "oracle-http-server", NoReply: true}, true
	case 5555:
		// Android adbd over TCP. CNXN/smart-socket clients go to the adb
		// handler before this is consulted; anything else (research scanners
		// send a bare newline) is a partial 24-byte ADB message header to
		// adbd, which keeps waiting for the rest without replying, so record
		// it unanswered and keep the connection open rather than sending
		// random bytes.
		return Response{Name: "adbd", NoReply: true}, true
	case 8090:
		// Atlassian Confluence Server/Data Center default HTTP connector
		// (bundled Tomcat). Research scanners send a bare CRLF pair, which
		// Tomcat's request-line parser skips (RFC 9112 §2.2) while it waits
		// for a request line, so record it unanswered and keep the connection
		// open rather than sending random bytes. HTTP requests are still
		// rerouted by the Spicy peek.
		return Response{Name: "confluence", NoReply: true}, true
	case 9530:
		// Xiongmai macGuarder: "OpenTelnet:OpenOnce" is matched in
		// ForPayload; the client's challenge answer is recorded unanswered
		return Response{Name: "xiongmai-9530", NoReply: true}, true
	case 5025:
		// SCPI raw socket: an instrument answers queries only, so commands
		// get no reply and the connection stays open; "*IDN?" is matched in
		// ForPayload
		return Response{Name: "scpi", NoReply: true}, true
	case 3299:
		// saprouter sends this to a client that sends no complete route
		// request in time (nmap's NULL probe), then closes; unframed router
		// messages are matched in ForPayload
		return Response{Name: "saprouter-timeout", Data: saprouterTimeout(), GreetWhenIdle: true, Close: true}, true
	case 4369:
		// epmd closes a connection whose request it cannot parse;
		// NAMES_REQ and PORT_PLEASE2_REQ are matched in ForPayload
		return Response{Name: "epmd", Silent: true}, true
	case 1801:
		// an MSMQ queue manager drops a connection whose first bytes are not
		// a valid session packet; EstablishConnection is matched in ForPayload
		return Response{Name: "msmq", Silent: true}, true
	case 264:
		// Check Point FW1_topo: a gateway is not expected to answer bytes
		// that are not a topology hello, so drop them; the hello and the
		// securemote request are matched in ForPayload
		return Response{Name: "fw1-topology", Silent: true}, true
	case 62078:
		// Apple lockdownd drops a connection whose bytes are not a framed
		// plist it can handle; QueryType is matched in ForPayload
		return Response{Name: "lockdownd", Silent: true}, true
	case 5038:
		// Asterisk Manager Interface greets on connect; client messages are
		// answered by AMIFollowUp
		return Response{Name: "asterisk-ami", Data: amiBanner, ServerFirst: true, FollowUpEach: true}, true
	case 2628:
		// dictd greets on connect; command lines are answered by
		// DICTFollowUp
		return Response{Name: "dict", Data: dictGreeting(), ServerFirst: true, FollowUpEach: true}, true
	case 5938:
		// TeamViewer greets a silent client (nmap -sV); CMD_PING is matched
		// in ForPayload
		return Response{Name: "teamviewer-identify", Data: tvIdentify(), GreetWhenIdle: true, Once: true}, true
	}
	return Response{}, false
}

// payloadMatchers are the client-first protocol signatures ForPayload checks.
// Each returns the response for data and whether it matched.
var payloadMatchers = []func(data []byte) (Response, bool){
	func(data []byte) (Response, bool) {
		return Response{Name: "ssh", Data: sshBanner}, bytes.HasPrefix(data, []byte("SSH-"))
	},
	func(data []byte) (Response, bool) {
		// the alert is fatal: a real TLS stack hangs up after sending it
		return Response{Name: "tls-alert", Data: tlsAlert, Close: true}, helpers.LooksLikeTLSHandshakeRecord(data)
	},
	func(data []byte) (Response, bool) {
		return Response{Name: "http2-settings", Data: h2Reply}, bytes.HasPrefix(data, h2Preface)
	},
	func(data []byte) (Response, bool) {
		ack, ok := h2SettingsFrame(data)
		if !ok {
			return Response{}, false
		}
		if ack {
			return Response{Name: "http2-settings-ack", NoReply: true}, true
		}
		// a client SETTINGS (not an ACK): named apart from the ACK so the
		// read frame records what the client sent; the reply is our ACK
		return Response{Name: "http2-client-settings", Data: h2SettingsAck}, true
	},
	func(data []byte) (Response, bool) {
		// the client is done: a real HTTP/2 server sends nothing more and
		// closes (Censys, tcp/64961 over TLS)
		return Response{Name: "http2-goaway", Silent: true}, isH2GoAway(data)
	},
	func(data []byte) (Response, bool) {
		return Response{Name: "mglndd", Silent: true}, mglnddProbe.Match(data)
	},
	func(data []byte) (Response, bool) {
		return Response{Name: "bracket-probe", Silent: true}, bracketProbe(data)
	},
	func(data []byte) (Response, bool) {
		return Response{Name: "dns-query-probe", Silent: true}, isDNSQueryProbe(data)
	},
	func(data []byte) (Response, bool) {
		msgID, ok := ldapRootDSEQuery(data)
		if !ok {
			return Response{}, false
		}
		return Response{Name: "ldap-rootdse", Data: ldapRootDSEReply(msgID)}, true
	},
	func(data []byte) (Response, bool) {
		msgID, anonymous, ok := ldapSimpleBind(data)
		if !ok {
			return Response{}, false
		}
		if anonymous {
			return Response{Name: "ldap-bind", Data: ldapBindReply(msgID, ldapSuccess)}, true
		}
		// the guess is not accepted, but the client may go on to search
		return Response{Name: "ldap-bind-invalid", Data: ldapBindReply(msgID, ldapInvalidCredentials)}, true
	},
	bitcoinReply,
	litecoinReply,
	dogecoinReply,
	kamstrupReply,
	codesysReply,
	melsecReply,
	proconosReply,
	smartInstallProbeReply,
	lockdownReply,
	iec104Reply,
	openflowReply,
	func(data []byte) (Response, bool) {
		if !isFoxHello(data) {
			return Response{}, false
		}
		return Response{Name: "niagara-fox-hello", Data: foxHello(foxIdentity)}, true
	},
	func(data []byte) (Response, bool) {
		if !isApcupsdStatus(data) {
			return Response{}, false
		}
		return Response{Name: "apcupsd-status", Data: apcupsdStatus(apcupsdUPS)}, true
	},
	func(data []byte) (Response, bool) {
		if !isTNSConnect(data) {
			return Response{}, false
		}
		// the listener hangs up after refusing a connect
		return Response{Name: "tns-refuse", Data: tnsRefuse(tnsRefuseData), Close: true}, true
	},
	func(data []byte) (Response, bool) {
		return Response{Name: "teamviewer-pingok", Data: tvPingOK}, isTVPing(data)
	},
	func(data []byte) (Response, bool) {
		if !isTacacsAuthenStart(data) {
			return Response{}, false
		}
		// tac_plus closes a session without single-connect after the reply
		return Response{Name: "tacacs-authen-error", Data: tacacsAuthenError(data, tacacsKey), Close: true}, true
	},
	pjlReply,
	weblogicT3Reply,
	zookeeperReply,
	nomachineReply,
	impressRemoteReply,
	epmdReply,
	msmqReply,
	fw1TopoReply,
	saprouterReply,
	xiongmaiReply,
	scpiReply,
	iperf3Reply,
	jsonrpcReply,
	func(data []byte) (Response, bool) {
		order, ok := isX11Setup(data)
		if !ok {
			return Response{}, false
		}
		return Response{Name: "x11-denied", Data: x11Failed(order, x11Reason)}, true
	},
}

// weblogicT3Hello is the WebLogic T3 handshake reply (HELO:<version>.false,
// then the AS/HL values the client offered). The format comes from public T3
// exploit and detection tooling and is unverified against a live server.
var weblogicT3Hello = []byte("HELO:12.2.1.4.0.false\nAS:2048\nHL:19\n\n")

// weblogicT3Reply answers the T3 client hello ("t3 <version>\nAS:..\nHL:..\n\n",
// Ochi event af8b38b0-b808-4280-8d99-21f2c860294b) that precedes T3
// deserialization exploits.
func weblogicT3Reply(data []byte) (Response, bool) {
	if !bytes.HasPrefix(data, []byte("t3 ")) || !bytes.Contains(data, []byte("\n")) {
		return Response{}, false
	}
	return Response{Name: "weblogic-t3", Data: weblogicT3Hello}, true
}

// zookeeperSrvr is the ZooKeeper 3.6.3 standalone reply to the "srvr"
// four-letter command (the only one enabled by default since 3.5). The field
// order follows the admin guide and Metricbeat's srvr parser; the version and
// build strings are from memory and unverified. nmap match: p/Zookeeper/ v/$1/
// i/Built on $2/ (via its Memcache "stats\r\n" probe).
var zookeeperSrvr = []byte("Zookeeper version: 3.6.3--6401e4ad2087061bc6b9f80dec2d69f2e3c8660a, built on 04/08/2021 16:35 GMT\n" +
	"Latency min/avg/max: 0/0/0\n" +
	"Received: 1\n" +
	"Sent: 0\n" +
	"Connections: 1\n" +
	"Outstanding: 0\n" +
	"Zxid: 0x0\n" +
	"Mode: standalone\n" +
	"Node count: 5\n")

// zookeeperReply answers a ZooKeeper four-letter command (Ochi: "srvr\n" on
// tcp/2181). A server reads the first four bytes as the command, so nmap's
// "stats\r\n" probe reaches "stat"; both get the srvr block, which leaves out
// the "Clients:" list a real "stat" adds. Matching only the bare command keeps
// other protocols on any port out of this signature. The server closes after
// replying.
func zookeeperReply(data []byte) (Response, bool) {
	switch string(bytes.TrimRight(data, "\r\n")) {
	case "srvr", "stat", "stats":
		return Response{Name: "zookeeper-srvr", Data: zookeeperSrvr, Close: true}, true
	}
	return Response{}, false
}

// nxdVersion is the NoMachine 9.7.3 nxd reply to a client version line.
// nmap match: nomachine-nx m|^NXD-([\d.]+)\n| p/NoMachine NX Server remote desktop/ v/$1/
var nxdVersion = []byte("NXD-9.7.3\n")

// nomachineReply answers the NoMachine client version line "NXSH-<version>\n"
// (nmap's NoMachine probe sends "NXSH-5.6.7\n" to tcp/4000) with the server's
// version line. Only a bare dotted version is matched, so other protocols on
// any port stay out of this signature.
func nomachineReply(data []byte) (Response, bool) {
	version, ok := bytes.CutPrefix(data, []byte("NXSH-"))
	if !ok {
		return Response{}, false
	}
	version, ok = bytes.CutSuffix(version, []byte("\n"))
	if !ok {
		return Response{}, false
	}
	version = bytes.TrimSuffix(version, []byte("\r"))
	if len(version) == 0 || version[0] < '0' || version[0] > '9' {
		return Response{}, false
	}
	for _, b := range version {
		if (b < '0' || b > '9') && b != '.' {
			return Response{}, false
		}
	}
	return Response{Name: "nomachine-nx", Data: nxdVersion}, true
}

// impressValidatingPin is the LibreOffice Impress Remote reply to a pairing
// request whose PIN the user has not confirmed yet; the server keeps the
// connection open while it waits. nmap match (LibreOfficeImpressSCPair probe):
// impress-remote m|^LO_SERVER_VALIDATING_PIN\n$| p/LibreOffice Impress remote/
var impressValidatingPin = []byte("LO_SERVER_VALIDATING_PIN\n\n")

// impressRemoteReply answers the LibreOffice Impress Remote pairing request
// "LO_SERVER_CLIENT_PAIR\n<device>\n<PIN>\n\n" (tcp/1599; Shodan sends
// "Firefox OS" with PIN 0000, nmap "Nmap" with 0000).
func impressRemoteReply(data []byte) (Response, bool) {
	if !bytes.HasPrefix(data, []byte("LO_SERVER_CLIENT_PAIR\n")) {
		return Response{}, false
	}
	return Response{Name: "impress-remote", Data: impressValidatingPin}, true
}

// pjlUEL is the Universal Exit Language escape that prefixes PJL jobs.
var pjlUEL = []byte("\x1b%-12345X")

// pjlModel is the printer persona; the INFO ID format matches nmap's hp-pjl
// probe (match m|^@PJL INFO ID\r?\n\"([^"]+)\"\r?\n|).
const pjlModel = "HP LaserJet Pro M404dn"

// pjlReply answers a PJL command (raw printing, tcp/9100) with a JetDirect
// style reply: the echoed command line, its data, and a form feed.
func pjlReply(data []byte) (Response, bool) {
	rest := bytes.TrimPrefix(data, pjlUEL)
	if !bytes.HasPrefix(rest, []byte("@PJL")) {
		return Response{}, false
	}
	line, _, _ := bytes.Cut(rest, []byte("\n"))
	line = bytes.TrimRight(line, "\r ")
	cmd := string(line)
	var body string
	switch cmd {
	case "@PJL INFO ID":
		body = "\"" + pjlModel + "\"\r\n"
	case "@PJL INFO STATUS":
		body = "CODE=10001\r\nDISPLAY=\"Ready\"\r\nONLINE=TRUE\r\n"
	}
	return Response{Name: "pjl", Data: []byte(cmd + "\r\n" + body + "\f")}, true
}

// pickCandidate chooses among the responses of every matching signature; it
// is replaced in tests for a deterministic choice.
var pickCandidate = func(candidates []Response) Response {
	return candidates[rand.IntN(len(candidates))]
}

// ForPayload matches the first client bytes against protocol signatures; it
// takes precedence over the port response. Every signature is evaluated and,
// when several match, one of their responses is picked at random.
func ForPayload(data []byte) (Response, bool) {
	var candidates []Response
	for _, match := range payloadMatchers {
		if resp, ok := match(data); ok {
			candidates = append(candidates, resp)
		}
	}
	switch len(candidates) {
	case 0:
		return Response{}, false
	case 1:
		return candidates[0], true
	}
	return pickCandidate(candidates), true
}
