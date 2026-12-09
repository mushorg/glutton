package protocols

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"os"
	"strings"
	"time"

	"github.com/mushorg/glutton/connection"
	"github.com/mushorg/glutton/producer"
	"github.com/mushorg/glutton/protocols/interfaces"
	"github.com/mushorg/glutton/protocols/recall"
	"github.com/mushorg/glutton/protocols/spicy"
	spicyHandlers "github.com/mushorg/glutton/protocols/spicy/handlers"
	"github.com/mushorg/glutton/protocols/tcp"
	"github.com/mushorg/glutton/protocols/tcp/adb"
	"github.com/mushorg/glutton/protocols/tcp/dnp3"
	"github.com/mushorg/glutton/protocols/tcp/firebird"
	"github.com/mushorg/glutton/protocols/tcp/hl7"
	"github.com/mushorg/glutton/protocols/tcp/mctp"
	"github.com/mushorg/glutton/protocols/tcp/minecraft"
	"github.com/mushorg/glutton/protocols/tcp/mqtt"
	"github.com/mushorg/glutton/protocols/tcp/mssql"
	"github.com/mushorg/glutton/protocols/tcp/nvms9000"
	"github.com/mushorg/glutton/protocols/tcp/oncrpc"
	"github.com/mushorg/glutton/protocols/tcp/postgres"
	"github.com/mushorg/glutton/protocols/tcp/rdp"
	"github.com/mushorg/glutton/protocols/tcp/redis"
	"github.com/mushorg/glutton/protocols/tcp/rsync"
	"github.com/mushorg/glutton/protocols/tcp/rtsp"
	sipproto "github.com/mushorg/glutton/protocols/tcp/sip"
	"github.com/mushorg/glutton/protocols/tcp/smb"
	"github.com/mushorg/glutton/protocols/tcp/socks"
	"github.com/mushorg/glutton/protocols/tcp/spice"
	"github.com/mushorg/glutton/protocols/udp"
	"github.com/mushorg/glutton/rules"
	"github.com/spf13/viper"
)

// peek enough of the HTTP request line to detect /mcp or /sse
const mcpRequestLinePeek = 96

// rtspLinePeek bounds the RTSP request-line peek; long stream URIs are
// recognized by their rtsp:// scheme before the version arrives.
const rtspLinePeek = 256

// sipLinePeek bounds the SIP request-line peek (sip.maxStartLine).
const sipLinePeek = 512

// rdpPeekLen covers the TPKT header, X.224 LI and TPDU type of an RDP CR.
const rdpPeekLen = 6

// hl7PeekLen covers an MLLP start block plus "MSH", or a bare "MSH|".
const hl7PeekLen = 4

// mssqlPeekLen covers the TDS header and the first PRELOGIN option token.
const mssqlPeekLen = mssql.HeaderLen + 1

// httpMethods are the request methods the catch-all routes to the HTTP
// handler without Spicy; httpMethodPeek covers the longest plus its space.
var httpMethods = [][]byte{
	[]byte("GET "), []byte("HEAD "), []byte("POST "), []byte("PUT "),
	[]byte("DELETE "), []byte("OPTIONS "), []byte("PATCH "), []byte("CONNECT "),
	[]byte("TRACE "), []byte("PROPFIND "),
}

const httpMethodPeek = len("PROPFIND ")

const (
	// mctpPeekLen covers the "REMOTE " method prefix of an MCTP request line.
	mctpPeekLen     = len("REMOTE ")
	mctpPeekTimeout = 200 * time.Millisecond
	// adbPeekLen covers a CNXN command or a "000chost" smart-socket prefix.
	adbPeekLen = 8
)

// greetWait is how long the catch-all waits for client bytes on a
// greet-when-idle port before sending the banner; a var so tests can shorten it.
var greetWait = 2 * time.Second

// spiceWait is how long the RFB ports wait for a SPICE link message before
// sending the RFB banner. SPICE clients speak first, right after connecting;
// RFB clients wait for the server. A var so tests can change it.
var spiceWait = 300 * time.Millisecond

type TCPHandlerFunc func(ctx context.Context, conn net.Conn, md connection.Metadata) error

type UDPHandlerFunc func(ctx context.Context, srcAddr, dstAddr *net.UDPAddr, data []byte, md connection.Metadata) error

type tcpHandler func(context.Context, net.Conn, connection.Metadata, interfaces.Logger, interfaces.Honeypot) error

type udpHandler func(context.Context, *net.UDPAddr, *net.UDPAddr, []byte, connection.Metadata, interfaces.Logger, interfaces.Honeypot) error

func bindTCP(fn tcpHandler, log interfaces.Logger, h interfaces.Honeypot) TCPHandlerFunc {
	return func(ctx context.Context, conn net.Conn, md connection.Metadata) error {
		return fn(ctx, conn, md, log, h)
	}
}

func bindUDP(fn udpHandler, log interfaces.Logger, h interfaces.Honeypot) UDPHandlerFunc {
	return func(ctx context.Context, srcAddr, dstAddr *net.UDPAddr, data []byte, md connection.Metadata) error {
		return fn(ctx, srcAddr, dstAddr, data, md, log, h)
	}
}

// MapUDPProtocolHandlers map protocol handlers to corresponding protocol
func MapUDPProtocolHandlers(log interfaces.Logger, h interfaces.Honeypot) map[string]UDPHandlerFunc {
	return map[string]UDPHandlerFunc{
		"sip":           bindUDP(udp.HandleSIP, log, h),
		"openvpn":       bindUDP(udp.HandleOpenVPN, log, h),
		"mdns":          bindUDP(udp.HandleMDNS, log, h),
		"dns":           bindUDP(udp.HandleDNS, log, h),
		"l2tp":          bindUDP(udp.HandleL2TP, log, h),
		"raknet":        bindUDP(udp.HandleRakNet, log, h),
		"kerberos":      bindUDP(udp.HandleKerberos, log, h),
		"coap":          bindUDP(udp.HandleCoAP, log, h),
		"ike":           bindUDP(udp.HandleIKE, log, h),
		"nbns":          bindUDP(udp.HandleNBNS, log, h),
		"a2s":           bindUDP(udp.HandleA2S, log, h),
		"steam":         bindUDP(udp.HandleSteam, log, h),
		"ddp":           bindUDP(udp.HandleDDP, log, h),
		"knx":           bindUDP(udp.HandleKNX, log, h),
		"bacnet":        bindUDP(udp.HandleBACnet, log, h),
		"enip":          bindUDP(udp.HandleENIP, log, h),
		"slp":           bindUDP(udp.HandleSLP, log, h),
		"radius":        bindUDP(udp.HandleRADIUS, log, h),
		"itp":           bindUDP(udp.HandleITP, log, h),
		"rip":           bindUDP(udp.HandleRIP, log, h),
		"tftp":          bindUDP(udp.HandleTFTP, log, h),
		"dht":           bindUDP(udp.HandleDHT, log, h),
		"ntp":           bindUDP(udp.HandleNTP, log, h),
		"stun":          bindUDP(udp.HandleSTUN, log, h),
		"snmp":          bindUDP(udp.HandleSNMP, log, h),
		"dtls":          bindUDP(udp.HandleDTLS, log, h),
		"rtps":          bindUDP(udp.HandleRTPS, log, h),
		"wsdiscovery":   bindUDP(udp.HandleWSDiscovery, log, h),
		"hiflying":      bindUDP(udp.HandleHiFlying, log, h),
		"sadp":          bindUDP(udp.HandleSADP, log, h),
		"rpcbind":       bindUDP(udp.HandleRPCBind, log, h),
		"wdb":           bindUDP(udp.HandleWDB, log, h),
		"realtek":       bindUDP(udp.HandleRealtek, log, h),
		"pcanywhere":    bindUDP(udp.HandlePCAnywhere, log, h),
		"mssql_browser": bindUDP(udp.HandleMSSQLBrowser, log, h),
		"proxy_udp":     bindUDP(udp.HandleProxyUDP, log, h),
		"udp":           bindUDP(udp.HandleUDP, log, h),
	}
}

// MapTCPProtocolHandlers map protocol handlers to corresponding protocol
func MapTCPProtocolHandlers(log interfaces.Logger, h interfaces.Honeypot) map[string]TCPHandlerFunc {
	m := map[string]TCPHandlerFunc{
		"smtp":       bindTCP(tcp.HandleSMTP, log, h),
		"ssh":        bindTCP(tcp.HandleSSH, log, h),
		"rdp":        bindTCP(tcp.HandleRDP, log, h),
		"smb":        bindTCP(tcp.HandleSMB, log, h),
		"dcerpc":     bindTCP(tcp.HandleDCERPC, log, h),
		"ftp":        bindTCP(tcp.HandleFTP, log, h),
		"sip":        bindTCP(tcp.HandleSIP, log, h),
		"rfb":        rfbOrSPICE(log, h),
		"spice":      bindTCP(tcp.HandleSPICE, log, h),
		"telnet":     bindTCP(tcp.HandleTelnet, log, h),
		"mqtt":       bindTCP(tcp.HandleMQTT, log, h),
		"iscsi":      bindTCP(tcp.HandleISCSI, log, h),
		"bittorrent": bindTCP(tcp.HandleBittorrent, log, h),
		"memcache":   bindTCP(tcp.HandleMemcache, log, h),
		"jabber":     bindTCP(tcp.HandleJabber, log, h),
		"pop3":       bindTCP(tcp.HandlePOP3, log, h),
		"imap":       bindTCP(tcp.HandleIMAP, log, h),
		"whois":      bindTCP(tcp.HandleWHOIS, log, h),
		"ident":      bindTCP(tcp.HandleIdent, log, h),
		"jdwp":       bindTCP(tcp.HandleJDWP, log, h),
		"rsync":      bindTCP(tcp.HandleRsync, log, h),
		"dns":        bindTCP(tcp.HandleDNS, log, h),
		"acpp":       bindTCP(tcp.HandleACPP, log, h),
		"rpcbind":    bindTCP(tcp.HandleRPCBind, log, h),
		"nfs":        bindTCP(tcp.HandleNFS, log, h),
		"adb":        adbOrTCP(log, h),
		"mongodb":    bindTCP(tcp.HandleMongoDB, log, h),
		"mssql":      bindTCP(tcp.HandleMSSQL, log, h),
		"firebird":   bindTCP(tcp.HandleFirebird, log, h),
		"postgres":   bindTCP(tcp.HandlePostgres, log, h),
		"redis":      bindTCP(tcp.HandleRedis, log, h),
		"minecraft":  bindTCP(tcp.HandleMinecraft, log, h),
		"rcon":       bindTCP(tcp.HandleRCON, log, h),
		"socks":      bindTCP(tcp.HandleSOCKS, log, h),
		"http":       bindTCP(tcp.HandleHTTP, log, h),
		"mcp":        bindTCP(tcp.HandleMCP, log, h),
		"modbus":     bindTCP(tcp.HandleModbus, log, h),
		"dnp3":       bindTCP(tcp.HandleDNP3, log, h),
		"dahua":      bindTCP(tcp.HandleDahua, log, h),
		"tuya":       bindTCP(tcp.HandleTuya, log, h),
		"sofia":      bindTCP(tcp.HandleSofia, log, h),
		"bgp":        bindTCP(tcp.HandleBGP, log, h),
		"cassandra":  bindTCP(tcp.HandleCassandra, log, h),
		"cql":        bindTCP(tcp.HandleCQL, log, h),
		"pcom":       bindTCP(tcp.HandlePCOM, log, h),
		"enip":       bindTCP(tcp.HandleENIP, log, h),
		"opcua":      bindTCP(tcp.HandleOPCUA, log, h),
		"gearman":    bindTCP(tcp.HandleGearman, log, h),
		"rocketmq":   bindTCP(tcp.HandleRocketMQ, log, h),
		"nettcp":     bindTCP(tcp.HandleNetTcp, log, h),
		"dicom":      bindTCP(tcp.HandleDICOM, log, h),
		"icap":       bindTCP(tcp.HandleICAP, log, h),
		"slp":        bindTCP(tcp.HandleSLP, log, h),
		"mctp":       mctpOrTCP(log, h),
		"nvms9000":   nvmsOrTCP(log, h),
		"rtsp":       rtspOrTCP(log, h),
		"ipp":        ippOrTCP(log, h),
		"hl7":        hl7OrTCP(log, h),
		"proxy_tcp":  bindTCP(tcp.HandleProxyTCP, log, h),
		"tcp":        catchAllTCP(log, h),
	}
	// TLS termination (rule option tls) wraps every handler, so it applies
	// the same way to peeking dispatchers such as mctp and the catch-all.
	for name, fn := range m {
		m[name] = withTLS(fn, log, h)
	}
	return m
}

func catchAllTCP(log interfaces.Logger, h interfaces.Honeypot) TCPHandlerFunc {
	return func(ctx context.Context, conn net.Conn, md connection.Metadata) error {
		// server-first ports (SSH, POP3, ...) greet before the client speaks,
		// so peeking for client bytes would stall them until the timeout
		opts := tcp.Options{AfterTLS: afterTLSHandoff(log, h)}
		if tcp.HasServerBanner(md.TargetPort) {
			return tcp.HandleTCPWith(ctx, conn, md, log, h, opts)
		}
		var src net.Conn = conn
		if tcp.GreetsWhenIdle(md.TargetPort) {
			// greet clients that wait for a banner, but let clients that speak
			// first (HTTP on 4444) reach the protocol peek below
			waited, silent, err := waitForClient(conn, greetWait)
			if err != nil {
				log.Debug("failed to wait for client", producer.ErrAttr(err))
				return conn.Close()
			}
			if silent {
				opts.Silent = true
				return tcp.HandleTCPWith(ctx, waited, md, log, h, opts)
			}
			src = waited
		}
		snip, bufConn, err := peekOrClose(conn, src, 4, log)
		if err != nil {
			return nil
		}
		// peek far enough for every protocol the first bytes could start
		var gated []catchAllMatcher
		need, lineMax := 0, 0
		for _, m := range catchAllMatchers {
			n, ok := m.peek(snip)
			if !ok {
				continue
			}
			gated = append(gated, m)
			if m.line {
				lineMax = max(lineMax, n)
			} else {
				need = max(need, n)
			}
		}
		if need > len(snip) {
			more, moreConn, err := peekOrClose(conn, bufConn, need, log)
			if err != nil {
				return nil
			}
			bufConn = moreConn
			snip = more[:min(len(more), 4)]
		}
		if lineMax > 0 {
			if err := bufConn.SetReadDeadline(time.Now().Add(mctpPeekTimeout)); err != nil {
				log.Debug("failed to set peek deadline", producer.ErrAttr(err))
			}
			// a timeout still leaves the bytes that arrived
			_, _ = bufConn.peekLine(lineMax)
		}
		buf, _ := bufConn.peek(bufConn.r.Buffered())
		var candidates []catchAllMatcher
		for _, m := range gated {
			if m.match(buf) {
				candidates = append(candidates, m)
			}
		}
		if len(candidates) > 0 {
			m := candidates[0]
			if len(candidates) > 1 {
				names := make([]string, len(candidates))
				for i, c := range candidates {
					names[i] = c.name
				}
				m = candidates[dispatchRecall.Choose(fmt.Sprintf("dispatch/tcp/%d", md.TargetPort), srcIP(conn), names, pickDispatch)]
				log.Debug("several protocols match the first client bytes",
					slog.String("protocol", "tcp"), slog.Any("candidates", names), slog.String("picked", m.name))
			}
			return m.handle(ctx, bufConn, md, log, h)
		}
		if viper.GetBool("spicy.enabled") {
			if protocol, ok := parseTCPProtocol(snip, log); ok && protocol == "http" {
				return handleDetectedHTTP(ctx, bufConn, md, log, h)
			}
			more, moreConn, err := peekOrClose(conn, bufConn, 16, log)
			if err != nil {
				return nil
			}
			// moreConn now holds the client bytes; the outer reader is drained
			bufConn = moreConn
			if protocol, ok := parseTCPProtocol(more, log); ok && protocol == "mongodb" {
				return tcp.HandleMongoDB(ctx, bufConn, md, log, h)
			}
		}
		return tcp.HandleTCPWith(ctx, bufConn, md, log, h, opts)
	}
}

// catchAllMatcher detects one protocol the catch-all hands to a dedicated
// handler instead of answering with a canned banner.
type catchAllMatcher struct {
	name string
	// peek reports whether snip (up to the first four client bytes) could
	// start the protocol, and how many bytes match needs to see.
	peek func(snip []byte) (int, bool)
	// line peeks up to the end of the request line (at most the peek
	// length) instead of waiting for all of the bytes.
	line bool
	// match checks every buffered client byte, which may be more than the
	// peek length.
	match  func(b []byte) bool
	handle func(context.Context, BufferedConn, connection.Metadata, interfaces.Logger, interfaces.Honeypot) error
}

// fixedPeek gates on a check of the first bytes and peeks n of them.
func fixedPeek(n int, gate func(snip []byte) bool) func([]byte) (int, bool) {
	return func(snip []byte) (int, bool) { return n, gate(snip) }
}

func asBuffered(fn tcpHandler) func(context.Context, BufferedConn, connection.Metadata, interfaces.Logger, interfaces.Honeypot) error {
	return func(ctx context.Context, conn BufferedConn, md connection.Metadata, log interfaces.Logger, h interfaces.Honeypot) error {
		return fn(ctx, conn, md, log, h)
	}
}

// catchAllMatchers are evaluated together on the first client bytes; when
// several match, pickDispatch chooses the handler.
var catchAllMatchers = []catchAllMatcher{
	{
		// SSH clients on moved ports send their identification string first
		name:   "ssh",
		peek:   fixedPeek(4, func(snip []byte) bool { return bytes.HasPrefix(snip, []byte("SSH-")) }),
		match:  func(b []byte) bool { return bytes.HasPrefix(b, []byte("SSH-")) },
		handle: asBuffered(tcp.HandleSSH),
	},
	{
		// rsync module listers send their version line first, also to
		// daemons moved off 873
		name:   "rsync",
		peek:   fixedPeek(rsync.PeekLen, func(snip []byte) bool { return bytes.HasPrefix(snip, []byte("@RSY")) }),
		match:  rsync.LooksLikeGreeting,
		handle: asBuffered(tcp.HandleRsync),
	},
	{
		// proxy checkers send SOCKS requests to any port; the request is the
		// whole first segment, so peek for all of it before deciding
		name: "socks",
		peek: fixedPeek(socks.MaxSOCKS4Request, func(snip []byte) bool {
			return snip[0] == socks.Version4 || snip[0] == socks.Version5
		}),
		match:  func(b []byte) bool { return socks.LooksLikeSOCKS(b[:min(len(b), socks.MaxSOCKS4Request)]) },
		handle: asBuffered(tcp.HandleSOCKS),
	},
	{
		// RDP scanners probe moved RDP on any port; the CR's TPKT length
		// varies with the cookie, so check the framing rather than a prefix
		name:   "rdp",
		peek:   fixedPeek(rdpPeekLen, func(snip []byte) bool { return snip[0] == 0x03 }),
		match:  rdp.LooksLikeConnectionRequest,
		handle: asBuffered(tcp.HandleRDP),
	},
	{
		// SQL Server scanners send PRELOGIN to moved instances on any port;
		// check the header and first option token, not just the type byte
		name:   "mssql",
		peek:   fixedPeek(mssqlPeekLen, func(snip []byte) bool { return snip[0] == mssql.TypePrelogin }),
		match:  mssql.LooksLikePrelogin,
		handle: asBuffered(tcp.HandleMSSQL),
	},
	{
		// Firebird scanners (nmap, Shodan) send op_connect to moved servers;
		// check the operation and connect version, not just the opcode
		name: "firebird",
		peek: fixedPeek(firebird.ConnectPeekLen, func(snip []byte) bool {
			return bytes.Equal(snip, []byte{0, 0, 0, firebird.OpConnect})
		}),
		match:  firebird.LooksLikeConnect,
		handle: asBuffered(tcp.HandleFirebird),
	},
	{
		// PostgreSQL scanners send an SSLRequest or StartupMessage to moved
		// servers; gate on a plausible length, the request code decides
		name:   "postgres",
		peek:   fixedPeek(postgres.PeekLen, postgres.MayStart),
		match:  postgres.LooksLikeStartup,
		handle: asBuffered(tcp.HandlePostgres),
	},
	{
		// Redis scanners and worms (redis-cli, nmap, cron/SSH-key writers)
		// probe moved servers; require the "*N\r\n$" multibulk framing
		name:   "redis",
		peek:   fixedPeek(redis.PeekLen, func(snip []byte) bool { return snip[0] == '*' }),
		match:  redis.LooksLikeRESP,
		handle: asBuffered(tcp.HandleRedis),
	},
	{
		// ADB scanners also probe devices that moved adbd off 5555; the
		// four-byte snip holds the whole CNXN command
		name:   "adb",
		peek:   fixedPeek(4, adb.LooksLikeADB),
		match:  func(b []byte) bool { return adb.LooksLikeADB(b[:min(len(b), 4)]) },
		handle: asBuffered(tcp.HandleADB),
	},
	{
		// NVMS-9000 DVR scanners probe moved management ports (tcp/6036
		// elsewhere); the magic and a plausible length fit in the snip
		name:   "nvms9000",
		peek:   fixedPeek(nvms9000.PeekLen, func(snip []byte) bool { return bytes.HasPrefix(snip, nvms9000.Magic) }),
		match:  nvms9000.LooksLikeNVMS,
		handle: asBuffered(tcp.HandleNVMS9000),
	},
	{
		// RPC scanners (Censys) send a record-marked CALL to any port; the
		// rpcbind handler answers with PROG_UNAVAIL for foreign programs
		name:   "rpcbind",
		peek:   fixedPeek(oncrpc.PeekLen, func(snip []byte) bool { return snip[0] == 0x80 }),
		match:  oncrpc.LooksLikeCall,
		handle: asBuffered(tcp.HandleRPCBind),
	},
	{
		// SPICE scanners send the link message to QEMU/KVM consoles on any
		// port; the four-byte snip holds the whole "REDQ" magic
		name:   "spice",
		peek:   fixedPeek(len(spice.Magic), spice.LooksLikeSPICE),
		match:  spice.LooksLikeSPICE,
		handle: asBuffered(tcp.HandleSPICE),
	},
	{
		// Minecraft server-list scanners (matscan) ping any port; the
		// Handshake is short and arrives whole, so peek for all of it
		name: "minecraft",
		peek: func(snip []byte) (int, bool) {
			// the pre-1.7 ping (nmap) is FE 01, optionally with a plugin message
			if len(snip) >= minecraft.LegacyPingLen && snip[0] == 0xfe && snip[1] == 0x01 && (len(snip) < 3 || snip[2] != 0x00) {
				return minecraft.LegacyPingLen, true
			}
			return minecraft.HandshakeLen(snip)
		},
		match:  func(b []byte) bool { return minecraft.LooksLikeHandshake(b) || minecraft.LooksLikeLegacyPing(b) },
		handle: asBuffered(tcp.HandleMinecraft),
	},
	{
		// MQTT scanners (nmap, Shodan) send a CONNECT to moved brokers; the
		// fixed header, protocol name and level tell it apart
		name:   "mqtt",
		peek:   fixedPeek(mqtt.PeekLen, func(snip []byte) bool { return snip[0] == 0x10 }),
		match:  mqtt.LooksLikeConnect,
		handle: asBuffered(tcp.HandleMQTT),
	},
	{
		// camera scanners probe RTSP on any port; it shares OPTIONS and the
		// request-line shape with HTTP, so it peeks the whole request line
		name:   "rtsp",
		peek:   fixedPeek(rtspLinePeek, rtsp.MayStart),
		line:   true,
		match:  func(b []byte) bool { return rtsp.LooksLikeRTSP(b[:min(len(b), rtspLinePeek)]) },
		handle: asBuffered(tcp.HandleRTSP),
	},
	{
		// VoIP scanners send SIP over TCP to moved or alternate ports
		// (65060); it shares OPTIONS with HTTP and RTSP, so it peeks the
		// whole start line and the SIP/2.0 version token decides
		name:   "sip",
		peek:   fixedPeek(sipLinePeek, sipproto.MayStart),
		line:   true,
		match:  func(b []byte) bool { return sipproto.LooksLikeSIP(b[:min(len(b), sipLinePeek)]) },
		handle: asBuffered(tcp.HandleSIP),
	},
	{
		// SMB scanners (Censys, nmap) probe moved shares with a Negotiate;
		// the NBSS header plus the \xffSMB / \xfeSMB magic tells it apart
		name: "smb",
		peek: fixedPeek(smb.PeekLen, func(snip []byte) bool {
			return snip[0] == smb.NBSSSessionMessage || snip[0] == smb.NBSSSessionRequest
		}),
		match:  smb.LooksLikeSMB,
		handle: asBuffered(tcp.HandleSMB),
	},
	{
		// endpoint mapper lookups (tcp/135) and calls to dynamic RPC ports
		// start with a DCE/RPC bind; answer them per PDU, not with a banner
		name: "dcerpc",
		peek: fixedPeek(smb.HeaderLen, func(snip []byte) bool {
			return snip[0] == 0x05 && snip[1] == 0x00
		}),
		match:  smb.LooksLikeDCERPC,
		handle: asBuffered(tcp.HandleDCERPC),
	},
	{
		// HL7 senders and scanners also find interface engines off 2575
		// (Mirth's 6661); require the start block plus MSH, or "MSH|"
		name:   "hl7",
		peek:   fixedPeek(hl7PeekLen, func(snip []byte) bool { return snip[0] == hl7.StartBlock || snip[0] == 'M' }),
		match:  hl7.LooksLikeHL7,
		handle: asBuffered(tcp.HandleHL7),
	},
	{
		// ICS scanners (Censys) sweep DNP3 link addresses with Request Link
		// Status frames on any port; the header CRC tells it apart
		name:   "dnp3",
		peek:   fixedPeek(dnp3.HeaderSize, dnp3.MayStart),
		match:  dnp3.LooksLikeFrame,
		handle: asBuffered(tcp.HandleDNP3),
	},
	{
		// HTTP on any port goes to the HTTP handler, with or without Spicy;
		// an RTSP (OPTIONS ... RTSP/1.0) or SIP (OPTIONS sip:... SIP/2.0) request line is not HTTP
		name: "http",
		peek: fixedPeek(httpMethodPeek, looksLikeHTTPMethodStart),
		match: func(b []byte) bool {
			return looksLikeHTTPRequest(b) && !rtsp.LooksLikeRTSP(b[:min(len(b), rtspLinePeek)]) &&
				!sipproto.LooksLikeSIP(b[:min(len(b), sipLinePeek)])
		},
		handle: handleDetectedHTTP,
	},
}

// pickDispatch chooses among n matching protocols; it is replaced in tests
// for a deterministic choice.
var pickDispatch = func(n int) int { return rand.IntN(n) }

// dispatchRecall remembers which protocol was picked per source IP and
// destination port, so a returning source meets the same handler; tests swap
// it.
var dispatchRecall = recall.Shared

// srcIP returns the remote IP of conn, or nil when it has none.
func srcIP(conn net.Conn) net.IP {
	if a, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		return a.IP
	}
	return nil
}

// looksLikeHTTPMethodStart reports whether b could begin an HTTP request
// line, so dispatch peeks far enough to see the whole method.
func looksLikeHTTPMethodStart(b []byte) bool {
	for _, m := range httpMethods {
		n := min(len(b), len(m))
		if n > 0 && bytes.Equal(b[:n], m[:n]) {
			return true
		}
	}
	return false
}

// looksLikeHTTPRequest reports whether b starts with an HTTP method token
// and its space.
func looksLikeHTTPRequest(b []byte) bool {
	for _, m := range httpMethods {
		if bytes.HasPrefix(b, m) {
			return true
		}
	}
	return false
}

// afterTLSHandoff hands a session the catch-all decrypted in-band (TLS on a
// port without a tls: rule) to the handler of the protocol inside: HTTP
// (HTTPS scanners) or RDP (TLS-first NLA clients whose first message is a
// CredSSP NTLM Negotiate). It waits for the client's first message under the
// timeout HandleTCP set; anything else, silence included, stays with the
// catch-all, which reads the buffered bytes or error next.
func afterTLSHandoff(log interfaces.Logger, h interfaces.Honeypot) tcp.Handoff {
	return func(ctx context.Context, conn net.Conn, md connection.Metadata) (net.Conn, bool, error) {
		bufConn := newBufferedConn(conn)
		if _, err := bufConn.peek(1); err != nil {
			return bufConn, false, nil
		}
		// a TLS record is decrypted whole, so the first message is normally
		// buffered in full
		snip, _ := bufConn.peek(bufConn.r.Buffered())
		switch {
		case looksLikeHTTPRequest(snip[:min(len(snip), httpMethodPeek)]):
			return bufConn, true, handleDetectedHTTP(ctx, bufConn, md, log, h)
		case rdp.LooksLikeCredSSPNegotiate(snip):
			return bufConn, true, tcp.HandleRDPAfterTLS(ctx, bufConn, md, log, h)
		}
		return bufConn, false, nil
	}
}

// waitForClient waits up to wait for the first client byte. silent is true
// when none arrived; the read deadline is cleared before returning.
func waitForClient(conn net.Conn, wait time.Duration) (BufferedConn, bool, error) {
	bufConn := newBufferedConn(conn)
	if err := bufConn.SetReadDeadline(time.Now().Add(wait)); err != nil {
		return bufConn, false, err
	}
	_, err := bufConn.peek(1)
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		return bufConn, false, err
	}
	if derr := bufConn.SetReadDeadline(time.Time{}); derr != nil {
		return bufConn, false, derr
	}
	return bufConn, err != nil, nil
}

// mctpOrTCP serves the DVR port (tcp/9000): MCTP requests go to the MCTP
// handler; anything else (FastCGI, MinIO/Portainer HTTP probes, ...) goes
// through the catch-all dispatch so HTTP gets an HTTP reply instead of random
// bytes and everything is still stored.
func mctpOrTCP(log interfaces.Logger, h interfaces.Honeypot) TCPHandlerFunc {
	catchAll := catchAllTCP(log, h)
	return func(ctx context.Context, conn net.Conn, md connection.Metadata) error {
		if err := h.UpdateConnectionTimeout(ctx, conn); err != nil {
			log.Debug("failed to set connection timeout", producer.ErrAttr(err))
			return conn.Close()
		}
		bufConn := newBufferedConn(conn)
		// wait (up to the connection timeout) for the client to speak first
		if _, err := bufConn.peek(1); err != nil {
			log.Debug("failed to peek connection", producer.ErrAttr(err))
			return conn.Close()
		}
		// the request line normally arrives in the first segment
		if err := bufConn.SetReadDeadline(time.Now().Add(mctpPeekTimeout)); err != nil {
			log.Debug("failed to set peek deadline", producer.ErrAttr(err))
		}
		if snip, err := bufConn.peek(mctpPeekLen); err == nil && mctp.LooksLikeMCTP(snip) {
			return tcp.HandleMCTP(ctx, bufConn, md, log, h)
		}
		return catchAll(ctx, bufConn, md)
	}
}

// rtspOrTCP serves the RTSP ports (tcp/554, 8554, 10554): RTSP requests go
// to the RTSP handler; anything else goes through the catch-all dispatch so
// HTTP and other probes on these ports are still answered and stored.
func rtspOrTCP(log interfaces.Logger, h interfaces.Honeypot) TCPHandlerFunc {
	catchAll := catchAllTCP(log, h)
	return func(ctx context.Context, conn net.Conn, md connection.Metadata) error {
		if err := h.UpdateConnectionTimeout(ctx, conn); err != nil {
			log.Debug("failed to set connection timeout", producer.ErrAttr(err))
			return conn.Close()
		}
		bufConn := newBufferedConn(conn)
		// wait (up to the connection timeout) for the client to speak first
		if _, err := bufConn.peek(1); err != nil {
			log.Debug("failed to peek connection", producer.ErrAttr(err))
			return conn.Close()
		}
		if err := bufConn.SetReadDeadline(time.Now().Add(mctpPeekTimeout)); err != nil {
			log.Debug("failed to set peek deadline", producer.ErrAttr(err))
		}
		if line, _ := bufConn.peekLine(rtspLinePeek); rtsp.LooksLikeRTSP(line) {
			return tcp.HandleRTSP(ctx, bufConn, md, log, h)
		}
		return catchAll(ctx, bufConn, md)
	}
}

// ippOrTCP serves the CUPS port (tcp/631): HTTP requests (IPP POSTs and
// web interface fetches) go to the IPP handler; anything else goes through
// the catch-all dispatch so it is still answered and stored. A ClientHello
// that arrives after the tls: auto sniff window (Censys waits ~5s for a
// banner first) is terminated here and the decrypted stream dispatched again.
func ippOrTCP(log interfaces.Logger, h interfaces.Honeypot) TCPHandlerFunc {
	catchAll := catchAllTCP(log, h)
	var serve TCPHandlerFunc
	serve = func(ctx context.Context, conn net.Conn, md connection.Metadata) error {
		if err := h.UpdateConnectionTimeout(ctx, conn); err != nil {
			log.Debug("failed to set connection timeout", producer.ErrAttr(err))
			return conn.Close()
		}
		bufConn := newBufferedConn(conn)
		// wait (up to the connection timeout) for the client to speak first
		if _, err := bufConn.peek(1); err != nil {
			if md.TLS != nil {
				// a certificate grab that closes after the handshake is
				// still an IPPS session; IPP produces it with md.TLS
				return tcp.HandleIPP(ctx, bufConn, md, log, h)
			}
			log.Debug("failed to peek connection", producer.ErrAttr(err))
			return conn.Close()
		}
		if err := bufConn.SetReadDeadline(time.Now().Add(mctpPeekTimeout)); err != nil {
			log.Debug("failed to set peek deadline", producer.ErrAttr(err))
		}
		// a short peek (deadline) still holds the bytes that arrived
		if snip, _ := bufConn.peek(httpMethodPeek); looksLikeHTTPRequest(snip) {
			return tcp.HandleIPP(ctx, bufConn, md, log, h)
		}
		if lateAutoTLS(bufConn, md) {
			if err := h.UpdateConnectionTimeout(ctx, conn); err != nil {
				log.Debug("failed to set connection timeout", producer.ErrAttr(err))
				return conn.Close()
			}
			tlsConn, info, err := terminateTLS(conn, bufConn.r, md)
			return finishTLS(ctx, serve, conn, tlsConn, info, err, md, log, h)
		}
		return catchAll(ctx, bufConn, md)
	}
	return serve
}

// lateAutoTLS reports whether a tls: auto connection that withTLS passed on
// as plaintext (the client stayed silent past tlsAutoWait) opened with a TLS
// handshake record after all.
func lateAutoTLS(bufConn BufferedConn, md connection.Metadata) bool {
	if md.TLS != nil || md.Rule == nil || md.Rule.TLS != rules.TLSAuto {
		return false
	}
	hdr, _ := bufConn.peek(3)
	return looksLikeTLSRecord(hdr)
}

// hl7OrTCP serves the HL7 port (tcp/2575): HL7 v2 messages, framed or
// bare, go to the HL7 handler; anything else (HTTP/FHIR probes, banner
// grabs) goes through the catch-all dispatch so it is still answered and stored.
func hl7OrTCP(log interfaces.Logger, h interfaces.Honeypot) TCPHandlerFunc {
	catchAll := catchAllTCP(log, h)
	return func(ctx context.Context, conn net.Conn, md connection.Metadata) error {
		if err := h.UpdateConnectionTimeout(ctx, conn); err != nil {
			log.Debug("failed to set connection timeout", producer.ErrAttr(err))
			return conn.Close()
		}
		bufConn := newBufferedConn(conn)
		// wait (up to the connection timeout) for the client to speak first
		if _, err := bufConn.peek(1); err != nil {
			log.Debug("failed to peek connection", producer.ErrAttr(err))
			return conn.Close()
		}
		if err := bufConn.SetReadDeadline(time.Now().Add(mctpPeekTimeout)); err != nil {
			log.Debug("failed to set peek deadline", producer.ErrAttr(err))
		}
		if snip, err := bufConn.peek(hl7PeekLen); err == nil && hl7.LooksLikeHL7(snip) {
			return tcp.HandleHL7(ctx, bufConn, md, log, h)
		}
		return catchAll(ctx, bufConn, md)
	}
}

// rfbOrSPICE serves the VNC ports (tcp/5900-5910), which QEMU/KVM hosts also
// use for SPICE consoles: a client that opens with the SPICE link magic within
// spiceWait goes to the SPICE handler; everyone else, silent RFB clients and
// clients that disconnect included, gets the RFB handshake.
func rfbOrSPICE(log interfaces.Logger, h interfaces.Honeypot) TCPHandlerFunc {
	return func(ctx context.Context, conn net.Conn, md connection.Metadata) error {
		waited, silent, err := waitForClient(conn, spiceWait)
		if err != nil {
			log.Debug("failed to wait for client", slog.String("protocol", "rfb"), producer.ErrAttr(err))
		}
		if err == nil && !silent {
			if err := waited.SetReadDeadline(time.Now().Add(mctpPeekTimeout)); err != nil {
				log.Debug("failed to set peek deadline", producer.ErrAttr(err))
			}
			// a short peek (deadline, early close) is not SPICE
			if snip, _ := waited.peek(len(spice.Magic)); spice.LooksLikeSPICE(snip) {
				return tcp.HandleSPICE(ctx, waited, md, log, h)
			}
		}
		return tcp.HandleRFB(ctx, waited, md, log, h)
	}
}

// adbOrTCP serves the ADB ports (tcp/5555, tcp/5037): ADB clients go to the
// ADB handler; anything else on these busy ports goes through the catch-all
// dispatch so RDP, HTTP and other probes are answered and still stored.
func adbOrTCP(log interfaces.Logger, h interfaces.Honeypot) TCPHandlerFunc {
	catchAll := catchAllTCP(log, h)
	return func(ctx context.Context, conn net.Conn, md connection.Metadata) error {
		if err := h.UpdateConnectionTimeout(ctx, conn); err != nil {
			log.Debug("failed to set connection timeout", producer.ErrAttr(err))
			return conn.Close()
		}
		bufConn := newBufferedConn(conn)
		// wait (up to the connection timeout) for the client to speak first
		if _, err := bufConn.peek(1); err != nil {
			log.Debug("failed to peek connection", producer.ErrAttr(err))
			return conn.Close()
		}
		if err := bufConn.SetReadDeadline(time.Now().Add(mctpPeekTimeout)); err != nil {
			log.Debug("failed to set peek deadline", producer.ErrAttr(err))
		}
		if snip, err := bufConn.peek(adbPeekLen); err == nil && adb.LooksLikeADB(snip) {
			return tcp.HandleADB(ctx, bufConn, md, log, h)
		}
		return catchAll(ctx, bufConn, md)
	}
}

// nvmsOrTCP serves the NVMS-9000 DVR port (tcp/6036): NVMS-9000 frames go to
// that handler; anything else falls back to the generic TCP handler so it is
// still stored.
func nvmsOrTCP(log interfaces.Logger, h interfaces.Honeypot) TCPHandlerFunc {
	return func(ctx context.Context, conn net.Conn, md connection.Metadata) error {
		if err := h.UpdateConnectionTimeout(ctx, conn); err != nil {
			log.Debug("failed to set connection timeout", producer.ErrAttr(err))
			return conn.Close()
		}
		bufConn := newBufferedConn(conn)
		// wait (up to the connection timeout) for the client to speak first
		if _, err := bufConn.peek(1); err != nil {
			log.Debug("failed to peek connection", producer.ErrAttr(err))
			return conn.Close()
		}
		if err := bufConn.SetReadDeadline(time.Now().Add(mctpPeekTimeout)); err != nil {
			log.Debug("failed to set peek deadline", producer.ErrAttr(err))
		}
		if snip, err := bufConn.peek(nvms9000.PeekLen); err == nil && nvms9000.LooksLikeNVMS(snip) {
			return tcp.HandleNVMS9000(ctx, bufConn, md, log, h)
		}
		return tcp.HandleTCPWith(ctx, bufConn, md, log, h, tcp.Options{AfterTLS: afterTLSHandoff(log, h)})
	}
}

func handleDetectedHTTP(ctx context.Context, bufConn BufferedConn, md connection.Metadata, log interfaces.Logger, h interfaces.Honeypot) error {
	reqLine, httpConn, peekErr := Peek(bufConn, mcpRequestLinePeek)
	if peekErr == nil && tcp.LooksLikeMCP(reqLine) {
		return tcp.HandleMCP(ctx, httpConn, md, log, h)
	}
	// httpConn holds the bytes it peeked even when the request is shorter
	// than the peek, so it must be used either way. A proxy CONNECT always
	// goes to the Go handler: only it grants the tunnel and terminates the
	// ClientHello that follows (Spicy answered a plain 200 and went silent).
	if !viper.GetBool("spicy.enabled") || isHTTPConnect(reqLine) {
		return tcp.HandleHTTP(ctx, httpConn, md, log, h)
	}
	return spicyHandlers.HandleHTTP(ctx, httpConn, md, log, h)
}

// isHTTPConnect reports whether reqLine starts a CONNECT request.
func isHTTPConnect(reqLine []byte) bool {
	return bytes.HasPrefix(reqLine, []byte("CONNECT "))
}

// peekOrClose peeks up to n bytes. Fewer bytes before the deadline or EOF
// still count (short probes like "whoami\r\n" must reach a handler); the
// connection is closed only when nothing arrived.
func peekOrClose(orig net.Conn, conn net.Conn, n int, log interfaces.Logger) ([]byte, BufferedConn, error) {
	snip, bufConn, err := Peek(conn, n)
	if err != nil && len(snip) > 0 {
		return snip, bufConn, nil
	}
	if err != nil {
		if cerr := orig.Close(); cerr != nil {
			log.Error("failed to close connection", producer.ErrAttr(cerr))
		}
		log.Debug("failed to peek connection", producer.ErrAttr(err))
	}
	return snip, bufConn, err
}

func parseTCPProtocol(sample []byte, log interfaces.Logger) (string, bool) {
	parsed, err := spicy.Parse("tcp", sample)
	if err != nil {
		log.Error("spicy tcp protocol parse error", producer.ErrAttr(err))
		return "", false
	}
	protocol, ok := parsed.Fields["protocol"].(string)
	protocol = strings.ToLower(strings.TrimSpace(protocol))
	return protocol, ok && protocol != ""
}
