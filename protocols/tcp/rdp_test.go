package tcp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/mushorg/glutton/connection"
	"github.com/mushorg/glutton/protocols/guard"
	"github.com/mushorg/glutton/protocols/tcp/rdp"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

// 43-byte Connection Request with Cookie: mstshash=hello and RDP_NEG_REQ TLS|CredSSP
var rdpCRHello = mustDecodeHex("0300002b26e00000000000436f6f6b69653a206d737473686173683d68656c6c6f0d0a0100080003000000")

func mustDecodeHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func TestHandleRDPNegotiationAndTLSStub(t *testing.T) {
	client, serverConn := net.Pipe()
	defer client.Close()

	hp := newFakeHoneypot()
	logger := &recordingLogger{}

	done := make(chan error, 1)
	go func() {
		done <- HandleRDP(context.Background(), serverConn, connection.Metadata{}, logger, hp)
	}()

	require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))

	_, err := client.Write(rdpCRHello)
	require.NoError(t, err)

	cc := make([]byte, 19)
	_, err = io.ReadFull(client, cc)
	require.NoError(t, err)
	require.Equal(t, byte(0x03), cc[0])
	require.Equal(t, byte(0xd0), cc[5])

	tlsClient := tls.Client(client, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
		ServerName:         "rdp",
	})
	require.NoError(t, tlsClient.Handshake())
	_ = tlsClient.Close()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not finish")
	}

	produced := waitProduced(t, hp)
	require.Equal(t, "rdp", produced.protocol)
	select {
	case extra := <-hp.produced:
		t.Fatalf("expected a single produced event, got another: %+v", extra)
	default:
	}

	events, ok := produced.decoded.([]parsedRDP)
	require.True(t, ok)
	require.GreaterOrEqual(t, len(events), 4)

	require.Equal(t, "read", events[0].Direction)
	require.Equal(t, rdpCRHello, events[0].Payload, "first payload must stay the CR (no buffer reuse)")
	require.Equal(t, byte(3), events[0].Header.Version)
	require.Equal(t, "ConnectionRequest", events[0].Command)
	require.Equal(t, "hello", events[0].Cookie)
	require.Equal(t, "TLS|CredSSP", events[0].Protocols)

	require.Equal(t, "write", events[1].Direction)
	require.Equal(t, cc, events[1].Payload)
	require.Equal(t, "ConnectionConfirm", events[1].Command)

	require.Equal(t, "read", events[2].Direction)
	require.Equal(t, byte(0x16), events[2].Payload[0], "ClientHello")
	require.Nil(t, events[2].Header, "TLS frames have no TPKT header")
	require.Equal(t, "TLSClientHello", events[2].Command)

	require.Equal(t, "write", events[3].Direction)
	require.Equal(t, byte(0x16), events[3].Payload[0], "TLS stub ServerHello flight")
	require.Equal(t, "TLSHandshake", events[3].Command)
	require.NotEqual(t, events[1].Payload, events[3].Payload, "must not re-send Connection Confirm")
}

// 11-byte X.224 CR from ochi.mushmush.org/events/b4baa7aa-2d18-4e6e-83db-847c038a993e
var rdpCRStandard = mustDecodeHex("0300000b06e00000000000")

// TPKT + X.224 DT + MCS Connect-Initial (412 bytes) from the same event.
var rdpMCSConnectInitial = mustDecodeHex("0300019c02f0807f658201900401010401010101ff30190201220201020201000201010201000201010202ffff020102301902010102010102010102010102010002010102020420020102301c0202ffff0202fc170202ffff0201010201000201010202ffff0201020482012f000500147c00018126000800100001c00044756361811801c0d400040008000005200301ca03aa09080000280a000045004d0050002d004c00410050002d003000300031003400000000000000000004000000000000000c0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001ca010000000000100007000100370036003400380037002d004f0045004d002d0030003000310031003900300033002d0030003000310030003700000000000000000000000000000000000000000004c00c00090000000000000002c00c00100000000000000003c02c0003000000726470647200000000008080636c6970726472000000a0c0726470736e640000000000c0")

func TestHandleRDPStandardCRNoNegRsp(t *testing.T) {
	client, serverConn := net.Pipe()
	defer client.Close()

	hp := newFakeHoneypot()
	done := make(chan error, 1)
	go func() {
		done <- HandleRDP(context.Background(), serverConn, connection.Metadata{}, &recordingLogger{}, hp)
	}()

	require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
	_, err := client.Write(rdpCRStandard)
	require.NoError(t, err)

	cc := make([]byte, 11)
	_, err = io.ReadFull(client, cc)
	require.NoError(t, err)
	require.Equal(t, byte(0x03), cc[0])
	require.Equal(t, byte(0x0b), cc[3])
	require.Equal(t, byte(0x06), cc[4], "X.224 LI=6, no rdpNegData")
	require.Equal(t, byte(0xd0), cc[5])
	require.Equal(t, 11, len(cc))
	require.NoError(t, client.Close())

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not finish")
	}

	produced := waitProduced(t, hp)
	require.Equal(t, "rdp", produced.protocol)
	select {
	case extra := <-hp.produced:
		t.Fatalf("expected a single produced event, got another: %+v", extra)
	default:
	}

	events := produced.decoded.([]parsedRDP)
	require.Len(t, events, 2)
	require.Equal(t, "read", events[0].Direction)
	require.Equal(t, "ConnectionRequest", events[0].Command)
	require.Equal(t, rdpCRStandard, events[0].Payload)
	require.Equal(t, "write", events[1].Direction)
	require.Equal(t, "ConnectionConfirm", events[1].Command)
	require.Equal(t, cc, events[1].Payload)
	require.NotContains(t, events[1].Payload, []byte{0x02, 0x00, 0x08, 0x00})
}

func TestHandleRDPMCSConnectInitialNoSecondCC(t *testing.T) {
	client, serverConn := net.Pipe()
	defer client.Close()

	hp := newFakeHoneypot()
	done := make(chan error, 1)
	go func() {
		done <- HandleRDP(context.Background(), serverConn, connection.Metadata{}, &recordingLogger{}, hp)
	}()

	require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
	_, err := client.Write(rdpCRStandard)
	require.NoError(t, err)

	cc := make([]byte, 11)
	_, err = io.ReadFull(client, cc)
	require.NoError(t, err)
	require.Equal(t, byte(0xd0), cc[5])
	require.Equal(t, 11, len(cc))

	require.Len(t, rdpMCSConnectInitial, 412)
	_, err = client.Write(rdpMCSConnectInitial)
	require.NoError(t, err)

	mcsBuf := make([]byte, 512)
	n, err := client.Read(mcsBuf)
	require.NoError(t, err)
	mcsResp := mcsBuf[:n]
	require.Greater(t, len(mcsResp), 11)
	require.Equal(t, byte(0xf0), mcsResp[5], "MCS reply is X.224 DT, not a second CC")
	require.NotEqual(t, byte(0xd0), mcsResp[5])
	require.True(t, bytes.Contains(mcsResp, []byte{0x7f, 0x66}))
	require.NoError(t, client.Close())

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not finish")
	}

	produced := waitProduced(t, hp)
	require.Equal(t, "rdp", produced.protocol)
	select {
	case extra := <-hp.produced:
		t.Fatalf("expected a single produced event, got another: %+v", extra)
	default:
	}

	events := produced.decoded.([]parsedRDP)
	require.Len(t, events, 4)
	require.Equal(t, rdpCRStandard, events[0].Payload)
	require.Equal(t, cc, events[1].Payload)
	require.Equal(t, "read", events[2].Direction)
	require.Equal(t, "MCSConnectInitial", events[2].Command)
	require.Equal(t, rdpMCSConnectInitial, events[2].Payload)
	require.Equal(t, byte(3), events[2].Header.Version)
	require.Equal(t, "write", events[3].Direction)
	require.Equal(t, "MCSConnectResponse", events[3].Command)
	require.Equal(t, byte(0xf0), events[3].Payload[5])
	require.NotEqual(t, byte(0xd0), events[3].Payload[5])
}

func TestHandleRDPPayloadNotOverwritten(t *testing.T) {
	client, serverConn := net.Pipe()
	defer client.Close()

	hp := newFakeHoneypot()

	done := make(chan error, 1)
	go func() {
		done <- HandleRDP(context.Background(), serverConn, connection.Metadata{}, &recordingLogger{}, hp)
	}()

	require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
	_, err := client.Write(rdpCRHello)
	require.NoError(t, err)

	cc := make([]byte, 19)
	_, err = io.ReadFull(client, cc)
	require.NoError(t, err)

	// Second read overwrites the shared buffer; copied payloads must stay intact.
	tlsClient := tls.Client(client, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
		ServerName:         "rdp",
	})
	_ = tlsClient.Handshake()
	_ = client.Close()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not finish")
	}

	produced := waitProduced(t, hp)
	events := produced.decoded.([]parsedRDP)
	require.Equal(t, rdpCRHello, events[0].Payload)
}

func TestHandleRDPEarlyDisconnect(t *testing.T) {
	client, serverConn := net.Pipe()

	hp := newFakeHoneypot()
	done := make(chan error, 1)
	go func() {
		done <- HandleRDP(context.Background(), serverConn, connection.Metadata{}, &recordingLogger{}, hp)
	}()

	require.NoError(t, client.Close())

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not finish")
	}

	produced := waitProduced(t, hp)
	require.Equal(t, "rdp", produced.protocol)
	events, ok := produced.decoded.([]parsedRDP)
	require.True(t, ok)
	require.Empty(t, events)
}

// rdpCRTLSOnly is rdpCRHello requesting only PROTOCOL_SSL.
var rdpCRTLSOnly = func() []byte {
	b := append([]byte(nil), rdpCRHello...)
	b[len(b)-4] = 0x01
	return b
}()

// rdpCRHybridOnly requests only CredSSP/NLA, so the Confirm cannot prefer TLS.
var rdpCRHybridOnly = func() []byte {
	b := append([]byte(nil), rdpCRHello...)
	b[len(b)-4] = 0x02
	return b
}()

func startRDPTLS(t *testing.T, cr []byte) (*tls.Conn, []byte, <-chan error, *fakeHoneypot) {
	t.Helper()
	client, serverConn := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })

	hp := newFakeHoneypot()
	done := make(chan error, 1)
	go func() {
		done <- HandleRDP(context.Background(), serverConn, connection.Metadata{}, &recordingLogger{}, hp)
	}()

	require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
	_, err := client.Write(cr)
	require.NoError(t, err)
	cc := make([]byte, 19)
	_, err = io.ReadFull(client, cc)
	require.NoError(t, err)

	tlsClient := tls.Client(client, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12, ServerName: "rdp"})
	require.NoError(t, tlsClient.Handshake())
	return tlsClient, cc, done, hp
}

func TestHandleRDPSelectsSingleProtocol(t *testing.T) {
	tlsClient, cc, _, _ := startRDPTLS(t, rdpCRHello)
	_ = tlsClient.Close()
	require.Equal(t, byte(0x02), cc[11], "RDP_NEG_RSP")
	require.Equal(t, []byte{0x01, 0x00, 0x00, 0x00}, cc[15:19], "TLS when the client offers it, so any password can reach Client Info")

	_, cc, _, _ = startRDPTLS(t, rdpCRTLSOnly)
	require.Equal(t, []byte{0x01, 0x00, 0x00, 0x00}, cc[15:19])

	_, cc, _, _ = startRDPTLS(t, rdpCRHybridOnly)
	require.Equal(t, []byte{0x02, 0x00, 0x00, 0x00}, cc[15:19], "HYBRID when the client does not offer TLS")
}

func TestHandleRDPRecordsTSRequestAfterTLS(t *testing.T) {
	tlsClient, _, done, hp := startRDPTLS(t, rdpCRHello)
	tsRequest := []byte{0x30, 0x03, 0x02, 0x01, 0x06}
	_, err := tlsClient.Write(tsRequest)
	require.NoError(t, err)

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not finish")
	}

	produced := waitProduced(t, hp)
	events := produced.decoded.([]parsedRDP)
	require.Len(t, events, 5)
	require.Equal(t, "TLSClientHello", events[2].Command)
	require.Equal(t, "TLSHandshake", events[3].Command)
	require.Equal(t, "read", events[4].Direction)
	require.Equal(t, "TSRequest", events[4].Command)
	require.Equal(t, tsRequest, events[4].Payload)
	require.Nil(t, events[4].Header, "CredSSP frames have no TPKT header")
	select {
	case extra := <-hp.produced:
		t.Fatalf("expected a single produced event, got another: %+v", extra)
	default:
	}
}

func TestHandleRDPMCSOverTLS(t *testing.T) {
	tlsClient, _, done, hp := startRDPTLS(t, rdpCRTLSOnly)
	_, err := tlsClient.Write(rdpMCSConnectInitial)
	require.NoError(t, err)

	buf := make([]byte, 512)
	n, err := tlsClient.Read(buf)
	require.NoError(t, err)
	require.True(t, bytes.Contains(buf[:n], []byte{0x7f, 0x66}))
	require.NoError(t, tlsClient.Close())

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not finish")
	}
	ev := waitProduced(t, hp)
	require.Equal(t, []string{"tcp", "rdp", "tls"}, ev.stack)
	events := ev.decoded.([]parsedRDP)
	require.Equal(t, "MCSConnectInitial", events[4].Command)
	require.Equal(t, "MCSConnectResponse", events[5].Command)
}

func TestHandleRDPCredSSPExchange(t *testing.T) {
	tlsClient, _, done, hp := startRDPTLS(t, rdpCRHybridOnly)

	// Send NTLM Negotiate inside a TSRequest.
	_, err := tlsClient.Write(rdp.WrapTSRequest(makeNTLMNegotiate()))
	require.NoError(t, err)

	// Read the NTLM Challenge TSRequest reply.
	buf := make([]byte, 512)
	n, err := tlsClient.Read(buf)
	require.NoError(t, err)
	challengeResp := buf[:n]
	require.Equal(t, byte(0x30), challengeResp[0], "challenge must be a DER SEQUENCE")

	// Send NTLM Authenticate inside a TSRequest.
	_, err = tlsClient.Write(rdp.WrapTSRequest(makeNTLMAuthenticate("ACME", "jsmith")))
	require.NoError(t, err)
	failure := make([]byte, 64)
	fn, err := tlsClient.Read(failure)
	require.NoError(t, err)
	// SEQUENCE { [0] 6, [4] INTEGER 0xC000006D }
	require.Equal(t, []byte{0x30, 0x0e, 0xa0, 0x03, 0x02, 0x01, 0x06, 0xa4, 0x07, 0x02, 0x05, 0x00, 0xc0, 0x00, 0x00, 0x6d}, failure[:fn])

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not finish")
	}

	produced := waitProduced(t, hp)
	events := produced.decoded.([]parsedRDP)
	// CR, CC, TLSClientHello, TLSHandshake, NTLMNegotiate, NTLMChallenge, NTLMAuthenticate, TSRequest error
	require.Len(t, events, 8)

	require.Equal(t, "NTLMNegotiate", events[4].Command)
	require.Equal(t, "read", events[4].Direction)
	require.Nil(t, events[4].Header, "no TPKT header on CredSSP frames")

	require.Equal(t, "NTLMChallenge", events[5].Command)
	require.Equal(t, "write", events[5].Direction)
	require.Equal(t, byte(0x30), events[5].Payload[0])

	require.Equal(t, "NTLMAuthenticate", events[6].Command)
	require.Equal(t, "read", events[6].Direction)
	require.Equal(t, "ACME", events[6].NTLMDomain)
	require.Equal(t, "jsmith", events[6].NTLMUser)
	require.Len(t, events[6].NTLMServerChallenge, 16, "hex of the 8-byte server challenge")
	require.Equal(t, 0, events[6].NTResponseLen)
	require.Equal(t, "write", events[7].Direction)
	require.Equal(t, "TSRequest", events[7].Command)
	require.Equal(t, "STATUS_LOGON_FAILURE", events[7].Status)

	select {
	case extra := <-hp.produced:
		t.Fatalf("expected a single produced event, got another: %+v", extra)
	default:
	}
}

// makeNTLMNegotiate builds a minimal NTLM Type 1 Negotiate message.
func makeNTLMNegotiate() []byte {
	msg := make([]byte, 32)
	copy(msg[0:8], "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(msg[8:12], 1)
	binary.LittleEndian.PutUint32(msg[12:16], 0x00003207)
	return msg
}

// makeNTLMAuthenticate builds a minimal NTLM Type 3 Authenticate with domain and username.
func makeNTLMAuthenticate(domain, username string) []byte {
	domBytes := rdpUTF16LE(domain)
	userBytes := rdpUTF16LE(username)
	// Minimal header without EncryptedRandomSessionKey or Version: 56 bytes.
	payloadOff := 56
	domOff := payloadOff
	userOff := payloadOff + len(domBytes)
	total := userOff + len(userBytes)
	msg := make([]byte, total)
	copy(msg[0:8], "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(msg[8:12], 3)
	// LmChallengeResponse: empty at payloadOff
	binary.LittleEndian.PutUint32(msg[16:20], uint32(payloadOff))
	// NtChallengeResponse: empty at payloadOff
	binary.LittleEndian.PutUint32(msg[24:28], uint32(payloadOff))
	// DomainNameFields at 28
	binary.LittleEndian.PutUint16(msg[28:30], uint16(len(domBytes)))
	binary.LittleEndian.PutUint16(msg[30:32], uint16(len(domBytes)))
	binary.LittleEndian.PutUint32(msg[32:36], uint32(domOff))
	// UserNameFields at 36
	binary.LittleEndian.PutUint16(msg[36:38], uint16(len(userBytes)))
	binary.LittleEndian.PutUint16(msg[38:40], uint16(len(userBytes)))
	binary.LittleEndian.PutUint32(msg[40:44], uint32(userOff))
	// WorkstationFields: empty at total
	binary.LittleEndian.PutUint32(msg[48:52], uint32(total))
	// NegotiateFlags
	binary.LittleEndian.PutUint32(msg[52:56], 0x00000207)
	copy(msg[domOff:], domBytes)
	copy(msg[userOff:], userBytes)
	return msg
}

func rdpUTF16LE(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	b := make([]byte, len(u16)*2)
	for i, r := range u16 {
		binary.LittleEndian.PutUint16(b[2*i:], r)
	}
	return b
}

func TestHandleRDPTLSDisconnectAfterClientHello(t *testing.T) {
	client, serverConn := net.Pipe()
	hp := newFakeHoneypot()
	done := make(chan error, 1)
	go func() {
		done <- HandleRDP(context.Background(), serverConn, connection.Metadata{}, &recordingLogger{}, hp)
	}()
	require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
	_, err := client.Write(rdpCRHello)
	require.NoError(t, err)
	_, err = io.ReadFull(client, make([]byte, 19))
	require.NoError(t, err)

	// Send a short ClientHello, wait briefly for any reply, then drop the connection.
	hello := mustDecodeHex("160301003d0100003903030000000000000000000000000000000000000000000000000000000000000000000002c02f01000000")
	_, err = client.Write(hello)
	require.NoError(t, err)
	require.NoError(t, client.SetReadDeadline(time.Now().Add(200*time.Millisecond)))
	_, _ = client.Read(make([]byte, 4096))
	require.NoError(t, client.Close())

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not finish")
	}
	events := waitProduced(t, hp).decoded.([]parsedRDP)
	require.GreaterOrEqual(t, len(events), 3)
	require.Equal(t, "TLSClientHello", events[2].Command)
}

// CR + TLS 1.2-only ClientHello (no key_share, ECDHE suites) from a capture on
// tcp/8888, JA4 t12i220900_560f53e7a786_a92c7c6a82fe. The event had only the
// read frames and endReason client_close, which hid whether the server flight
// was ever sent.
var (
	rdpCRCredSSPEarlyAuth = mustDecodeBase64("AwAAKiXgAAAAAABDb29raWU6IG1zdHNoYXNoPXRlc3QNCgEACAAKAAAA")
	rdpHelloTLS12Only     = mustDecodeBase64("FgMBAOYBAADiAwO6ZnWrpnsIbwAyu+l6MU6Pz8vtg+baA4MdVrqXHDz1GiBVI073MqigQuDgknqIJ71stkTHDu3jjSQSV37yaPMNBQAswCvAL8AswDDMqcyowAnAE8AKwBQAnACdAC8ANcASAArAI8AnADzAB8ARAAUBAABtAAsAAgEA/wEAAQAAFwAAABIAAAAFAAUBAAAAAAAKAAoACAAdABcAGAAZAA0AFgAUCAQEAwgHCAUIBgQBBQEGAQUDBgMAMgAaABgIBAQDCAcIBQgGBAEFAQYBBQMGAwIBAgMAKwAHBgMDAwIDAQ==")
)

func mustDecodeBase64(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// rdpRefusingConn lets allow writes through, then refuses every write the way
// a guard.Conn over its reply budget does.
type rdpRefusingConn struct {
	net.Conn
	allow int
}

func (c *rdpRefusingConn) Write(p []byte) (int, error) {
	if c.allow <= 0 {
		return 0, guard.ErrLimited
	}
	c.allow--
	return c.Conn.Write(p)
}

// startRDPTLS12 sends the captured CR and TLS 1.2 ClientHello to HandleRDP
// over conn wrap(serverConn) and returns the client side.
func startRDPTLS12(t *testing.T, wrap func(net.Conn) net.Conn) (net.Conn, *fakeHoneypot, <-chan error) {
	t.Helper()
	client, serverConn := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	hp := newFakeHoneypot()
	done := make(chan error, 1)
	go func() {
		done <- HandleRDP(context.Background(), wrap(serverConn), connection.Metadata{}, &recordingLogger{}, hp)
	}()
	require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
	_, err := client.Write(rdpCRCredSSPEarlyAuth)
	require.NoError(t, err)
	_, err = io.ReadFull(client, make([]byte, 19))
	require.NoError(t, err)
	_, err = client.Write(rdpHelloTLS12Only)
	require.NoError(t, err)
	return client, hp, done
}

func TestHandleRDPTLS12OnlyHello(t *testing.T) {
	client, hp, done := startRDPTLS12(t, func(c net.Conn) net.Conn { return c })
	// net.Pipe hands over one Write per Read: this is the whole server flight.
	buf := make([]byte, 16<<10)
	n, err := client.Read(buf)
	require.NoError(t, err)
	require.Equal(t, []byte{0x16, 0x03, 0x03}, buf[:3], "TLS 1.2 handshake record")
	require.Equal(t, byte(0x02), buf[5], "ServerHello")
	require.NoError(t, client.Close())
	waitRDPDone(t, done)

	produced := waitProduced(t, hp)
	require.Empty(t, hp.produced, "exactly one event per session")
	require.Equal(t, "t12i220900_560f53e7a786_a92c7c6a82fe", produced.tls.JA4)
	events := produced.decoded.([]parsedRDP)
	require.Equal(t, []string{"read:ConnectionRequest", "write:ConnectionConfirm", "read:TLSClientHello", "write:TLSHandshake"}, rdpCommands(events))
	require.Equal(t, rdpHelloTLS12Only, events[2].Payload)
	require.Equal(t, buf[:n], events[3].Payload)
	require.Empty(t, events[3].Error)
}

// A server flight the reply guard refuses still gets a write frame naming why,
// and the session ends with write_error rather than client_close.
func TestHandleRDPTLSHandshakeWriteLimited(t *testing.T) {
	_, hp, done := startRDPTLS12(t, func(c net.Conn) net.Conn { return &rdpRefusingConn{Conn: c, allow: 1} })
	waitRDPDone(t, done)

	produced := waitProduced(t, hp)
	require.Empty(t, hp.produced, "exactly one event per session")
	require.Equal(t, connection.EndWriteError, produced.endReason)
	require.Equal(t, "t12i220900_560f53e7a786_a92c7c6a82fe", produced.tls.JA4)
	require.Empty(t, produced.tls.Cipher)
	events := produced.decoded.([]parsedRDP)
	require.Equal(t, []string{"read:ConnectionRequest", "write:ConnectionConfirm", "read:TLSClientHello", "write:TLSHandshake"}, rdpCommands(events))
	require.Equal(t, parsedRDP{Direction: "write", Command: "TLSHandshake", Error: "reply over budget"}, events[3])
}

// rdpX224DT wraps an MCS PDU in TPKT + X.224 Data.
func rdpX224DT(mcs []byte) []byte {
	out := []byte{0x03, 0x00, 0x00, 0x00, 0x02, 0xf0, 0x80}
	out = append(out, mcs...)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	return out
}

// rdpClientInfoPDU builds a synthetic Client Info PDU (MCS Send Data Request
// on the I/O channel, SEC_INFO_PKT, Unicode TS_INFO_PACKET) as mstsc sends it
// on a TLS session with ENCRYPTION_LEVEL_NONE.
func rdpClientInfoPDU(domain, user, password string) []byte {
	fields := [][]byte{rdpUTF16LE(domain), rdpUTF16LE(user), rdpUTF16LE(password), nil, nil}
	info := []byte{0x40, 0x00, 0x00, 0x00}
	hdr := make([]byte, 18)
	binary.LittleEndian.PutUint32(hdr[4:8], 0x10) // INFO_UNICODE
	for i, f := range fields {
		binary.LittleEndian.PutUint16(hdr[8+2*i:], uint16(len(f)))
	}
	info = append(info, hdr...)
	for _, f := range fields {
		info = append(append(info, f...), 0, 0)
	}
	mcs := []byte{0x64, 0x00, 0x06, 0x03, 0xeb, 0x70}
	if len(info) < 0x80 {
		mcs = append(mcs, byte(len(info)))
	} else {
		mcs = append(mcs, 0x80|byte(len(info)>>8), byte(len(info)))
	}
	return rdpX224DT(append(mcs, info...))
}

var (
	rdpErectDomain = rdpX224DT([]byte{0x04, 0x01, 0x00, 0x01, 0x00})
	rdpAttachUser  = rdpX224DT([]byte{0x28})
)

func rdpChannelJoin(channel uint16) []byte {
	return rdpX224DT([]byte{0x38, 0x00, 0x06, byte(channel >> 8), byte(channel)})
}

func waitRDPDone(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not finish")
	}
}

func rdpCommands(events []parsedRDP) []string {
	cmds := make([]string, len(events))
	for i, e := range events {
		cmds[i] = e.Direction + ":" + e.Command
	}
	return cmds
}

func TestHandleRDPClientInfoOverTLS(t *testing.T) {
	tlsClient, _, done, hp := startRDPTLS(t, rdpCRHello)

	_, err := tlsClient.Write(rdpMCSConnectInitial)
	require.NoError(t, err)
	buf := make([]byte, 512)
	n, err := tlsClient.Read(buf)
	require.NoError(t, err)
	require.True(t, bytes.Contains(buf[:n], mustDecodeHex("030c1000eb030300ec03ed03ee030000")), "SC_NET assigns the three requested channels")

	// Erect Domain and Attach User arrive in one record, as mstsc sends them.
	_, err = tlsClient.Write(append(append([]byte{}, rdpErectDomain...), rdpAttachUser...))
	require.NoError(t, err)
	auc := make([]byte, 11)
	_, err = io.ReadFull(tlsClient, auc)
	require.NoError(t, err)
	require.Equal(t, mustDecodeHex("0300000b02f0802e000006"), auc)

	channels := []uint16{1007, 1003, 1004, 1005, 1006}
	for _, ch := range channels {
		_, err = tlsClient.Write(rdpChannelJoin(ch))
		require.NoError(t, err)
		cjc := make([]byte, 15)
		_, err = io.ReadFull(tlsClient, cjc)
		require.NoError(t, err)
		require.Equal(t, byte(0x3e), cjc[7])
		require.Equal(t, ch, binary.BigEndian.Uint16(cjc[13:15]))
	}

	info := rdpClientInfoPDU("CORP", "administrator", "Winter2024!")
	_, err = tlsClient.Write(info)
	require.NoError(t, err)
	tail, err := io.ReadAll(tlsClient)
	require.NoError(t, err)
	require.Equal(t, 34+36+9, len(tail), "license alert, set error info, disconnect ultimatum")
	waitRDPDone(t, done)

	produced := waitProduced(t, hp)
	require.Equal(t, "rdp", produced.protocol)
	select {
	case extra := <-hp.produced:
		t.Fatalf("expected a single produced event, got another: %+v", extra)
	default:
	}
	events := produced.decoded.([]parsedRDP)

	want := []string{
		"read:ConnectionRequest", "write:ConnectionConfirm", "read:TLSClientHello", "write:TLSHandshake",
		"read:MCSConnectInitial", "write:MCSConnectResponse",
		"read:ErectDomainRequest", "read:AttachUserRequest", "write:AttachUserConfirm",
	}
	for range channels {
		want = append(want, "read:ChannelJoinRequest", "write:ChannelJoinConfirm")
	}
	want = append(want, "read:ClientInfo", "write:LicenseErrorAlert", "write:SetErrorInfo", "write:DisconnectProviderUltimatum")
	require.Equal(t, want, rdpCommands(events))

	require.Equal(t, &rdp.ClientData{
		ClientName:        "EMP-LAP-0014",
		ClientBuild:       2600,
		DesktopWidth:      1280,
		DesktopHeight:     800,
		KeyboardLayout:    0x0809,
		HighColorDepth:    16,
		EncryptionMethods: 0x10,
		Channels:          []string{"rdpdr", "cliprdr", "rdpsnd"},
	}, events[4].ClientData)
	require.Equal(t, rdpErectDomain, events[6].Payload)
	require.Equal(t, rdpAttachUser, events[7].Payload)
	require.Equal(t, uint16(1007), events[9].ChannelID)
	require.Equal(t, uint16(1007), events[10].ChannelID)
	require.Equal(t, uint16(1006), events[18].ChannelID)

	ci := events[19]
	require.Equal(t, info, ci.Payload)
	require.Equal(t, uint16(1003), ci.ChannelID)
	require.Equal(t, &rdp.ClientInfo{Domain: "CORP", Username: "administrator", Password: "Winter2024!"}, ci.ClientInfo)

	require.Equal(t, "STATUS_VALID_CLIENT", events[20].Status)
	require.Equal(t, "ERRINFO_SERVER_DENIED_CONNECTION", events[21].Status)
	require.Equal(t, tail, append(append(append([]byte{}, events[20].Payload...), events[21].Payload...), events[22].Payload...))

	// The password guess is a decoded field.
	ci.Payload = nil
	js, err := json.Marshal(ci)
	require.NoError(t, err)
	require.Contains(t, string(js), `"password":"Winter2024!"`)
}

// TestHandleRDPCapturedBruteForce replays the client side of
// ochi.mushmush.org/events/d4bd8b39-9804-4efd-89b9-a84a8f7548b8: ASCII
// "FREERDP" in the UTF-16 clientName and a China Standard Time zone block.
func TestHandleRDPCapturedBruteForce(t *testing.T) {
	cr := mustDecodeHex("030000130ee00000000000010008000b000000")
	mcs := mustDecodeHex("0300016c02f0807f658201600401010401010101ff301a020122020102020100020101020100020101020300ffff020102301a02010102010102010102010102010002010102020420020102301c020300ffff020300fc04020300ffff020101020100020101020300ffff0201020481fb000500147c000180f2000801310001c0044475636180e401c0d800040008000005000401ca03aa09040000ce0e0000465245455244500000000000000000000000000000000000000000000000000004000000000000000c0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001ca0100000000001800070021000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000007000100000002c00c000000000000000000")
	info := mustDecodeHex("0300015102f08064000603eb7081424000000000000000fb43030000000a000c00000000000000410064006d0069006e0000003900380037003600350034000000000000000200100030002e0030002e0030002e0030000000400043003a005c00570069006e0064006f00770073005c00530079007300740065006d00330032005c006d007300740073006300610078002e0064006c006c00000020feffff2d4efd560768c651f665f495000064006c006c002c002d003500370032000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002d4efd560f59e44ef66500002e0064006c006c002c002d003500370031000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000c4ffffff00000000000000000000")
	tlsClient, cc, done, hp := startRDPTLS(t, cr)
	require.Equal(t, mustDecodeHex("030000130ed000000000000200080001000000"), cc, "TLS selected")

	_, err := tlsClient.Write(mcs)
	require.NoError(t, err)
	buf := make([]byte, 512)
	_, err = tlsClient.Read(buf)
	require.NoError(t, err)
	_, err = tlsClient.Write(append(append([]byte{}, rdpErectDomain...), rdpAttachUser...))
	require.NoError(t, err)
	_, err = io.ReadFull(tlsClient, make([]byte, 11))
	require.NoError(t, err)
	for _, ch := range []uint16{1007, 1003} {
		_, err = tlsClient.Write(rdpChannelJoin(ch))
		require.NoError(t, err)
		_, err = io.ReadFull(tlsClient, make([]byte, 15))
		require.NoError(t, err)
	}
	_, err = tlsClient.Write(info)
	require.NoError(t, err)
	_, err = io.ReadAll(tlsClient)
	require.NoError(t, err)
	waitRDPDone(t, done)

	produced := waitProduced(t, hp)
	require.Equal(t, "rdp", produced.protocol)
	require.Equal(t, cr, produced.payload)
	select {
	case extra := <-hp.produced:
		t.Fatalf("expected a single produced event, got another: %+v", extra)
	default:
	}
	events := produced.decoded.([]parsedRDP)
	require.Equal(t, []string{
		"read:ConnectionRequest", "write:ConnectionConfirm", "read:TLSClientHello", "write:TLSHandshake",
		"read:MCSConnectInitial", "write:MCSConnectResponse",
		"read:ErectDomainRequest", "read:AttachUserRequest", "write:AttachUserConfirm",
		"read:ChannelJoinRequest", "write:ChannelJoinConfirm", "read:ChannelJoinRequest", "write:ChannelJoinConfirm",
		"read:ClientInfo", "write:LicenseErrorAlert", "write:SetErrorInfo", "write:DisconnectProviderUltimatum",
	}, rdpCommands(events))

	require.Equal(t, mcs, events[4].Payload)
	require.Equal(t, &rdp.ClientData{
		ClientName:     "FREERDP",
		ClientNameANSI: true,
		ClientBuild:    3790,
		DesktopWidth:   1280,
		DesktopHeight:  1024,
		KeyboardLayout: 0x0409,
		HighColorDepth: 24,
	}, events[4].ClientData)

	bias := int32(-480)
	require.Equal(t, info, events[13].Payload)
	require.Equal(t, &rdp.ClientInfo{
		Username:       "Admin",
		Password:       "987654",
		ClientAddress:  "0.0.0.0",
		ClientDir:      `C:\Windows\System32\mstscax.dll`,
		Autologon:      true,
		TZBias:         &bias,
		TZStandardName: "中国标准时间",
		TZDaylightName: "中国夏令时",
	}, events[13].ClientInfo)
	require.Equal(t, "ERRINFO_SERVER_DENIED_CONNECTION", events[15].Status)
}

func TestHandleRDPReassemblesSplitPDUs(t *testing.T) {
	client, serverConn := net.Pipe()
	defer client.Close()
	hp := newFakeHoneypot()
	done := make(chan error, 1)
	go func() {
		done <- HandleRDP(context.Background(), serverConn, connection.Metadata{}, &recordingLogger{}, hp)
	}()
	require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))

	_, err := client.Write(rdpCRStandard)
	require.NoError(t, err)
	_, err = io.ReadFull(client, make([]byte, 11))
	require.NoError(t, err)

	// Connect-Initial split mid-PDU across two writes.
	_, err = client.Write(rdpMCSConnectInitial[:100])
	require.NoError(t, err)
	_, err = client.Write(rdpMCSConnectInitial[100:])
	require.NoError(t, err)
	n, err := client.Read(make([]byte, 512))
	require.NoError(t, err)
	require.Greater(t, n, 11)

	_, err = client.Write(rdpAttachUser)
	require.NoError(t, err)
	_, err = io.ReadFull(client, make([]byte, 11))
	require.NoError(t, err)

	_, err = client.Write(rdpClientInfoPDU("", "guest", ""))
	require.NoError(t, err)
	_, err = io.ReadFull(client, make([]byte, 34+36+9))
	require.NoError(t, err)
	waitRDPDone(t, done)

	events := waitProduced(t, hp).decoded.([]parsedRDP)
	require.Equal(t, []string{
		"read:ConnectionRequest", "write:ConnectionConfirm",
		"read:MCSConnectInitial", "write:MCSConnectResponse",
		"read:AttachUserRequest", "write:AttachUserConfirm",
		"read:ClientInfo", "write:LicenseErrorAlert", "write:SetErrorInfo", "write:DisconnectProviderUltimatum",
	}, rdpCommands(events))
	require.Equal(t, rdpMCSConnectInitial, events[2].Payload, "reassembled PDU is one frame")
	require.Equal(t, "guest", events[6].ClientInfo.Username)
	require.Empty(t, events[6].ClientInfo.Password)
}

func TestHandleRDPPartialTPKTAtDisconnect(t *testing.T) {
	client, serverConn := net.Pipe()
	hp := newFakeHoneypot()
	done := make(chan error, 1)
	go func() {
		done <- HandleRDP(context.Background(), serverConn, connection.Metadata{}, &recordingLogger{}, hp)
	}()
	require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))

	_, err := client.Write(rdpCRStandard)
	require.NoError(t, err)
	_, err = io.ReadFull(client, make([]byte, 11))
	require.NoError(t, err)
	partial := rdpMCSConnectInitial[:40]
	_, err = client.Write(partial)
	require.NoError(t, err)
	require.NoError(t, client.Close())
	waitRDPDone(t, done)

	events := waitProduced(t, hp).decoded.([]parsedRDP)
	require.Len(t, events, 3)
	require.Equal(t, "read", events[2].Direction)
	require.Equal(t, partial, events[2].Payload)
	require.True(t, events[2].Truncated)
}

func TestHandleRDPNLAAcceptList(t *testing.T) {
	const password = "Password1"
	viper.Set("rdp.credentials", []rdp.Account{{Username: "administrator", Password: password}})
	t.Cleanup(func() { viper.Set("rdp.credentials", nil) })

	tlsClient, _, done, hp := startRDPTLS(t, rdpCRHybridOnly)
	certs := tlsClient.ConnectionState().PeerCertificates
	require.NotEmpty(t, certs)
	pub := rdp.SubjectPublicKey(certs[0])

	_, err := tlsClient.Write(rdp.WrapTSRequest(makeNTLMNegotiate()))
	require.NoError(t, err)
	chal := make([]byte, 2048)
	n, err := tlsClient.Read(chal)
	require.NoError(t, err)

	auth, sess, err := rdp.BuildClientAuthenticate(chal[:n], "administrator", "WORKGROUP", password, pub)
	require.NoError(t, err)
	_, err = tlsClient.Write(auth)
	require.NoError(t, err)
	confirm := make([]byte, 1024)
	cn, err := tlsClient.Read(confirm)
	require.NoError(t, err)
	require.Equal(t, byte(0x30), confirm[0])
	require.NotEqual(t, rdp.BuildTSRequestError(rdp.StatusLogonFailure), confirm[:cn])

	_, err = tlsClient.Write(sess.ClientAuthInfo("WORKGROUP", "administrator", password))
	require.NoError(t, err)
	_, err = tlsClient.Write(rdpMCSConnectInitial)
	require.NoError(t, err)
	mcs := make([]byte, 512)
	mn, err := tlsClient.Read(mcs)
	require.NoError(t, err)
	require.True(t, bytes.Contains(mcs[:mn], []byte{0x7f, 0x66}))
	require.NoError(t, tlsClient.Close())
	waitRDPDone(t, done)

	produced := waitProduced(t, hp)
	events := produced.decoded.([]parsedRDP)
	require.GreaterOrEqual(t, len(events), 11)
	require.Equal(t, "NTLMAuthenticate", events[6].Command)
	require.True(t, events[6].NLAAccepted)
	require.Equal(t, "administrator", events[6].NTLMUser)
	require.Equal(t, "write", events[7].Direction)
	require.Equal(t, "TSRequest", events[7].Command)
	require.Equal(t, rdp.StatusNLAAccepted, events[7].Status)
	require.True(t, events[7].NLAAccepted)
	require.Equal(t, "TSRequest", events[8].Command)
	require.True(t, events[8].NLAAccepted)
	require.Equal(t, "administrator", events[8].NTLMUser)
	require.Equal(t, password, events[8].NLAPassword)
	require.Equal(t, "MCSConnectInitial", events[9].Command)
	require.Equal(t, "MCSConnectResponse", events[10].Command)
	require.True(t, strings.HasPrefix(events[6].NetNTLMv2, "administrator::WORKGROUP:"))

	raw, err := json.Marshal(events[8])
	require.NoError(t, err)
	require.Contains(t, string(raw), `"nla_password":"`+password+`"`)
	select {
	case extra := <-hp.produced:
		t.Fatalf("expected a single produced event, got another: %+v", extra)
	default:
	}
}

func TestHandleRDPNLAWrongPassword(t *testing.T) {
	viper.Set("rdp.credentials", []rdp.Account{{Username: "administrator", Password: "Password1"}})
	t.Cleanup(func() { viper.Set("rdp.credentials", nil) })

	tlsClient, _, done, hp := startRDPTLS(t, rdpCRHybridOnly)
	certs := tlsClient.ConnectionState().PeerCertificates
	require.NotEmpty(t, certs)
	pub := rdp.SubjectPublicKey(certs[0])

	_, err := tlsClient.Write(rdp.WrapTSRequest(makeNTLMNegotiate()))
	require.NoError(t, err)
	chal := make([]byte, 2048)
	n, err := tlsClient.Read(chal)
	require.NoError(t, err)

	auth, _, err := rdp.BuildClientAuthenticate(chal[:n], "administrator", "WORKGROUP", "wrong", pub)
	require.NoError(t, err)
	_, err = tlsClient.Write(auth)
	require.NoError(t, err)
	failure := make([]byte, 64)
	fn, err := tlsClient.Read(failure)
	require.NoError(t, err)
	require.Equal(t, rdp.BuildTSRequestError(rdp.StatusLogonFailure), failure[:fn])
	waitRDPDone(t, done)

	events := waitProduced(t, hp).decoded.([]parsedRDP)
	require.Len(t, events, 8)
	require.Equal(t, "NTLMAuthenticate", events[6].Command)
	require.False(t, events[6].NLAAccepted)
	require.Equal(t, "STATUS_LOGON_FAILURE", events[7].Status)
	require.True(t, strings.HasPrefix(events[6].NetNTLMv2, "administrator::WORKGROUP:"))
}

func TestHandleRDPNLAGuessPassword(t *testing.T) {
	const password = "Winter2024!"
	viper.Set("rdp.credentials", nil)
	viper.Set("rdp.guess_passwords", []string{"123456", password})
	t.Cleanup(func() {
		viper.Set("rdp.credentials", nil)
		viper.Set("rdp.guess_passwords", nil)
	})

	tlsClient, _, done, hp := startRDPTLS(t, rdpCRHybridOnly)
	certs := tlsClient.ConnectionState().PeerCertificates
	require.NotEmpty(t, certs)
	pub := rdp.SubjectPublicKey(certs[0])

	_, err := tlsClient.Write(rdp.WrapTSRequest(makeNTLMNegotiate()))
	require.NoError(t, err)
	chal := make([]byte, 2048)
	n, err := tlsClient.Read(chal)
	require.NoError(t, err)

	auth, sess, err := rdp.BuildClientAuthenticate(chal[:n], "administrator", "WORKGROUP", password, pub)
	require.NoError(t, err)
	_, err = tlsClient.Write(auth)
	require.NoError(t, err)
	confirm := make([]byte, 1024)
	cn, err := tlsClient.Read(confirm)
	require.NoError(t, err)
	require.NotEqual(t, rdp.BuildTSRequestError(rdp.StatusLogonFailure), confirm[:cn])

	_, err = tlsClient.Write(sess.ClientAuthInfo("WORKGROUP", "administrator", password))
	require.NoError(t, err)
	_, err = tlsClient.Write(rdpMCSConnectInitial)
	require.NoError(t, err)
	mcs := make([]byte, 512)
	_, err = tlsClient.Read(mcs)
	require.NoError(t, err)

	info := rdpClientInfoPDU("CORP", "administrator", password)
	_, err = tlsClient.Write(info)
	require.NoError(t, err)
	tail, err := io.ReadAll(tlsClient)
	require.NoError(t, err)
	require.Equal(t, 34+36+9, len(tail))
	waitRDPDone(t, done)

	produced := waitProduced(t, hp)
	events := produced.decoded.([]parsedRDP)
	require.Equal(t, "NTLMAuthenticate", events[6].Command)
	require.True(t, events[6].NLAAccepted)
	require.True(t, strings.HasPrefix(events[6].NetNTLMv2, "administrator::WORKGROUP:"))
	require.Equal(t, rdp.StatusNLAAccepted, events[7].Status)
	require.Equal(t, password, events[8].NLAPassword)
	require.Equal(t, "MCSConnectInitial", events[9].Command)
	require.Equal(t, "MCSConnectResponse", events[10].Command)
	require.Equal(t, "ClientInfo", events[11].Command)
	require.Equal(t, password, events[11].ClientInfo.Password)
	require.Equal(t, "STATUS_VALID_CLIENT", events[12].Status)
	require.Equal(t, "ERRINFO_SERVER_DENIED_CONNECTION", events[13].Status)
	select {
	case extra := <-hp.produced:
		t.Fatalf("expected a single produced event, got another: %+v", extra)
	default:
	}
}

func TestHandleRDPNLAGuessPasswordMiss(t *testing.T) {
	viper.Set("rdp.credentials", nil)
	viper.Set("rdp.guess_passwords", []string{"not-the-password"})
	t.Cleanup(func() {
		viper.Set("rdp.credentials", nil)
		viper.Set("rdp.guess_passwords", nil)
	})

	tlsClient, _, done, hp := startRDPTLS(t, rdpCRHybridOnly)
	certs := tlsClient.ConnectionState().PeerCertificates
	require.NotEmpty(t, certs)
	pub := rdp.SubjectPublicKey(certs[0])

	_, err := tlsClient.Write(rdp.WrapTSRequest(makeNTLMNegotiate()))
	require.NoError(t, err)
	chal := make([]byte, 2048)
	n, err := tlsClient.Read(chal)
	require.NoError(t, err)

	auth, _, err := rdp.BuildClientAuthenticate(chal[:n], "administrator", "WORKGROUP", "Password1", pub)
	require.NoError(t, err)
	_, err = tlsClient.Write(auth)
	require.NoError(t, err)
	failure := make([]byte, 64)
	fn, err := tlsClient.Read(failure)
	require.NoError(t, err)
	require.Equal(t, rdp.BuildTSRequestError(rdp.StatusLogonFailure), failure[:fn])
	waitRDPDone(t, done)

	events := waitProduced(t, hp).decoded.([]parsedRDP)
	require.Len(t, events, 8)
	require.Equal(t, "NTLMAuthenticate", events[6].Command)
	require.False(t, events[6].NLAAccepted)
	require.Equal(t, "STATUS_LOGON_FAILURE", events[7].Status)
	require.True(t, strings.HasPrefix(events[6].NetNTLMv2, "administrator::WORKGROUP:"))
	select {
	case extra := <-hp.produced:
		t.Fatalf("expected a single produced event, got another: %+v", extra)
	default:
	}
}

func TestHandleRDPNLANoAccounts(t *testing.T) {
	viper.Set("rdp.credentials", nil)
	tlsClient, _, done, hp := startRDPTLS(t, rdpCRHybridOnly)
	certs := tlsClient.ConnectionState().PeerCertificates
	require.NotEmpty(t, certs)
	pub := rdp.SubjectPublicKey(certs[0])

	_, err := tlsClient.Write(rdp.WrapTSRequest(makeNTLMNegotiate()))
	require.NoError(t, err)
	chal := make([]byte, 2048)
	n, err := tlsClient.Read(chal)
	require.NoError(t, err)

	auth, _, err := rdp.BuildClientAuthenticate(chal[:n], "administrator", "WORKGROUP", "Password1", pub)
	require.NoError(t, err)
	_, err = tlsClient.Write(auth)
	require.NoError(t, err)
	failure := make([]byte, 64)
	fn, err := tlsClient.Read(failure)
	require.NoError(t, err)
	require.Equal(t, rdp.BuildTSRequestError(rdp.StatusLogonFailure), failure[:fn])
	waitRDPDone(t, done)

	events := waitProduced(t, hp).decoded.([]parsedRDP)
	require.Len(t, events, 8)
	require.Equal(t, "STATUS_LOGON_FAILURE", events[7].Status)
	require.False(t, events[6].NLAAccepted)
}

func TestHandleRDPNTLMVersion(t *testing.T) {
	tlsClient, _, done, hp := startRDPTLS(t, rdpCRHybridOnly)
	_, err := tlsClient.Write(rdp.WrapTSRequest(makeNTLMNegotiate()))
	require.NoError(t, err)
	_, err = tlsClient.Read(make([]byte, 512))
	require.NoError(t, err)
	_, err = tlsClient.Write(rdp.WrapTSRequest(makeNTLMAuthenticate("ACME", "jsmith")))
	require.NoError(t, err)
	_, err = tlsClient.Read(make([]byte, 64))
	require.NoError(t, err)
	waitRDPDone(t, done)

	events := waitProduced(t, hp).decoded.([]parsedRDP)
	require.Equal(t, "anonymous", events[6].NTLMVersion, "empty NtChallengeResponse")
}

func TestHandleRDPCredSSPSPNEGONegotiate(t *testing.T) {
	tlsClient, _, done, hp := startRDPTLS(t, rdpCRHybridOnly)

	// Captured from Ochi event 9f62fb02-056c-4b1d-9cd5-17a7c51923ec.
	raw, err := hex.DecodeString("3059a003020106a1523050304ea04c044a604806062b0601050502a03e303ca00e300c060a2b06010401823702020aa22a04284e544c4d5353500001000000058208e0" +
		"00000000000000000000000000000000" + "0a0039380000000f")
	require.NoError(t, err)
	_, err = tlsClient.Write(raw)
	require.NoError(t, err)

	buf := make([]byte, 1024)
	n, err := tlsClient.Read(buf)
	require.NoError(t, err)
	require.Equal(t, byte(0x30), buf[0])
	require.Contains(t, string(buf[:n]), "NTLMSSP\x00\x02\x00\x00\x00")
	require.Contains(t, string(buf[:n]), "\x0a\x01\x01", "negState accept-incomplete")
	require.NoError(t, tlsClient.Close())

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not finish")
	}
	events := waitProduced(t, hp).decoded.([]parsedRDP)
	require.Equal(t, "NTLMNegotiate", events[4].Command)
	require.True(t, events[4].SPNEGO)
	require.Equal(t, "NTLMChallenge", events[5].Command)
}
