package protocols

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"net"
	"testing"
	"time"

	"github.com/mushorg/glutton/connection"
	"github.com/mushorg/glutton/rules"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

// tlsFirstCredSSPNegotiate is the 57-byte CredSSP TSRequest (version 6, bare
// NTLM Negotiate) a Shodan TLS-first RDP probe sent on tcp/3388 right after
// the catch-all's TLS handshake; the catch-all answered it with random bytes.
// Rebuilt from the captured DER prefix with a standard 40-byte Negotiate.
var tlsFirstCredSSPNegotiate, _ = hex.DecodeString("3037a003020106a130302e302ca02a0428" +
	"4e544c4d5353500001000000978208e2000000000000000000000000000000000601b11d0000000f")

// dispatchCatchAllTLS serves one connection through the catch-all ("tcp"
// target) on port, completes a TLS handshake, writes msg inside the tunnel and
// returns the first reply record plus the single produced event.
func dispatchCatchAllTLS(t *testing.T, port uint16, msg []byte) ([]byte, httpsProduced) {
	t.Helper()
	t.Chdir(t.TempDir())
	prev := viper.Get("max_tcp_payload")
	viper.Set("max_tcp_payload", 4096)
	t.Cleanup(func() { viper.Set("max_tcp_payload", prev) })

	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()

	hp := &httpsHoneypot{events: make(chan httpsProduced, 4)}
	handler := MapTCPProtocolHandlers(nopLogger{}, hp)["tcp"]
	require.NotNil(t, handler)
	md := connection.Metadata{TargetPort: port, Rule: &rules.Rule{Target: "tcp"}}
	done := make(chan error, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			done <- err
			return
		}
		done <- handler(context.Background(), conn, md)
	}()

	conn, err := net.Dial("tcp", l.Addr().String())
	require.NoError(t, err)
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12}) //nolint:gosec // test client for a self-signed cert
	require.NoError(t, tc.Handshake())
	_, err = tc.Write(msg)
	require.NoError(t, err)
	buf := make([]byte, 4096)
	n, err := tc.Read(buf)
	require.NoError(t, err)
	require.NoError(t, tc.Close())

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not finish")
	}
	var ev httpsProduced
	select {
	case ev = <-hp.events:
	case <-time.After(5 * time.Second):
		t.Fatal("no event produced")
	}
	select {
	case extra := <-hp.events:
		t.Fatalf("expected a single produced event, got another: %+v", extra)
	case <-time.After(100 * time.Millisecond):
	}
	return buf[:n], ev
}

// TestCatchAllTLSCredSSPNegotiateReachesRDP: a TLS-first NLA client on a port
// without an rdp rule gets the RDP handler's NTLM Challenge, not random bytes.
func TestCatchAllTLSCredSSPNegotiateReachesRDP(t *testing.T) {
	reply, ev := dispatchCatchAllTLS(t, 3388, tlsFirstCredSSPNegotiate)
	require.Equal(t, byte(0x30), reply[0], "TSRequest is a DER SEQUENCE")
	idx := bytes.Index(reply, []byte("NTLMSSP\x00\x02\x00\x00\x00"))
	require.GreaterOrEqual(t, idx, 0, "reply carries an NTLM Challenge")

	require.Equal(t, "rdp", ev.protocol)
	require.NotNil(t, ev.md.TLS)
	require.Equal(t, []string{"tcp", "tls", "rdp"}, ev.md.Stack("tcp", "rdp"))
	require.Len(t, ev.decoded, 2)
	require.Equal(t, "read", ev.decoded[0]["direction"])
	require.Equal(t, "NTLMNegotiate", ev.decoded[0]["command"])
	require.Equal(t, "write", ev.decoded[1]["direction"])
	require.Equal(t, "NTLMChallenge", ev.decoded[1]["command"])
}

// TestCatchAllTLSUnknownDataStaysCatchAll: other data inside the tunnel keeps
// the catch-all's random reply.
func TestCatchAllTLSUnknownDataStaysCatchAll(t *testing.T) {
	_, ev := dispatchCatchAllTLS(t, 3388, []byte("0\x01\x02\x03\x04\x05"))
	require.Equal(t, "tcp", ev.protocol)
	require.Len(t, ev.decoded, 4)
	require.Equal(t, "tls-clienthello", ev.decoded[0]["command"])
	require.Equal(t, "tls-handshake", ev.decoded[1]["status"])
	require.Equal(t, "random", ev.decoded[3]["status"])
}
