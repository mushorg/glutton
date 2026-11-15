package rdp

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
)

// tlsFirstNegotiateHex is the 57-byte CredSSP TSRequest (version 6, bare NTLM
// Negotiate) a Shodan TLS-first RDP probe sent on tcp/3388 right after the
// catch-all's TLS handshake. Rebuilt from the captured DER prefix with a
// standard 40-byte Negotiate (flags e2088297, version 6.1.7601).
const tlsFirstNegotiateHex = "3037a003020106a130302e302ca02a0428" +
	"4e544c4d5353500001000000978208e2000000000000000000000000000000000601b11d0000000f"

func TestLooksLikeCredSSPNegotiate(t *testing.T) {
	negotiate, err := hex.DecodeString(tlsFirstNegotiateHex)
	require.NoError(t, err)
	require.Len(t, negotiate, 57)
	require.True(t, LooksLikeCredSSPNegotiate(negotiate))
	require.Equal(t, NTLMMsgNegotiate, ParseCredSSP(negotiate).NTLMType)

	authenticate := make([]byte, 64)
	copy(authenticate, "NTLMSSP\x00\x03")
	for name, data := range map[string][]byte{
		"truncated":    negotiate[:20],
		"no token":     {0x30, 0x03, 0x02, 0x01, 0x06},
		"authenticate": WrapTSRequest(authenticate),
		"http":         []byte("GET / HTTP/1.1\r\n\r\n"),
		"digits":       []byte("0\r\n"),
		"empty":        nil,
	} {
		require.False(t, LooksLikeCredSSPNegotiate(data), name)
	}
}
