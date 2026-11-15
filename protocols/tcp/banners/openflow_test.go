package banners

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func fixedOpenflowXID(t *testing.T) {
	orig := openflowXID
	openflowXID = func() uint32 { return 0x1a2b3c4d }
	t.Cleanup(func() { openflowXID = orig })
}

func TestForPayloadOpenFlowHello13(t *testing.T) {
	fixedOpenflowXID(t)
	// Shodan, tcp/6633: bare OpenFlow 1.3 HELLO
	resp, ok := ForPayload([]byte{0x04, 0x00, 0x00, 0x08, 0xff, 0xff, 0xff, 0xff})
	require.True(t, ok)
	require.Equal(t, Response{
		Name: "openflow-hello",
		Data: []byte{
			// HELLO 1.3, length 16, version bitmap {1.0, 1.3}
			0x04, 0x00, 0x00, 0x10, 0x1a, 0x2b, 0x3c, 0x4d,
			0x00, 0x01, 0x00, 0x08, 0x00, 0x00, 0x00, 0x12,
			// FEATURES_REQUEST 1.3
			0x04, 0x05, 0x00, 0x08, 0x1a, 0x2b, 0x3c, 0x4e,
		},
	}, resp)
}

func TestForPayloadOpenFlowHelloNegotiates(t *testing.T) {
	fixedOpenflowXID(t)
	for _, tc := range []struct {
		name    string
		hello   []byte
		version byte
	}{
		{"1.0 header", []byte{0x01, 0x00, 0x00, 0x08, 0, 0, 0, 1}, 0x01},
		{"1.5 header", []byte{0x06, 0x00, 0x00, 0x08, 0, 0, 0, 1}, 0x04},
		{"bitmap 1.0 only", []byte{
			0x06, 0x00, 0x00, 0x10, 0, 0, 0, 1,
			0x00, 0x01, 0x00, 0x08, 0x00, 0x00, 0x00, 0x02,
		}, 0x01},
	} {
		resp, ok := ForPayload(tc.hello)
		require.True(t, ok, tc.name)
		require.Equal(t, "openflow-hello", resp.Name, tc.name)
		require.Len(t, resp.Data, 24, tc.name)
		require.Equal(t, []byte{tc.version, 0x05, 0x00, 0x08}, resp.Data[16:20], tc.name)
	}
}

func TestForPayloadOpenFlowHelloFailed(t *testing.T) {
	fixedOpenflowXID(t)
	// a bitmap offering only 1.2 shares no version with {1.0, 1.3}
	resp, ok := ForPayload([]byte{
		0x03, 0x00, 0x00, 0x10, 0, 0, 0, 7,
		0x00, 0x01, 0x00, 0x08, 0x00, 0x00, 0x00, 0x08,
	})
	require.True(t, ok)
	require.Equal(t, "openflow-hello-failed", resp.Name)
	require.True(t, resp.Close)
	errMsg := resp.Data[16:]
	require.Equal(t, []byte{0x03, 0x01}, errMsg[:2])
	require.Equal(t, len(errMsg), int(errMsg[2])<<8|int(errMsg[3]))
	require.Equal(t, []byte{0, 0, 0, 7, 0, 0, 0, 0}, errMsg[4:12])
}

func TestForPayloadOpenFlowEcho(t *testing.T) {
	resp, ok := ForPayload([]byte{0x04, 0x02, 0x00, 0x0a, 0, 0, 0, 9, 0xab, 0xcd})
	require.True(t, ok)
	require.Equal(t, Response{
		Name: "openflow-echo",
		Data: []byte{0x04, 0x03, 0x00, 0x0a, 0, 0, 0, 9, 0xab, 0xcd},
	}, resp)
}

func TestForPayloadOpenFlowPipelined(t *testing.T) {
	fixedOpenflowXID(t)
	// FEATURES_REPLY (no answer) then ECHO_REQUEST
	resp, ok := ForPayload([]byte{
		0x04, 0x06, 0x00, 0x08, 0, 0, 0, 1,
		0x04, 0x02, 0x00, 0x08, 0, 0, 0, 2,
	})
	require.True(t, ok)
	require.Equal(t, Response{
		Name: "openflow-echo",
		Data: []byte{0x04, 0x03, 0x00, 0x08, 0, 0, 0, 2},
	}, resp)
}

func TestForPayloadOpenFlowRejects(t *testing.T) {
	for _, data := range [][]byte{
		{0x04, 0x00, 0x00, 0x08, 0xff, 0xff, 0xff},             // short
		{0x04, 0x00, 0x00, 0x08, 0xff, 0xff, 0xff, 0xff, 0x0a}, // trailing byte
		{0x07, 0x00, 0x00, 0x08, 0, 0, 0, 0},                   // unknown version
		{0x04, 0x00, 0x00, 0x09, 0, 0, 0, 0},                   // length past data
		{0x04, 0x00, 0x00, 0x04, 0, 0, 0, 0},                   // length below header
		{0x04, 0x06, 0x00, 0x08, 0, 0, 0, 0},                   // nothing to answer
	} {
		resp, ok := ForPayload(data)
		require.False(t, ok && len(resp.Name) >= 8 && resp.Name[:8] == "openflow", "%x", data)
	}
}

func TestForPortOpenFlow(t *testing.T) {
	for _, port := range []uint16{6633, 6653} {
		resp, ok := ForPort(port)
		require.True(t, ok)
		require.Equal(t, Response{Name: "openflow", NoReply: true}, resp)
	}
}
