package smb

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

func smb2Header(cmd uint16) []byte {
	h := make([]byte, smb2HeaderSize)
	h[0] = 0xfe
	copy(h[1:4], []byte("SMB"))
	binary.LittleEndian.PutUint16(h[4:6], smb2HeaderSize)
	binary.LittleEndian.PutUint16(h[12:14], cmd)
	return h
}

// smb2Negotiate311GMAC is a synthetic Windows-style SMB 3.1.1 NEGOTIATE that
// offers AES-GMAC and MULTI_CHANNEL. Fixtures are derived from MS-SMB2, not a
// packet capture.
func smb2Negotiate311GMAC() []byte {
	dialects := []uint16{0x0202, 0x0210, 0x0300, 0x0302, 0x0311}
	body := make([]byte, smb2NegotiateReqSize+len(dialects)*2)
	binary.LittleEndian.PutUint16(body[0:2], smb2NegotiateReqSize)
	binary.LittleEndian.PutUint16(body[2:4], uint16(len(dialects)))
	binary.LittleEndian.PutUint16(body[4:6], 0x0001)     // signing enabled
	caps := uint32(0x00000004 | 0x00000008 | 0x00000040) // LARGE_MTU | MULTI_CHANNEL | ENCRYPTION
	binary.LittleEndian.PutUint32(body[8:12], caps)
	for i, d := range dialects {
		binary.LittleEndian.PutUint16(body[smb2NegotiateReqSize+i*2:], d)
	}
	pdu := append(smb2Header(SMB2CmdNegotiate), body...)
	for len(pdu)%8 != 0 {
		pdu = append(pdu, 0)
	}
	ctxOff := len(pdu)
	binary.LittleEndian.PutUint32(pdu[smb2HeaderSize+28:smb2HeaderSize+32], uint32(ctxOff))
	binary.LittleEndian.PutUint16(pdu[smb2HeaderSize+32:smb2HeaderSize+34], 2)

	// PREAUTH_INTEGRITY_CAPABILITIES (SHA-512, 32-byte salt).
	preauth := make([]byte, 8+38)
	binary.LittleEndian.PutUint16(preauth[0:2], 0x0001)
	binary.LittleEndian.PutUint16(preauth[2:4], 38)
	binary.LittleEndian.PutUint16(preauth[8:10], 1)
	binary.LittleEndian.PutUint16(preauth[10:12], 32)
	binary.LittleEndian.PutUint16(preauth[12:14], 0x0001)
	pdu = append(pdu, preauth...)
	for len(pdu)%8 != 0 {
		pdu = append(pdu, 0)
	}

	// SIGNING_CAPABILITIES: AES-GMAC, AES-CMAC, HMAC-SHA256.
	algs := []uint16{0x0002, 0x0001, 0x0000}
	signData := make([]byte, 2+len(algs)*2)
	binary.LittleEndian.PutUint16(signData[0:2], uint16(len(algs)))
	for i, a := range algs {
		binary.LittleEndian.PutUint16(signData[2+i*2:], a)
	}
	sign := make([]byte, 8+len(signData))
	binary.LittleEndian.PutUint16(sign[0:2], smb2ContextSigning)
	binary.LittleEndian.PutUint16(sign[2:4], uint16(len(signData)))
	copy(sign[8:], signData)
	return append(pdu, sign...)
}

func smb2Negotiate202() []byte {
	body := make([]byte, smb2NegotiateReqSize+2)
	binary.LittleEndian.PutUint16(body[0:2], smb2NegotiateReqSize)
	binary.LittleEndian.PutUint16(body[2:4], 1)
	binary.LittleEndian.PutUint16(body[smb2NegotiateReqSize:], 0x0202)
	return append(smb2Header(SMB2CmdNegotiate), body...)
}

func smb2SessionSetupBinding() []byte {
	body := make([]byte, 24)
	binary.LittleEndian.PutUint16(body[0:2], 25)
	body[2] = smb2SessionFlagBinding
	return append(smb2Header(SMB2CmdSessionSetup), body...)
}

func TestParseSMB2Negotiate311GMAC(t *testing.T) {
	info, ok := ParseSMB2Negotiate(smb2Negotiate311GMAC())
	require.True(t, ok)
	require.Equal(t, []string{"2.0.2", "2.1", "3.0", "3.0.2", "3.1.1"}, info.Dialects)
	require.Equal(t, []string{"AES-GMAC", "AES-CMAC", "HMAC-SHA256"}, info.SigningAlgorithms)
	require.Equal(t, []string{"LARGE_MTU", "MULTI_CHANNEL", "ENCRYPTION"}, info.Capabilities)
}

func TestParseSMB2Negotiate202NoSigningContext(t *testing.T) {
	info, ok := ParseSMB2Negotiate(smb2Negotiate202())
	require.True(t, ok)
	require.Equal(t, []string{"2.0.2"}, info.Dialects)
	require.Empty(t, info.SigningAlgorithms)
	require.Empty(t, info.Capabilities)
}

func TestParseSMB2NegotiateTruncatedBody(t *testing.T) {
	_, ok := ParseSMB2Negotiate(smb2Header(SMB2CmdNegotiate))
	require.False(t, ok)
}

func TestParseSMB2NegotiateTruncatedContextsKeepsDialects(t *testing.T) {
	pdu := smb2Negotiate311GMAC()
	// Cut inside the signing context; dialects and capabilities still parse.
	cut := pdu[:len(pdu)-4]
	info, ok := ParseSMB2Negotiate(cut)
	require.True(t, ok)
	require.Contains(t, info.Dialects, "3.1.1")
	require.Contains(t, info.Capabilities, "MULTI_CHANNEL")
	require.Empty(t, info.SigningAlgorithms)
}

func TestParseSMB2NegotiateCapsDialectCount(t *testing.T) {
	body := make([]byte, smb2NegotiateReqSize+2)
	binary.LittleEndian.PutUint16(body[0:2], smb2NegotiateReqSize)
	binary.LittleEndian.PutUint16(body[2:4], 1000)
	binary.LittleEndian.PutUint16(body[smb2NegotiateReqSize:], 0x0311)
	_, ok := ParseSMB2Negotiate(append(smb2Header(SMB2CmdNegotiate), body...))
	require.False(t, ok, "capped dialect list still needs 16 dialect words")
}

func TestParseSMB2SessionFlagsBinding(t *testing.T) {
	require.Equal(t, []string{"BINDING"}, ParseSMB2SessionFlags(smb2SessionSetupBinding()))
}

func TestParseSMB2SessionFlagsNone(t *testing.T) {
	body := make([]byte, 24)
	binary.LittleEndian.PutUint16(body[0:2], 25)
	require.Empty(t, ParseSMB2SessionFlags(append(smb2Header(SMB2CmdSessionSetup), body...)))
}

func TestDescribeSMB2UnknownDialect(t *testing.T) {
	body := make([]byte, smb2NegotiateReqSize+2)
	binary.LittleEndian.PutUint16(body[0:2], smb2NegotiateReqSize)
	binary.LittleEndian.PutUint16(body[2:4], 1)
	binary.LittleEndian.PutUint16(body[smb2NegotiateReqSize:], 0x02aa)
	ev := describeSMB2(append(smb2Header(SMB2CmdNegotiate), body...), "SMB2_NEGOTIATE")
	require.Equal(t, []string{"0x02aa"}, ev.Dialects)
}

func TestSMB2NegotiateReplyUnchanged(t *testing.T) {
	req := smb2Negotiate311GMAC()
	name, resp, ok := MakeSMB2Reply(req, [8]byte{})
	require.True(t, ok)
	require.Equal(t, "SMB2_NEGOTIATE", name)
	require.Equal(t, uint16(0x0202), binary.LittleEndian.Uint16(resp[64+4:64+6]))
}
