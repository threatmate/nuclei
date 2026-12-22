package smb

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"time"
	"unicode/utf16"

	zgrabsmb "github.com/zmap/zgrab2/lib/smb/smb"
)

// The SMB1 fallback in connectSMBInfoMode reads a server's NativeOS,
// NativeLanMan and primary domain from the reply to a SESSION_SETUP_ANDX
// request. zgrab2 sends that request in its plain (non-extended security)
// form, with no credentials, whatever the server negotiated. Some Samba
// builds crash the connection's worker process on it (Signal 11 in
// reply_sesssetup_and_X), once per scan; others refuse it after negotiating
// extended security, and return no strings.
//
// So this file sends the session setup itself, in the form the server
// negotiated:
//
//   - extended security negotiated: the first leg of an SPNEGO/NTLMSSP
//     session setup, carrying an NTLMSSP NEGOTIATE message. The server answers
//     with its challenge and the same three strings. The exchange stops there:
//     nothing ever authenticates.
//   - extended security not negotiated: zgrab2's plain request, byte for byte,
//     parsed the way zgrab2 parses it, so such a server sees and returns
//     exactly what it did before. The negotiate offers extended security, so
//     only a server that declines it gets this request: Samba with "use
//     spnego = no" or "encrypt passwords = no", for example, and SMB1 stacks
//     that predate extended security.
//   - anything else (an error status, no common dialect, a reply too short to
//     tell): no session setup at all.
//
// Only the SMBLog fields zgrab2's SMB1 path fills are filled: SupportV1,
// Version, NativeOs, NTLM (NativeLanMan) and GroupName (primary domain).
// Templates serialise the whole log, so filling more would change their
// output.

const (
	smb1HeaderLen = 32

	smb1CommandNegotiate    = 0x72
	smb1CommandSessionSetup = 0x73

	smb1Flags2ExtendedSecurity = 0x0800
	smb1Flags2Unicode          = 0x8000

	smb1CapExtendedSecurity = 0x80000000

	// The negotiate response to the NT LM 0.12 dialect carries 17 words.
	smb1NegotiateWordCount = 17
	// The extended security session setup response carries 4 words.
	smb1ExtendedSessionSetupWordCount = 4

	// The NetBIOS session service length field is 17 bits wide.
	smb1MaxMessageLen = 0x1ffff

	smb1Timeout = 10 * time.Second
)

type smb1Security int

const (
	smb1SecurityUnknown smb1Security = iota
	smb1SecurityPlain
	smb1SecurityExtended
)

// getSMBv1Info negotiates SMB1 on conn and reads the session setup strings in
// the form the server negotiated. It returns an error, and no log, only when
// the negotiate reply is not SMB1, as zgrab2 does; every later failure
// returns the log with SupportV1 and Version set and the strings empty.
func getSMBv1Info(conn net.Conn) (*zgrabsmb.SMBLog, error) {
	_ = conn.SetDeadline(time.Now().Add(smb1Timeout))
	defer func() {
		_ = conn.SetDeadline(time.Time{})
	}()

	reply, err := smb1RoundTrip(conn, smb1NegotiateRequest())
	if err != nil {
		return nil, err
	}
	if len(reply) < 4 || string(reply[:4]) != zgrabsmb.ProtocolSmb {
		return nil, errors.New("invalid v1 protocol id")
	}
	log := &zgrabsmb.SMBLog{
		SupportV1: true,
		Version: &zgrabsmb.SMBVersions{
			Major:     1,
			Minor:     0,
			Revision:  0,
			VerString: "SMB 1.0",
		},
	}

	switch smb1NegotiatedSecurity(reply) {
	case smb1SecurityExtended:
		reply, err = smb1RoundTrip(conn, smb1ExtendedSessionSetupRequest())
		if err != nil {
			return log, nil
		}
		parseSMB1ExtendedSessionSetup(reply, log)
	case smb1SecurityPlain:
		reply, err = smb1RoundTrip(conn, smb1PlainSessionSetupRequest())
		if err != nil {
			return log, nil
		}
		parseSMB1PlainSessionSetup(reply, log)
	}
	return log, nil
}

// smb1NegotiatedSecurity reads, from an NT LM 0.12 negotiate response,
// whether the server chose extended security. Either signal counts: the
// CAP_EXTENDED_SECURITY capability or the Flags2 extended security bit.
func smb1NegotiatedSecurity(reply []byte) smb1Security {
	const capabilitiesOffset = smb1HeaderLen + 1 + 19 // WordCount, then 19 bytes of words
	if len(reply) < smb1HeaderLen+1+2*smb1NegotiateWordCount ||
		reply[4] != smb1CommandNegotiate ||
		binary.LittleEndian.Uint32(reply[5:9]) != zgrabsmb.StatusOk ||
		reply[smb1HeaderLen] != smb1NegotiateWordCount {
		return smb1SecurityUnknown
	}
	flags2 := binary.LittleEndian.Uint16(reply[10:12])
	capabilities := binary.LittleEndian.Uint32(reply[capabilitiesOffset : capabilitiesOffset+4])
	if capabilities&smb1CapExtendedSecurity != 0 || flags2&smb1Flags2ExtendedSecurity != 0 {
		return smb1SecurityExtended
	}
	return smb1SecurityPlain
}

// parseSMB1ExtendedSessionSetup fills log from the reply to the first leg of
// an extended security session setup: four words (AndX, Action,
// SecurityBlobLength), then the security blob, padding to an even offset
// when the strings are Unicode, and the strings.
func parseSMB1ExtendedSessionSetup(reply []byte, log *zgrabsmb.SMBLog) {
	const (
		wordsOffset     = smb1HeaderLen + 1
		blobLenOffset   = wordsOffset + 6
		byteCountOffset = wordsOffset + 2*smb1ExtendedSessionSetupWordCount
		bytesOffset     = byteCountOffset + 2
	)
	if !isSMB1Reply(reply, smb1CommandSessionSetup) ||
		len(reply) < bytesOffset ||
		reply[smb1HeaderLen] != smb1ExtendedSessionSetupWordCount {
		return
	}
	blobLen := int(binary.LittleEndian.Uint16(reply[blobLenOffset:]))
	byteCount := int(binary.LittleEndian.Uint16(reply[byteCountOffset:]))
	if bytesOffset+byteCount > len(reply) || blobLen > byteCount {
		return
	}
	data := reply[bytesOffset : bytesOffset+byteCount]
	unicode := binary.LittleEndian.Uint16(reply[10:12])&smb1Flags2Unicode != 0
	stringsOffset := blobLen
	if unicode && (bytesOffset+stringsOffset)%2 == 1 && stringsOffset < len(data) {
		stringsOffset++
	}
	setSMB1Strings(log, decodeSMB1Strings(data[stringsOffset:], unicode))
}

// parseSMB1PlainSessionSetup is zgrab2's LoggedSessionSetupV1 parse, with the
// bounds checks it lacks: skip the header, the words, the byte count and, for
// Unicode strings, one pad byte; decode the rest.
func parseSMB1PlainSessionSetup(reply []byte, log *zgrabsmb.SMBLog) {
	if !isSMB1Reply(reply, smb1CommandSessionSetup) || len(reply) < smb1HeaderLen+1 {
		return
	}
	pad := 0
	unicode := binary.LittleEndian.Uint16(reply[10:12])&smb1Flags2Unicode != 0
	if unicode {
		pad = 1
	}
	body := reply[smb1HeaderLen:]
	skip := int(body[0])*2 + 3 + pad
	if len(body) < skip {
		return
	}
	rest := body[skip:]
	if unicode {
		// zgrab2 decodes nothing from an odd number of bytes, and drops the
		// last byte of the decoded string as the terminator.
		if len(rest)%2 == 1 {
			return
		}
		decoded := decodeUTF16LE(rest)
		if decoded != "" {
			decoded = decoded[:len(decoded)-1]
		}
		setSMB1Strings(log, strings.Split(decoded, "\x00"))
		return
	}
	setSMB1Strings(log, strings.Split(string(rest), "\x00"))
}

func isSMB1Reply(reply []byte, command byte) bool {
	return len(reply) >= smb1HeaderLen && string(reply[:4]) == zgrabsmb.ProtocolSmb && reply[4] == command
}

// decodeSMB1Strings splits null-terminated strings, UTF-16LE when unicode is
// set (an odd trailing byte is ignored) and OEM bytes otherwise.
func decodeSMB1Strings(data []byte, unicode bool) []string {
	var s string
	if unicode {
		s = decodeUTF16LE(data[:len(data)&^1])
	} else {
		s = string(data)
	}
	return strings.Split(s, "\x00")
}

func decodeUTF16LE(data []byte) string {
	u := make([]uint16, len(data)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(data[2*i:])
	}
	return string(utf16.Decode(u))
}

func setSMB1Strings(log *zgrabsmb.SMBLog, fields []string) {
	if len(fields) > 0 {
		log.NativeOs = fields[0]
	}
	if len(fields) > 1 {
		log.NTLM = fields[1]
	}
	if len(fields) > 2 {
		log.GroupName = fields[2]
	}
}

// smb1Header is zgrab2's SMB1 request header: flags case-insensitive and
// canonicalised paths; Flags2 Unicode, NT status codes, extended security,
// long names; TID 0xffff, PID 0xfeff.
func smb1Header(command byte) []byte {
	h := make([]byte, smb1HeaderLen)
	copy(h, zgrabsmb.ProtocolSmb)
	h[4] = command
	h[9] = 0x18
	binary.LittleEndian.PutUint16(h[10:], 0xc843)
	binary.LittleEndian.PutUint16(h[24:], 0xffff)
	binary.LittleEndian.PutUint16(h[26:], 0xfeff)
	return h
}

// smb1NegotiateRequest is zgrab2's: the NT LM 0.12 dialect only.
func smb1NegotiateRequest() []byte {
	req := smb1Header(smb1CommandNegotiate)
	req = append(req, 0) // WordCount
	req = binary.LittleEndian.AppendUint16(req, uint16(len(zgrabsmb.DialectSmb_1_0)))
	return append(req, zgrabsmb.DialectSmb_1_0...)
}

// smb1PlainSessionSetupRequest is zgrab2's plain session setup: 13 words, no
// passwords, no capabilities, no strings.
func smb1PlainSessionSetupRequest() []byte {
	req := smb1Header(smb1CommandSessionSetup)
	req = append(req, 13)            // WordCount
	req = append(req, 0xff, 0, 0, 0) // no AndX command
	req = binary.LittleEndian.AppendUint16(req, 0x1111)
	req = binary.LittleEndian.AppendUint16(req, 10)
	req = append(req, make([]byte, 2+4+2+2+4+4)...) // VcNumber, SessionKey, password lengths, Reserved, Capabilities
	return binary.LittleEndian.AppendUint16(req, 0) // ByteCount
}

// smb1ExtendedSessionSetupRequest is the first leg of an extended security
// session setup: 12 words, a SPNEGO NegTokenInit carrying an NTLMSSP
// NEGOTIATE message, then the client's NativeOS and NativeLanMan.
func smb1ExtendedSessionSetupRequest() []byte {
	const capabilities = smb1CapExtendedSecurity |
		0x80 | // CAP_LEVEL_II_OPLOCKS
		0x40 | // CAP_STATUS32
		0x10 | // CAP_NT_SMBS
		0x04 // CAP_UNICODE
	blob := spnegoNTLMSSPNegotiate()
	req := smb1Header(smb1CommandSessionSetup)
	req = append(req, 12)            // WordCount
	req = append(req, 0xff, 0, 0, 0) // no AndX command
	req = binary.LittleEndian.AppendUint16(req, 0x1111)
	req = binary.LittleEndian.AppendUint16(req, 10)
	req = binary.LittleEndian.AppendUint16(req, 1) // VcNumber
	req = binary.LittleEndian.AppendUint32(req, 0) // SessionKey
	req = binary.LittleEndian.AppendUint16(req, uint16(len(blob)))
	req = binary.LittleEndian.AppendUint32(req, 0) // Reserved
	req = binary.LittleEndian.AppendUint32(req, capabilities)
	data := append([]byte{}, blob...)
	if (len(req)+2+len(data))%2 == 1 {
		data = append(data, 0) // align the Unicode strings
	}
	data = append(data, utf16z("Unix")...)
	data = append(data, utf16z("Samba")...)
	req = binary.LittleEndian.AppendUint16(req, uint16(len(data)))
	return append(req, data...)
}

// spnegoNTLMSSPNegotiate is a GSS-API SPNEGO NegTokenInit offering NTLMSSP,
// with an NTLMSSP NEGOTIATE message as its mechToken.
func spnegoNTLMSSPNegotiate() []byte {
	const negotiateFlags = 0x80000000 | // NEGOTIATE_56
		0x20000000 | // NEGOTIATE_128
		0x00080000 | // EXTENDED_SESSIONSECURITY
		0x00008000 | // ALWAYS_SIGN
		0x00000200 | // NTLM
		0x00000004 | // REQUEST_TARGET
		0x00000002 | // OEM
		0x00000001 // UNICODE
	ntlm := []byte("NTLMSSP\x00")
	ntlm = binary.LittleEndian.AppendUint32(ntlm, 1) // NEGOTIATE
	ntlm = binary.LittleEndian.AppendUint32(ntlm, negotiateFlags)
	ntlm = append(ntlm, make([]byte, 16)...) // empty domain and workstation
	ntlmsspOID := derTLV(0x06, []byte{0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a})
	negTokenInit := derTLV(0x30, append(
		derTLV(0xa0, derTLV(0x30, ntlmsspOID)), // mechTypes
		derTLV(0xa2, derTLV(0x04, ntlm))...,    // mechToken
	))
	spnegoOID := derTLV(0x06, []byte{0x2b, 0x06, 0x01, 0x05, 0x05, 0x02})
	return derTLV(0x60, append(spnegoOID, derTLV(0xa0, negTokenInit)...))
}

// derTLV encodes a DER tag, length and value, for values under 64 KiB.
func derTLV(tag byte, value []byte) []byte {
	n := len(value)
	var out []byte
	switch {
	case n < 0x80:
		out = []byte{tag, byte(n)}
	case n < 0x100:
		out = []byte{tag, 0x81, byte(n)}
	default:
		out = []byte{tag, 0x82, byte(n >> 8), byte(n)}
	}
	return append(out, value...)
}

func utf16z(s string) []byte {
	var b []byte
	for _, r := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, r)
	}
	return append(b, 0, 0)
}

// smb1RoundTrip sends msg in a NetBIOS session message and reads one reply.
func smb1RoundTrip(conn net.Conn, msg []byte) ([]byte, error) {
	frame := make([]byte, 4, 4+len(msg))
	binary.BigEndian.PutUint32(frame, uint32(len(msg)))
	if _, err := conn.Write(append(frame, msg...)); err != nil {
		return nil, err
	}
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(header)
	if size > smb1MaxMessageLen || size < 4 {
		return nil, errors.New("invalid netbios session message")
	}
	reply := make([]byte, size)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, err
	}
	return reply, nil
}
