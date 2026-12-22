package smb

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
	zgrabsmb "github.com/zmap/zgrab2/lib/smb/smb"
)

// A canned SMB1 server: it answers the negotiate with negotiateReply and a
// session setup with sessionReply(request), and records every request.

type cannedSMB1 struct {
	negotiateReply []byte
	sessionReply   func(request []byte) []byte

	mu       sync.Mutex
	requests [][]byte
}

func (s *cannedSMB1) serve(conn net.Conn) {
	defer func() {
		_ = conn.Close()
	}()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	for {
		request, err := readFrame(conn)
		if err != nil {
			return
		}
		s.mu.Lock()
		s.requests = append(s.requests, request)
		s.mu.Unlock()
		var reply []byte
		switch {
		case len(request) < 5 || string(request[:4]) != zgrabsmb.ProtocolSmb:
			return // not SMB1: an SMB1-only server drops the connection
		case request[4] == smb1CommandNegotiate:
			reply = s.negotiateReply
		case request[4] == smb1CommandSessionSetup && s.sessionReply != nil:
			reply = s.sessionReply(request)
		}
		if reply == nil {
			return
		}
		if err := writeFrame(conn, reply); err != nil {
			return
		}
	}
}

func (s *cannedSMB1) recorded() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]byte(nil), s.requests...)
}

// sessionSetups returns the WordCount of every session setup received.
func (s *cannedSMB1) sessionSetups() []int {
	var out []int
	for _, r := range s.recorded() {
		if len(r) > smb1HeaderLen && r[4] == smb1CommandSessionSetup {
			out = append(out, int(r[smb1HeaderLen]))
		}
	}
	return out
}

// run sends one getSMBv1Info exchange over a pipe to the server.
func (s *cannedSMB1) run(t *testing.T) (*zgrabsmb.SMBLog, error) {
	t.Helper()
	return s.runWith(t, getSMBv1Info)
}

func (s *cannedSMB1) runWith(t *testing.T, probe func(net.Conn) (*zgrabsmb.SMBLog, error)) (*zgrabsmb.SMBLog, error) {
	t.Helper()
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.serve(server)
	}()
	log, err := probe(client)
	_ = client.Close()
	<-done
	return log, err
}

func readFrame(conn net.Conn) ([]byte, error) {
	var size uint32
	if err := binary.Read(conn, binary.BigEndian, &size); err != nil {
		return nil, err
	}
	if size > smb1MaxMessageLen {
		return nil, errors.New("frame too large")
	}
	b := make([]byte, size)
	_, err := io.ReadFull(conn, b)
	return b, err
}

func writeFrame(conn net.Conn, b []byte) error {
	if err := binary.Write(conn, binary.BigEndian, uint32(len(b))); err != nil {
		return err
	}
	_, err := conn.Write(b)
	return err
}

func replyHeader(command byte, status uint32, flags2 uint16) []byte {
	h := make([]byte, smb1HeaderLen)
	copy(h, zgrabsmb.ProtocolSmb)
	h[4] = command
	binary.LittleEndian.PutUint32(h[5:], status)
	h[9] = 0x88 // reply, canonicalised paths
	binary.LittleEndian.PutUint16(h[10:], flags2)
	return h
}

const (
	flags2UnicodeReply = 0xc001 // Unicode, NT status, long names
	flags2OEMReply     = 0x4001 // NT status, long names
)

// negotiateReply is an NT LM 0.12 negotiate response. A server that chose
// extended security sets CAP_EXTENDED_SECURITY (capExt), sets the Flags2 bit
// (flags2Ext), and carries a GUID and security blob instead of a challenge.
func negotiateReply(capExt, flags2Ext bool) []byte {
	flags2 := uint16(flags2UnicodeReply)
	caps := uint32(0x0000f3fd)
	if flags2Ext {
		flags2 |= smb1Flags2ExtendedSecurity
	}
	if capExt {
		caps |= smb1CapExtendedSecurity
	}
	r := replyHeader(smb1CommandNegotiate, zgrabsmb.StatusOk, flags2)
	r = append(r, smb1NegotiateWordCount)
	r = binary.LittleEndian.AppendUint16(r, 0)     // DialectIndex
	r = append(r, 3)                               // SecurityMode
	r = binary.LittleEndian.AppendUint16(r, 50)    // MaxMpxCount
	r = binary.LittleEndian.AppendUint16(r, 1)     // MaxNumberVcs
	r = binary.LittleEndian.AppendUint32(r, 16644) // MaxBufferSize
	r = binary.LittleEndian.AppendUint32(r, 65536) // MaxRawSize
	r = binary.LittleEndian.AppendUint32(r, 0)     // SessionKey
	r = binary.LittleEndian.AppendUint32(r, caps)
	r = binary.LittleEndian.AppendUint64(r, 0) // SystemTime
	r = binary.LittleEndian.AppendUint16(r, 0) // ServerTimeZone
	var data []byte
	if capExt || flags2Ext {
		r = append(r, 0) // ChallengeLength
		data = append(make([]byte, 16), spnegoNTLMSSPNegotiate()...)
	} else {
		r = append(r, 8)
		data = append(make([]byte, 8), utf16z("LAB")...)
	}
	r = binary.LittleEndian.AppendUint16(r, uint16(len(data)))
	return append(r, data...)
}

func smbStrings(unicode bool, fields ...string) []byte {
	var b []byte
	for _, f := range fields {
		if unicode {
			b = append(b, utf16z(f)...)
		} else {
			b = append(b, f...)
			b = append(b, 0)
		}
	}
	return b
}

// extendedSessionReply is the server's challenge leg: 4 words, a security
// blob of blobLen bytes, padding when Unicode needs it, and the strings.
func extendedSessionReply(unicode bool, blobLen int, fields ...string) []byte {
	flags2 := uint16(flags2OEMReply | smb1Flags2ExtendedSecurity)
	if unicode {
		flags2 = flags2UnicodeReply | smb1Flags2ExtendedSecurity
	}
	r := replyHeader(smb1CommandSessionSetup, zgrabsmb.StatusMoreProcessingRequired, flags2)
	r = append(r, smb1ExtendedSessionSetupWordCount, 0xff, 0)
	r = binary.LittleEndian.AppendUint16(r, 0) // AndXOffset
	r = binary.LittleEndian.AppendUint16(r, 0) // Action
	r = binary.LittleEndian.AppendUint16(r, uint16(blobLen))
	data := make([]byte, blobLen)
	for i := range data {
		data[i] = byte(0xa1 + i) // never a null, so a mis-parse shows
	}
	if unicode && (len(r)+2+len(data))%2 == 1 {
		data = append(data, 0)
	}
	data = append(data, smbStrings(unicode, fields...)...)
	r = binary.LittleEndian.AppendUint16(r, uint16(len(data)))
	return append(r, data...)
}

// plainSessionReply is the reply to a plain session setup: 3 words, one pad
// byte when Unicode, and the strings.
func plainSessionReply(unicode bool, fields ...string) []byte {
	flags2 := uint16(flags2OEMReply)
	if unicode {
		flags2 = flags2UnicodeReply
	}
	r := replyHeader(smb1CommandSessionSetup, zgrabsmb.StatusOk, flags2)
	r = append(r, 3, 0xff, 0)
	r = binary.LittleEndian.AppendUint16(r, 0) // AndXOffset
	r = binary.LittleEndian.AppendUint16(r, 1) // Action: guest
	var data []byte
	if unicode {
		data = append(data, 0)
	}
	data = append(data, smbStrings(unicode, fields...)...)
	r = binary.LittleEndian.AppendUint16(r, uint16(len(data)))
	return append(r, data...)
}

// crashOnPlain answers the extended form with reply and drops the connection
// on the plain form, as the Samba builds that crash do.
func crashOnPlain(reply []byte) func([]byte) []byte {
	return func(request []byte) []byte {
		if request[smb1HeaderLen] != 12 {
			return nil
		}
		return reply
	}
}

func smb1Log(nativeOS, lanman, domain string) *zgrabsmb.SMBLog {
	return &zgrabsmb.SMBLog{
		SupportV1: true,
		Version:   &zgrabsmb.SMBVersions{Major: 1, VerString: "SMB 1.0"},
		NativeOs:  nativeOS,
		NTLM:      lanman,
		GroupName: domain,
	}
}

func TestGetSMBv1InfoSendsExtendedSessionSetupWhenNegotiated(t *testing.T) {
	for _, tc := range []struct {
		name      string
		capExt    bool
		flags2Ext bool
		unicode   bool
		blobLen   int
	}{
		{"capability and flag, unicode, even blob", true, true, true, 196},
		{"capability and flag, unicode, odd blob", true, true, true, 195},
		{"capability only, unicode", true, false, true, 196},
		{"flag only, unicode", false, true, true, 196},
		{"capability and flag, OEM, odd blob", true, true, false, 195},
		{"capability and flag, OEM, even blob", true, true, false, 196},
		{"capability and flag, unicode, empty blob", true, true, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := &cannedSMB1{
				negotiateReply: negotiateReply(tc.capExt, tc.flags2Ext),
				sessionReply:   crashOnPlain(extendedSessionReply(tc.unicode, tc.blobLen, "Windows 6.1", "Samba 4.15.13-Ubuntu", "LAB")),
			}
			log, err := server.run(t)
			require.NoError(t, err)
			require.Equal(t, smb1Log("Windows 6.1", "Samba 4.15.13-Ubuntu", "LAB"), log)
			require.Equal(t, []int{12}, server.sessionSetups(), "one extended session setup and no plain one")

			request := server.recorded()[1]
			require.Equal(t, uint32(smb1CapExtendedSecurity), binary.LittleEndian.Uint32(request[smb1HeaderLen+1+20:])&smb1CapExtendedSecurity)
			require.Contains(t, string(request), "NTLMSSP\x00\x01\x00\x00\x00", "an NTLMSSP NEGOTIATE, never an AUTHENTICATE")
		})
	}
}

func TestGetSMBv1InfoExtendedReplyWithoutDomain(t *testing.T) {
	server := &cannedSMB1{
		negotiateReply: negotiateReply(true, true),
		sessionReply:   crashOnPlain(extendedSessionReply(true, 10, "Unix", "Samba 3.6.25")),
	}
	log, err := server.run(t)
	require.NoError(t, err)
	require.Equal(t, smb1Log("Unix", "Samba 3.6.25", ""), log)
}

// A server that did not negotiate extended security gets zgrab2's plain
// request, byte for byte, and the same log zgrab2 builds from its reply.
func TestGetSMBv1InfoPlainServerMatchesZgrab(t *testing.T) {
	for _, tc := range []struct {
		name   string
		reply  []byte
		expect *zgrabsmb.SMBLog
	}{
		{"unicode", plainSessionReply(true, "Unix", "Samba 3.0.37", "LAB"), smb1Log("Unix", "Samba 3.0.37", "LAB")},
		{"OEM", plainSessionReply(false, "Unix", "Samba 3.0.37", "LAB"), smb1Log("Unix", "Samba 3.0.37", "LAB")},
		{"unicode, non-ASCII domain", plainSessionReply(true, "Unix", "Samba 3.0.37", "ÉQUIPE"), nil},
		{"unicode, odd byte count", append(plainSessionReply(true, "Unix", "Samba"), 0x41), smb1Log("", "", "")},
		{"no strings", plainSessionReply(true), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ours := &cannedSMB1{negotiateReply: negotiateReply(false, false), sessionReply: func([]byte) []byte { return tc.reply }}
			theirs := &cannedSMB1{negotiateReply: negotiateReply(false, false), sessionReply: func([]byte) []byte { return tc.reply }}

			got, err := ours.run(t)
			require.NoError(t, err)
			want, err := theirs.runWith(t, func(c net.Conn) (*zgrabsmb.SMBLog, error) { return getSMBInfo(c, true, true) })
			require.NoError(t, err)

			require.Equal(t, want, got)
			if tc.expect != nil {
				require.Equal(t, tc.expect, got)
			}
			require.Equal(t, theirs.recorded(), ours.recorded(), "the same bytes as zgrab2")
			require.Equal(t, []int{13}, ours.sessionSetups())
		})
	}
}

func TestGetSMBv1InfoSendsNoSessionSetupWhenSecurityIsUnclear(t *testing.T) {
	good := negotiateReply(true, true)
	errorStatus := append([]byte{}, good...)
	binary.LittleEndian.PutUint32(errorStatus[5:], 0xc0000002)
	wrongCommand := append([]byte{}, good...)
	wrongCommand[4] = smb1CommandSessionSetup
	noDialect := replyHeader(smb1CommandNegotiate, zgrabsmb.StatusOk, flags2UnicodeReply)
	noDialect = append(noDialect, 1, 0xff, 0xff, 0, 0)
	wrongWordCount := append([]byte{}, good...)
	wrongWordCount[smb1HeaderLen] = 16
	for name, reply := range map[string][]byte{
		"error status":           errorStatus,
		"wrong command":          wrongCommand,
		"no common dialect":      noDialect,
		"word count 16":          wrongWordCount,
		"header only":            good[:smb1HeaderLen],
		"capabilities cut short": good[:smb1HeaderLen+1+20],
		"words cut short":        good[:smb1HeaderLen+1+2*smb1NegotiateWordCount-1],
		"magic only":             []byte(zgrabsmb.ProtocolSmb),
	} {
		t.Run(name, func(t *testing.T) {
			server := &cannedSMB1{negotiateReply: reply, sessionReply: func([]byte) []byte { return plainSessionReply(true, "x", "y") }}
			log, err := server.run(t)
			require.NoError(t, err)
			require.Equal(t, smb1Log("", "", ""), log)
			require.Empty(t, server.sessionSetups())
		})
	}
}

func TestGetSMBv1InfoFailsWhenTheServerIsNotSMB1(t *testing.T) {
	smb2 := append([]byte(zgrabsmb.ProtocolSmb2), make([]byte, 60)...)
	for name, reply := range map[string][]byte{
		"SMB2 reply":  smb2,
		"short reply": {0xff, 'S'},
		"garbage":     []byte("HTTP/1.1 400 Bad Request\r\n"),
	} {
		t.Run(name, func(t *testing.T) {
			server := &cannedSMB1{negotiateReply: reply}
			log, err := server.run(t)
			require.Error(t, err)
			require.Nil(t, log)
		})
	}
}

func TestGetSMBv1InfoRefusesOversizedFrames(t *testing.T) {
	client, server := net.Pipe()
	go func() {
		defer func() {
			_ = server.Close()
		}()
		if _, err := readFrame(server); err != nil {
			return
		}
		_, _ = server.Write([]byte{0x00, 0xff, 0xff, 0xff}) // 16 MiB claimed
	}()
	log, err := getSMBv1Info(client)
	_ = client.Close()
	require.ErrorContains(t, err, "invalid netbios session message", "refused from the length alone, before reading")
	require.Nil(t, log)
}

// Truncated, inflated and random replies never panic and never yield more
// than the fields the reply really carries.
func TestSMB1ParsersSurviveMalformedReplies(t *testing.T) {
	valid := map[string]struct {
		reply []byte
		parse func([]byte, *zgrabsmb.SMBLog)
	}{
		"extended unicode": {extendedSessionReply(true, 195, "Windows 6.1", "Samba 4.15.13-Ubuntu", "LAB"), parseSMB1ExtendedSessionSetup},
		"extended OEM":     {extendedSessionReply(false, 196, "Windows 6.1", "Samba 4.15.13-Ubuntu", "LAB"), parseSMB1ExtendedSessionSetup},
		"plain unicode":    {plainSessionReply(true, "Unix", "Samba 3.0.37", "LAB"), parseSMB1PlainSessionSetup},
		"plain OEM":        {plainSessionReply(false, "Unix", "Samba 3.0.37", "LAB"), parseSMB1PlainSessionSetup},
	}
	rng := rand.New(rand.NewSource(1))
	for name, v := range valid {
		t.Run(name, func(t *testing.T) {
			for n := 0; n <= len(v.reply); n++ {
				require.NotPanics(t, func() { v.parse(v.reply[:n], &zgrabsmb.SMBLog{}) }, "truncated to %d", n)
			}
			for _, off := range []int{smb1HeaderLen, smb1HeaderLen + 7, smb1HeaderLen + 9} {
				for _, val := range []uint16{0, 1, 0x7fff, 0xffff} {
					b := append([]byte{}, v.reply...)
					if off+2 <= len(b) {
						binary.LittleEndian.PutUint16(b[off:], val)
					}
					require.NotPanics(t, func() { v.parse(b, &zgrabsmb.SMBLog{}) }, "offset %d = %#x", off, val)
				}
			}
			for i := 0; i < 5000; i++ {
				b := append([]byte{}, v.reply[:rng.Intn(len(v.reply)+1)]...)
				for j := rng.Intn(8); j > 0 && len(b) > 0; j-- {
					b[rng.Intn(len(b))] = byte(rng.Intn(256))
				}
				require.NotPanics(t, func() { v.parse(b, &zgrabsmb.SMBLog{}) })
				require.NotPanics(t, func() { smb1NegotiatedSecurity(b) })
			}
		})
	}

	t.Run("blob longer than the byte count", func(t *testing.T) {
		b := extendedSessionReply(true, 20, "Windows 6.1", "Samba 4.15.13-Ubuntu")
		binary.LittleEndian.PutUint16(b[smb1HeaderLen+7:], 0x7fff)
		log := &zgrabsmb.SMBLog{}
		parseSMB1ExtendedSessionSetup(b, log)
		require.Equal(t, &zgrabsmb.SMBLog{}, log)
	})
	t.Run("byte count past the reply", func(t *testing.T) {
		b := extendedSessionReply(true, 20, "Windows 6.1", "Samba 4.15.13-Ubuntu")
		b = b[:len(b)-4]
		log := &zgrabsmb.SMBLog{}
		parseSMB1ExtendedSessionSetup(b, log)
		require.Equal(t, &zgrabsmb.SMBLog{}, log)
	})
	t.Run("error reply with no words", func(t *testing.T) {
		b := replyHeader(smb1CommandSessionSetup, 0xc000006d, flags2UnicodeReply)
		b = append(b, 0, 0, 0)
		log := &zgrabsmb.SMBLog{}
		parseSMB1ExtendedSessionSetup(b, log)
		require.Equal(t, &zgrabsmb.SMBLog{}, log)
	})
}

// Through the template entry point: an SMB1-only server that negotiated
// extended security is never sent the plain session setup, and its version
// is read.
func TestConnectSMBInfoModeReadsSMB1OnlyServerWithoutThePlainRequest(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = listener.Close()
	})
	server := &cannedSMB1{
		negotiateReply: negotiateReply(true, true),
		sessionReply:   crashOnPlain(extendedSessionReply(true, 196, "Windows 6.1", "Samba 4.15.13-Ubuntu", "LAB")),
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go server.serve(conn)
		}
	}()

	executionID := "smb1-extended-session-setup"
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: executionID}))
	t.Cleanup(func() { protocolstate.Close(executionID) })
	ctx := context.WithValue(context.Background(), "executionId", executionID) //nolint:staticcheck

	port := listener.Addr().(*net.TCPAddr).Port
	log, err := (&SMBClient{}).ConnectSMBInfoMode(ctx, "127.0.0.1", port)
	require.NoError(t, err)
	require.NotNil(t, log)
	require.Equal(t, smb1Log("Windows 6.1", "Samba 4.15.13-Ubuntu", "LAB"), log)
	require.Equal(t, []int{12}, server.sessionSetups(), fmt.Sprintf("requests: %d", len(server.recorded())))
}
