package main

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/flynn/noise"
)

const (
	xqFlagData    = 0x01
	xqFlagSACK    = 0x02
	xqFlagReject  = 0x04
	xqFlagState   = 0x08
	xqFlagCounter = 0x10
	xqFlagReserved = 0xe0

	noisePrologue = "dnstt 2020-04-13"
	sshBanner     = "SSH-2.0-EngineB-Local-Test\r\n"
	clientIdent   = "SSH-2.0-EngineB-XQ-Probe_1.0\r\n"
)

type parsedDNSQuery struct {
	id            uint16
	question      []byte
	qnameLabels   []string
	qtype         uint16
	qclass        uint16
	payloadLabels []string
}

type xqPacket struct {
	flags      byte
	counter    uint16
	ack        uint16
	sequence   uint16
	data       []byte
	hasData    bool
}

type noiseCipher interface {
	Decrypt(out, ad, ciphertext []byte) ([]byte, error)
	Encrypt(out, ad, plaintext []byte) ([]byte, error)
}

type responder struct {
	noiseMode       string
	handshake       *noise.HandshakeState
	recvState       noiseCipher
	sendState       noiseCipher
	handshakeDone   bool
	clientNext      uint16
	serverNext      uint16
	pending         map[uint16][]byte
	stream          []byte
	bannerSent      bool
	clientIdentSeen bool
}

func parseDNSQuery(wire []byte) (*parsedDNSQuery, error) {
	if len(wire) < 17 {
		return nil, errors.New("DNS query is shorter than header and question")
	}
	q := &parsedDNSQuery{id: binary.BigEndian.Uint16(wire[:2])}
	if binary.BigEndian.Uint16(wire[4:6]) != 1 {
		return nil, errors.New("expected exactly one DNS question")
	}

	offset := 12
	for {
		if offset >= len(wire) {
			return nil, errors.New("truncated DNS QNAME")
		}
		n := int(wire[offset])
		offset++
		if n == 0 {
			break
		}
		if n > 63 || n > len(wire)-offset {
			return nil, errors.New("invalid DNS label")
		}
		q.qnameLabels = append(q.qnameLabels, string(wire[offset:offset+n]))
		offset += n
	}
	if len(wire)-offset < 4 {
		return nil, errors.New("truncated DNS question type/class")
	}
	q.qtype = binary.BigEndian.Uint16(wire[offset : offset+2])
	q.qclass = binary.BigEndian.Uint16(wire[offset+2 : offset+4])
	offset += 4
	q.question = append([]byte(nil), wire[12:offset]...)
	if q.qtype != 64 || q.qclass != 1 {
		return nil, fmt.Errorf("expected QTYPE=64/QCLASS=IN, got %d/%d", q.qtype, q.qclass)
	}

	marker := -1
	for i, label := range q.qnameLabels {
		if label == "0" {
			marker = i
			break
		}
	}
	if marker <= 0 || marker+1 >= len(q.qnameLabels) {
		return nil, errors.New("Engine B QNAME is missing payload or delimiter label 0")
	}
	q.payloadLabels = append([]string(nil), q.qnameLabels[:marker]...)
	suffix := strings.Join(q.qnameLabels[marker+1:], ".")
	if !strings.EqualFold(suffix, "ns.test.example.com") {
		return nil, fmt.Errorf("unexpected QNAME suffix %q", suffix)
	}
	return q, nil
}

func splitmix64Next(state *uint64) uint64 {
	*state += 0x9e3779b97f4a7c15
	z := *state
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

func unmaskCarrier(seed byte, data []byte) {
	state := uint64(seed)
	offset := 0
	for len(data)-offset >= 8 {
		value := binary.LittleEndian.Uint64(data[offset : offset+8])
		value ^= splitmix64Next(&state)
		binary.LittleEndian.PutUint64(data[offset:offset+8], value)
		offset += 8
	}
	if offset < len(data) {
		mask := splitmix64Next(&state)
		for i := 0; offset < len(data); i++ {
			data[offset] ^= byte(mask >> (8 * i))
			offset++
		}
	}
}

func decodeCarrier(q *parsedDNSQuery) ([]byte, error) {
	encoded := strings.ToUpper(strings.Join(q.payloadLabels, ""))
	if encoded == "" {
		return nil, errors.New("empty XQ carrier label sequence")
	}
	codec := base32.StdEncoding.WithPadding(base32.NoPadding)
	raw, err := codec.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("Base32 decode: %w", err)
	}
	if len(raw) < 9 {
		return nil, fmt.Errorf("carrier is only %d bytes; need ClientID and seed", len(raw))
	}
	if raw[8] != byte(q.id) {
		return nil, fmt.Errorf("carrier seed 0x%02x does not match DNS ID low byte 0x%02x",
			raw[8], byte(q.id))
	}
	packet := append([]byte(nil), raw[9:]...)
	unmaskCarrier(raw[8], packet)
	return packet, nil
}

func parseXQPacket(wire []byte) (*xqPacket, error) {
	if len(wire) < 3 {
		return nil, errors.New("XQ packet is shorter than flags and cumulative ACK")
	}
	p := &xqPacket{flags: wire[0]}
	if p.flags&xqFlagReserved != 0 {
		return nil, fmt.Errorf("reserved XQ flags set: 0x%02x", p.flags)
	}
	offset := 1
	if p.flags&xqFlagCounter != 0 {
		if len(wire)-offset < 2 {
			return nil, errors.New("truncated XQ counter")
		}
		p.counter = binary.BigEndian.Uint16(wire[offset : offset+2])
		offset += 2
	}
	if len(wire)-offset < 2 {
		return nil, errors.New("truncated XQ cumulative ACK")
	}
	p.ack = binary.BigEndian.Uint16(wire[offset : offset+2])
	offset += 2
	if p.flags&xqFlagSACK != 0 {
		if len(wire)-offset < 3 {
			return nil, errors.New("truncated XQ SACK header")
		}
		sackLen := int(wire[offset])
		offset += 3
		if sackLen > len(wire)-offset {
			return nil, errors.New("truncated XQ SACK bitmap")
		}
		offset += sackLen
	}
	if p.flags&xqFlagData != 0 {
		if len(wire)-offset < 2 {
			return nil, errors.New("truncated XQ DATA sequence")
		}
		p.sequence = binary.BigEndian.Uint16(wire[offset : offset+2])
		offset += 2
		p.data = append([]byte(nil), wire[offset:]...)
		p.hasData = true
		offset = len(wire)
	}
	if offset != len(wire) {
		return nil, errors.New("unparsed bytes remain in XQ packet")
	}
	return p, nil
}

func buildXQAck(ack uint16) []byte {
	wire := make([]byte, 3)
	wire[0] = 0
	binary.BigEndian.PutUint16(wire[1:], ack)
	return wire
}

func buildXQData(ack, sequence uint16, data []byte) []byte {
	wire := make([]byte, 5+len(data))
	wire[0] = xqFlagData
	binary.BigEndian.PutUint16(wire[1:3], ack)
	binary.BigEndian.PutUint16(wire[3:5], sequence)
	copy(wire[5:], data)
	return wire
}

func frameNoiseMessage(message []byte) ([]byte, error) {
	if len(message) == 0 || len(message) > 0xffff {
		return nil, fmt.Errorf("invalid Noise message length %d", len(message))
	}
	frame := make([]byte, 2+len(message))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(message)))
	copy(frame[2:], message)
	return frame, nil
}

func frameNoiseRecord(state noiseCipher, plaintext []byte) ([]byte, error) {
	ciphertext, err := state.Encrypt(nil, nil, plaintext)
	if err != nil {
		return nil, fmt.Errorf("encrypt Noise transport record: %w", err)
	}
	return frameNoiseMessage(ciphertext)
}

func buildSmuxPSH(streamID uint32, data []byte) []byte {
	frame := make([]byte, 8+len(data))
	frame[0] = 2
	frame[1] = 2
	binary.LittleEndian.PutUint16(frame[2:4], uint16(len(data)))
	binary.LittleEndian.PutUint32(frame[4:8], streamID)
	copy(frame[8:], data)
	return frame
}

func (s *responder) processSmuxFrames(plain []byte) ([]byte, error) {
	var response []byte
	for len(plain) != 0 {
		if len(plain) < 8 {
			return nil, errors.New("truncated smux v2 frame header")
		}
		version := plain[0]
		command := plain[1]
		length := int(binary.LittleEndian.Uint16(plain[2:4]))
		streamID := binary.LittleEndian.Uint32(plain[4:8])
		if version != 2 || length > len(plain)-8 {
			return nil, fmt.Errorf("invalid smux frame version=%d command=%d length=%d available=%d",
				version, command, length, len(plain)-8)
		}
		payload := plain[8 : 8+length]
		switch command {
		case 0: // SYN
			if streamID == 0 || streamID&1 == 0 || length != 0 {
				return nil, fmt.Errorf("invalid client smux SYN sid=%d len=%d", streamID, length)
			}
			fmt.Printf("SMUX_SYN_RECEIVED stream_id=%d\n", streamID)
			if !s.bannerSent {
				response = buildSmuxPSH(streamID, []byte(sshBanner))
				s.bannerSent = true
			}
		case 2: // PSH
			if streamID == 0 {
				return nil, errors.New("client smux PSH used stream zero")
			}
			if strings.Contains(string(payload), strings.TrimSuffix(clientIdent, "\r\n")) {
				s.clientIdentSeen = true
				fmt.Println("SSH_CLIENT_IDENTIFICATION_OK")
			}
		case 3: // NOP
			if streamID != 0 || length != 0 {
				return nil, errors.New("invalid smux NOP")
			}
		case 1, 4:
			// FIN/UPD are not needed by this short integration exchange.
		default:
			return nil, fmt.Errorf("unsupported smux command %d", command)
		}
		plain = plain[8+length:]
	}
	return response, nil
}

func (s *responder) consumeStream() ([]byte, error) {
	if !s.handshakeDone {
		if len(s.stream) < 2 {
			return nil, nil
		}
		messageLen := int(binary.BigEndian.Uint16(s.stream[:2]))
		if messageLen == 0 || messageLen > 4096 {
			return nil, fmt.Errorf("invalid first Noise message length %d", messageLen)
		}
		if len(s.stream) < 2+messageLen {
			return nil, nil
		}
		message1 := append([]byte(nil), s.stream[2:2+messageLen]...)
		s.stream = s.stream[2+messageLen:]
		if messageLen != 48 {
			return nil, fmt.Errorf("Noise %s M1 length=%d, want 48", strings.ToUpper(s.noiseMode), messageLen)
		}
		payload, _, _, err := s.handshake.ReadMessage(nil, message1)
		if err != nil {
			return nil, fmt.Errorf("authenticate Noise %s M1: %w", strings.ToUpper(s.noiseMode), err)
		}
		if len(payload) != 0 {
			return nil, fmt.Errorf("Noise %s M1 had unexpected %d-byte payload", strings.ToUpper(s.noiseMode), len(payload))
		}
		message2, recvState, sendState, err := s.handshake.WriteMessage(nil, nil)
		if err != nil {
			return nil, fmt.Errorf("create Noise %s M2: %w", strings.ToUpper(s.noiseMode), err)
		}
		if len(message2) != 48 || recvState == nil || sendState == nil {
			return nil, fmt.Errorf("invalid Noise %s M2/state: len=%d", strings.ToUpper(s.noiseMode), len(message2))
		}
		s.recvState = recvState
		s.sendState = sendState
		s.handshakeDone = true
		fmt.Printf("NOISE_%s_M1_AUTHENTICATED bytes=48\n", strings.ToUpper(s.noiseMode))
		fmt.Printf("NOISE_%s_M2_SENT bytes=48\n", strings.ToUpper(s.noiseMode))
		return frameNoiseMessage(message2)
	}

	var response []byte
	for {
		if len(s.stream) < 2 {
			break
		}
		recordLen := int(binary.BigEndian.Uint16(s.stream[:2]))
		if recordLen == 0 || recordLen > 65535 {
			return nil, fmt.Errorf("invalid Noise transport record length %d", recordLen)
		}
		if len(s.stream) < 2+recordLen {
			break
		}
		ciphertext := append([]byte(nil), s.stream[2:2+recordLen]...)
		s.stream = s.stream[2+recordLen:]
		plain, err := s.recvState.Decrypt(nil, nil, ciphertext)
		if err != nil {
			return nil, fmt.Errorf("authenticate client Noise transport record: %w", err)
		}
		reply, err := s.processSmuxFrames(plain)
		if err != nil {
			return nil, err
		}
		if len(reply) != 0 {
			response, err = frameNoiseRecord(s.sendState, reply)
			if err != nil {
				return nil, err
			}
		}
	}
	return response, nil
}

func (s *responder) handleXQ(packet *xqPacket) ([]byte, bool, error) {
	if packet.hasData {
		distance := int16(packet.sequence - s.clientNext)
		switch {
		case distance == 0:
			s.stream = append(s.stream, packet.data...)
			s.clientNext++
			for {
				next, ok := s.pending[s.clientNext]
				if !ok {
					break
				}
				s.stream = append(s.stream, next...)
				delete(s.pending, s.clientNext)
				s.clientNext++
			}
		case distance > 0:
			if _, exists := s.pending[packet.sequence]; !exists {
				s.pending[packet.sequence] = append([]byte(nil), packet.data...)
			}
		default:
			// Old/duplicate DATA is acknowledged but never fed to Noise twice.
		}
	}

	responseData, err := s.consumeStream()
	if err != nil {
		return nil, false, err
	}
	if len(responseData) != 0 {
		response := buildXQData(s.clientNext, s.serverNext, responseData)
		s.serverNext++
		return response, s.clientIdentSeen, nil
	}
	return buildXQAck(s.clientNext), s.clientIdentSeen, nil
}

func buildSVCBResponse(query *parsedDNSQuery, xqValue []byte) ([]byte, error) {
	if len(xqValue) > 0xffff {
		return nil, errors.New("XQ response too large for SVCB parameter")
	}
	rdata := make([]byte, 7+len(xqValue))
	binary.BigEndian.PutUint16(rdata[0:2], 1)       // SvcPriority (service mode)
	rdata[2] = 0                                    // TargetName=root
	binary.BigEndian.PutUint16(rdata[3:5], 65280)   // SvcParam key
	binary.BigEndian.PutUint16(rdata[5:7], uint16(len(xqValue)))
	copy(rdata[7:], xqValue)

	wire := make([]byte, 12, 12+len(query.question)+2+10+len(rdata))
	binary.BigEndian.PutUint16(wire[0:2], query.id)
	binary.BigEndian.PutUint16(wire[2:4], 0x8180) // QR, RD, RA, NOERROR
	binary.BigEndian.PutUint16(wire[4:6], 1)
	binary.BigEndian.PutUint16(wire[6:8], 1)
	wire = append(wire, query.question...)
	wire = append(wire, 0xc0, 0x0c) // answer owner points to QNAME
	wire = append(wire, 0x00, 0x40) // TYPE=SVCB
	wire = append(wire, 0x00, 0x01) // CLASS=IN
	wire = append(wire, 0, 0, 0, 0) // TTL
	wire = append(wire, byte((len(rdata)>>8)&0xff), byte(len(rdata)&0xff))
	wire = append(wire, rdata...)
	return wire, nil
}

func writeTestClientKey(path string, key []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create temporary KK client key file: %w", err)
	}
	written, writeErr := file.Write(key)
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	if written != len(key) {
		return errors.New("short write while saving temporary KK client key")
	}
	if closeErr != nil {
		return closeErr
	}
	if err := os.Chmod(path, 0600); err != nil {
		return fmt.Errorf("set temporary KK client key mode: %w", err)
	}
	return nil
}

func run(address string, mode string, clientKeyPath string) error {
	if mode != "nk" && mode != "kk" {
		return fmt.Errorf("unsupported local Noise mode %q", mode)
	}
	serverStatic, err := noise.DH25519.GenerateKeypair(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate Noise responder keypair: %w", err)
	}

	pattern := noise.HandshakeNK
	clientPublicHex := "-"
	var clientStatic noise.DHKey
	if mode == "kk" {
		if clientKeyPath == "" {
			return errors.New("KK mode requires a temporary client key file path")
		}
		clientStatic, err = noise.DH25519.GenerateKeypair(rand.Reader)
		if err != nil {
			return fmt.Errorf("generate temporary KK client identity: %w", err)
		}
		if err := writeTestClientKey(clientKeyPath, clientStatic.Private); err != nil {
			return err
		}
		pattern = noise.HandshakeKK
		clientPublicHex = fmt.Sprintf("%x", clientStatic.Public)
	}

	config := noise.Config{
		CipherSuite: noise.NewCipherSuite(
			noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s),
		Pattern:       pattern,
		Initiator:     false,
		Prologue:      []byte(noisePrologue),
		StaticKeypair: serverStatic,
	}
	if mode == "kk" {
		config.PeerStatic = clientStatic.Public
	}
	handshake, err := noise.NewHandshakeState(config)
	if err != nil {
		return fmt.Errorf("create Noise %s responder: %w", strings.ToUpper(mode), err)
	}

	local, err := net.ResolveUDPAddr("udp", address)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", local)
	if err != nil {
		return err
	}
	defer conn.Close()

	state := &responder{
		noiseMode: mode,
		handshake: handshake,
		pending:   make(map[uint16][]byte),
	}
	fmt.Printf("READY %s %x %s\n", conn.LocalAddr(), serverStatic.Public, clientPublicHex)

	buffer := make([]byte, 4096)
	success := false
	for {
		wait := 20 * time.Second
		if success {
			wait = 600 * time.Millisecond
		}
		_ = conn.SetReadDeadline(time.Now().Add(wait))
		n, peer, readErr := conn.ReadFromUDP(buffer)
		if readErr != nil {
			if netErr, ok := readErr.(net.Error); ok && netErr.Timeout() && success {
				fmt.Println("LOCAL_INTEGRATION_SERVER_PASS")
				return nil
			}
			return fmt.Errorf("read local DNS query: %w", readErr)
		}

		query, err := parseDNSQuery(buffer[:n])
		if err != nil {
			fmt.Printf("DNS_QUERY_REJECT: %v\n", err)
			continue
		}
		carrier, err := decodeCarrier(query)
		if err != nil {
			fmt.Printf("CARRIER_REJECT: %v\n", err)
			continue
		}
		packet, err := parseXQPacket(carrier)
		if err != nil {
			fmt.Printf("XQ_PACKET_REJECT: %v\n", err)
			continue
		}
		if packet.hasData && packet.sequence == 1 {
			lengths := make([]string, len(query.payloadLabels))
			for i, label := range query.payloadLabels {
				lengths[i] = fmt.Sprintf("%d", len(label))
			}
			fmt.Printf("XQ_SEQ1_LABELS=%s xq_data_len=%d\n",
				strings.Join(lengths, "+"), len(packet.data))
		}

		responseValue, done, err := state.handleXQ(packet)
		if err != nil {
			return fmt.Errorf("process XQ packet seq=%d has_data=%t: %w",
				packet.sequence, packet.hasData, err)
		}
		response, err := buildSVCBResponse(query, responseValue)
		if err != nil {
			return fmt.Errorf("build local SVCB answer: %w", err)
		}
		if _, err = conn.WriteToUDP(response, peer); err != nil {
			return fmt.Errorf("write local SVCB answer: %w", err)
		}
		if done && !success {
			success = true
			fmt.Println("LOCAL_INTEGRATION_CLIENT_REACHED_SSH_IDENTIFICATION")
		}
	}
}

func main() {
	address := "127.0.0.1:15353"
	mode := "nk"
	clientKeyPath := ""
	if len(os.Args) > 1 {
		address = os.Args[1]
	}
	if len(os.Args) > 2 {
		mode = os.Args[2]
	}
	if len(os.Args) > 3 {
		clientKeyPath = os.Args[3]
	}
	if err := run(address, mode, clientKeyPath); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
