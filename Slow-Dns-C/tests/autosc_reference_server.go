// Command autosc_reference_server is a clean-room UDP reference server for
// the experimental AutoSC RR response-carrier adapter.
//
// It intentionally uses only the Go standard library and independently
// constructs DNS RDATA. It does not import or reuse the C adapter's codecs.
package main

import (
	"encoding/base32"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
)

const (
	qtypeA          = 1
	qtypeAAAA       = 28
	qtypeCERT       = 37
	qtypeSSHFP       = 44
	qtypeTLSA        = 52
	qtypeOPENPGPKEY  = 61
	qtypeSVCB        = 64
	qtypeHTTPS       = 65
	dnsClassIN       = 1
	dnsTypeOPT       = 41
	maxDNSPacketSize = 65535
)

var base32NoPadding = base32.StdEncoding.WithPadding(base32.NoPadding)
var responsePayload = []byte("go-server-reference")

type parsedRequest struct {
	qtype        uint16
	questionEnd  int
	clientID      []byte
	frameKind     string
	dataPacket    []byte
	advertisedUDP uint16
}

func read16(b []byte) uint16 { return binary.BigEndian.Uint16(b) }

func append16(dst []byte, v uint16) []byte {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return append(dst, b[:]...)
}

func append32(dst []byte, v uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return append(dst, b[:]...)
}

func isSupportedQtype(q uint16) bool {
	switch q {
	case qtypeA, qtypeAAAA, qtypeCERT, qtypeSSHFP,
		qtypeTLSA, qtypeOPENPGPKEY, qtypeSVCB, qtypeHTTPS:
		return true
	default:
		return false
	}
}

func parseRequest(wire []byte) (*parsedRequest, error) {
	if len(wire) < 12 {
		return nil, errors.New("short DNS header")
	}
	flags := read16(wire[2:4])
	if flags&0x8000 != 0 || flags&0x7800 != 0 || read16(wire[4:6]) != 1 ||
		read16(wire[6:8]) != 0 || read16(wire[8:10]) != 0 ||
		read16(wire[10:12]) != 1 {
		return nil, errors.New("unexpected DNS query header or section counts")
	}

	pos := 12
	var labels []string
	nameWireLen := 1
	for {
		if pos >= len(wire) {
			return nil, errors.New("unterminated QNAME")
		}
		n := int(wire[pos])
		pos++
		if n == 0 {
			break
		}
		if n > 63 || n > len(wire)-pos || nameWireLen+1+n > 255 {
			return nil, errors.New("invalid QNAME label")
		}
		label := string(wire[pos : pos+n])
		labels = append(labels, label)
		pos += n
		nameWireLen += 1 + n
	}
	if len(labels) < 4 {
		return nil, errors.New("QNAME has no encoded prefix or tunnel suffix")
	}
	suffix := labels[len(labels)-3:]
	if !strings.EqualFold(suffix[0], "t") ||
		!strings.EqualFold(suffix[1], "example") ||
		!strings.EqualFold(suffix[2], "com") {
		return nil, errors.New("QNAME is outside t.example.com")
	}

	var encoded strings.Builder
	for _, label := range labels[:len(labels)-3] {
		encoded.WriteString(label)
	}
	if pos > len(wire)-4 {
		return nil, errors.New("short DNS question")
	}
	qtype := read16(wire[pos : pos+2])
	qclass := read16(wire[pos+2 : pos+4])
	if !isSupportedQtype(qtype) || qclass != dnsClassIN {
		return nil, errors.New("unsupported QTYPE or DNS class")
	}
	pos += 4
	questionEnd := pos

	// The adapter emits exactly one empty EDNS(0) OPT record.
	if pos > len(wire)-11 || wire[pos] != 0 ||
		read16(wire[pos+1:pos+3]) != dnsTypeOPT {
		return nil, errors.New("missing EDNS(0) OPT record")
	}
	udpSize := read16(wire[pos+3 : pos+5])
	if udpSize < 512 || read16(wire[pos+9:pos+11]) != 0 {
		return nil, errors.New("invalid EDNS UDP size or OPT RDLENGTH")
	}
	if pos+11 != len(wire) {
		return nil, errors.New("unexpected trailing DNS query bytes")
	}

	frame, err := base32NoPadding.DecodeString(strings.ToUpper(encoded.String()))
	if err != nil || len(frame) < 9 {
		return nil, errors.New("invalid Base32 QNAME frame")
	}
	req := &parsedRequest{
		qtype:        qtype,
		questionEnd:  questionEnd,
		clientID:      append([]byte(nil), frame[:8]...),
		advertisedUDP: udpSize,
	}
	switch frame[8] {
	case 0xE3:
		if len(frame) < 13 {
			return nil, errors.New("short E3 data frame")
		}
		packetLen := int(frame[12])
		if len(frame) != 13+packetLen {
			return nil, errors.New("E3 packet length mismatch")
		}
		req.frameKind = "data"
		req.dataPacket = append([]byte(nil), frame[13:]...)
	case 0xE8:
		if len(frame) != 17 {
			return nil, errors.New("E8 poll frame length mismatch")
		}
		req.frameKind = "poll"
	default:
		return nil, errors.New("unknown tunnel frame marker")
	}
	return req, nil
}

// encodeAnswers independently serializes the candidate AutoSC response RDATA.
// A/AAAA use fixed-width, indexed fragments with a two-byte payload length;
// the other RR types are single-answer opaque or SVCB parameter carriers.
func encodeAnswers(qtype uint16, payload []byte) ([][]byte, error) {
	switch qtype {
	case qtypeA, qtypeAAAA:
		chunk := 3
		width := 4
		if qtype == qtypeAAAA {
			chunk = 15
			width = 16
		}
		if len(payload) > 65535 {
			return nil, errors.New("payload exceeds DNS length field")
		}
		framed := make([]byte, len(payload)+2)
		binary.BigEndian.PutUint16(framed[:2], uint16(len(payload)))
		copy(framed[2:], payload)
		count := (len(framed) + chunk - 1) / chunk
		if count < 1 {
			count = 1
		}
		if count > 256 {
			return nil, errors.New("payload exceeds fragment index space")
		}
		out := make([][]byte, count)
		for i := 0; i < count; i++ {
			rdata := make([]byte, width)
			rdata[0] = byte(i)
			start := i * chunk
			end := start + chunk
			if end > len(framed) {
				end = len(framed)
			}
			copy(rdata[1:], framed[start:end])
			out[i] = rdata
		}
		return out, nil

	case qtypeCERT, qtypeSSHFP, qtypeTLSA, qtypeOPENPGPKEY:
		if len(payload) > 65535 {
			return nil, errors.New("opaque RDATA exceeds DNS length field")
		}
		return [][]byte{append([]byte(nil), payload...)}, nil

	case qtypeSVCB, qtypeHTTPS:
		if len(payload) > 65535-7 {
			return nil, errors.New("SVCB payload exceeds parameter length field")
		}
		rdata := make([]byte, 7+len(payload))
		binary.BigEndian.PutUint16(rdata[0:2], 1)       // SvcPriority
		rdata[2] = 0                                   // root TargetName
		binary.BigEndian.PutUint16(rdata[3:5], 65280)   // private SvcParamKey
		binary.BigEndian.PutUint16(rdata[5:7], uint16(len(payload)))
		copy(rdata[7:], payload)
		return [][]byte{rdata}, nil
	default:
		return nil, errors.New("unsupported QTYPE")
	}
}

func buildResponse(query []byte, req *parsedRequest) ([]byte, error) {
	answers, err := encodeAnswers(req.qtype, responsePayload)
	if err != nil {
		return nil, err
	}
	if len(answers) == 0 || len(answers) > 256 {
		return nil, errors.New("invalid answer count")
	}

	// Deliberately replace the DNS ID to verify that the tunnel session does
	// not rely on DNS transaction-ID correlation.
	out := make([]byte, 12, 512)
	binary.BigEndian.PutUint16(out[0:2], 0x5A5A)
	binary.BigEndian.PutUint16(out[2:4], 0x8180) // QR, RD, RA, NOERROR
	binary.BigEndian.PutUint16(out[4:6], 1)
	binary.BigEndian.PutUint16(out[6:8], uint16(len(answers)))
	binary.BigEndian.PutUint16(out[10:12], 1) // one OPT additional
	out = append(out, query[12:req.questionEnd]...)

	for _, rdata := range answers {
		if len(rdata) > 65535 {
			return nil, errors.New("RDATA exceeds DNS length field")
		}
		out = append(out, 0xC0, 0x0C) // compressed owner = original QNAME
		out = append16(out, req.qtype)
		out = append16(out, dnsClassIN)
		out = append32(out, 60)
		out = append16(out, uint16(len(rdata)))
		out = append(out, rdata...)
	}
	// Empty EDNS(0) OPT, UDP payload size 1232.
	out = append(out, 0)
	out = append16(out, dnsTypeOPT)
	out = append16(out, 1232)
	out = append32(out, 0)
	out = append16(out, 0)
	if len(out) > maxDNSPacketSize {
		return nil, errors.New("DNS response exceeds maximum packet length")
	}
	return out, nil
}

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "UDP listen address")
	readyFile := flag.String("ready-file", "", "write the selected UDP port to this file")
	requests := flag.Int("requests", 9, "number of valid DNS requests to serve")
	flag.Parse()

	if *requests < 1 || *readyFile == "" {
		log.Fatal("requests must be positive and -ready-file is required")
	}
	addr, err := net.ResolveUDPAddr("udp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()

	actual, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		log.Fatal("unexpected UDP local address type")
	}
	if err := os.WriteFile(*readyFile, []byte(strconv.Itoa(actual.Port)+"\n"), 0600); err != nil {
		log.Fatal(err)
	}
	log.Printf("READY %s", conn.LocalAddr())

	buf := make([]byte, 4096)
	for i := 0; i < *requests; i++ {
		n, peer, err := conn.ReadFromUDP(buf)
		if err != nil {
			log.Fatal(err)
		}
		req, err := parseRequest(buf[:n])
		if err != nil {
			log.Fatalf("reject request %d from %s: %v", i+1, peer, err)
		}
		response, err := buildResponse(buf[:n], req)
		if err != nil {
			log.Fatalf("build response %d: %v", i+1, err)
		}
		if _, err := conn.WriteToUDP(response, peer); err != nil {
			log.Fatal(err)
		}
		log.Printf("served qtype=%d frame=%s client_id=%x data_len=%d edns=%d",
			req.qtype, req.frameKind, req.clientID, len(req.dataPacket), req.advertisedUDP)
	}
	fmt.Printf("AutoSC Go reference server: served %d independent UDP requests: PASS\n", *requests)
}
