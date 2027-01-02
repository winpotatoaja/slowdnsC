package main

import (
	"encoding/base32"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"net"
	"strings"
)

const zone = "ns.test.example.com"
const qtypeNS = 2
const classIN = 1

func split63(s string) []string {
	var labels []string
	for len(s) > 0 {
		n := 63
		if len(s) < n {
			n = len(s)
		}
		labels = append(labels, s[:n])
		s = s[n:]
	}
	return labels
}

func wireName(labels []string) []byte {
	var out []byte
	for _, label := range labels {
		out = append(out, byte(len(label)))
		out = append(out, []byte(label)...)
	}
	return append(out, 0)
}

func readQuestionName(wire []byte, offset int) ([]string, int, error) {
	var labels []string
	for {
		if offset >= len(wire) {
			return nil, 0, errors.New("truncated QNAME")
		}
		length := int(wire[offset])
		offset++
		if length == 0 {
			return labels, offset, nil
		}
		if length > 63 || length&0xc0 != 0 || offset+length > len(wire) {
			return nil, 0, errors.New("invalid or compressed QNAME")
		}
		labels = append(labels, strings.ToLower(string(wire[offset:offset+length])))
		offset += length
	}
}

func handleQuery(wire []byte, expectedEDNSSize uint16) ([]byte, bool) {
	if len(wire) < 12 || binary.BigEndian.Uint16(wire[4:6]) != 1 {
		return nil, false
	}

	labels, questionEnd, err := readQuestionName(wire, 12)
	if err != nil || questionEnd+4 > len(wire) {
		return nil, false
	}
	qtype := binary.BigEndian.Uint16(wire[questionEnd : questionEnd+2])
	qclass := binary.BigEndian.Uint16(wire[questionEnd+2 : questionEnd+4])
	if qtype != qtypeNS || qclass != classIN || questionEnd-12 > 128 {
		return nil, false
	}

	/* The integration client must actually send the configured EDNS profile. */
	if binary.BigEndian.Uint16(wire[10:12]) != 1 {
		return nil, false
	}
	optOwner, optEnd, err := readQuestionName(wire, questionEnd+4)
	if err != nil || len(optOwner) != 0 || optEnd+10 > len(wire) ||
		binary.BigEndian.Uint16(wire[optEnd:optEnd+2]) != 41 ||
		binary.BigEndian.Uint16(wire[optEnd+2:optEnd+4]) != expectedEDNSSize {
		return nil, false
	}
	optRdataLen := int(binary.BigEndian.Uint16(wire[optEnd+8:optEnd+10]))
	if optEnd+10+optRdataLen != len(wire) {
		return nil, false
	}

	zoneLabels := strings.Split(zone, ".")
	if len(labels) <= len(zoneLabels) {
		return nil, false
	}
	for i, expected := range zoneLabels {
		if !strings.EqualFold(labels[len(labels)-len(zoneLabels)+i], expected) {
			return nil, false
		}
	}

	encoded := strings.Join(labels[:len(labels)-len(zoneLabels)], "")
	frame, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(encoded))
	if err != nil || len(frame) < 9 {
		return nil, false
	}

	response := make([]byte, 12)
	copy(response[:2], wire[:2])
	binary.BigEndian.PutUint16(response[2:4], 0x8180)
	binary.BigEndian.PutUint16(response[4:6], 1)
	response = append(response, wire[12:questionEnd+4]...)

	marker := frame[8]
	if marker == 0xe8 {
		return response, true
	}
	if marker != 0xe3 || len(frame) < 13 {
		return nil, false
	}
	packetLen := int(frame[12])
	if packetLen == 0 || packetLen > len(frame)-13 {
		return nil, false
	}

	packet := frame[13 : 13+packetLen]
	framed := []byte{byte(packetLen >> 8), byte(packetLen)}
	framed = append(framed, packet...)
	replyEncoded := strings.ToLower(
		base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(framed),
	)
	rdataLabels := append(split63(replyEncoded), "dnstt", "invalid")
	rdata := wireName(rdataLabels)

	answer := []byte{0xc0, 0x0c}
	answer = binary.BigEndian.AppendUint16(answer, qtype)
	answer = binary.BigEndian.AppendUint16(answer, classIN)
	answer = binary.BigEndian.AppendUint32(answer, 60)
	answer = binary.BigEndian.AppendUint16(answer, uint16(len(rdata)))
	answer = append(answer, rdata...)
	binary.BigEndian.PutUint16(response[6:8], 1)
	response = append(response, answer...)
	return response, true
}

func main() {
	expectedEDNSSize := flag.Uint("edns-size", 1232,
		"expected EDNS(0) UDP payload size from the loopback client")
	flag.Parse()
	if *expectedEDNSSize < 512 || *expectedEDNSSize > 4096 {
		panic("edns-size must be between 512 and 4096")
	}

	addr, err := net.ResolveUDPAddr("udp4", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		panic(err)
	}
	defer conn.Close()
	fmt.Printf("READY %s\n", conn.LocalAddr().String())

	buf := make([]byte, 4096)
	for {
		n, peer, err := conn.ReadFromUDP(buf)
		if err != nil {
			panic(err)
		}
		response, ok := handleQuery(buf[:n], uint16(*expectedEDNSSize))
		if !ok {
			continue
		}
		if _, err := conn.WriteToUDP(response, peer); err != nil {
			panic(err)
		}
	}
}
