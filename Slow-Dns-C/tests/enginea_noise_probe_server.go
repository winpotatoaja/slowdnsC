package main

import (
	"encoding/base32"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
	dnsttdns "www.bamsoftware.com/git/dnstt.git/dns"
	dnoise "www.bamsoftware.com/git/dnstt.git/noise"
)

const (
	testZone        = "ns.test.example.com"
	testQtypeNS     = 2
	testClassIN     = 1
	testEDNSSize    = 1232
	testQnameBudget = 128
)

type dnsToken struct {
	request *dnsttdns.Message
	peer    *net.UDPAddr
}

type kcpDatagram struct {
	data []byte
	peer *net.UDPAddr
}

type firstPeerInfo struct {
	peer *net.UDPAddr
	conv uint32
}

type dnsKCPPacketConn struct {
	conn      *net.UDPConn
	incoming  chan kcpDatagram
	tokens    chan dnsToken
	firstPeer chan firstPeerInfo
	closed    chan struct{}
	once      sync.Once
}

func split63(value string) []string {
	var labels []string
	for len(value) > 0 {
		n := 63
		if len(value) < n {
			n = len(value)
		}
		labels = append(labels, value[:n])
		value = value[n:]
	}
	return labels
}

func wireName(labels []string) []byte {
	var wire []byte
	for _, label := range labels {
		wire = append(wire, byte(len(label)))
		wire = append(wire, []byte(label)...)
	}
	return append(wire, 0)
}

func qnameEnd(wire []byte) (int, error) {
	offset := 12
	for {
		if offset >= len(wire) {
			return 0, errors.New("truncated QNAME")
		}
		length := int(wire[offset])
		offset++
		if length == 0 {
			return offset, nil
		}
		if length > 63 || length&0xc0 != 0 || offset+length > len(wire) {
			return 0, errors.New("invalid or compressed QNAME")
		}
		offset += length
	}
}

func validateQueryEnvelope(wire []byte) error {
	if len(wire) < 12 {
		return errors.New("short DNS header")
	}
	end, err := qnameEnd(wire)
	if err != nil {
		return err
	}
	if end-12 > testQnameBudget {
		return fmt.Errorf("QNAME wire length %d exceeds %d", end-12, testQnameBudget)
	}
	if end+4+11 != len(wire) {
		return errors.New("expected one question and one OPT record")
	}
	if binary.BigEndian.Uint16(wire[end:end+2]) != testQtypeNS ||
		binary.BigEndian.Uint16(wire[end+2:end+4]) != testClassIN {
		return errors.New("unexpected DNS question")
	}
	opt := end + 4
	if wire[opt] != 0 ||
		binary.BigEndian.Uint16(wire[opt+1:opt+3]) != 41 ||
		binary.BigEndian.Uint16(wire[opt+3:opt+5]) != testEDNSSize ||
		binary.BigEndian.Uint16(wire[opt+9:opt+11]) != 0 {
		return errors.New("unexpected EDNS OPT record")
	}
	return nil
}

func (c *dnsKCPPacketConn) Close() error {
	var err error
	c.once.Do(func() {
		close(c.closed)
		err = c.conn.Close()
	})
	return err
}

func (c *dnsKCPPacketConn) LocalAddr() net.Addr { return c.conn.LocalAddr() }

func (c *dnsKCPPacketConn) SetDeadline(t time.Time) error {
	return c.conn.SetDeadline(t)
}

func (c *dnsKCPPacketConn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

func (c *dnsKCPPacketConn) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}

func (c *dnsKCPPacketConn) ReadFrom(buffer []byte) (int, net.Addr, error) {
	select {
	case item := <-c.incoming:
		if len(item.data) > len(buffer) {
			return 0, nil, io.ErrShortBuffer
		}
		return copy(buffer, item.data), item.peer, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *dnsKCPPacketConn) WriteTo(packet []byte, addr net.Addr) (int, error) {
	var token dnsToken
	select {
	case token = <-c.tokens:
	case <-c.closed:
		return 0, net.ErrClosed
	}
	if len(packet) >= 5 {
		fmt.Printf("KCP TX conv=%08x cmd=%d bytes=%d\n",
			binary.LittleEndian.Uint32(packet[:4]), packet[4], len(packet))
	}
	if addr != nil && token.peer.String() != addr.String() {
		return 0, fmt.Errorf("DNS token peer %s does not match KCP destination %s",
			token.peer, addr)
	}
	if len(packet) > 65535 {
		return 0, errors.New("KCP datagram too large for DNS answer")
	}
	framed := []byte{byte(len(packet) >> 8), byte(len(packet))}
	framed = append(framed, packet...)
	encoded := strings.ToLower(
		base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(framed),
	)
	answerData := wireName(append(split63(encoded), "dnstt", "invalid"))
	response := &dnsttdns.Message{
		ID: token.request.ID, Flags: 0x8180, Question: token.request.Question,
		Answer: []dnsttdns.RR{{
			Name: token.request.Question[0].Name,
			Type: testQtypeNS, Class: dnsttdns.ClassIN, TTL: 60,
			Data: answerData,
		}},
	}
	responseWire, err := response.WireFormat()
	if err != nil {
		return 0, err
	}
	if _, err = c.conn.WriteToUDP(responseWire, token.peer); err != nil {
		return 0, err
	}
	return len(packet), nil
}

func (c *dnsKCPPacketConn) readDNS() {
	buffer := make([]byte, 4096)
	zoneLabels := strings.Split(testZone, ".")
	first := true
	for {
		n, peer, err := c.conn.ReadFromUDP(buffer)
		if err != nil {
			select {
			case <-c.closed:
				return
			default:
				return
			}
		}
		wire := append([]byte(nil), buffer[:n]...)
		if err := validateQueryEnvelope(wire); err != nil {
			continue
		}
		request, err := dnsttdns.MessageFromWireFormat(wire)
		if err != nil || len(request.Question) != 1 {
			continue
		}
		qname := request.Question[0].Name
		if len(qname) <= len(zoneLabels) {
			continue
		}
		matched := true
		for i, expected := range zoneLabels {
			if !strings.EqualFold(string(qname[len(qname)-len(zoneLabels)+i]), expected) {
				matched = false
				break
			}
		}
		if !matched {
			continue
		}
		var carrier []byte
		for _, label := range qname[:len(qname)-len(zoneLabels)] {
			carrier = append(carrier, label...)
		}
		frame, err := base32.StdEncoding.WithPadding(base32.NoPadding).
			DecodeString(strings.ToUpper(string(carrier)))
		if err != nil || len(frame) < 9 {
			continue
		}

		token := dnsToken{request: &request, peer: peer}
		select {
		case c.tokens <- token:
		case <-c.closed:
			return
		default:
			continue
		}
		if frame[8] != 0xE3 || len(frame) < 13 {
			continue
		}
		packetLen := int(frame[12])
		if packetLen <= 0 || packetLen > len(frame)-13 {
			continue
		}
		kcpBytes := append([]byte(nil), frame[13:13+packetLen]...)
		if len(kcpBytes) >= 5 {
			fmt.Printf("KCP RX conv=%08x cmd=%d bytes=%d\n",
				binary.LittleEndian.Uint32(kcpBytes[:4]), kcpBytes[4], len(kcpBytes))
		}
		item := kcpDatagram{data: kcpBytes, peer: peer}
		if first {
			if len(kcpBytes) < 24 {
				continue
			}
			first = false
			info := firstPeerInfo{
				peer: peer,
				conv: binary.LittleEndian.Uint32(kcpBytes[:4]),
			}
			if info.conv == 0 {
				return
			}
			select {
			case c.firstPeer <- info:
			case <-c.closed:
				return
			}
		}
		select {
		case c.incoming <- item:
		case <-c.closed:
			return
		}
	}
}

func newDNSKCPPacketConn(conn *net.UDPConn) *dnsKCPPacketConn {
	packetConn := &dnsKCPPacketConn{
		conn:      conn,
		incoming:  make(chan kcpDatagram, 512),
		tokens:    make(chan dnsToken, 512),
		firstPeer: make(chan firstPeerInfo, 1),
		closed:    make(chan struct{}),
	}
	go packetConn.readDNS()
	return packetConn
}

func serveSMUXEcho(rw io.ReadWriteCloser, streamTimeout time.Duration, maxStreams int) error {
    config := smux.DefaultConfig()
    config.Version = 2
    config.MaxStreamBuffer = 1 << 20
    multiplexer, err := smux.Server(rw, config)
    if err != nil {
        return fmt.Errorf("start smux v2 server: %w", err)
    }
    defer multiplexer.Close()

    var firstStreamTimer *time.Timer
    if streamTimeout > 0 {
        firstStreamTimer = time.AfterFunc(streamTimeout, func() {
            _ = multiplexer.Close()
        })
    }

    for streamNumber := 1; maxStreams == 0 || streamNumber <= maxStreams; streamNumber++ {
        stream, acceptErr := multiplexer.AcceptStream()
        if acceptErr != nil {
            if firstStreamTimer != nil {
                firstStreamTimer.Stop()
            }
            return fmt.Errorf("wait for client smux stream %d: %w", streamNumber, acceptErr)
        }
        if firstStreamTimer != nil {
            firstStreamTimer.Stop()
            firstStreamTimer = nil
        }

        request, readErr := io.ReadAll(stream)
        if readErr != nil {
            _ = stream.Close()
            return fmt.Errorf("read client smux stream %d: %w", streamNumber, readErr)
        }
        response := append([]byte("ENGINEA-ECHO:"), request...)
        for offset := 0; offset < len(response); {
            n, writeErr := stream.Write(response[offset:])
            if writeErr != nil {
                _ = stream.Close()
                return fmt.Errorf("write smux echo stream %d: %w", streamNumber, writeErr)
            }
            if n <= 0 {
                _ = stream.Close()
                return io.ErrShortWrite
            }
            offset += n
        }
        if closeErr := stream.CloseWrite(); closeErr != nil {
            _ = stream.Close()
            return fmt.Errorf("close smux echo stream %d write side: %w", streamNumber, closeErr)
        }
        if _, drainErr := io.Copy(io.Discard, stream); drainErr != nil {
            _ = stream.Close()
            return fmt.Errorf("wait for client smux stream %d FIN: %w", streamNumber, drainErr)
        }
        _ = stream.Close()
        fmt.Printf("SMUX_ECHO_OK stream=%d request_bytes=%d response_bytes=%d\n",
            streamNumber, len(request), len(response))
    }
    return nil
}

func main() {
    privateKey := make([]byte, dnoise.KeyLen)
    for i := range privateKey {
        privateKey[i] = byte(i + 1)
    }
    publicKey := dnoise.PubkeyFromPrivkey(privateKey)

    listenAddress := flag.String("listen", "127.0.0.1:0", "UDP address for the DNS/KCP test responder")
    mode := flag.String("mode", "probe", "probe, exit-after-handshake, or smux-echo")
    streamTimeout := flag.Duration("stream-timeout", 2*time.Second, "maximum wait for an incoming smux stream")
	maxStreams := flag.Int("max-streams", 1, "number of smux streams to echo before closing the reference session; zero is unlimited")
	failAfterStreams := flag.Bool("fail-after-streams", false, "send an invalid smux frame after the configured echo count to end the test session promptly")
    flag.Parse()

    addr, err := net.ResolveUDPAddr("udp4", *listenAddress)
    if err != nil {
        panic(err)
    }
    udp, err := net.ListenUDP("udp4", addr)
    if err != nil {
        panic(err)
    }
    packetConn := newDNSKCPPacketConn(udp)
    defer packetConn.Close()

    fmt.Printf("READY %s %x\n", udp.LocalAddr().String(), publicKey)
    first := <-packetConn.firstPeer
    session, err := kcp.NewConn3(first.conv, first.peer, nil, 0, 0, packetConn)
    if err != nil {
        panic(err)
    }
    defer session.Close()
    session.SetStreamMode(true)
    session.SetNoDelay(1, 20, 2, 1)
    session.SetACKNoDelay(true)
    session.SetWriteDelay(false)
    session.SetWindowSize(512, 512)
    if !session.SetMtu(130) {
        panic("KCP MTU 130 rejected")
    }

    rw, err := dnoise.NewServer(session, privateKey)
    if err != nil {
        panic(fmt.Errorf("Noise NK responder handshake: %w", err))
    }
    fmt.Println("PROBE_HANDSHAKE_OK")
    switch *mode {
    case "probe":
        /* Keep the reference session open until the shell test terminates it. */
        select {}
    case "exit-after-handshake":
        fmt.Println("EXIT_AFTER_HANDSHAKE")
        _ = rw.Close()
        return
    case "smux-echo":
        fmt.Println("SMUX_WAITING_FOR_STREAM")
        if *maxStreams < 0 {
            panic("max-streams cannot be negative")
        }
        serveErr := serveSMUXEcho(rw, *streamTimeout, *maxStreams)
        if serveErr != nil {
            fmt.Printf("SMUX_ECHO_ERROR: %v\n", serveErr)
        }
        if serveErr == nil && *failAfterStreams && *maxStreams > 0 {
            invalidHeader := []byte{0xff, 0, 0, 0, 0, 0, 0, 0}
            if n, writeErr := rw.Write(invalidHeader); writeErr != nil || n != len(invalidHeader) {
                fmt.Printf("SMUX_TEST_SESSION_END_ERROR: bytes=%d err=%v\n", n, writeErr)
            } else {
                fmt.Println("SMUX_TEST_SESSION_END_SENT")
            }
        }
        return
    default:
        panic(fmt.Errorf("unknown server mode %q", *mode))
    }
}
