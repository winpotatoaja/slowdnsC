package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"github.com/flynn/noise"
)

const prologue = "dnstt 2020-04-13"

func readFrame(r io.Reader) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, fmt.Errorf("read frame length: %w", err)
	}
	n := int(binary.BigEndian.Uint16(header[:]))
	if n == 0 {
		return nil, fmt.Errorf("invalid zero-length Noise frame")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, fmt.Errorf("read %d-byte Noise frame: %w", n, err)
	}
	return body, nil
}

func writeFrame(w io.Writer, body []byte) error {
	if len(body) == 0 || len(body) > 0xffff {
		return fmt.Errorf("invalid Noise frame length %d", len(body))
	}
	var header [2]byte
	binary.BigEndian.PutUint16(header[:], uint16(len(body)))
	for _, part := range [][]byte{header[:], body} {
		for len(part) > 0 {
			n, err := w.Write(part)
			if err != nil {
				return err
			}
			if n == 0 {
				return io.ErrShortWrite
			}
			part = part[n:]
		}
	}
	return nil
}

func run() error {
	if len(os.Args) != 3 {
		return fmt.Errorf("usage: noise_pattern_reference_server <NK|IK> <port>")
	}
	patternName := strings.ToUpper(os.Args[1])
	var pattern noise.HandshakePattern
	var wantMessage1 int
	switch patternName {
	case "NK":
		pattern = noise.HandshakeNK
		wantMessage1 = 48
	case "IK":
		pattern = noise.HandshakeIK
		wantMessage1 = 96
	default:
		return fmt.Errorf("unsupported pattern %q; expected NK or IK", os.Args[1])
	}

	staticKey, err := noise.DH25519.GenerateKeypair(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate responder static keypair: %w", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:"+os.Args[2])
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer listener.Close()

	// Only the public key is exposed to the test client.
	fmt.Printf("READY %s\n", hex.EncodeToString(staticKey.Public))
	conn, err := listener.Accept()
	if err != nil {
		return fmt.Errorf("accept test client: %w", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		return fmt.Errorf("set connection deadline: %w", err)
	}

	suite := noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s)
	handshake, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: suite,
		Pattern: pattern,
		Initiator: false,
		Prologue: []byte(prologue),
		StaticKeypair: staticKey,
	})
	if err != nil {
		return fmt.Errorf("create %s responder state: %w", patternName, err)
	}

	message1, err := readFrame(conn)
	if err != nil {
		return fmt.Errorf("receive %s message 1: %w", patternName, err)
	}
	if len(message1) != wantMessage1 {
		return fmt.Errorf("%s message 1 length = %d, want %d", patternName, len(message1), wantMessage1)
	}
	payload, _, _, err := handshake.ReadMessage(nil, message1)
	if err != nil {
		return fmt.Errorf("authenticate %s message 1: %w", patternName, err)
	}
	if len(payload) != 0 {
		return fmt.Errorf("%s message 1 carried unexpected %d-byte payload", patternName, len(payload))
	}
	if patternName == "IK" && len(handshake.PeerStatic()) != 32 {
		return fmt.Errorf("IK responder did not recover 32-byte initiator static key")
	}

	message2, recvState, sendState, err := handshake.WriteMessage(nil, nil)
	if err != nil {
		return fmt.Errorf("write %s message 2: %w", patternName, err)
	}
	if len(message2) != 48 || recvState == nil || sendState == nil {
		return fmt.Errorf("invalid %s message 2 result: len=%d states=%t/%t",
			patternName, len(message2), recvState != nil, sendState != nil)
	}
	if err := writeFrame(conn, message2); err != nil {
		return fmt.Errorf("send %s message 2: %w", patternName, err)
	}
	fmt.Printf("ORACLE_HANDSHAKE_PASS pattern=%s message1=%d message2=%d\n",
		patternName, len(message1), len(message2))
	return nil
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
