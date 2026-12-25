package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"time"

	"github.com/flynn/noise"
)

const (
	listenAddress = "127.0.0.1:39282"
	prologue      = "dnstt 2020-04-13"
)

func readFrame(r io.Reader) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, fmt.Errorf("read frame length: %w", err)
	}
	n := int(binary.BigEndian.Uint16(header[:]))
	if n < 16 {
		return nil, fmt.Errorf("invalid Noise frame length %d", n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, fmt.Errorf("read %d-byte Noise frame: %w", n, err)
	}
	return body, nil
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) != 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func writeFrame(w io.Writer, body []byte) error {
	if len(body) == 0 || len(body) > 0xffff {
		return fmt.Errorf("invalid Noise frame length %d", len(body))
	}
	var header [2]byte
	binary.BigEndian.PutUint16(header[:], uint16(len(body)))
	if err := writeAll(w, header[:]); err != nil {
		return fmt.Errorf("write frame length: %w", err)
	}
	if err := writeAll(w, body); err != nil {
		return fmt.Errorf("write %d-byte Noise frame: %w", len(body), err)
	}
	return nil
}

func sendRecord(w io.Writer, state *noise.CipherState, plaintext []byte) error {
	ciphertext, err := state.Encrypt(nil, nil, plaintext)
	if err != nil {
		return fmt.Errorf("encrypt transport record: %w", err)
	}
	return writeFrame(w, ciphertext)
}

func receiveRecord(r io.Reader, state *noise.CipherState) ([]byte, error) {
	ciphertext, err := readFrame(r)
	if err != nil {
		return nil, err
	}
	plaintext, err := state.Decrypt(nil, nil, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("authenticate transport record: %w", err)
	}
	return plaintext, nil
}

func run() error {
	serverStatic, err := noise.DH25519.GenerateKeypair(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate responder static keypair: %w", err)
	}

	listener, err := net.Listen("tcp", listenAddress)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", listenAddress, err)
	}
	defer listener.Close()

	// Only the responder public key is printed. Its private key stays in memory.
	fmt.Printf("READY %s\n", hex.EncodeToString(serverStatic.Public))
	conn, err := listener.Accept()
	if err != nil {
		return fmt.Errorf("accept KK test client: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

	/*
	 * The test harness sends the generated client static public key as a
	 * 32-byte local control prelude. This is outside the Noise transcript:
	 * it lets the independent responder configure KK's PeerStatic while
	 * keeping the matching ephemeral private key inside the C process.
	 */
	clientStaticPub := make([]byte, 32)
	if _, err := io.ReadFull(conn, clientStaticPub); err != nil {
		return fmt.Errorf("read test client static public key: %w", err)
	}

	suite := noise.NewCipherSuite(
		noise.DH25519,
		noise.CipherChaChaPoly,
		noise.HashBLAKE2s,
	)
	handshake, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:  suite,
		Pattern:      noise.HandshakeKK,
		Initiator:    false,
		Prologue:     []byte(prologue),
		StaticKeypair: serverStatic,
		PeerStatic:   clientStaticPub,
	})
	if err != nil {
		return fmt.Errorf("create KK responder state: %w", err)
	}

	message1, err := readFrame(conn)
	if err != nil {
		return fmt.Errorf("receive KK message 1: %w", err)
	}
	if len(message1) != 48 {
		return fmt.Errorf("Noise KK message 1 length = %d, want 48", len(message1))
	}
	payload, _, _, err := handshake.ReadMessage(nil, message1)
	if err != nil {
		return fmt.Errorf("authenticate KK message 1: %w", err)
	}
	if len(payload) != 0 {
		return fmt.Errorf("KK message 1 carried unexpected %d-byte payload", len(payload))
	}
	log.Printf("KK_M1 bytes=%d authentication=PASS", len(message1))

	message2, recvState, sendState, err := handshake.WriteMessage(nil, nil)
	if err != nil {
		return fmt.Errorf("write KK message 2: %w", err)
	}
	if len(message2) != 48 || recvState == nil || sendState == nil {
		return fmt.Errorf("invalid KK message 2 result: len=%d states=%t/%t",
			len(message2), recvState != nil, sendState != nil)
	}
	if err := writeFrame(conn, message2); err != nil {
		return fmt.Errorf("send KK message 2: %w", err)
	}
	log.Printf("KK_M2 bytes=%d written=PASS", len(message2))

	if err := sendRecord(conn, sendState, []byte("server-data")); err != nil {
		return fmt.Errorf("send first transport record: %w", err)
	}
	clientPayload, err := receiveRecord(conn, recvState)
	if err != nil {
		return fmt.Errorf("receive client transport record: %w", err)
	}
	if string(clientPayload) != "client-data" {
		return fmt.Errorf("client payload = %q, want %q", clientPayload, "client-data")
	}
	log.Printf("KK_RECORD_RX bytes=%d authentication=PASS", len(clientPayload))

	if err := sendRecord(conn, sendState, []byte("server-confirm")); err != nil {
		return fmt.Errorf("send confirmation transport record: %w", err)
	}
	log.Printf("KK_ROUND_TRIP result=PASS")
	return nil
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
