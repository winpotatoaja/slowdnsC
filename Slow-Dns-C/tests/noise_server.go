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
	listenAddress = "127.0.0.1:39281"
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
	staticKey, err := noise.DH25519.GenerateKeypair(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate responder static keypair: %w", err)
	}

	listener, err := net.Listen("tcp", listenAddress)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", listenAddress, err)
	}
	defer listener.Close()

	// Only the public key is printed. The private key remains in memory.
	fmt.Printf("READY %s\n", hex.EncodeToString(staticKey.Public))
	conn, err := listener.Accept()
	if err != nil {
		return fmt.Errorf("accept test client: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

	suite := noise.NewCipherSuite(
		noise.DH25519,
		noise.CipherChaChaPoly,
		noise.HashBLAKE2s,
	)
	handshake, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:  suite,
		Pattern:      noise.HandshakeNK,
		Initiator:    false,
		Prologue:     []byte(prologue),
		StaticKeypair: staticKey,
	})
	if err != nil {
		return fmt.Errorf("create NK responder state: %w", err)
	}

	message1, err := readFrame(conn)
	if err != nil {
		return fmt.Errorf("receive Noise message 1: %w", err)
	}
	if len(message1) != 48 {
		return fmt.Errorf("Noise NK message 1 length = %d, want 48", len(message1))
	}
	payload, _, _, err := handshake.ReadMessage(nil, message1)
	if err != nil {
		return fmt.Errorf("authenticate Noise message 1: %w", err)
	}
	if len(payload) != 0 {
		return fmt.Errorf("Noise message 1 carried unexpected %d-byte payload", len(payload))
	}
	log.Printf("NOISE_M1 bytes=%d authentication=PASS", len(message1))

	message2, recvState, sendState, err := handshake.WriteMessage(nil, nil)
	if err != nil {
		return fmt.Errorf("write Noise message 2: %w", err)
	}
	if len(message2) != 48 || recvState == nil || sendState == nil {
		return fmt.Errorf("invalid Noise NK message 2 result: len=%d states=%t/%t",
			len(message2), recvState != nil, sendState != nil)
	}
	// Noise Split key 1 is initiator->responder; key 2 is responder->initiator.
	if err := writeFrame(conn, message2); err != nil {
		return fmt.Errorf("send Noise message 2: %w", err)
	}
	log.Printf("NOISE_M2 bytes=%d written=PASS", len(message2))

	if err := sendRecord(conn, sendState, []byte("server-data")); err != nil {
		return fmt.Errorf("send first transport record: %w", err)
	}
	log.Printf("RECORD_TX plaintext_bytes=%d result=PASS", len("server-data"))

	clientPayload, err := receiveRecord(conn, recvState)
	if err != nil {
		return fmt.Errorf("receive client transport record: %w", err)
	}
	if string(clientPayload) != "client-data" {
		return fmt.Errorf("client payload = %q, want %q", clientPayload, "client-data")
	}
	log.Printf("RECORD_RX plaintext_bytes=%d authentication=PASS", len(clientPayload))

	if err := sendRecord(conn, sendState, []byte("server-confirm")); err != nil {
		return fmt.Errorf("send confirmation transport record: %w", err)
	}
	log.Printf("ROUND_TRIP result=PASS")
	return nil
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
