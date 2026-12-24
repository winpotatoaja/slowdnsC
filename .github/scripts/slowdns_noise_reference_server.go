package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"strconv"

	"www.bamsoftware.com/git/dnstt.git/noise"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: reference-server <port> <pubkey-file>")
		os.Exit(2)
	}
	port := os.Args[1]
	if _, err := strconv.Atoi(port); err != nil {
		fmt.Fprintln(os.Stderr, "invalid port:", err)
		os.Exit(2)
	}
	priv, err := noise.GeneratePrivkey()
	if err != nil {
		fmt.Fprintln(os.Stderr, "keygen:", err)
		os.Exit(1)
	}
	pub := noise.PubkeyFromPrivkey(priv)
	if err := os.WriteFile(os.Args[2], []byte(noise.EncodeKey(pub)+"\n"), 0600); err != nil {
		fmt.Fprintln(os.Stderr, "write public key:", err)
		os.Exit(1)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		fmt.Fprintln(os.Stderr, "listen:", err)
		os.Exit(1)
	}
	defer ln.Close()
	fmt.Println("REFERENCE_NOISE_SERVER_READY")
	conn, err := ln.Accept()
	if err != nil {
		fmt.Fprintln(os.Stderr, "accept:", err)
		os.Exit(1)
	}
	defer conn.Close()
	rw, err := noise.NewServer(conn, priv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "reference server handshake:", err)
		os.Exit(1)
	}
	request := make([]byte, 4)
	if _, err := io.ReadFull(rw, request); err != nil {
		fmt.Fprintln(os.Stderr, "reference server read:", err)
		os.Exit(1)
	}
	if string(request) != "ping" {
		fmt.Fprintln(os.Stderr, "unexpected client payload")
		os.Exit(1)
	}
	if _, err := rw.Write([]byte("pong")); err != nil {
		fmt.Fprintln(os.Stderr, "reference server write:", err)
		os.Exit(1)
	}
	fmt.Println("REFERENCE_NOISE_SERVER_OK")
}
