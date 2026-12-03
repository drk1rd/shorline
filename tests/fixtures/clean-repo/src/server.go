package main

import (
	"crypto/sha256"
	"crypto/tls"
	"fmt"
)

func main() {
	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	fmt.Println(sha256.Sum256([]byte("x")), cfg)
}
