package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
)

const keyBits = 3072

func main() {
	_, _ = rsa.GenerateKey(rand.Reader, keyBits)
	_ = &tls.Config{MinVersion: tls.VersionTLS10, InsecureSkipVerify: true}
}
