// Command ciphersight is the CipherSight CLI, API server and worker in one binary.
package main

import (
	"os"

	"github.com/kaanbozbek/ciphersight/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
