// Command server starts the CipherSight API and background worker (equivalent to `ciphersight serve`).
package main

import (
	"os"

	"github.com/kaanbozbek/ciphersight/internal/cli"
)

func main() {
	os.Exit(cli.Run(append([]string{"serve"}, os.Args[1:]...), os.Stdout, os.Stderr))
}
