// Package configenv resolves settings across the application rename.
package configenv

import (
	"os"
	"strings"
)

func Get(key string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}
	return os.Getenv("CRYPTOLENS_" + strings.TrimPrefix(key, "CIPHERSIGHT_"))
}
