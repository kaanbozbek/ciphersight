//go:build !linux

package cli

func peakRSSKB() int64 { return -1 }
