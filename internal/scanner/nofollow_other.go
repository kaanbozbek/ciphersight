//go:build !unix

package scanner

func syscallNoFollow() int { return 0 }
