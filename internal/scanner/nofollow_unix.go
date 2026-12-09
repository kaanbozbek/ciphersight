//go:build unix

package scanner

import "syscall"

func syscallNoFollow() int { return syscall.O_NOFOLLOW }
