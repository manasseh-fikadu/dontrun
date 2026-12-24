//go:build unix

package dontrun

import "syscall"

const noFollow = syscall.O_NOFOLLOW
