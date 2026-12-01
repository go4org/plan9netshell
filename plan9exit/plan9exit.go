// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package plan9exit maps Plan 9 exit statuses to numeric ones.
package plan9exit

import (
	"strconv"
	"strings"
)

// Code maps a Plan 9 exit status or wait message to a numeric exit code, as
// for an SSH exit-status.
//
// Plan 9 exit statuses are strings, which the kernel prefixes with the
// program name and pid, as in "rc 1234: 3". An empty status means success
// and becomes 0, a number in [1, 255] becomes that number, and anything else
// (such as "false" or "sys: trap: fault read") becomes 1.
//
// The message may also be in Plan 9 quotes, as in "'rc 1234: 3'", because
// syscall.Await doesn't unquote it.
func Code(msg string) int {
	if len(msg) >= 2 && msg[0] == '\'' && msg[len(msg)-1] == '\'' {
		msg = strings.ReplaceAll(msg[1:len(msg)-1], "''", "'")
	}
	if i := strings.Index(msg, ": "); i >= 0 && isNameAndPid(msg[:i]) {
		msg = msg[i+len(": "):]
	}
	if msg == "" {
		return 0
	}
	if n, err := strconv.Atoi(msg); err == nil && n >= 1 && n <= 255 {
		return n
	}
	return 1
}

// isNameAndPid reports whether s looks like "name 1234".
func isNameAndPid(s string) bool {
	name, pid, ok := strings.Cut(s, " ")
	if !ok || name == "" {
		return false
	}
	_, err := strconv.ParseUint(pid, 10, 32)
	return err == nil
}
