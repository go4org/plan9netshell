// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build unix

// This file lets the server run on Unix-like systems, so that its tests can
// run on development and CI machines.

package sshd

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// BeChild reports false: only Plan 9 servers start children that need it.
func BeChild() bool { return false }

func commandCmd(command string) *exec.Cmd {
	cmd := exec.Command("/bin/sh", "-c", command)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return cmd
}

func shellCmd() *exec.Cmd {
	cmd := exec.Command("/bin/sh")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return cmd
}

func ptyShellCmd() *exec.Cmd { return shellCmd() }

func sessionEnv(home, user string) []string {
	return append(os.Environ(), "HOME="+home, "USER="+user)
}

func signalProcess(p *os.Process, sig string) error {
	var s syscall.Signal
	switch sig {
	case "INT":
		s = syscall.SIGINT
	case "HUP":
		s = syscall.SIGHUP
	case "KILL":
		s = syscall.SIGKILL
	case "TERM":
		s = syscall.SIGTERM
	default:
		return errors.New("unsupported signal")
	}
	if err := syscall.Kill(-p.Pid, s); err != nil {
		return err
	}
	if s == syscall.SIGKILL {
		// On macOS, a process forked while its group is killed can escape,
		// so keep killing the group until it's empty.
		go func() {
			for range 20 {
				time.Sleep(50 * time.Millisecond)
				if syscall.Kill(-p.Pid, syscall.SIGKILL) != nil {
					return
				}
			}
		}()
	}
	return nil
}

func processExitStatus(ps *os.ProcessState, err error) int {
	if code := ps.ExitCode(); code >= 0 {
		return code
	}
	return 255
}
