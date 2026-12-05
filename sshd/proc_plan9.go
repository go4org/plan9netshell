// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package sshd

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"

	"github.com/go4org/plan9netshell"
	"github.com/go4org/plan9netshell/plan9exit"
)

// childArg is the argument with which a Server re-executes its program to
// run plan9netshell for a PTY shell.
const childArg = "_plan9netshell_sshd_child_"

// BeChild runs this process as a child that a Server started to serve a
// PTY shell, if it is one, and reports whether it was. Programs using a
// Server must call it at the start of main, and return if it reports true.
func BeChild() bool {
	// plan9netshell.Main re-executes the program itself with
	// plan9netshell.Env set.
	if len(os.Args) == 2 && os.Args[1] == childArg || os.Getenv(plan9netshell.Env) != "" {
		plan9netshell.Main()
		return true
	}
	return false
}

// noteGroup makes the child its own note group, so that notes posted to it
// don't reach the server.
var noteGroup = &syscall.SysProcAttr{Rfork: syscall.RFNOTEG}

func commandCmd(command string) *exec.Cmd {
	cmd := exec.Command("/bin/rc", "-c", command)
	cmd.SysProcAttr = noteGroup
	return cmd
}

func shellCmd() *exec.Cmd {
	cmd := exec.Command("/bin/rc")
	cmd.SysProcAttr = noteGroup
	return cmd
}

// ptyShellCmd returns a command that runs plan9netshell in a child copy of
// this program (see BeChild), which in turn runs a login rc on a /dev/cons
// fed by its stdin and stdout.
func ptyShellCmd() *exec.Cmd {
	exe, err := os.Executable()
	if err != nil {
		exe = os.Args[0]
	}
	cmd := exec.Command(exe, childArg)
	cmd.SysProcAttr = noteGroup
	return cmd
}

// sessionEnv returns the base environment for a session's program.
// Plan 9 child processes get a fresh environment group holding exactly the
// exec.Cmd's Env, so start from ours to keep cputype, sysname and friends.
func sessionEnv(home, user string) []string {
	return append(os.Environ(), "home="+home, "user="+user, "service=ssh")
}

// signalProcess posts the Plan 9 note corresponding to the SSH signal name
// sig to p's note group.
func signalProcess(p *os.Process, sig string) error {
	var note string
	switch sig {
	case "INT":
		note = "interrupt"
	case "HUP":
		note = "hangup"
	case "KILL", "TERM":
		note = "kill"
	case "ALRM":
		note = "alarm"
	default:
		note = "sys: " + sig
	}
	f, err := os.OpenFile(fmt.Sprintf("/proc/%d/notepg", p.Pid), os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(note)
	return err
}

func processExitStatus(ps *os.ProcessState, err error) int {
	w, ok := ps.Sys().(*syscall.Waitmsg)
	if !ok {
		return ps.ExitCode()
	}
	return plan9exit.Code(w.Msg)
}

// startPTY returns errNoPTY: plan9netshell provides the terminal instead.
func startPTY(cmd *exec.Cmd, cols, rows uint32) (*os.File, error) { return nil, errNoPTY }

func resizePTY(ptm *os.File, cols, rows uint32) error { return errNoPTY }
