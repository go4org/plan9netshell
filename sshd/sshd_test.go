// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build unix

package sshd

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// startServer starts a Server and returns a client connected to it.
func startServer(t *testing.T) *ssh.Client {
	c, _ := startServerDir(t)
	return c
}

// startServerDir is like startServer but also returns the server's Dir.
func startServerDir(t *testing.T) (*ssh.Client, string) {
	t.Helper()
	dir := t.TempDir()
	addr := listen(t, &Server{User: "glenda", Password: "pw", Dir: dir})
	c, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            "glenda",
		Auth:            []ssh.AuthMethod{ssh.Password("pw")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c, dir
}

// listen starts srv on a loopback listener and returns its address.
func listen(t *testing.T, srv *Server) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go srv.Serve(ln)
	return ln.Addr().String()
}

func TestBadPassword(t *testing.T) {
	addr := listen(t, &Server{User: "glenda", Password: "pw"})
	_, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            "glenda",
		Auth:            []ssh.AuthMethod{ssh.Password("wrong")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	})
	if err == nil {
		t.Fatal("dial with wrong password succeeded")
	}
}

func TestEmptyPassword(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := (&Server{User: "glenda"}).Serve(ln); err == nil {
		t.Fatal("Serve with an empty Password succeeded")
	}
}

func TestExec(t *testing.T) {
	c, dir := startServerDir(t)
	dir, err := filepath.EvalSymlinks(dir) // macOS's TMPDIR is under /var, a symlink
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		cmd, stdin          string
		wantOut, wantErrOut string
		wantStatus          int
	}{
		{cmd: "echo hi", wantOut: "hi\n"},
		{cmd: "echo oops >&2; exit 3", wantErrOut: "oops\n", wantStatus: 3},
		{cmd: "tr a-z A-Z", stdin: "hello", wantOut: "HELLO"},
		{cmd: "pwd -P", wantOut: dir + "\n"},
		{cmd: "echo $FOO", wantOut: "bar\n"},
	}
	for _, tt := range tests {
		t.Run(tt.cmd, func(t *testing.T) {
			s, err := c.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if err := s.Setenv("FOO", "bar"); err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			s.Stdin = strings.NewReader(tt.stdin)
			s.Stdout = &stdout
			s.Stderr = &stderr
			err = s.Run(tt.cmd)
			status := 0
			if ee, ok := err.(*ssh.ExitError); ok {
				status = ee.ExitStatus()
			} else if err != nil {
				t.Fatal(err)
			}
			if stdout.String() != tt.wantOut || stderr.String() != tt.wantErrOut || status != tt.wantStatus {
				t.Errorf("got (%q, %q, %d); want (%q, %q, %d)", stdout.String(), stderr.String(), status, tt.wantOut, tt.wantErrOut, tt.wantStatus)
			}
		})
	}
}

func TestExecReturnsWithoutStdinEOF(t *testing.T) {
	c := startServer(t)
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	pr, pw := io.Pipe() // never closed, like an interactive terminal
	defer pw.Close()
	s.Stdin = pr
	done := make(chan error, 1)
	go func() { done <- s.Run("true") }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("exec session didn't end when its command exited")
	}
}

func TestSignal(t *testing.T) {
	c := startServer(t)
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	stdout, err := s.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start("echo started; sleep 60"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("started\n"))
	if _, err := io.ReadFull(stdout, buf); err != nil {
		t.Fatal(err)
	}
	go io.Copy(io.Discard, stdout)
	if err := s.Signal(ssh.SIGKILL); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Wait() }()
	select {
	case err := <-done:
		var ee *ssh.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("Wait = %v; want ExitError", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("signal didn't end the session")
	}
}

func TestPTYExec(t *testing.T) {
	c := startServer(t)
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.RequestPty("xterm", 40, 100, nil); err != nil {
		t.Fatal(err)
	}
	out, err := s.Output("tty; stty size; echo $TERM; exit 4")
	var ee *ssh.ExitError
	if !errors.As(err, &ee) || ee.ExitStatus() != 4 {
		t.Fatalf("Output = %q, %v; want exit status 4", out, err)
	}
	got := strings.Split(strings.TrimSpace(strings.ReplaceAll(string(out), "\r", "")), "\n")
	if len(got) != 3 || !strings.HasPrefix(got[0], "/dev/") || got[1] != "40 100" || got[2] != "xterm" {
		t.Errorf("output = %q; want a /dev tty, \"40 100\", and \"xterm\"", got)
	}
}

func TestPTYShell(t *testing.T) {
	c := startServer(t)
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.RequestPty("xterm", 24, 80, nil); err != nil {
		t.Fatal(err)
	}
	stdin, err := s.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	s.Stdout = &out
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	if err := s.WindowChange(30, 90); err != nil {
		t.Fatal(err)
	}
	// ^C must interrupt the foreground job, not end the session.
	io.WriteString(stdin, "sleep 60\n")
	time.Sleep(500 * time.Millisecond)
	io.WriteString(stdin, "\x03")
	io.WriteString(stdin, "stty size; exit 6\n")
	done := make(chan error, 1)
	go func() { done <- s.Wait() }()
	select {
	case err := <-done:
		var ee *ssh.ExitError
		if !errors.As(err, &ee) || ee.ExitStatus() != 6 {
			t.Fatalf("Wait = %v; want exit status 6; output %q", err, out.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("shell didn't exit; output %q", out.String())
	}
	if !strings.Contains(out.String(), "30 90") {
		t.Errorf("output %q lacks the new size \"30 90\"", out.String())
	}
}

func TestConcurrentSessions(t *testing.T) {
	c := startServer(t)
	s1, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s1.Close()
	if err := s1.Start("sleep 60"); err != nil {
		t.Fatal(err)
	}
	s2, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	out, err := s2.Output("echo second")
	if err != nil || string(out) != "second\n" {
		t.Fatalf("second session = %q, %v", out, err)
	}
}

func TestSFTP(t *testing.T) {
	c := startServer(t)
	sc, err := sftp.NewClient(c)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()

	want := bytes.Repeat([]byte("binary\x00\x7f\r\n"), 10000)
	f, err := sc.Create("blob")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(want); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	wd, err := sc.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(wd, "blob"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("file contents differ: got %d bytes, want %d", len(got), len(want))
	}
}

// TestSFTPExitStatus tests that the sftp subsystem reports a zero exit
// status when the client hangs up, which scp depends on.
func TestSFTPExitStatus(t *testing.T) {
	c := startServer(t)
	ch, reqs, err := c.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	ok, err := ch.SendRequest("subsystem", true, ssh.Marshal(&execRequest{"sftp"}))
	if err != nil || !ok {
		t.Fatalf("subsystem request = %v, %v", ok, err)
	}
	ch.CloseWrite()
	go io.Copy(io.Discard, ch)
	for req := range reqs {
		if req.Type == "exit-status" {
			if len(req.Payload) != 4 || binary.BigEndian.Uint32(req.Payload) != 0 {
				t.Fatalf("exit-status payload = %x; want 0", req.Payload)
			}
			return
		}
	}
	t.Fatal("channel closed without an exit-status")
}

func TestDirectTCPIP(t *testing.T) {
	c := startServer(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		io.Copy(conn, conn)
	}()

	conn, err := c.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "ping")
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo = %q, %v", buf, err)
	}
}

func TestTCPIPForward(t *testing.T) {
	c := startServer(t)
	ln, err := c.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		io.WriteString(conn, "from client")
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	if p, _ := strconv.Atoi(port); p == 0 {
		t.Fatalf("forward listening on %v; want a real port", ln.Addr())
	}
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != "from client" {
		t.Fatalf("read %q, %v", got, err)
	}
}

func TestForwardBindHost(t *testing.T) {
	for in, want := range map[string]string{
		"":          "",
		"*":         "",
		"localhost": "127.0.0.1",
		"10.0.0.1":  "10.0.0.1",
	} {
		if got := forwardBindHost(in); got != want {
			t.Errorf("forwardBindHost(%q) = %q; want %q", in, got, want)
		}
	}
}
