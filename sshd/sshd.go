// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build plan9 || unix

// Package sshd implements a small SSH server for Plan 9.
//
// Plan 9 has no SSH server of its own. A [Server] runs sessions as the user
// running it:
//
//   - exec requests run "rc -c" with separate stdin, stdout and stderr, and
//     report the command's exit status (see package plan9exit);
//   - shell requests with a PTY get a /dev/cons with line editing and ^C,
//     using package plan9netshell;
//   - the sftp subsystem works, so scp and sftp work;
//   - direct-tcpip (ssh -L and -W) and tcpip-forward (ssh -R) work;
//   - any number of sessions can run at once.
//
// Programs using a Server must call [BeChild] at the start of main.
//
// The package never uses syscall.Exec: since Go 1.25, the Plan 9 runtime
// keeps /dev/bintime open close-on-exec in the fd group that all of its
// threads share, so an exec kills the remaining threads and their exit note
// kills the exec'd program too. It always starts child processes with
// os/exec.
//
// It also works on other Unix-like systems, including Android, with /bin/sh
// in place of rc. There, sessions with a PTY request run on a real
// pseudo-terminal, which follows the client's window size.
package sshd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// Server is an SSH server that authenticates one user by password and runs
// sessions as the user running it.
type Server struct {
	// User and Password are the credentials that clients must authenticate
	// with. Password must be non-empty.
	User, Password string

	// Dir is the directory sessions start in, and their $home.
	// If empty, it's "/".
	Dir string

	// HostKey is the server's host key. If nil, Serve generates an
	// ephemeral ed25519 key.
	HostKey ssh.Signer

	// Logf, if non-nil, logs errors. If nil, log.Printf is used.
	Logf func(format string, args ...any)

	initOnce sync.Once
	config   *ssh.ServerConfig
	initErr  error
}

func (s *Server) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	} else {
		log.Printf(format, args...)
	}
}

func (s *Server) dir() string {
	if s.Dir == "" {
		return "/"
	}
	return s.Dir
}

func (s *Server) init() error {
	s.initOnce.Do(func() {
		if s.Password == "" {
			s.initErr = errors.New("sshd: empty Password")
			return
		}
		signer := s.HostKey
		if signer == nil {
			_, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				s.initErr = fmt.Errorf("sshd: generating host key: %w", err)
				return
			}
			signer, err = ssh.NewSignerFromKey(priv)
			if err != nil {
				s.initErr = err
				return
			}
		}
		cfg := &ssh.ServerConfig{
			PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
				if c.User() == s.User && subtle.ConstantTimeCompare(pass, []byte(s.Password)) == 1 {
					return nil, nil
				}
				return nil, errors.New("invalid credentials")
			},
		}
		cfg.AddHostKey(signer)
		s.config = cfg
	})
	return s.initErr
}

// Serve accepts connections on ln and serves them until Accept fails.
// Closing ln makes it return.
func (s *Server) Serve(ln net.Listener) error {
	if err := s.init(); err != nil {
		return err
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		go s.ServeConn(c)
	}
}

// ServeConn serves one SSH connection on c and closes it.
func (s *Server) ServeConn(c net.Conn) {
	defer c.Close()
	if err := s.init(); err != nil {
		s.logf("%v", err)
		return
	}
	sconn, chans, reqs, err := ssh.NewServerConn(c, s.config)
	if err != nil {
		return
	}
	defer sconn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cs := &connState{srv: s, conn: sconn, ctx: ctx}
	defer cs.closeForwards()
	go cs.handleGlobalRequests(reqs)

	for nc := range chans {
		switch nc.ChannelType() {
		case "session":
			ch, chReqs, err := nc.Accept()
			if err != nil {
				continue
			}
			go cs.handleSession(ch, chReqs)
		case "direct-tcpip":
			go handleDirectTCPIP(ctx, nc)
		default:
			nc.Reject(ssh.UnknownChannelType, "unsupported channel type")
		}
	}
}

// connState is the state of one SSH connection.
type connState struct {
	srv  *Server
	conn *ssh.ServerConn
	ctx  context.Context

	mu       sync.Mutex
	forwards map[string]net.Listener // "addr:port" as requested => listener
}

func (cs *connState) closeForwards() {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	for _, ln := range cs.forwards {
		ln.Close()
	}
	cs.forwards = nil
}

// tcpipForward is the payload of tcpip-forward and cancel-tcpip-forward
// requests, and the start of the forwarded-tcpip channel payload (RFC 4254
// section 7.1).
type tcpipForward struct {
	Addr string
	Port uint32
}

// forwardedTCPIP is the forwarded-tcpip channel payload.
type forwardedTCPIP struct {
	Addr       string
	Port       uint32
	OriginAddr string
	OriginPort uint32
}

func (cs *connState) handleGlobalRequests(reqs <-chan *ssh.Request) {
	for req := range reqs {
		switch req.Type {
		case "tcpip-forward":
			port, err := cs.startForward(req.Payload)
			if err != nil {
				cs.srv.logf("tcpip-forward: %v", err)
				req.Reply(false, nil)
				continue
			}
			req.Reply(true, binary.BigEndian.AppendUint32(nil, port))
		case "cancel-tcpip-forward":
			var f tcpipForward
			if err := ssh.Unmarshal(req.Payload, &f); err != nil {
				req.Reply(false, nil)
				continue
			}
			key := net.JoinHostPort(f.Addr, strconv.Itoa(int(f.Port)))
			cs.mu.Lock()
			ln, ok := cs.forwards[key]
			delete(cs.forwards, key)
			cs.mu.Unlock()
			if ok {
				ln.Close()
			}
			req.Reply(ok, nil)
		default:
			if req.WantReply {
				req.Reply(false, nil)
			}
		}
	}
}

// startForward starts listening for an ssh -R forward and returns the port
// it's listening on.
//
// Like OpenSSH's sshd with GatewayPorts=clientspecified, it listens on
// loopback for "localhost" (which ssh -R sends by default), on all addresses
// for "" and "*", and otherwise on the requested address.
func (cs *connState) startForward(payload []byte) (uint32, error) {
	var f tcpipForward
	if err := ssh.Unmarshal(payload, &f); err != nil {
		return 0, err
	}
	if f.Port > 65535 {
		return 0, fmt.Errorf("invalid port %d", f.Port)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(forwardBindHost(f.Addr), strconv.Itoa(int(f.Port))))
	if err != nil {
		return 0, err
	}
	port := f.Port
	if port == 0 {
		port = uint32(ln.Addr().(*net.TCPAddr).Port)
	}
	cs.mu.Lock()
	if cs.forwards == nil {
		cs.forwards = map[string]net.Listener{}
	}
	cs.forwards[net.JoinHostPort(f.Addr, strconv.Itoa(int(f.Port)))] = ln
	cs.mu.Unlock()

	go func() {
		defer ln.Close()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go cs.forwardConn(c, f.Addr, port)
		}
	}()
	return port, nil
}

// forwardBindHost returns the host to listen on for an ssh -R bind
// address. It maps "localhost" to 127.0.0.1 rather than resolving it, since
// Plan 9's resolver may not know the name.
func forwardBindHost(addr string) string {
	switch addr {
	case "", "*":
		return ""
	case "localhost":
		return "127.0.0.1"
	}
	return addr
}

// forwardConn relays c, accepted for an ssh -R forward, to the client.
func (cs *connState) forwardConn(c net.Conn, addr string, port uint32) {
	defer c.Close()
	p := forwardedTCPIP{Addr: addr, Port: port}
	if ra, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		p.OriginAddr = ra.IP.String()
		p.OriginPort = uint32(ra.Port)
	}
	ch, reqs, err := cs.conn.OpenChannel("forwarded-tcpip", ssh.Marshal(&p))
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	relay(ch, c)
}

// directTCPIP is the direct-tcpip channel payload (RFC 4254 section 7.2).
type directTCPIP struct {
	Addr       string
	Port       uint32
	OriginAddr string
	OriginPort uint32
}

// handleDirectTCPIP handles ssh -L and -W connections.
func handleDirectTCPIP(ctx context.Context, nc ssh.NewChannel) {
	var p directTCPIP
	if err := ssh.Unmarshal(nc.ExtraData(), &p); err != nil {
		nc.Reject(ssh.ConnectionFailed, "malformed direct-tcpip request")
		return
	}
	var d net.Dialer
	dctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	c, err := d.DialContext(dctx, "tcp", net.JoinHostPort(p.Addr, strconv.Itoa(int(p.Port))))
	cancel()
	if err != nil {
		nc.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	defer c.Close()
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	relay(ch, c)
}

// relay copies between ch and c until both directions are done, passing
// half-closes along.
func relay(ch ssh.Channel, c net.Conn) {
	defer ch.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(c, ch)
		if cw, ok := c.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		} else {
			c.Close()
		}
	}()
	io.Copy(ch, c)
	ch.CloseWrite()
	<-done
}

// ptyRequest is the pty-req payload (RFC 4254 section 6.2).
type ptyRequest struct {
	Term          string
	Columns, Rows uint32
	Width, Height uint32 // pixels
	Modes         string
}

// windowChangeRequest is the window-change payload (RFC 4254 section 6.7).
type windowChangeRequest struct {
	Columns, Rows uint32
	Width, Height uint32 // pixels
}

// envRequest is the env request payload (RFC 4254 section 6.4).
type envRequest struct {
	Name, Value string
}

// execRequest is the exec and subsystem request payload.
type execRequest struct {
	Command string
}

// signalRequest is the signal request payload (RFC 4254 section 6.9).
type signalRequest struct {
	Signal string
}

// session is one session channel.
type session struct {
	cs  *connState
	ch  ssh.Channel
	env []string
	pty bool

	mu         sync.Mutex
	started    bool
	cmd        *exec.Cmd // nil until started, and for sftp
	cols, rows uint32    // terminal size; zero if unknown
	ptm        *os.File  // pseudo-terminal controller, if the program has one
}

func (cs *connState) handleSession(ch ssh.Channel, reqs <-chan *ssh.Request) {
	ss := &session{cs: cs, ch: ch}
	for req := range reqs {
		ok := ss.handleRequest(req)
		if req.WantReply {
			req.Reply(ok, nil)
		}
	}
	// The client closed the channel, or the connection went away.
	ss.hangup()
}

// handleRequest handles a session channel request and reports whether it
// succeeded.
func (ss *session) handleRequest(req *ssh.Request) bool {
	switch req.Type {
	case "pty-req":
		var p ptyRequest
		if err := ssh.Unmarshal(req.Payload, &p); err != nil {
			return false
		}
		ss.pty = true
		ss.env = append(ss.env, "TERM="+p.Term)
		ss.mu.Lock()
		ss.cols, ss.rows = p.Columns, p.Rows
		ss.mu.Unlock()
		return true
	case "window-change":
		var w windowChangeRequest
		if err := ssh.Unmarshal(req.Payload, &w); err != nil {
			return false
		}
		ss.mu.Lock()
		defer ss.mu.Unlock()
		ss.cols, ss.rows = w.Columns, w.Rows
		if ss.ptm != nil {
			resizePTY(ss.ptm, w.Columns, w.Rows)
		}
		return true
	case "env":
		var e envRequest
		if err := ssh.Unmarshal(req.Payload, &e); err != nil {
			return false
		}
		ss.env = append(ss.env, e.Name+"="+e.Value)
		return true
	case "shell":
		return ss.start("", false)
	case "exec":
		var e execRequest
		if err := ssh.Unmarshal(req.Payload, &e); err != nil {
			return false
		}
		return ss.start(e.Command, false)
	case "subsystem":
		var e execRequest
		if err := ssh.Unmarshal(req.Payload, &e); err != nil || e.Command != "sftp" {
			return false
		}
		return ss.start("", true)
	case "signal":
		var s signalRequest
		if err := ssh.Unmarshal(req.Payload, &s); err != nil {
			return false
		}
		ss.mu.Lock()
		cmd := ss.cmd
		ss.mu.Unlock()
		if cmd == nil || cmd.Process == nil {
			return false
		}
		return signalProcess(cmd.Process, s.Signal) == nil
	}
	return false
}

// start starts the session's program: command if non-empty, a shell
// otherwise, or the SFTP server if isSFTP. It reports whether it started.
func (ss *session) start(command string, isSFTP bool) bool {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if ss.started {
		return false
	}
	ss.started = true

	if isSFTP {
		go ss.serveSFTP()
		return true
	}

	var cmd *exec.Cmd
	switch {
	case command != "":
		cmd = commandCmd(command)
	case ss.pty:
		cmd = ptyShellCmd()
	default:
		cmd = shellCmd()
	}
	cmd.Dir = ss.cs.srv.dir()
	cmd.Env = append(sessionEnv(ss.cs.srv.dir(), ss.cs.conn.User()), ss.env...)
	if ss.pty {
		ptm, err := startPTY(cmd, ss.cols, ss.rows)
		switch {
		case err == nil:
			ss.cmd, ss.ptm = cmd, ptm
			go ss.relayPTY(cmd, ptm)
			return true
		case !errors.Is(err, errNoPTY):
			fmt.Fprintf(ss.ch.Stderr(), "cisshd: %v\r\n", err)
			ss.cs.srv.logf("starting %q on a pty: %v", cmd.Args, err)
			return false
		}
		// Otherwise, the program does its own terminal handling.
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		ss.cs.srv.logf("stdin pipe: %v", err)
		return false
	}
	cmd.Stdout = ss.ch
	if ss.pty {
		cmd.Stderr = ss.ch
	} else {
		cmd.Stderr = ss.ch.Stderr()
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(ss.ch.Stderr(), "cisshd: %v\r\n", err)
		ss.cs.srv.logf("starting %q: %v", cmd.Args, err)
		return false
	}
	ss.cmd = cmd

	go func() {
		io.Copy(stdin, ss.ch)
		stdin.Close()
	}()
	go func() {
		err := cmd.Wait()
		ss.ch.CloseWrite()
		ss.exit(exitStatus(cmd.ProcessState, err))
	}()
	return true
}

// errNoPTY is returned by startPTY on systems without pseudo-terminals.
var errNoPTY = errors.New("no pseudo-terminals")

// relayPTY copies between the channel and cmd's pseudo-terminal controller
// ptm until cmd exits, then reports its exit status.
func (ss *session) relayPTY(cmd *exec.Cmd, ptm *os.File) {
	go io.Copy(ptm, ss.ch)
	outDone := make(chan struct{})
	go func() {
		io.Copy(ss.ch, ptm)
		close(outDone)
	}()
	err := cmd.Wait()
	// Reads from ptm fail once the output is drained and the terminal has
	// no more users, but a background process might keep it open.
	select {
	case <-outDone:
	case <-time.After(time.Second):
	}
	ss.mu.Lock()
	ptm.Close()
	ss.ptm = nil
	ss.mu.Unlock()
	ss.ch.CloseWrite()
	ss.exit(exitStatus(cmd.ProcessState, err))
}

func (ss *session) serveSFTP() {
	srv, err := sftp.NewServer(ss.ch, sftp.WithServerWorkingDirectory(ss.cs.srv.dir()))
	if err != nil {
		ss.exit(1)
		return
	}
	// Don't call srv.Close, which would close the channel before the exit
	// status is sent, making scp fail.
	if err := srv.Serve(); err != nil {
		ss.exit(1)
		return
	}
	ss.exit(0)
}

// exit reports status to the client and closes the channel.
func (ss *session) exit(status int) {
	ss.ch.SendRequest("exit-status", false, binary.BigEndian.AppendUint32(nil, uint32(status)))
	ss.ch.Close()
}

// hangup tells a still-running program that its client is gone, and kills it
// if it hasn't exited a few seconds later.
func (ss *session) hangup() {
	ss.mu.Lock()
	cmd := ss.cmd
	ss.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return
	}
	if signalProcess(cmd.Process, "HUP") != nil {
		return // already gone
	}
	time.AfterFunc(5*time.Second, func() {
		signalProcess(cmd.Process, "KILL")
	})
}

// exitStatus returns the SSH exit status for a program that exited with ps
// and Wait error err.
func exitStatus(ps *os.ProcessState, err error) int {
	if ps == nil {
		return 255
	}
	return processExitStatus(ps, err)
}
