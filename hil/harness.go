// harness.go — shared helpers, extracted from retired batch scenarios;
// signatures unchanged. Each block is moved verbatim from the scenario
// file that owned it (the scenario files lose the definition; the
// helpers survive here for the kept and future HIL scenarios).
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"xuansi/internal/replclient"
	"xuansi/internal/server"
)

// ————————————————————————————— from b5full.go —————————————————————————————

// ascii sanitizes one captured line to plain ASCII (the daemon's slog
// shutdown line carries an em-dash; the capture file stays clean ASCII).
func asciiLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r > 126 {
			return '-'
		}
		return r
	}, s)
}

// ------------------------------------------------------------------ RPC --

// apiReply is one resolved request round.
type apiReply struct {
	result map[string]any
	rerr   *server.RPCError
	err    error
}

// apiConn is one framed-JSON connection to the daemon's unix socket
// (contract: internal/server/proto.go): replies matched by id, event
// pushes fanned to a channel. It is the driver-side stand-in for an agent.
type apiConn struct {
	conn   net.Conn
	events chan server.EventPush

	mu      sync.Mutex
	nextID  int64
	pending map[int64]chan apiReply

	dead     chan struct{}
	closeOne sync.Once
}

func dialAPI(h *harness, sock, tag string) *apiConn {
	conn, err := net.Dial("unix", sock)
	if err != nil {
		h.check(false, fmt.Sprintf("dial daemon sock (%s): %v", tag, err))
		return nil
	}
	c := &apiConn{
		conn:    conn,
		events:  make(chan server.EventPush, 128),
		pending: map[int64]chan apiReply{},
		dead:    make(chan struct{}),
	}
	go c.readLoop()
	return c
}

func (c *apiConn) readLoop() {
	for {
		var m map[string]any
		if err := server.ReadMsg(c.conn, &m); err != nil {
			c.failPending(fmt.Errorf("connection closed: %w", err))
			close(c.dead)
			return
		}
		switch m["type"] {
		case "event":
			var ev server.EventPush
			ev.Board, _ = m["board"].(string)
			if e, ok := m["event"].(map[string]any); ok {
				ev.Event.Source, _ = e["source"].(string)
				if d, ok := e["data"].(map[string]any); ok {
					ev.Event.Data = d
				}
			}
			select {
			case c.events <- ev:
			default: // overflow drops (fire-and-forget, the fw's queue style)
			}
		case "reply":
			id, _ := m["id"].(float64)
			c.mu.Lock()
			ch, ok := c.pending[int64(id)]
			delete(c.pending, int64(id))
			c.mu.Unlock()
			if !ok {
				continue
			}
			r := apiReply{}
			if e, ok := m["error"].(map[string]any); ok {
				r.rerr = &server.RPCError{Class: fmt.Sprint(e["class"]), Msg: fmt.Sprint(e["msg"])}
				r.rerr.Holder, _ = e["holder"].(string)
				r.rerr.Since, _ = e["since"].(string)
				r.rerr.GraceExpiry, _ = e["grace_expiry"].(string)
				// the board-pathology + agent-facing failure fields (the
				// b17 batch): cause, last_seen_age_ms, lease_state and the
				// reboot triple ride the wire — decode them so a driver can
				// assert both the structured fields and Error()'s rendered
				// text (the same line the CLI and the MCP tool error show).
				r.rerr.Cause, _ = e["cause"].(string)
				if v, ok := e["last_seen_age_ms"].(float64); ok {
					n := int64(v)
					r.rerr.LastSeenAgeMS = &n
				}
				r.rerr.LeaseState, _ = e["lease_state"].(string)
				if v, ok := e["rebooted"].(bool); ok {
					r.rerr.Rebooted = &v
				}
				r.rerr.ResetReason, _ = e["reset_reason"].(string)
				if v, ok := e["boot_epoch"].(float64); ok {
					n := int64(v)
					r.rerr.BootEpoch = &n
				}
			} else {
				r.result, _ = m["result"].(map[string]any)
			}
			select {
			case ch <- r:
			default:
			}
		}
	}
}

func (c *apiConn) failPending(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, ch := range c.pending {
		select {
		case ch <- apiReply{err: err}:
		default:
		}
		delete(c.pending, id)
	}
}

func (c *apiConn) close() {
	c.closeOne.Do(func() { c.conn.Close() })
	<-c.dead // readLoop noticed; pending callers are resolved
}

func (c *apiConn) call(timeout time.Duration, req server.Request) (map[string]any, *server.RPCError, error) {
	c.mu.Lock()
	c.nextID++
	id := c.nextID
	ch := make(chan apiReply, 1)
	c.pending[id] = ch
	c.mu.Unlock()
	req.ID = id
	if err := server.WriteMsg(c.conn, &req); err != nil {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return nil, nil, err
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case r := <-ch:
		return r.result, r.rerr, r.err
	case <-timer.C:
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return nil, nil, fmt.Errorf("%s: client timeout after %v", req.Type, timeout)
	case <-c.dead:
		select { // the readLoop's failPending may race us to the channel
		case r := <-ch:
			return r.result, r.rerr, r.err
		case <-time.After(100 * time.Millisecond):
			return nil, nil, fmt.Errorf("%s: connection closed", req.Type)
		}
	}
}

// waitEvent waits for one event whose source has the given prefix.
func (c *apiConn) waitEvent(sourcePrefix string, bound time.Duration) (server.EventPush, bool) {
	deadline := time.After(bound)
	for {
		select {
		case e := <-c.events:
			if strings.HasPrefix(e.Event.Source, sourcePrefix) {
				return e, true
			}
			fmt.Printf("  [event] (other) board=%s source=%s data=%v\n", e.Board, e.Event.Source, e.Event.Data)
		case <-deadline:
			return server.EventPush{}, false
		}
	}
}

// ------------------------------------------------------------ utilities --

// pollUntil polls fn until done or the total budget expires; returns the
// last observation note either way.
func pollUntil(interval, total time.Duration, fn func() (bool, string)) (bool, string) {
	var last string
	deadline := time.Now().Add(total)
	for {
		var done bool
		done, last = fn()
		if done {
			return true, last
		}
		if time.Now().After(deadline) {
			return false, last
		}
		time.Sleep(interval)
	}
}

// envMissing fails the scenario before its first board contact when a
// required bench variable is unset.
func envMissing(h *harness, scenario, env, what string) int {
	h.check(false, env+" not set ("+what+")")
	return h.finish(scenario)
}

// ————————————————————————————— from b6-mcp.go —————————————————————————————

const b6GraceTTL = 30 * time.Second

// b6Proc is one real subprocess with its output teed into the
// transcript under a prefix and greppable for verdicts.
type b6Proc struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser // the mcp child's stdin write end (nil for serve)
	prefix string

	mu       sync.Mutex
	buf      strings.Builder
	shutdown bool // saw the serve "shutdown complete" line

	exited chan struct{}
	code   int
	waitEr error
}

// startB6Daemon launches the REAL daemon (serve) with its stdout+stderr
// pumped into the transcript. extraEnv rides the environment (the XDG
// sandbox).
func startB6Daemon(h *harness, bin, sock, boardsFile string, extraEnv string) *b6Proc {
	cmd := exec.Command(bin, "serve", "--sock", sock, "--grace-ttl", b6GraceTTL.String(), "--boards-file", boardsFile)
	cmd.Env = append(os.Environ(), extraEnv)
	return startPumped(h, cmd, "daemon", extraEnv)
}

// startB6MCP launches the REAL `xuansi mcp` face with MCP frames on
// dedicated os.Pipes (stdin from the client, stdout to the client) and
// its stderr pumped into the transcript. Returns the proc plus the two
// pipe ends the SDK transport rides.
func startB6MCP(h *harness, bin, sock, extraEnv string) (*b6Proc, io.ReadCloser, io.WriteCloser) {
	inR, inW, err1 := os.Pipe()   // child stdin <- client writes
	outR, outW, err2 := os.Pipe() // child stdout -> client reads
	if err1 != nil || err2 != nil {
		h.check(false, fmt.Sprintf("mcp pipes: %v %v", err1, err2))
		return nil, nil, nil
	}
	cmd := exec.Command(bin, "mcp", "--sock", sock)
	cmd.Env = append(os.Environ(), extraEnv)
	cmd.Stdin, cmd.Stdout = inR, outW
	p := startPumped(h, cmd, "mcp", extraEnv)
	if p == nil {
		inR.Close()
		inW.Close()
		outR.Close()
		outW.Close()
		return nil, nil, nil
	}
	p.stdin = inW
	return p, outR, inW
}

// startPumped starts cmd and pumps ONLY its stderr (for mcp, stdout is
// the MCP channel; for serve both faces are logs — stdout joins the
// pump there via StdoutPipe).
func startPumped(h *harness, cmd *exec.Cmd, prefix, extraEnv string) *b6Proc {
	var pumps []io.Reader
	if cmd.Stdout == nil { // serve: stdout is log output
		if r, err := cmd.StdoutPipe(); err == nil {
			pumps = append(pumps, r)
		}
	}
	if r, err := cmd.StderrPipe(); err == nil {
		pumps = append(pumps, r)
	}
	if err := cmd.Start(); err != nil {
		h.check(false, fmt.Sprintf("start %s subprocess: %v", prefix, err))
		return nil
	}
	p := &b6Proc{cmd: cmd, prefix: prefix, exited: make(chan struct{})}
	fmt.Printf("  [%s] started pid=%d argv=%q env+=%q\n", prefix, cmd.Process.Pid, cmd.Args, extraEnv)
	for _, r := range pumps {
		go p.pump(r)
	}
	go func() {
		err := cmd.Wait()
		// the child's own pipe ends died with it; close the PARENT-held
		// copies of the child's ends so the peer side (the SDK
		// transport's reader) sees EOF instead of staying propped open
		if f, ok := cmd.Stdin.(*os.File); ok {
			_ = f.Close()
		}
		if f, ok := cmd.Stdout.(*os.File); ok {
			_ = f.Close()
		}
		p.mu.Lock()
		p.waitEr = err
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			p.code = ee.ExitCode()
		}
		p.mu.Unlock()
		close(p.exited)
	}()
	return p
}

func (p *b6Proc) pump(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := asciiLine(sc.Text())
		fmt.Printf("  [%s] %s\n", p.prefix, line)
		p.mu.Lock()
		p.buf.WriteString(line)
		p.buf.WriteByte('\n')
		if strings.Contains(line, "shutdown complete") {
			p.shutdown = true
		}
		p.mu.Unlock()
	}
}

func (p *b6Proc) has(s string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return strings.Contains(p.buf.String(), s)
}

func (p *b6Proc) count(s string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return strings.Count(p.buf.String(), s)
}

func (p *b6Proc) shutdownDone() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.shutdown
}

func (p *b6Proc) exitStats() (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.code, p.waitEr
}

// kill is the deferred bench-restore: never leave a subprocess running.
func (p *b6Proc) kill(label string) {
	if p == nil {
		return
	}
	select {
	case <-p.exited:
		return
	default:
	}
	fmt.Printf("  [note] driver exit: %s the still-running %s (%s)\n", killGerund, p.prefix, label)
	_ = killProc(p.cmd.Process)
	<-p.exited
}

// sigintAndWait delivers the platform stop (SIGINT on unix; the
// windows leg's taskkill hard-kill — the b6proc_*.go rule) and
// waits for a clean exit within bound.
func (p *b6Proc) sigintAndWait(h *harness, bound time.Duration) bool {
	if err := stopProc(p.cmd.Process); err != nil {
		h.check(false, stopLabel+" the daemon: "+err.Error())
		return false
	}
	select {
	case <-p.exited:
		return true
	case <-time.After(bound):
		h.check(false, fmt.Sprintf("daemon did not exit within %v of %s (%s)", bound, stopLabel, killPast))
		_ = killProc(p.cmd.Process)
		<-p.exited
		return false
	}
}

// b6Client is the REAL MCP client side: one go-sdk ClientSession over
// the mcp child's stdio pipes, with the notification handler the event
// face needs (resource-updated re-read hints).
type b6Client struct {
	h       *harness
	cs      *mcpsdk.ClientSession
	updates chan string // resource URIs the server said changed
}

// call runs one tool call and returns (structured, text, isToolErr,
// rpcOK). Tool errors are contract, not transport trouble.
func (b *b6Client) call(ctx context.Context, timeout time.Duration, name string, args map[string]any) (m map[string]any, text string, isErr, ok bool) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res, err := b.cs.CallTool(cctx, &mcpsdk.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		b.h.note("[rpc] %s: %v", name, err)
		return nil, fmt.Sprint(err), true, false
	}
	for _, c := range res.Content {
		if tc, ok := c.(*mcpsdk.TextContent); ok {
			text = tc.Text
			break
		}
	}
	m, _ = res.StructuredContent.(map[string]any)
	return m, text, res.IsError, true
}

// callAsync is call on its own goroutine (the blocking capture tool).
func (b *b6Client) callAsync(name string, args map[string]any) chan asyncRes {
	out := make(chan asyncRes, 1)
	go func() {
		m, text, isErr, ok := b.call(context.Background(), 5*time.Minute, name, args)
		out <- asyncRes{m: m, text: text, isErr: isErr, ok: ok}
	}()
	return out
}

type asyncRes struct {
	m     map[string]any
	text  string
	isErr bool
	ok    bool
}

// toolNames lists every tool name the server serves (cursor-followed).
func (b *b6Client) toolNames(ctx context.Context) ([]string, error) {
	var names []string
	for t, err := range b.cs.Tools(ctx, &mcpsdk.ListToolsParams{}) {
		if err != nil {
			return names, err
		}
		names = append(names, t.Name)
	}
	return names, nil
}

// drainUpdates counts pending resource-updated notifications for uri.
func (b *b6Client) drainUpdates(uri string) int {
	n := 0
	for {
		select {
		case u := <-b.updates:
			if u == uri {
				n++
			}
		default:
			return n
		}
	}
}

// initField renders one initialize-result field for the transcript.
func initField(si *mcpsdk.InitializeResult, what string) string {
	if si == nil {
		return "?"
	}
	switch what {
	case "ver":
		return si.ServerInfo.Version
	case "proto":
		return string(si.ProtocolVersion)
	default:
		return si.ServerInfo.Name
	}
}

// ————————————————————————————— from b10t5.go —————————————————————————————

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// ————————————————————————————— from b10t8b.go —————————————————————————————

// staleServe checks no xuansi serve process holds the bench (the b10t5
// S0 pattern: a resident serve would own the controller slot and starve
// this run's HEAD daemon).
func staleServe(h *harness) {
	out, err := exec.Command("pgrep", "-af", "xuansi").CombinedOutput()
	if err != nil {
		h.note("pgrep: no xuansi processes found (clean bench)")
		return
	}
	stale := 0
	for _, ln := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Fields(ln)
		if len(f) >= 3 && strings.Contains(filepath.Base(f[1]), "xuansi") && f[2] == "serve" {
			stale++
			fmt.Printf("  [note] stale xuansi serve process: %s\n", asciiLine(ln))
		}
	}
	h.check(stale == 0, fmt.Sprintf("no stale xuansi serve daemon on the bench (found %d)", stale))
}

// numField reads one JSON number field out of a decoded map.
func numField(m map[string]any, k string) (float64, bool) {
	if m == nil {
		return 0, false
	}
	f, ok := m[k].(float64)
	return f, ok
}

// strField reads one JSON string field out of a decoded map.
func strField(m map[string]any, k string) string {
	if m == nil {
		return ""
	}
	s, _ := m[k].(string)
	return s
}

// ————————————————————————————— from b16t6.go —————————————————————————————

// t6TCPEndp is the TCP witness endpoint of the t7/t11 scenarios, from
// T6_TCP_ENDP (host:port). There is no pinned default — board addresses
// do not belong in the repository.
var t6TCPEndp = os.Getenv("T6_TCP_ENDP")

// t6WitnessPSK arms the t7/t11 witness legs' Noise key: T6_PSKFILE (the
// 64-hex master file, the daemon vault's own format; no pinned default
// — the file is the caller's to name) read by the noise scenario's own
// loader and derived to the channel PSK. The board refuses plaintext
// dials, so every direct witness connection dials DialTCPNoise with
// the returned provider; the key VALUE never travels — only the
// derived PSK enters the handshake, and only the public psk_id
// fingerprint prints. ok=false after the failed check; the caller
// returns h.finish.
func t6WitnessPSK(h *harness) (replclient.PSKProvider, bool) {
	path := os.Getenv("T6_PSKFILE")
	if path == "" {
		h.check(false, "T6_PSKFILE not set (the 64-hex master key file for the witness endpoint)")
		return nil, false
	}
	master, err := readPSKMaster(path)
	if err != nil {
		h.check(false, err.Error())
		return nil, false
	}
	psk, err := replclient.DerivePSK(master[:])
	clear(master[:])
	if err != nil {
		h.check(false, "DerivePSK: "+err.Error())
		return nil, false
	}
	fmt.Printf("witness channel: Noise NNpsk2, pskfile %s (the value never travels), psk_id %s\n",
		path, pskIDHex(psk))
	return func(string) ([32]byte, error) { return psk, nil }, true
}

func num64(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case int64:
		return float64(x)
	case int:
		return float64(x)
	case json.Number:
		f, _ := x.Float64()
		return f
	}
	return -1
}
