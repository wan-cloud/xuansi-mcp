package main

// connect.go — `xuansi connect BOARD [--holder H] [--sock S]`: a raw
// byte stream over the daemon's board link. One stream_relay request;
// on its success reply the daemon socket becomes the board's wire
// bytes both ways (stdin→board, board→stdout — no line buffering,
// nothing extra ever written to stdout). The seat window's
// relay_token is read from XUANSI_RELAY_TOKEN when set — the same env
// form the bundled tools use, so the window hint's remedy works from
// the CLI too. No lease is taken: the relay is its own board-side
// connection.
//
// End-of-session contract: stdin EOF ends the session but NOT the
// drain — the CLI closes only the WRITE half of the daemon connection
// (CloseWrite; a full close only where the conn or platform lacks
// it), the daemon sees client EOF and ends the relay per its own
// contract (board link closed, then the client conn), and the CLI
// waits for exactly that close before exiting. Bytes the daemon had
// already relayed are delivered on stdout; bytes the board sends after
// the daemon began tearing down are not awaited — the wait is bounded
// by the daemon's EOF reaction, never by board EOF. A board-side EOF
// ends the session immediately, as before.

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"xuansi/internal/server"
)

func runConnect(stdin io.Reader, stdout, stderr io.Writer, args []string) int {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sock := clientFlags(fs)
	holder := fs.String("holder", "", "holder identity bound to the connection (the relay itself needs no lease)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(stderr, "Usage: xuansi connect BOARD [--holder H] [--sock S]\n\nBOARD: mac6 / alias / address — the board whose link the relay rides\nstdin→board, board→stdout: raw bytes, no line buffering; stdin EOF ends the session (already-relayed bytes still drain to stdout)\n")
		return exitUsage
	}
	setupLogging(fsVerbose, stderr)

	c, err := dialDaemon(sockFrom(*sock))
	if err != nil {
		fmt.Fprintf(stderr, "xuansi connect: %v\n", err)
		return exitError
	}
	defer c.Close()

	req := server.Request{Type: "stream_relay", ID: 1, Board: fs.Arg(0), Holder: *holder, Transport: "tcp"}
	if tok := os.Getenv("XUANSI_RELAY_TOKEN"); tok != "" {
		req.RelayToken = tok
	}
	rerr, err := connectSetupRound(c, &req)
	if err != nil {
		fmt.Fprintf(stderr, "xuansi connect: relay setup: %v\n", err)
		return exitError
	}
	if rerr != nil {
		fmt.Fprintf(stderr, "xuansi connect: %s: %s\n", rerr.Class, rerr.Msg)
		if rerr.Hint != "" {
			fmt.Fprintf(stderr, "  hint: %s\n", rerr.Hint)
		}
		return exitError
	}
	// the socket is the board's bytes now — the relay itself is
	// unbounded (the setup round's deadline clears).
	c.conn.SetDeadline(time.Time{})

	// the two pumps. stdin EOF half-closes the daemon conn: the daemon
	// sees client EOF, ends the relay (board link, then the client
	// conn), and that close is what ends the board→stdout pump — the
	// already-relayed bytes drain to stdout. A board-side EOF ends the
	// session immediately, as before.
	stdinDone := make(chan error, 1)
	boardDone := make(chan error, 1)
	go func() {
		_, err := io.Copy(c.conn, stdin)
		endClientWrite(c.conn) // the input side is done (EOF or broken): the write half closes either way
		stdinDone <- err
	}()
	go func() {
		_, err := io.Copy(stdout, c.conn)
		boardDone <- err
	}()
	select {
	case err := <-boardDone:
		// the board side ended first: the immediate end.
		return pumpExit(stderr, err)
	case err := <-stdinDone:
		// stdin ended (EOF or a read failure): the write half is closed;
		// wait for the daemon's own close of the client conn — bounded
		// by the daemon's EOF reaction, never by board EOF.
		berr := <-boardDone
		if err != nil {
			fmt.Fprintf(stderr, "xuansi connect: relay ended: %v\n", err)
			return exitError
		}
		return pumpExit(stderr, berr)
	}
}

// endClientWrite ends the client's write half on stdin EOF: the daemon
// sees client EOF and answers with its own relay teardown, so the
// board→stdout pump drains what was already relayed. A conn (or
// platform) without CloseWrite — or a failing one — falls back to the
// full close: the drain then ends at the same daemon close, with the
// socket's already-buffered bytes lost only in that fallback.
func endClientWrite(conn net.Conn) {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		if err := cw.CloseWrite(); err == nil {
			return
		}
	}
	conn.Close()
}

// pumpExit maps one pump's result to the exit code: a clean end (nil,
// or the net.ErrClosed artifact of the fallback full close) is 0;
// anything else is the relay's failure.
func pumpExit(stderr io.Writer, err error) int {
	if err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) {
		fmt.Fprintf(stderr, "xuansi connect: relay ended: %v\n", err)
		return exitError
	}
	return exitOK
}

// connectSetupRound runs the one request/reply round that admits the
// relay, decoding the structured error WHOLE (class, msg and hint —
// the refusal's remedy must reach the operator, and rpcClient.call's
// shape drops the hint). Returns the daemon's structured error, or
// the transport error.
func connectSetupRound(c *rpcClient, req *server.Request) (*server.RPCError, error) {
	c.conn.SetDeadline(time.Now().Add(c.roundTimeout()))
	if err := server.WriteMsg(c.conn, req); err != nil {
		return nil, err
	}
	for {
		var m map[string]any
		if err := server.ReadMsg(c.conn, &m); err != nil {
			return nil, err
		}
		if m["type"] != "reply" {
			continue // events and pushes before the reply: skipped
		}
		if id, _ := m["id"].(float64); int64(id) != req.ID {
			continue
		}
		if e, ok := m["error"].(map[string]any); ok {
			rerr := &server.RPCError{Class: fmt.Sprint(e["class"]), Msg: fmt.Sprint(e["msg"])}
			rerr.Hint, _ = e["hint"].(string)
			return rerr, nil
		}
		return nil, nil
	}
}
