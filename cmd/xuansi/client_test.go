package main

// client_test.go — the rpcClient round-trip deadline discipline: the
// deadline must be armed BEFORE the request's write, so a wedged peer
// (a receive buffer that never drains) cannot hang the write past the
// round budget — the write and the read are bounded by the same
// deadline. The kernel buffers small writes, so a real socket cannot
// surface the ordering; the seam here is a recording conn that
// observes whether the first byte crossed before any deadline was
// armed.

import (
	"io"
	"net"
	"testing"
	"time"

	"xuansi/internal/server"
)

// deadlineOrderConn records whether the first Write crossed the conn
// before SetDeadline armed a deadline — the unbounded-write shape.
// Reads answer EOF so call() returns promptly once the write lands.
type deadlineOrderConn struct {
	net.Conn // unused surface; only Write/Read/SetDeadline are exercised

	armed        bool
	writeCrossed bool
	writeSeen    bool
}

func (c *deadlineOrderConn) SetDeadline(time.Time) error { c.armed = true; return nil }

func (c *deadlineOrderConn) Write(p []byte) (int, error) {
	if !c.writeSeen && !c.armed {
		c.writeCrossed = true
	}
	c.writeSeen = true
	return len(p), nil
}

func (c *deadlineOrderConn) Read([]byte) (int, error) { return 0, io.EOF }

// TestRPCCallArmsDeadlineBeforeWrite: rpcClient.call must arm the
// round deadline before the request's first byte crosses — the write
// leg of the round-trip is bounded by the same deadline as the read.
func TestRPCCallArmsDeadlineBeforeWrite(t *testing.T) {
	conn := &deadlineOrderConn{}
	cli := &rpcClient{conn: conn, timeout: 250 * time.Millisecond}
	_, _, err := cli.call(server.Request{Type: "daemon_info"}, nil)
	if err == nil {
		t.Fatal("call must return the EOF conn's read error (fixture sanity)")
	}
	if conn.writeCrossed {
		t.Fatal("the request write crossed before the round deadline was armed — the write leg is unbounded")
	}
}
