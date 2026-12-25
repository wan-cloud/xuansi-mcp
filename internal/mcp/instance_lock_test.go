package mcp

// instance_lock_test.go — the identity seat's instance_lock column: the
// daemon_info decode of the daemon's lock path (present exactly on a
// daemon that holds the socket's single-instance lock), the column's
// absence when the daemon's reply lacks the key (an older daemon
// predating the lock), and the tool Desc documenting the same contract.

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestDaemonInfoInstanceLockColumn: daemon_info surfaces the daemon's
// instance lock path typed, keeps the column out of the structured
// reply when the daemon predates the lock (omitempty — never an empty
// string), and the Desc documents the contract for the agent.
func TestDaemonInfoInstanceLockColumn(t *testing.T) {
	t.Run("present", func(t *testing.T) {
		e, _ := newEnv(t, []step{{result: map[string]any{
			"version": "0.8.1-test", "pid": 4242.0, "sock": "/tmp/xuansi-instance-lock.sock",
			"instance_lock": "/tmp/xuansi-instance-lock.sock.lock",
		}}}, Options{Holder: "mcp-fixed01"})

		res := e.call("xuansi_daemon_info", nil)
		if res.IsError {
			t.Fatalf("daemon_info failed: %s", resultText(t, res))
		}
		if got, want := structured(t, res)["instance_lock"], "/tmp/xuansi-instance-lock.sock.lock"; got != want {
			t.Fatalf("instance_lock = %v, want %q", got, want)
		}
	})

	t.Run("absent", func(t *testing.T) {
		// the same daemon reply without the instance_lock key — a
		// daemon that predates the single-instance lock. The column
		// must stay absent from the structured reply, not render as
		// an empty string.
		e, _ := newEnv(t, []step{{result: map[string]any{
			"version": "0.8.1-test", "pid": 4242.0, "sock": "/tmp/xuansi-instance-lock.sock",
		}}}, Options{Holder: "mcp-fixed01"})

		res := e.call("xuansi_daemon_info", nil)
		if res.IsError {
			t.Fatalf("daemon_info failed: %s", resultText(t, res))
		}
		m := structured(t, res)
		if _, present := m["instance_lock"]; present {
			t.Fatalf("instance_lock = %v present in the structured reply, want the key omitted", m["instance_lock"])
		}
	})

	t.Run("desc", func(t *testing.T) {
		e, _ := newEnv(t, nil, Options{Holder: "mcp-fixed01"})

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		lr, err := e.cl.ListTools(ctx, &mcp.ListToolsParams{})
		if err != nil {
			t.Fatal(err)
		}
		var desc string
		for _, tool := range lr.Tools {
			if tool.Name == "xuansi_daemon_info" {
				desc = tool.Description
			}
		}
		if desc == "" {
			t.Fatal("xuansi_daemon_info not registered")
		}
		const sentence = "instance_lock is present exactly when the answering daemon holds the socket's single-instance lock; absent means the daemon predates it and the one-daemon guarantee is not in force — restart it"
		if !strings.Contains(desc, sentence) {
			t.Fatalf("xuansi_daemon_info Desc lacks the instance_lock sentence:\n%s", desc)
		}
	})
}
