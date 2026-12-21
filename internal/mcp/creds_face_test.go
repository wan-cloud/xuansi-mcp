package mcp

// creds_face_test.go — the credential-coaching agent-face pins: the coach Desc
// lines ride the board-reading tools (credless/vault-empty → direct
// the user to the host CLI), the provision_state column decodes from
// the daemon's board view, the board_op face refuses the daemon-owned
// sec.* family client-side with ZERO daemon contact, and the listings
// never name the sec ops. Zero new tools (47 unchanged — the static
// pin covers that).

import (
	"context"
	"strings"
	"testing"
	"time"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"xuansi/internal/server"
)

func TestProvisionCoachDescsRideBoardTools(t *testing.T) {
	e, _ := newEnv(t, nil, Options{Holder: "mcp-fixed01"})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	lr, err := e.cl.ListTools(ctx, &mcpsdk.ListToolsParams{})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"xuansi_list_boards", "xuansi_board_status", "xuansi_board_op"}
	descs := map[string]string{}
	for _, tool := range lr.Tools {
		descs[tool.Name] = tool.Description
	}
	for _, name := range want {
		d, ok := descs[name]
		if !ok || d == "" {
			t.Fatalf("%s missing from tools/list", name)
		}
	}
	for _, name := range []string{"xuansi_list_boards", "xuansi_board_status"} {
		if !strings.Contains(descs[name], "xuansi creds set") {
			t.Fatalf("%s's Desc must carry the owner-CLI coach line: %q", name, descs[name])
		}
		if !strings.Contains(descs[name], "credentials never cross the agent channel") {
			t.Fatalf("%s's Desc must state the channel rule: %q", name, descs[name])
		}
		// the vault-error coach rides the same tools (a later
		// cleanup fix): a broken vault names the FILE-level remedy — the
		// per-board key half must be there, or the agent would send
		// the owner to a no-op `creds set`.
		if !strings.Contains(descs[name], "vault-error") || !strings.Contains(descs[name], "a corrupt per-board key file under psk/ is named in the log") {
			t.Fatalf("%s's Desc must coach vault-error with the file-level remedy: %q", name, descs[name])
		}
	}
	// the FOUR-state vocabulary rides both board tools: board_status's
	// inline enum had lagged at three states — the exact miss this
	// loop prevents recurring. provisionCoachDesc defines each state
	// in place ("<state> = ...").
	for _, name := range []string{"xuansi_list_boards", "xuansi_board_status"} {
		for _, frag := range []string{
			"ok = the board carries credentials",
			"credless = it carries none",
			"vault-empty = the board has none AND the host vault is empty",
			"vault-error = the board has none AND the host vault read BROKEN",
		} {
			if !strings.Contains(descs[name], frag) {
				t.Fatalf("%s's Desc must define the four-state provision vocabulary (missing %q): %q", name, frag, descs[name])
			}
		}
	}
	// the inline enum itself must be the full four-state form (the line
	// that lagged).
	if !strings.Contains(descs["xuansi_board_status"], "provision_state (ok | credless | vault-empty | vault-error;") {
		t.Fatalf("xuansi_board_status's Desc inline enum must carry all four states: %q", descs["xuansi_board_status"])
	}
	// the op listing quotes the AGENT projection: no sec.* anywhere
	for _, name := range want {
		if strings.Contains(descs[name], "sec.psk") {
			t.Fatalf("%s's Desc names a sec op — the family is agent-hidden: %q", name, descs[name])
		}
	}
	if !strings.Contains(descs["xuansi_board_op"], "ota.confirm") {
		t.Fatal("the op Desc must still list the agent-visible ops (AgentOps)")
	}
}

func TestProvisionStateDecodesFromBoardView(t *testing.T) {
	e, reqs := newEnv(t, []step{{result: map[string]any{"boards": []any{
		map[string]any{"mac6": "d75884", "provision_state": "vault-empty"},
	}}}}, Options{Holder: "mcp-fixed01"})
	res := e.call("xuansi_list_boards", map[string]any{})
	if res.IsError {
		t.Fatalf("list_boards errored: %s", resultText(t, res))
	}
	out := structured(t, res)
	boards, _ := out["boards"].([]any)
	if len(boards) != 1 {
		t.Fatalf("boards = %#v, want one entry", boards)
	}
	b, _ := boards[0].(map[string]any)
	if b["provision_state"] != "vault-empty" {
		t.Fatalf("provision_state = %#v, want the daemon's verdict passthrough", b["provision_state"])
	}
	wantReq(t, reqs) // the list_boards crossing
}

func TestBoardOpRefusesSecOpsZeroContact(t *testing.T) {
	e, reqs := newEnv(t, nil, Options{Holder: "mcp-fixed01"})
	for _, op := range []string{"sec.psk_status", "sec.psk_write", "sec.psk_clear"} {
		res := e.call("xuansi_board_op", map[string]any{"board": "d75884", "holder": "mcp-fixed01", "op": op})
		if !res.IsError {
			t.Fatalf("op %s crossed: %s", op, resultText(t, res))
		}
		if txt := resultText(t, res); !strings.Contains(txt, "daemon-owned") {
			t.Fatalf("op %s refusal must name the daemon-owned PSK family: %s", op, txt)
		}
	}
	noContact(t, reqs) // the refusals are client-side — zero daemon crossings
}

func TestAgentOpsProjectionHidesSecFamily(t *testing.T) {
	agent := server.AgentOps()
	full := server.AllowlistedOps()
	if len(agent) >= len(full) {
		t.Fatalf("AgentOps (%d) must be a strict subset of the full ops face (%d)", len(agent), len(full))
	}
	for _, op := range agent {
		if strings.HasPrefix(op, "sec.") {
			t.Fatalf("AgentOps lists the agent-hidden %s", op)
		}
	}
}
