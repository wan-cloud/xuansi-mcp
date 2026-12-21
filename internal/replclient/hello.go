package replclient

import (
	"context"
	"math"
)

// HelloInfo is the parsed hello result — the full board picture at
// protocol_ver 6 (ver 5 + the v6 pair: eval/submit's per-call
// budget_ms face and hello's reset_history ring; see the per-field
// notes). Daemon-relevant fields are surfaced as Go
// values; the nested snapshots (net/heap/gc/caps) stay maps, faithful
// to the wire shape.
type HelloInfo struct {
	ProtocolVer int64
	Role        string // "controller" | "observer" — as arbitrated by the board, not as requested
	APIVersion  int64
	Fw          string
	FwBuild     string
	FwVersion   string // fw semver (esp_app_desc == project VERSION, aligned with the npm package version); empty on older fw
	Idf         string
	Chip        string
	Lua         string
	Reset       string // boot reason of this board session (reconnect reconciliation)
	Fs          bool
	Net         map[string]any // {state, ssid, ip, port} — wifi.status's same source
	Heap        map[string]any
	Gc          map[string]any
	Caps        map[string]any // capability map — same dict as the caps op

	// Boot identity: BootEpoch is the fw's NVS-persisted
	// per-boot counter (0 = older fw without the key — the reboot
	// detector treats 0 as "unknown", never as a reboot signal on its
	// own). ResetReason is the canonical esp_reset_reason mapping name;
	// on fw that predates the reset_reason key it falls back to the
	// legacy reset key's value (same single mapping table on the fw
	// side, so they are equal whenever both exist).
	BootEpoch   uint32
	ResetReason string

	// ResetHistory (protocol v6) is the fw's NVS last-8 reset-reason
	// ring in wire order, oldest→newest — the final entry is this
	// boot's reason (same mapping table as ResetReason). Empty (not
	// nil) on fw predating the key; the entries between this boot and
	// a previously seen one fill in the boot-causes an epoch delta > 1
	// would otherwise lose.
	ResetHistory []string

	// PanicLast (protocol v8) is the fw's NVS last-panic
	// summary, verbatim wire map {reason, task, pc, boot_epoch,
	// bt_corrupted?} — the boot-time triage of the flash coredump.
	// Nil on fw/boards without a panic history (the key is absent
	// there); carried to the board record and the board.reboot event
	// as-is (ground truth from the fw's own parser — no daemon-side
	// reinterpretation).
	PanicLast map[string]any

	// The OTA identity trio (protocol v10): the
	// RUNNING image's own app_desc, the same embedded bytes the ota
	// receipts speak. OtaSlot is the running partition label
	// ("ota_0"/"ota_1"), OtaImgState the esp_ota state's frozen name
	// ("new"|"pending_verify"|"valid"|"aborted"|"undefined" —
	// pending_verify arms the 45s rollback milestone), OtaSha the
	// app_elf_sha256 hex64 (the build identity, NOT the transport
	// digest). Empty trio on pre-v10 fw (the keys are absent); carried
	// to list_boards/board_status and consumed by the push
	// orchestration's identity triple match.
	OtaSlot     string
	OtaImgState string
	OtaSha      string

	// The eFuse model record — an additive PAIR of hello keys (no
	// protocol bump; the fw_version precedent). The fw emits both only
	// when the board's eFuse model block is burned AND write-locked
	// with a sound CRC; an unburned board sends neither. HasModel is
	// the record's presence; ModelID is the numeric model id (a 24-bit
	// value — the DAEMON holds the table that turns it into a model
	// string); MfgDate is the manufacturing date, "YYYY-MM-DD". No
	// record means HasModel false and zero values — never "model id 0".
	HasModel bool
	ModelID  uint32
	MfgDate  string

	// Sec is the hello's channel-security word — another additive key
	// (the fw_version precedent): "noise1" (this board speaks the
	// Noise channel — the daemon routes it Noise-only), "none" (newer
	// fw that carries no PSK — plaintext by its own statement), ""
	// (older fw without the key: unknown, the daemon tries Noise
	// first).
	Sec string
}

// parseHello tolerates missing keys (older protocol faces): absent
// fields stay zero.
func parseHello(res map[string]any) *HelloInfo {
	h := &HelloInfo{Caps: map[string]any{}, ResetHistory: []string{}}
	h.ProtocolVer, _ = res["protocol_ver"].(int64)
	h.Role, _ = res["role"].(string)
	h.APIVersion, _ = res["api_version"].(int64)
	h.Fw, _ = res["fw"].(string)
	h.FwBuild, _ = res["fw_build"].(string)
	h.FwVersion, _ = res["fw_version"].(string)
	h.Idf, _ = res["idf"].(string)
	h.Chip, _ = res["chip"].(string)
	h.Lua, _ = res["lua"].(string)
	h.Reset, _ = res["reset"].(string)
	h.Fs, _ = res["fs"].(bool)
	h.Net, _ = res["net"].(map[string]any)
	h.Heap, _ = res["heap"].(map[string]any)
	h.Gc, _ = res["gc"].(map[string]any)
	if be, ok := res["boot_epoch"].(int64); ok && be >= 0 && be <= math.MaxUint32 {
		h.BootEpoch = uint32(be)
	}
	h.ResetReason, _ = res["reset_reason"].(string)
	if h.ResetReason == "" {
		h.ResetReason = h.Reset // legacy key, same fw-side mapping table
	}
	// v6 ring: strings in wire order (oldest→newest); non-string
	// entries and the absent key leave it as the empty slice.
	if rh, ok := res["reset_history"].([]any); ok {
		for _, v := range rh {
			if s, ok := v.(string); ok {
				h.ResetHistory = append(h.ResetHistory, s)
			}
		}
	}
	if c, ok := res["caps"].(map[string]any); ok {
		h.Caps = c
	}
	// v8: the panic summary rides as a faithful map (keys verbatim).
	if pl, ok := res["panic_last"].(map[string]any); ok {
		h.PanicLast = pl
	}
	// v10: the ota identity trio (strings; absent keys stay empty —
	// pre-v10 fw honestly reports none of the three).
	h.OtaSlot, _ = res["ota_slot"].(string)
	h.OtaImgState, _ = res["ota_img_state"].(string)
	h.OtaSha, _ = res["ota_sha"].(string)
	// The eFuse model record rides verbatim (the board's own statement
	// is ground truth). The record stands on its model_id: an absent
	// key — older fw, or a board whose model block is not burned and
	// locked — leaves no record at all.
	if id, ok := helloU32(res["model_id"]); ok {
		h.HasModel, h.ModelID = true, id
		h.MfgDate, _ = res["mfg_date"].(string)
	}
	// The channel-security word rides the same additive-key rule
	// (fw_version's): "noise1" | "none" | absent (older fw).
	h.Sec, _ = res["sec"].(string)
	return h
}

// helloU32 reads one unsigned 32-bit hello integer across the shapes a
// reply map can carry: the wire's normalized int64, and the int /
// float64 of a JSON-decoded face (budgetMsOf's rule). Anything else —
// absent, negative, fractional, beyond 32 bits — is not a value.
func helloU32(v any) (uint32, bool) {
	var n int64
	switch x := v.(type) {
	case int64:
		n = x
	case int:
		n = int64(x)
	case float64:
		if x != math.Trunc(x) || x < 0 || x > math.MaxUint32 {
			return 0, false
		}
		n = int64(x)
	default:
		return 0, false
	}
	if n < 0 || n > math.MaxUint32 {
		return 0, false
	}
	return uint32(n), true
}

// Hello establishes the connection identity (op hello). observer=true
// asks for the read-only role; the board arbitrates (a later
// hello may be forced to observer), so trust the returned Role, not the
// request. Re-sending hello on the same connection may switch identity
// (the role re-arbitration). A successful hello caches caps: hello.caps is the caps op's
// dict (proven equal on the bench), so the daemon never needs a separate
// caps op — see Caps.
func (c *Client) Hello(observer bool, clientName string) (*HelloInfo, error) {
	args := map[string]any{"client": clientName}
	if observer {
		args["observer"] = true
	}
	res, err := c.Op(context.Background(), "hello", args)
	if err != nil {
		return nil, err
	}
	h := parseHello(res)
	c.mu.Lock()
	c.caps = h.Caps
	c.helloWant = observer
	c.helloName = clientName
	c.mu.Unlock()
	return h, nil
}

// Caps returns the caps map cached by the last successful Hello (nil
// before the first hello).
func (c *Client) Caps() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.caps
}
