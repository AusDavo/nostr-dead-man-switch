package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

func signedEventJSON(t *testing.T, sk string, kind int, content string) string {
	t.Helper()
	pk, _ := nostr.GetPublicKey(sk)
	ev := nostr.Event{PubKey: pk, CreatedAt: nostr.Now(), Kind: kind, Tags: nostr.Tags{}, Content: content}
	if err := ev.Sign(sk); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func corruptSig(s string) string {
	var m map[string]any
	_ = json.Unmarshal([]byte(s), &m)
	sig := m["sig"].(string)
	c := byte('0')
	if sig[0] == '0' {
		c = '1'
	}
	m["sig"] = string(c) + sig[1:]
	b, _ := json.Marshal(m)
	return string(b)
}

func eventAction(ev string) map[string]any {
	return map[string]any{"type": "nostr_event", "config": map[string]any{"event_json": ev}}
}

func postAdminConfig(t *testing.T, fx *adminConfigFixture, silence string, actions ...map[string]any) (int, string) {
	t.Helper()
	acts := []map[string]any{}
	acts = append(acts, actions...)
	payload, _ := json.Marshal(map[string]any{
		"subject_npub":      fx.subjectNpub,
		"silence_threshold": silence,
		"warning_interval":  "3h0m0s",
		"warning_count":     3,
		"check_interval":    "1m0s",
		"relays":            []string{"wss://relay.example.invalid"},
		"actions":           acts,
	})
	req, _ := http.NewRequest("POST", fx.srv.URL+"/admin/config", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", fx.csrfToken())
	req.AddCookie(fx.sessionCookie())
	resp, err := noRedirectClient(t, fx.srv.Client()).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func postTestAction(t *testing.T, fx *adminConfigFixture, typ string, cfg map[string]any) (int, testActionResponse) {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"type": typ, "config": cfg, "index": -1})
	req, _ := http.NewRequest("POST", fx.srv.URL+"/admin/config/test-action", bytes.NewReader(raw))
	req.Header.Set("X-CSRF-Token", fx.csrfToken())
	req.AddCookie(fx.sessionCookie())
	resp, err := fx.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out testActionResponse
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestPrepareNostrEvent_RelayFallback(t *testing.T) {
	sk := nostr.GeneratePrivateKey()
	ev := signedEventJSON(t, sk, 1, "hi")
	host := &HostConfig{Relays: []string{"wss://host"}}
	uc := &UserConfig{Relays: []string{"wss://user"}}
	withRelays := map[string]any{"event_json": ev, "relays": []any{"wss://action"}}
	noRelays := map[string]any{"event_json": ev}

	cases := []struct {
		name string
		host *HostConfig
		uc   *UserConfig
		cfg  map[string]any
		want string
	}{
		{"action wins", host, uc, withRelays, "wss://action"},
		{"user next", host, uc, noRelays, "wss://user"},
		{"host last", host, &UserConfig{}, noRelays, "wss://host"},
		{"none", &HostConfig{}, &UserConfig{}, noRelays, ""},
	}
	for _, c := range cases {
		_, relays, err := prepareNostrEvent(c.host, c.uc, c.cfg)
		if c.want == "" {
			if err == nil || !strings.Contains(err.Error(), "no relays configured") {
				t.Fatalf("%s: err = %v", c.name, err)
			}
			continue
		}
		if err != nil || len(relays) != 1 || relays[0] != c.want {
			t.Fatalf("%s: relays=%v err=%v", c.name, relays, err)
		}
	}
}

func TestExecuteNostrEvent_FallsBackToHostRelays(t *testing.T) {
	ev := signedEventJSON(t, nostr.GeneratePrivateKey(), 1, "hi")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := executeNostrEvent(ctx, &HostConfig{Relays: []string{"ws://127.0.0.1:1"}}, &UserConfig{},
		map[string]any{"event_json": ev})
	if err == nil || !strings.Contains(err.Error(), "failed to publish to any relay") || strings.Contains(err.Error(), "requires relays") {
		t.Fatalf("err = %v", err)
	}
}

func TestAdminConfigPost_ChangedInvalidEventRejected(t *testing.T) {
	fx := newAdminConfigFixture(t)
	before, _ := json.Marshal(fx.watcher.Config())
	bad := corruptSig(signedEventJSON(t, fx.subjectSk, 1, "x"))
	code, body := postAdminConfig(t, fx, "48h0m0s", eventAction(bad))
	if code != 400 || !strings.Contains(body, "Action 1 (nostr_event)") || !strings.Contains(body, "invalid signature") {
		t.Fatalf("code=%d body=%s", code, body)
	}
	after, _ := json.Marshal(fx.watcher.Config())
	if len(*fx.published) != 0 || !bytes.Equal(before, after) {
		t.Fatal("rejected save changed state")
	}
}

func TestAdminConfigPost_ChangedBadJSONRejected(t *testing.T) {
	fx := newAdminConfigFixture(t)
	code, body := postAdminConfig(t, fx, "48h0m0s", eventAction("{not json"))
	if code != 400 || !strings.Contains(body, "Action 1 (nostr_event)") || !strings.Contains(body, "bad JSON") {
		t.Fatalf("code=%d body=%s", code, body)
	}
}

func TestAdminConfigPost_NamesTheRightAction(t *testing.T) {
	fx := newAdminConfigFixture(t)
	email := map[string]any{"type": "email", "config": map[string]any{"to": "a@example.com", "smtp_host": "h", "smtp_port": 587, "from": "b@example.com"}}
	code, body := postAdminConfig(t, fx, "48h0m0s", email, eventAction(corruptSig(signedEventJSON(t, fx.subjectSk, 1, "x"))))
	if code != 400 || !strings.Contains(body, "Action 2 (nostr_event)") {
		t.Fatalf("code=%d body=%s", code, body)
	}
}

func seedStale(t *testing.T, fx *adminConfigFixture) string {
	t.Helper()
	stale := corruptSig(signedEventJSON(t, fx.subjectSk, 1, "stale"))
	uc := *fx.watcher.Config()
	uc.Actions = []Action{{Type: "nostr_event", Config: map[string]any{"event_json": stale}}}
	fx.watcher.ReloadConfig(&uc)
	return stale
}

func TestAdminConfigPost_UnchangedStaleEventSaves(t *testing.T) {
	fx := newAdminConfigFixture(t)
	stale := seedStale(t, fx)
	code, body := postAdminConfig(t, fx, "72h0m0s", eventAction(stale))
	if code != 303 {
		t.Fatalf("code=%d body=%s", code, body)
	}
	if got := fx.watcher.Config().SilenceThreshold.Duration; got != 72*time.Hour {
		t.Fatalf("config not stored: silence threshold %v, want 72h", got)
	}
}

func TestAdminConfigPost_StaleEventSurvivesReorder(t *testing.T) {
	fx := newAdminConfigFixture(t)
	stale := seedStale(t, fx)
	hook := map[string]any{"type": "webhook", "config": map[string]any{"url": "https://example.com/x"}}
	code, body := postAdminConfig(t, fx, "72h0m0s", hook, eventAction(stale))
	if code != 303 {
		t.Fatalf("code=%d body=%s", code, body)
	}
}

func TestAdminConfigPost_ValidEventSaves(t *testing.T) {
	fx := newAdminConfigFixture(t)
	ev := signedEventJSON(t, fx.subjectSk, 1, "ok")
	code, body := postAdminConfig(t, fx, "48h0m0s", eventAction(ev))
	if code != 303 {
		t.Fatalf("code=%d body=%s", code, body)
	}
	got := fx.watcher.Config().Actions[0].Config["event_json"]
	if got != ev {
		t.Fatalf("stored %v", got)
	}
}

func TestAdminConfigPost_ForeignPubkeyEventSaves(t *testing.T) {
	fx := newAdminConfigFixture(t)
	ev := signedEventJSON(t, nostr.GeneratePrivateKey(), 1, "other")
	code, body := postAdminConfig(t, fx, "48h0m0s", eventAction(ev))
	if code != 303 {
		t.Fatalf("code=%d body=%s", code, body)
	}
	found := false
	for _, w := range userConfigWarnings(fx.watcher.Config()) {
		if strings.HasSuffix(w.Title, "signed by a different key") {
			found = true
		}
	}
	if !found {
		t.Fatal("no foreign-key warning")
	}
}

func TestAdminConfigPost_AnyKindSaves(t *testing.T) {
	fx := newAdminConfigFixture(t)
	code, body := postAdminConfig(t, fx, "48h0m0s", eventAction(signedEventJSON(t, fx.subjectSk, 30078, "d")))
	if code != 303 {
		t.Fatalf("code=%d body=%s", code, body)
	}
}

func TestAdminConfigPost_EmptyEventJSONSaves(t *testing.T) {
	fx := newAdminConfigFixture(t)
	code, body := postAdminConfig(t, fx, "48h0m0s", map[string]any{"type": "nostr_event", "config": map[string]any{}})
	if code != 303 {
		t.Fatalf("code=%d body=%s", code, body)
	}
}

func TestNostrEventWarnings(t *testing.T) {
	fx := newAdminConfigFixture(t)
	mk := func(ev string) *UserConfig {
		return &UserConfig{SubjectNpub: fx.subjectNpub, Actions: []Action{{Type: "nostr_event", Config: map[string]any{"event_json": ev}}}}
	}
	w := nostrEventWarnings(mk(corruptSig(signedEventJSON(t, fx.subjectSk, 1, "x"))))
	if len(w) != 1 || w[0].Title != "Action 1 (nostr_event): signed event is not valid" {
		t.Fatalf("invalid: %+v", w)
	}
	w = nostrEventWarnings(mk(signedEventJSON(t, nostr.GeneratePrivateKey(), 1, "x")))
	if len(w) != 1 || w[0].Title != "Action 1 (nostr_event): signed by a different key" {
		t.Fatalf("foreign: %+v", w)
	}
	if w := nostrEventWarnings(mk(signedEventJSON(t, fx.subjectSk, 1, "x"))); len(w) != 0 {
		t.Fatalf("own: %+v", w)
	}
	if w := nostrEventWarnings(mk("")); len(w) != 0 {
		t.Fatalf("empty: %+v", w)
	}
}

func TestTestAction_NostrEventIsDryRun(t *testing.T) {
	fx := newAdminConfigFixture(t)
	rec := installTestActionRecorder(fx, nil)
	code, resp := postTestAction(t, fx, "nostr_event", map[string]any{"event_json": signedEventJSON(t, fx.subjectSk, 1, "x")})
	if code != 200 || !resp.Ok || rec.actionType != "" {
		t.Fatalf("code=%d resp=%+v type=%q", code, resp, rec.actionType)
	}

	fx2 := newAdminConfigFixture(t)
	rec2 := installTestActionRecorder(fx2, nil)
	code, resp = postTestAction(t, fx2, "nostr_event", map[string]any{"event_json": corruptSig(signedEventJSON(t, fx2.subjectSk, 1, "x"))})
	if code != 200 || resp.Ok || !strings.Contains(resp.Error, "invalid signature") || rec2.actionType != "" {
		t.Fatalf("code=%d resp=%+v type=%q", code, resp, rec2.actionType)
	}
}

func TestTestAction_NostrEventUsesFallbackRelays(t *testing.T) {
	fx := newAdminConfigFixture(t)
	code, resp := postTestAction(t, fx, "nostr_event", map[string]any{"event_json": signedEventJSON(t, fx.subjectSk, 1, "x")})
	if code != 200 || !resp.Ok {
		t.Fatalf("code=%d resp=%+v", code, resp)
	}
}

func TestAdminConfigGet_RendersWizard(t *testing.T) {
	fx := newAdminConfigFixture(t)
	req, _ := http.NewRequest("GET", fx.srv.URL+"/admin/config", nil)
	req.AddCookie(fx.sessionCookie())
	resp, err := fx.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	s := string(b)
	for _, n := range []string{
		`Sign trigger event`, `Paste signed JSON instead`, `data-k="event_json"`, `<option value="30023">`,
		`Check event`, `Valid, not published`, `It will appear dated then, not when the switch fires.`,
		`const subjectHex = "` + fx.subjectPk + `"`, `Relays (comma-separated)`,
	} {
		if !strings.Contains(s, n) {
			t.Errorf("missing %q", n)
		}
	}
	for _, n := range []string{`Published pre-signed event.`, `comma-separated, optional`} {
		if strings.Contains(s, n) {
			t.Errorf("unexpected %q", n)
		}
	}
}
