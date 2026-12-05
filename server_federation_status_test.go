package main

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip19"
)

func statusTestNpub(t *testing.T) (pk, npub string) {
	t.Helper()
	sk := nostr.GeneratePrivateKey()
	pk, _ = nostr.GetPublicKey(sk)
	npub, err := nip19.EncodePublicKey(pk)
	if err != nil {
		t.Fatal(err)
	}
	return pk, npub
}

func getStatusBody(t *testing.T, fx *federationDashboardFixture, c *http.Cookie) string {
	t.Helper()
	req, err := http.NewRequest("GET", fx.srv.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if c != nil {
		req.AddCookie(c)
	}
	resp, err := fx.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", resp.StatusCode)
	}
	return string(b)
}

func requireContains(t *testing.T, body string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(body, w) {
			t.Errorf("body missing %q", w)
		}
	}
}

func requireAbsent(t *testing.T, body string, bad ...string) {
	t.Helper()
	for _, b := range bad {
		if strings.Contains(body, b) {
			t.Errorf("body should not contain %q", b)
		}
	}
}

func TestFederationStatusEmptyWhitelistShowsEnrollmentSteps(t *testing.T) {
	fx := newFederationDashboard(t, nil)
	body := getStatusBody(t, fx, nil)
	requireContains(t, body, "admin_npub", `href="/admin/roster"`, `href="/login"`,
		"invite_codes", "--generate-invite", "--grant-free npub1...",
		"https://github.com/AusDavo/nostr-dead-man-switch#federation-v1")
	requireAbsent(t, body, `class="stat-grid"`, "docker compose exec deadman")
	a := strings.Index(body, "admin_npub")
	if a < 0 || a > strings.Index(body, "invite_codes") || a > strings.Index(body, "--grant-free") {
		t.Errorf("admin_npub must come before invite_codes and --grant-free")
	}
}

func TestFederationStatusEnrolledNoWatcher(t *testing.T) {
	fx := newFederationDashboard(t, nil)
	for i := 0; i < 2; i++ {
		_, npub := statusTestNpub(t)
		if err := fx.r.Whitelist().Add(npub, ""); err != nil {
			t.Fatal(err)
		}
	}
	body := getStatusBody(t, fx, nil)
	requireContains(t, body, "2 enrolled, none have set up a watcher yet", `href="/admin/watcher"`)
	requireAbsent(t, body, "No one is enrolled yet", `class="stat-grid"`)
}

func TestFederationStatusPopulatedUnchanged(t *testing.T) {
	_, npub := statusTestNpub(t)
	fx := newFederationDashboard(t, []string{npub})
	body := getStatusBody(t, fx, nil)
	requireContains(t, body, `class="stat-grid"`,
		`<div class="stat-label">Total</div><div class="stat-value">1</div>`)
	requireAbsent(t, body, "No one is enrolled yet", "none have set up a watcher yet")
}

func TestFederationStatusEmptyStateSameWhenSignedIn(t *testing.T) {
	pk, _ := statusTestNpub(t)
	fx := newFederationDashboard(t, nil)
	out := getStatusBody(t, fx, nil)
	in := getStatusBody(t, fx, &http.Cookie{Name: sessionCookieName, Value: fx.d.sessions.issue(pk)})
	requireContains(t, out, "No one is enrolled yet", "admin_npub", `<a href="/login">sign in</a>`)
	requireContains(t, in, "No one is enrolled yet", "admin_npub", `<a href="/admin">admin</a>`)
}

func TestFederationStatusPrintsNoSecrets(t *testing.T) {
	_, npub := statusTestNpub(t)
	fx := newFederationDashboard(t, nil)
	inv, err := LoadInviteCodes(t.TempDir(), []string{"WELCOME01"})
	if err != nil {
		t.Fatal(err)
	}
	fx.d.invites = inv

	check := func() {
		body := getStatusBody(t, fx, nil)
		requireAbsent(t, body, "WELCOME01", npub)
	}
	check()
	if err := fx.r.Whitelist().Add(npub, ""); err != nil {
		t.Fatal(err)
	}
	check()
}
