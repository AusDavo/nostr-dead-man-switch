package main

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// getBody GETs a path with the cookie and returns the body, failing the
// test on a non-200.
func getBody(t *testing.T, c *http.Client, base, path string, cookie *http.Cookie) string {
	t.Helper()
	req, _ := http.NewRequest("GET", base+path, nil)
	req.AddCookie(cookie)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s status = %d, want 200", path, resp.StatusCode)
	}
	return string(body)
}

func checkContains(t *testing.T, s string, want, unwanted []string) {
	t.Helper()
	for _, n := range want {
		if !strings.Contains(s, n) {
			t.Errorf("missing %q", n)
		}
	}
	for _, n := range unwanted {
		if strings.Contains(s, n) {
			t.Errorf("unexpected %q", n)
		}
	}
}

func TestRosterLabelsAndConfirms(t *testing.T) {
	fx := newRosterFixture(t)
	code, err := fx.d.invites.Mint()
	if err != nil {
		t.Fatal(err)
	}
	s := getBody(t, fx.srv.Client(), fx.srv.URL, "/admin/roster", fx.cookie(fx.adminPk))
	checkContains(t, s, []string{
		`>Grant access</button>`,
		`>Revoke access</button>`,
		`>Revoke code</button>`,
		`Revoke code ` + code + `? It can no longer be redeemed.`,
		`This stops the watcher and deletes their stored config and key.`,
		`action="/admin/roster/revoke"`,
		`action="/admin/roster/invite/revoke"`,
		`action="/admin/roster/grant"`,
	}, []string{
		`>Revoke</button>`,
		`>Grant</button>`,
	})
}

func TestWatcherSetupWatcherKeyWording(t *testing.T) {
	fx := newWatcherSetupFixture(t)
	s := getBody(t, fx.srv.Client(), fx.srv.URL, "/admin/watcher", fx.sessionCookie())
	checkContains(t, s, []string{
		`>Generate watcher key</button>`,
		`Generate a new watcher key`,
		`>Import nsec</button>`,
	}, []string{`bot key`})
}

func TestWatcherGeneratedAndSetupLabels(t *testing.T) {
	fx := newWatcherSetupFixture(t)

	form := url.Values{"csrf_token": {fx.csrf()}}
	req, _ := http.NewRequest("POST", fx.srv.URL+"/admin/watcher/generate",
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(fx.sessionCookie())
	resp, err := fx.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body=%s, want 200", resp.StatusCode, string(body))
	}
	checkContains(t, string(body), []string{
		`Your new watcher nsec`,
		`>Copy nsec</button>`,
		`Watcher pubkey (safe to share)`,
	}, []string{`Copy to clipboard`, `bot nsec`, `Bot pubkey`})

	s := getBody(t, fx.srv.Client(), fx.srv.URL, "/admin/watcher", fx.sessionCookie())
	checkContains(t, s, []string{
		`>Back to admin</a>`,
		`id="reveal-btn"`,
		`>Reveal nsec</button>`,
	}, []string{`Go to admin`, `bot key`, `the bot that`})
}

func TestConfigTestActionLabelAndConfirm(t *testing.T) {
	fx := newAdminConfigFixture(t)
	s := getBody(t, fx.srv.Client(), fx.srv.URL, "/admin/config", fx.sessionCookie())
	checkContains(t, s, []string{
		`action-test">Send test action</button>`,
		`action-remove">Remove action</button>`,
		`TEST_CONFIRM`,
		`testConfirmFor(payload.type, payload.config)`,
		`'Checking…' : 'Sending…'`,
		`Send this email to `,
		` request to `,
		`Publish this note publicly from your watcher key now?`,
		`Send this encrypted DM to `,
		// nostr_event's test is a dry run (Check event), so it has no confirm
		`nostr_event: () => ''`,
		// selectors and route unchanged
		`querySelector('.action-test')`,
		`querySelector('.action-remove')`,
		`fetch('/admin/config/test-action'`,
		`id="save"`,
	}, []string{
		`Test fire`,
		`>Remove</button>`,
		`'Testing…'`,
		`Publish this pre-signed event to its relays now?`,
	})
}
