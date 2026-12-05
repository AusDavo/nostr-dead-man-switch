package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip19"
)

// testActionCooldown rate-limits /admin/config/test-action per pubkey so
// a wedged form can't hammer a user's SMTP provider into blocking them.
const testActionCooldown = 2 * time.Second

// testActionGate tracks the last test-action time per session pubkey. The
// zero value is usable; Allow initialises the map lazily.
type testActionGate struct {
	mu      sync.Mutex
	lastFor map[string]time.Time
}

func (g *testActionGate) Allow(pubkey string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.lastFor == nil {
		g.lastFor = make(map[string]time.Time)
	}
	if prev, ok := g.lastFor[pubkey]; ok && now.Sub(prev) < testActionCooldown {
		return false
	}
	g.lastFor[pubkey] = now
	return true
}

type watcherSetupData struct {
	Npub         string
	FullNpub     string
	CSRF         string
	AlreadySetup bool
	WatcherNpub  string // bot pubkey in npub form, always populated when AlreadySetup
	// StartError carries the last Registry.Start failure for this npub.
	// Populated only when AlreadySetup is true but the watcher is not
	// running — the recovery state the third-branch UI renders.
	StartError string
}

type watcherGeneratedData struct {
	Npub     string
	FullNpub string
	Nsec     string
	Pubnpub  string
}

// handleWatcherSetup renders the bootstrap UI. In federation mode, a
// whitelisted user with no sealed nsec sees two forms (generate or
// import). A user who already has a sealed nsec sees an "already set up"
// confirmation.
func (d *DeadManSwitch) handleWatcherSetup(w http.ResponseWriter, r *http.Request) {
	if !d.cfg.FederationV1 {
		http.Error(w, "federation-only", http.StatusServiceUnavailable)
		return
	}
	pubkey := d.sessions.pubkeyFromRequest(r)
	npub, err := formatNpub(pubkey)
	if err != nil {
		http.Error(w, "bad session pubkey", http.StatusInternalServerError)
		return
	}
	if d.registry == nil {
		http.Error(w, "registry unavailable", http.StatusServiceUnavailable)
		return
	}
	if !d.registry.IsWhitelisted(npub) {
		http.Redirect(w, r, "/admin/signup", http.StatusSeeOther)
		return
	}
	store := d.registry.Store()
	if store == nil {
		http.Error(w, "user store unavailable", http.StatusServiceUnavailable)
		return
	}

	data := watcherSetupData{
		Npub:         truncateMiddle(npub, 24),
		FullNpub:     npub,
		CSRF:         d.sessions.issueCSRFToken(pubkey),
		AlreadySetup: store.HasSealedNsec(npub),
	}
	if data.AlreadySetup {
		if uc, err := store.LoadConfig(npub); err == nil && uc != nil {
			if botNpub, err := nip19.EncodePublicKey(uc.WatcherPubkeyHex); err == nil {
				data.WatcherNpub = botNpub
			}
		}
		if !d.registry.IsRunning(npub) {
			if msg := d.registry.LastStartError(npub); msg != "" {
				data.StartError = msg
			} else {
				data.StartError = "watcher is not running and no start has been attempted yet"
			}
		}
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	watcherSetupTemplate.Execute(w, data)
}

// handleWatcherGenerate creates a fresh bot keypair for the session's
// npub, seals the nsec, seeds a default UserConfig, and starts the
// watcher. The plaintext nsec is rendered inline exactly once and never
// written to logs or session storage.
func (d *DeadManSwitch) handleWatcherGenerate(w http.ResponseWriter, r *http.Request) {
	_, npub, ok := d.requireWhitelistedPost(w, r)
	if !ok {
		return
	}
	store := d.registry.Store()
	sealer := d.registry.Sealer()
	if store == nil || sealer == nil {
		http.Error(w, "federation infrastructure unavailable", http.StatusServiceUnavailable)
		return
	}
	if store.HasSealedNsec(npub) {
		http.Error(w, "watcher already configured for this npub", http.StatusConflict)
		return
	}

	sk := nostr.GeneratePrivateKey()
	pkHex, err := nostr.GetPublicKey(sk)
	if err != nil {
		http.Error(w, "pubkey derivation failed", http.StatusInternalServerError)
		return
	}
	nsec, err := nip19.EncodePrivateKey(sk)
	if err != nil {
		http.Error(w, "nsec encoding failed", http.StatusInternalServerError)
		return
	}
	botNpub, err := nip19.EncodePublicKey(pkHex)
	if err != nil {
		http.Error(w, "bot npub encoding failed", http.StatusInternalServerError)
		return
	}

	if err := d.enrollWatcher(npub, sk, pkHex); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	watcherGeneratedTemplate.Execute(w, watcherGeneratedData{
		Npub:     truncateMiddle(npub, 24),
		FullNpub: npub,
		Nsec:     nsec,
		Pubnpub:  botNpub,
	})
}

const watcherRevealMaxBytes = 16 * 1024

// handleWatcherRevealChallenge issues a fresh challenge for the
// reveal-nsec flow. It's a separate challenge from /login/challenge so a
// stolen session cookie alone can't unseal — the holder must also sign a
// fresh NIP-07 event with the session pubkey's key material.
func (d *DeadManSwitch) handleWatcherRevealChallenge(w http.ResponseWriter, r *http.Request) {
	if !d.cfg.FederationV1 {
		http.Error(w, "federation-only", http.StatusServiceUnavailable)
		return
	}
	if d.challenges == nil {
		http.Error(w, "challenge store unavailable", http.StatusServiceUnavailable)
		return
	}
	c, err := d.challenges.issue()
	if err != nil {
		http.Error(w, "challenge error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(map[string]string{"challenge": c})
}

// handleWatcherReveal verifies a signed challenge from the session
// pubkey and returns the unsealed nsec as JSON. Both gates are required:
// CSRF (cookie-bound) and a fresh NIP-07 signature (key-bound). Either
// alone is insufficient.
func (d *DeadManSwitch) handleWatcherReveal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !d.cfg.FederationV1 {
		http.Error(w, "federation-only", http.StatusServiceUnavailable)
		return
	}
	if d.sessions == nil || d.challenges == nil || d.registry == nil {
		http.Error(w, "reveal unavailable", http.StatusServiceUnavailable)
		return
	}
	pubkey := d.sessions.pubkeyFromRequest(r)
	if pubkey == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	token := r.Header.Get("X-CSRF-Token")
	if token == "" || !d.sessions.verifyCSRFToken(pubkey, token) {
		http.Error(w, "invalid csrf token", http.StatusForbidden)
		return
	}
	npub, err := formatNpub(pubkey)
	if err != nil {
		http.Error(w, "bad session pubkey", http.StatusInternalServerError)
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, watcherRevealMaxBytes))
	if err != nil {
		http.Error(w, "body too large", http.StatusBadRequest)
		return
	}
	var payload struct {
		SignedEvent json.RawMessage `json:"signedEvent"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || len(payload.SignedEvent) == 0 {
		http.Error(w, "invalid body", http.StatusBadRequest)
		return
	}
	var peek struct {
		Tags [][]string `json:"tags"`
	}
	if err := json.Unmarshal(payload.SignedEvent, &peek); err != nil {
		http.Error(w, "invalid event", http.StatusBadRequest)
		return
	}
	var challenge string
	for _, t := range peek.Tags {
		if len(t) >= 2 && t[0] == "challenge" {
			challenge = t[1]
			break
		}
	}
	if challenge == "" || !d.challenges.consume(challenge) {
		http.Error(w, "unknown or expired challenge", http.StatusBadRequest)
		return
	}
	// Tight binding: signer must be exactly the session pubkey. This blocks
	// cross-account reveal attempts even if the attacker has a whitelisted
	// extension identity.
	if _, err := verifyAuthEvent(payload.SignedEvent, challenge, pubkey); err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}

	store := d.registry.Store()
	sealer := d.registry.Sealer()
	if store == nil || sealer == nil {
		http.Error(w, "federation infrastructure unavailable", http.StatusServiceUnavailable)
		return
	}
	sealed, err := store.LoadSealedNsec(npub)
	if err != nil {
		http.Error(w, "no sealed nsec on file", http.StatusNotFound)
		return
	}
	skBytes, err := sealer.Unseal(npub, sealed)
	if err != nil {
		http.Error(w, "unseal failed", http.StatusInternalServerError)
		return
	}
	nsec, err := nip19.EncodePrivateKey(string(skBytes))
	if err != nil {
		http.Error(w, "nsec encoding failed", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	json.NewEncoder(w).Encode(map[string]string{"nsec": nsec})
}

// handleWatcherImport accepts an existing nsec, seals it, seeds a
// default UserConfig, and starts the watcher. On success redirects to
// /admin.
func (d *DeadManSwitch) handleWatcherImport(w http.ResponseWriter, r *http.Request) {
	_, npub, ok := d.requireWhitelistedPost(w, r)
	if !ok {
		return
	}
	store := d.registry.Store()
	sealer := d.registry.Sealer()
	if store == nil || sealer == nil {
		http.Error(w, "federation infrastructure unavailable", http.StatusServiceUnavailable)
		return
	}
	if store.HasSealedNsec(npub) {
		http.Error(w, "watcher already configured for this npub", http.StatusConflict)
		return
	}

	nsec := strings.TrimSpace(r.FormValue("nsec"))
	if nsec == "" {
		http.Error(w, "nsec required", http.StatusBadRequest)
		return
	}
	prefix, data, err := nip19.Decode(nsec)
	if err != nil || prefix != "nsec" {
		http.Error(w, "invalid nsec", http.StatusBadRequest)
		return
	}
	skHex, isString := data.(string)
	if !isString || skHex == "" {
		http.Error(w, "invalid nsec payload", http.StatusBadRequest)
		return
	}
	pkHex, err := nostr.GetPublicKey(skHex)
	if err != nil {
		http.Error(w, "pubkey derivation failed", http.StatusBadRequest)
		return
	}

	if err := d.enrollWatcher(npub, skHex, pkHex); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

// handleWatcherRetryStart re-attempts Registry.Start for the session's
// npub. Used to recover from a boot-time start failure (rotated sealer
// key, malformed config.json, transient relay error) without SSH access
// to the host. On success the user lands on /admin; on continued
// failure they bounce back to /admin/watcher, where the freshly-stashed
// error renders inline.
func (d *DeadManSwitch) handleWatcherRetryStart(w http.ResponseWriter, r *http.Request) {
	_, npub, ok := d.requireWhitelistedPost(w, r)
	if !ok {
		return
	}
	if !d.registry.Store().HasSealedNsec(npub) {
		http.Redirect(w, r, "/admin/watcher", http.StatusSeeOther)
		return
	}
	if err := d.registry.RetryStart(npub); err != nil {
		log.Printf("[watcher] retry-start %s: %v", npub, err)
		http.Redirect(w, r, "/admin/watcher", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

// requireFederationPost enforces method=POST, federation mode, session
// auth, and CSRF on form POSTs. Returns pubkey, npub, and ok=false when
// it has already written an HTTP error response.
func (d *DeadManSwitch) requireFederationPost(w http.ResponseWriter, r *http.Request) (string, string, bool) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return "", "", false
	}
	if !d.cfg.FederationV1 {
		http.Error(w, "federation-only", http.StatusServiceUnavailable)
		return "", "", false
	}
	if d.registry == nil {
		http.Error(w, "registry unavailable", http.StatusServiceUnavailable)
		return "", "", false
	}
	pubkey := d.sessions.pubkeyFromRequest(r)
	if pubkey == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return "", "", false
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return "", "", false
	}
	token := r.FormValue("csrf_token")
	if token == "" || !d.sessions.verifyCSRFToken(pubkey, token) {
		http.Error(w, "invalid csrf token", http.StatusForbidden)
		return "", "", false
	}
	npub, err := formatNpub(pubkey)
	if err != nil {
		http.Error(w, "bad session pubkey", http.StatusInternalServerError)
		return "", "", false
	}
	return pubkey, npub, true
}

// requireWhitelistedPost layers the whitelist check on top of
// requireFederationPost for the per-user watcher handlers (generate,
// import, retry-start, check-in, rearm). The GET pages already redirect
// non-whitelisted sessions to /admin/signup, so these POSTs normally only
// arrive from whitelisted users. Checking here as well means a session
// that isn't (or is no longer) whitelisted can't write a user dir, sealed
// nsec or config before Registry.Start rejects it, and can't act on a
// watcher left over from before a revoke.
func (d *DeadManSwitch) requireWhitelistedPost(w http.ResponseWriter, r *http.Request) (string, string, bool) {
	pubkey, npub, ok := d.requireFederationPost(w, r)
	if !ok {
		return "", "", false
	}
	if !d.registry.IsWhitelisted(npub) {
		http.Redirect(w, r, "/admin/signup", http.StatusSeeOther)
		return "", "", false
	}
	return pubkey, npub, true
}

// enrollWatcher is the shared persistence flow for generate and import:
// seal the sk, create the user dir, write the sealed blob, seed a
// UserConfig with sensible defaults, and start the watcher goroutine.
func (d *DeadManSwitch) enrollWatcher(npub, skHex, pkHex string) error {
	store := d.registry.Store()
	sealer := d.registry.Sealer()
	sealed, err := sealer.Seal(npub, []byte(skHex))
	if err != nil {
		return fmt.Errorf("sealing nsec: %w", err)
	}
	if err := store.CreateUser(npub); err != nil {
		return fmt.Errorf("creating user dir: %w", err)
	}
	if err := store.SaveSealedNsec(npub, sealed); err != nil {
		return fmt.Errorf("saving sealed nsec: %w", err)
	}
	uc := &UserConfig{
		SubjectNpub:      npub,
		WatcherPubkeyHex: pkHex,
		SilenceThreshold: Duration{30 * 24 * time.Hour},
		WarningInterval:  Duration{24 * time.Hour},
		WarningCount:     2,
		CheckInterval:    Duration{time.Hour},
		UpdatedAt:        time.Now(),
	}
	if err := store.SaveConfig(npub, uc); err != nil {
		return fmt.Errorf("saving config: %w", err)
	}
	if err := d.registry.Start(npub); err != nil {
		return fmt.Errorf("starting watcher: %w", err)
	}
	return nil
}

type adminHubData struct {
	Npub          string
	FullNpub      string
	Status        string
	StatusLabel   string
	SilenceAge    string
	TimeRemaining string
	Threshold     string
	Progress      int
	WarningsSent  int
	WarningsMax   int
	LastSeen      string
	Relays        []RelayStatus
	Triggered     bool
	TriggeredAt   string
	Warnings      []configWarning
	StartedAt     string
	WatcherNpub   string
	HasNostrDM    bool
	IsAdmin       bool
	CSRF          string
}

// handleAdminFederation renders the per-user admin hub. If the user has
// no running watcher (either they skipped the bootstrap flow or their
// sealed nsec is missing), redirect them to /admin/watcher. Otherwise
// show a scoped view of their switch: timer, warnings, relays, and
// any per-user config warnings.
func (d *DeadManSwitch) handleAdminFederation(w http.ResponseWriter, r *http.Request) {
	pubkey := d.sessions.pubkeyFromRequest(r)
	npub, err := formatNpub(pubkey)
	if err != nil {
		http.Error(w, "bad session pubkey", http.StatusInternalServerError)
		return
	}
	if d.registry == nil {
		http.Error(w, "registry unavailable", http.StatusServiceUnavailable)
		return
	}
	if !d.registry.IsWhitelisted(npub) {
		http.Redirect(w, r, "/admin/signup", http.StatusSeeOther)
		return
	}

	watcher := d.registry.Get(npub)
	if watcher == nil {
		// Not running — either the user hasn't bootstrapped yet, or their
		// sealed nsec is missing and the factory failed. Either way, the
		// setup flow is the right next step.
		http.Redirect(w, r, "/admin/watcher", http.StatusSeeOther)
		return
	}

	uc := watcher.Config()
	if uc == nil {
		http.Redirect(w, r, "/admin/watcher", http.StatusSeeOther)
		return
	}
	snap := watcher.Snapshot()

	loc := d.cfg.location
	if loc == nil {
		loc = time.UTC
	}
	tfmt := "2006-01-02 15:04 MST"

	silence := time.Since(snap.LastSeen)
	data := adminHubData{
		Npub:         truncateMiddle(npub, 24),
		FullNpub:     npub,
		SilenceAge:   humanDuration(silence),
		Threshold:    humanDuration(uc.SilenceThreshold.Duration),
		WarningsSent: snap.WarningsSent,
		WarningsMax:  uc.WarningCount,
		Triggered:    snap.Triggered,
		Relays:       snap.RelayStatuses,
		StartedAt:    d.startedAt.In(loc).Format(tfmt),
		IsAdmin:      d.cfg.adminPubkeyHex != "" && pubkey == d.cfg.adminPubkeyHex,
		CSRF:         d.sessions.issueCSRFToken(pubkey),
	}
	if !snap.LastSeen.IsZero() {
		data.LastSeen = snap.LastSeen.In(loc).Format(tfmt)
	} else {
		data.LastSeen = "—"
	}
	if snap.TriggeredAt != nil {
		data.TriggeredAt = snap.TriggeredAt.In(loc).Format(tfmt)
	}

	totalTime := uc.SilenceThreshold.Duration + uc.WarningInterval.Duration*time.Duration(uc.WarningCount)
	if totalTime > 0 {
		data.Progress = int(silence * 100 / totalTime)
		if data.Progress > 100 {
			data.Progress = 100
		}
		if data.Progress < 0 {
			data.Progress = 0
		}
	}
	if rem := totalTime - silence; rem > 0 {
		data.TimeRemaining = humanDuration(rem)
	} else {
		data.TimeRemaining = "0"
	}

	data.Status = snapshotStatus(snap, uc)
	switch data.Status {
	case "healthy":
		data.StatusLabel = "Healthy"
	case "warning":
		data.StatusLabel = "Warning Sent"
	case "triggered":
		data.StatusLabel = "Triggered"
	}

	data.Warnings = userConfigWarnings(uc)

	for _, a := range uc.Actions {
		if a.Type == "nostr_dm" {
			data.HasNostrDM = true
			break
		}
	}
	if data.HasNostrDM {
		if wn, err := nip19.EncodePublicKey(uc.WatcherPubkeyHex); err == nil {
			data.WatcherNpub = wn
		}
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	adminHubTemplate.Execute(w, data)
}

// handleAdminCheckIn is the manual liveness signal — a fallback for
// when the subject can't get a signed nostr event onto any configured
// relay (travelling, signer unavailable, relays all down). Advances
// LastSeen to now and clears pending warnings. Refused if the watcher
// has already triggered.
func (d *DeadManSwitch) handleAdminCheckIn(w http.ResponseWriter, r *http.Request) {
	_, npub, ok := d.requireWhitelistedPost(w, r)
	if !ok {
		return
	}
	watcher := d.registry.Get(npub)
	if watcher == nil {
		http.Redirect(w, r, "/admin/watcher", http.StatusSeeOther)
		return
	}
	if err := watcher.ManualCheckIn(); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

// handleAdminRearm clears a triggered watcher's state and restarts
// its goroutine. Federation-only, whitelist-gated and CSRF-protected via
// requireWhitelistedPost. 409 when the watcher is not actually
// triggered (clicking the button after another tab already re-armed,
// or stale UI). 303 → /admin/watcher when there is no running watcher
// for this session npub (operator hasn't enrolled yet — same fallback
// as the check-in handler).
func (d *DeadManSwitch) handleAdminRearm(w http.ResponseWriter, r *http.Request) {
	_, npub, ok := d.requireWhitelistedPost(w, r)
	if !ok {
		return
	}
	if d.registry.Get(npub) == nil {
		http.Redirect(w, r, "/admin/watcher", http.StatusSeeOther)
		return
	}
	if err := d.registry.Rearm(npub); err != nil {
		if errors.Is(err, ErrNotTriggered) {
			http.Error(w, "watcher is not triggered", http.StatusConflict)
			return
		}
		log.Printf("[admin] rearm %s: %v", npub, err)
		http.Error(w, "rearm failed", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

// snapshotStatus mirrors *DeadManSwitch.currentStatus but works on a
// WatcherSnapshot + UserConfig pair, so the federation hub can label
// the user's switch without touching the legacy top-level state.
func snapshotStatus(snap WatcherSnapshot, uc *UserConfig) string {
	if snap.Triggered {
		return "triggered"
	}
	if snap.WarningsSent > 0 {
		return "warning"
	}
	if snap.LastSeen.IsZero() {
		return "healthy"
	}
	if time.Since(snap.LastSeen) > uc.SilenceThreshold.Duration {
		return "warning"
	}
	return "healthy"
}

// userConfigWarnings surfaces the per-user equivalents of
// *DeadManSwitch.configWarnings: empty action list plus per-action
// validation. Legacy-only checks (watch_pubkey, bot_nsec, relays)
// don't apply — federation UserConfigs can't express those.
func userConfigWarnings(uc *UserConfig) []configWarning {
	var out []configWarning
	if len(uc.Actions) == 0 {
		out = append(out, configWarning{
			Title:  "No trigger actions configured",
			Detail: "If the switch triggers, nothing will happen. Add at least one action at /admin/config.",
		})
	}
	out = append(out, actionWarnings(uc.Actions, "your config")...)
	out = append(out, nostrEventWarnings(uc)...)
	return out
}

var adminHubTemplate = template.Must(template.New("adminHub").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
` + sharedHead + `
<title>Admin · Dead Man's Switch</title>
<style>` + baseCSS + `
  h1 .npub { margin-left: auto; }
  .stat-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 1.5rem; }
  .stat-label { font-size: 0.8rem; color: var(--ink-muted); margin-bottom: 0.2rem; }
  .stat-value { font-family: var(--font-serif); font-size: var(--text-lg); font-weight: 500; font-variant-numeric: tabular-nums; line-height: 1.1; }
  .stat-value.large { font-size: 2.4rem; letter-spacing: -0.015em; line-height: 1; }
  .progress-track { height: 4px; background: var(--paper-2); border: 1px solid var(--rule); border-radius: 2px; margin-top: 1rem; overflow: hidden; }
  .progress-bar { height: 100%; }
  .progress-healthy { background: var(--green); }
  .progress-warning { background: var(--yellow); }
  .progress-triggered { background: var(--red); }
  .row { display: flex; align-items: baseline; gap: 0.5rem; font-size: 0.9rem; margin-top: 0.85rem; }
  .row .k { color: var(--ink-muted); }
  .row .leader { flex: 1; border-bottom: 1px dotted var(--rule); transform: translateY(-0.25rem); }
  .row .v { font-family: var(--font-mono); font-size: 0.82rem; }
  .relay-row { display: flex; align-items: center; gap: 0.55rem; margin-top: 0.5rem; }
  .relay-dot { width: 7px; height: 7px; border-radius: 50%; flex-shrink: 0; }
  .relay-url { font-size: 0.8rem; color: var(--ink); font-family: var(--font-mono); }
  .note-detail { font-size: var(--text-sm); color: var(--ink-muted); line-height: 1.5; }
  .note-detail code { font-family: var(--font-mono); font-size: var(--text-xs); color: var(--ink); word-break: break-all; }
  @media (max-width: 480px) { .stat-grid { grid-template-columns: 1fr; } }
</style>
</head>
<body>
<div class="container">
  <h1>
    Admin
    <span class="status-badge status-{{.Status}}"><span class="status-dot"></span>{{.StatusLabel}}</span>
    <span class="npub">{{.Npub}}</span>
  </h1>

  {{if .Warnings}}
  <div class="warn-banner">
    <div class="warn-banner-header">Configuration Issues ({{len .Warnings}})</div>
    {{range .Warnings}}
    <div class="warn-row">
      <div class="warn-title">{{.Title}}</div>
      <div class="warn-detail">{{.Detail}}</div>
    </div>
    {{end}}
  </div>
  {{end}}

  <div class="card">
    <div class="card-title">Timer</div>
    <div class="stat-grid">
      <div>
        <div class="stat-label">Silent for</div>
        <div class="stat-value large">{{.SilenceAge}}</div>
      </div>
      <div>
        <div class="stat-label">Triggers in</div>
        <div class="stat-value large">{{.TimeRemaining}}</div>
      </div>
    </div>
    <div class="progress-track"><div class="progress-bar progress-{{.Status}}" style="width: {{.Progress}}%"></div></div>
    <div class="row"><span class="k">Silence threshold</span><span class="leader"></span><span class="v">{{.Threshold}}</span></div>
    <div class="row"><span class="k">Warnings sent</span><span class="leader"></span><span class="v">{{.WarningsSent}} / {{.WarningsMax}}</span></div>
    {{if not .Triggered}}
    <form method="POST" action="/admin/check-in" style="margin-top:1rem">
      <input type="hidden" name="csrf_token" value="{{.CSRF}}">
      <button type="submit" class="btn">Check in now</button>
    </form>
    {{end}}
  </div>

  <div class="card">
    <div class="card-title">Activity</div>
    <div class="row"><span class="k">Last signed event</span><span class="leader"></span><span class="v">{{.LastSeen}}</span></div>
    <div class="stat-label" style="margin-top:1.2rem;margin-bottom:0.5rem">Relays watched</div>
    {{range .Relays}}
    <div class="relay-row">
      <span class="relay-dot" style="background:{{if .Connected}}var(--green){{else}}var(--red){{end}};"></span>
      <span class="relay-url">{{.URL}}</span>
    </div>
    {{end}}
  </div>

  {{if .Triggered}}
  <div class="card" style="border-bottom-color: var(--red);">
    <div class="card-title" style="color: var(--red);">Triggered</div>
    <div class="row"><span class="k">Activated at</span><span class="leader"></span><span class="v">{{.TriggeredAt}}</span></div>
    <div class="note-detail" style="margin:0.6rem 0 0.85rem;">Re-arming clears the triggered state and resumes monitoring. The actions that already fired stay fired.</div>
    <form method="POST" action="/admin/rearm" onsubmit="return confirm('Re-arm this switch? Monitoring will resume from now.');">
      <input type="hidden" name="csrf_token" value="{{.CSRF}}">
      <button type="submit" class="btn">Re-arm switch</button>
    </form>
  </div>
  {{end}}

  {{if .HasNostrDM}}
  <div class="card">
    <div class="card-title">Nostr DM recipients</div>
    <div class="note-detail">
      Ask each intended recipient to follow or whitelist the watcher npub — many Nostr clients silently filter kind-4 DMs from unknown senders, so a recipient who hasn't whitelisted will likely never see the fire-time message.
      <div style="margin-top:0.6rem;"><code>{{.WatcherNpub}}</code></div>
    </div>
  </div>
  {{end}}

  <div class="actions">
    <a class="btn" href="/admin/config">Configuration</a>
    <a class="btn" href="/admin/watcher">Watcher key</a>
    {{if .IsAdmin}}<a class="btn" href="/admin/roster">Roster</a>{{end}}
    <a class="btn" href="/">Status</a>
    <form method="POST" action="/logout"><button type="submit">Sign out</button></form>
  </div>

  <div class="footer">Running since {{.StartedAt}}</div>
</div>
<script>setTimeout(()=>location.reload(), 60000)</script>
</body>
</html>`))

var watcherSetupTemplate = template.Must(template.New("watcherSetup").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
` + sharedHead + `
<title>Set up watcher · Dead Man's Switch</title>
<style>` + baseCSS + `
  .container { max-width: 640px; }
  h1 { justify-content: space-between; margin-bottom: 0.35rem; }
  .lead { color: var(--ink-muted); font-size: var(--text-sm); line-height: 1.5; margin-bottom: 1.5rem; }
  .muted { color: var(--ink-muted); font-size: var(--text-sm); line-height: 1.5; margin-bottom: 0.75rem; }
  label.consent { display: flex; gap: 0.5rem; align-items: flex-start; font-size: var(--text-xs); color: var(--ink-muted); margin: 0.75rem 0; line-height: 1.4; }
  label.consent input { margin-top: 0.2rem; }
  textarea { width: 100%; min-height: 96px; }
  button.primary { padding: 0.6rem 1rem; border-radius: 3px; border: 1px solid var(--oxblood); background: var(--oxblood); color: var(--paper); font-size: var(--text-sm); font-weight: 600; cursor: pointer; font-family: inherit; width: 100%; }
  button.primary:hover { filter: brightness(1.05); }
  button.ghost { padding: 0.55rem 0.9rem; border-radius: 3px; border: 1px solid var(--oxblood); background: transparent; color: var(--oxblood); font-size: var(--text-sm); cursor: pointer; font-family: inherit; }
  button.ghost:hover { background: var(--oxblood); color: var(--paper); }
  button.ghost:disabled { opacity: 0.55; cursor: progress; }
  .alert-danger { background: rgba(156,36,28,0.07); border: 1px solid rgba(156,36,28,0.45); color: var(--red); padding: 0.75rem 1rem; border-radius: 3px; font-size: var(--text-sm); margin-bottom: 1.25rem; line-height: 1.5; }
  .pub { font-family: var(--font-mono); font-size: var(--text-xs); color: var(--ink); word-break: break-all; background: var(--paper-2); border: 1px solid var(--rule); border-radius: 3px; padding: 0.6rem; user-select: all; }
  .reveal-row { display: flex; gap: 0.5rem; flex-wrap: wrap; margin-top: 0.75rem; }
  pre.secret { background: var(--paper-2); border: 1px solid var(--red); border-radius: 3px; padding: 0.75rem; margin-top: 0.75rem; font-family: var(--font-mono); font-size: var(--text-xs); word-break: break-all; white-space: pre-wrap; user-select: all; color: var(--ink); display: none; }
  pre.secret.shown { display: block; }
  .reveal-err { color: var(--red); font-size: var(--text-xs); margin-top: 0.5rem; display: none; }
  .reveal-err.shown { display: block; }
</style>
</head>
<body>
<div class="container">
  <h1>
    Watcher setup
    <span class="npub">{{.Npub}}</span>
  </h1>
  {{if .AlreadySetup}}
  {{if .StartError}}
  <div class="alert-danger">
    <strong>Watcher is not running.</strong> The daemon could not start your watcher on this boot. Your sealed key is still on disk and intact — you can retry below, or export the nsec for safekeeping.
    <div style="margin-top:0.5rem; font-family: var(--font-mono); font-size: var(--text-xs); word-break: break-all;">{{.StartError}}</div>
  </div>
  <div class="card">
    <div class="card-title">Retry start</div>
    <div class="muted">
      Re-runs the watcher's start sequence: load config, unseal nsec, connect relays. If the underlying problem (wrong store key, malformed config) hasn't been fixed, you'll see the same error again.
    </div>
    <form method="POST" action="/admin/watcher/retry-start">
      <input type="hidden" name="csrf_token" value="{{.CSRF}}">
      <button type="submit" class="primary">Retry start</button>
    </form>
  </div>
  {{end}}
  <div class="card">
    <div class="card-title">Watcher pubkey (safe to share)</div>
    <div class="muted">
      This is the watcher key that signs warning DMs and the final trigger event. Follow or subscribe to this npub in your Nostr client so its DMs and notes actually reach you.
    </div>
    {{if .WatcherNpub}}
    <div class="pub" id="watcher-npub">{{.WatcherNpub}}</div>
    <div class="reveal-row">
      <button type="button" class="ghost" onclick="copyWatcherNpub()">Copy npub</button>
    </div>
    {{else}}
    <div class="muted">Watcher pubkey unavailable — your config may not have finished seeding. Try again in a moment.</div>
    {{end}}
  </div>
  <div class="card">
    <div class="card-title">Reveal watcher nsec</div>
    <div class="muted">
      Export the sealed watcher key as an nsec — useful if you want to mirror this watcher on another service or back it up offline. You'll need to sign a fresh challenge with your Nostr extension to confirm it's really you.
    </div>
    <div class="reveal-row">
      <button type="button" id="reveal-btn" class="ghost" data-csrf="{{.CSRF}}">Reveal nsec</button>
      <button type="button" id="reveal-copy" class="ghost" style="display:none" onclick="copyRevealed()">Copy nsec</button>
    </div>
    <pre class="secret" id="reveal-out"></pre>
    <div class="reveal-err" id="reveal-err"></div>
  </div>
  <div class="actions">
    <a class="btn" href="/admin">Back to admin</a>
    <a class="btn" href="/admin/config">Configuration</a>
  </div>
  {{else}}
  <p class="lead">
    Before your switch can monitor you, it needs a watcher key that will sign warning DMs and the final triggered event. Generate a new one in-browser or paste an existing nsec.
  </p>
  <div class="alert-danger">
    <strong>Heads up.</strong> A generated nsec is displayed exactly once. Copy it into a password manager before leaving the next screen — we cannot recover it.
  </div>
  <div class="card">
    <div class="card-title">Generate a new watcher key</div>
    <div class="muted">Creates a fresh nsec and shows it once. After that it's sealed at rest with the server's store key.</div>
    <form method="POST" action="/admin/watcher/generate">
      <input type="hidden" name="csrf_token" value="{{.CSRF}}">
      <label class="consent"><input type="checkbox" required> I understand this nsec will be shown once and cannot be recovered.</label>
      <button type="submit" class="primary">Generate watcher key</button>
    </form>
  </div>
  <div class="card">
    <div class="card-title">Import an existing nsec</div>
    <div class="muted">Useful if you already have a watcher key or are migrating from another host.</div>
    <form method="POST" action="/admin/watcher/import">
      <input type="hidden" name="csrf_token" value="{{.CSRF}}">
      <textarea name="nsec" placeholder="nsec1..." required spellcheck="false"></textarea>
      <div style="margin-top:0.75rem">
        <button type="submit" class="primary">Import nsec</button>
      </div>
    </form>
  </div>
  {{end}}
  <div class="actions">
    <a class="btn" href="/">Status</a>
    <form method="POST" action="/logout"><button type="submit" class="btn">Sign out</button></form>
  </div>
</div>
{{if .AlreadySetup}}
<script>
function copyWatcherNpub(){
  const el = document.getElementById('watcher-npub');
  if (!el) return;
  navigator.clipboard.writeText(el.textContent.trim()).catch(()=>{
    const r = document.createRange(); r.selectNode(el);
    window.getSelection().removeAllRanges(); window.getSelection().addRange(r);
  });
}
function copyRevealed(){
  const el = document.getElementById('reveal-out');
  if (!el || !el.textContent) return;
  navigator.clipboard.writeText(el.textContent.trim()).catch(()=>{
    const r = document.createRange(); r.selectNode(el);
    window.getSelection().removeAllRanges(); window.getSelection().addRange(r);
  });
}
(function(){
  const btn = document.getElementById('reveal-btn');
  if (!btn) return;
  const out = document.getElementById('reveal-out');
  const errEl = document.getElementById('reveal-err');
  const copyBtn = document.getElementById('reveal-copy');
  function showErr(msg){ errEl.textContent = msg; errEl.classList.add('shown'); btn.disabled = false; btn.textContent = 'Reveal nsec'; }
  btn.addEventListener('click', async () => {
    errEl.classList.remove('shown'); out.classList.remove('shown'); out.textContent = '';
    copyBtn.style.display = 'none';
    if (typeof window.nostr === 'undefined') { showErr('No Nostr extension detected in this browser.'); return; }
    btn.disabled = true; btn.textContent = 'Signing…';
    try {
      const cr = await fetch('/admin/watcher/reveal/challenge');
      if (!cr.ok) throw new Error('Failed to get challenge');
      const { challenge } = await cr.json();
      const signed = await window.nostr.signEvent({
        kind: 22242,
        created_at: Math.floor(Date.now()/1000),
        tags: [['challenge', challenge]],
        content: 'Reveal watcher nsec'
      });
      const vr = await fetch('/admin/watcher/reveal', {
        method: 'POST',
        headers: {'Content-Type':'application/json', 'X-CSRF-Token': btn.dataset.csrf},
        body: JSON.stringify({ signedEvent: signed })
      });
      if (!vr.ok) { const t = await vr.text(); throw new Error(t || 'Reveal failed'); }
      const { nsec } = await vr.json();
      out.textContent = nsec;
      out.classList.add('shown');
      copyBtn.style.display = '';
      btn.disabled = false; btn.textContent = 'Reveal nsec';
    } catch (e) {
      showErr(e.message || String(e));
    }
  });
})();
</script>
{{end}}
</body>
</html>`))

var watcherGeneratedTemplate = template.Must(template.New("watcherGenerated").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
` + sharedHead + `
<title>Save your nsec · Dead Man's Switch</title>
<style>` + baseCSS + `
  .container { max-width: 640px; }
  h1 { margin-bottom: 0.35rem; }
  .alert-danger { background: rgba(156,36,28,0.07); border: 1px solid rgba(156,36,28,0.45); color: var(--red); padding: 0.9rem 1rem; border-radius: 3px; font-size: var(--text-sm); margin-bottom: 1.25rem; line-height: 1.55; }
  pre.secret { background: var(--paper-2); border: 1px solid var(--rule); border-radius: 3px; padding: 0.9rem; font-family: var(--font-mono); font-size: var(--text-sm); word-break: break-all; white-space: pre-wrap; user-select: all; }
  .pub { font-family: var(--font-mono); font-size: var(--text-xs); color: var(--ink-muted); word-break: break-all; }
  button.copy { margin-top: 0.75rem; padding: 0.5rem 0.9rem; border-radius: 3px; border: 1px solid var(--oxblood); background: transparent; color: var(--oxblood); font-size: var(--text-sm); cursor: pointer; font-family: inherit; }
  button.copy:hover { background: var(--oxblood); color: var(--paper); }
  a.primary { padding: 0.7rem 1rem; border-radius: 3px; border: 1px solid var(--oxblood); background: var(--oxblood); color: var(--paper); text-decoration: none; text-align: center; font-size: var(--text-sm); font-weight: 600; display: block; }
  a.primary:hover { filter: brightness(1.05); }
</style>
</head>
<body>
<div class="container">
  <h1>Your new watcher nsec</h1>
  <div class="alert-danger">
    <strong>Copy this now.</strong> This is the only time we will show your nsec. Paste it into a password manager before clicking continue. If you lose it you'll need to rotate the watcher key.
  </div>
  <div class="card">
    <div class="card-title">Private key (nsec)</div>
    <pre class="secret" id="nsec">{{.Nsec}}</pre>
    <button class="copy" type="button" onclick="copyNsec()">Copy nsec</button>
  </div>
  <div class="card">
    <div class="card-title">Watcher pubkey (safe to share)</div>
    <div class="pub">{{.Pubnpub}}</div>
  </div>
  <div class="actions">
    <a href="/admin" class="primary">I've saved it — continue</a>
  </div>
</div>
<script>
function copyNsec(){
  const el = document.getElementById('nsec');
  navigator.clipboard.writeText(el.textContent).catch(()=>{
    const r = document.createRange(); r.selectNode(el);
    window.getSelection().removeAllRanges();
    window.getSelection().addRange(r);
  });
}
</script>
</body>
</html>`))

type adminConfigData struct {
	Npub       string
	FullNpub   string
	SubjectHex string
	CSRF       string
	Initial    template.JS
	HostRelays template.JS
}

// handleAdminConfigGet renders the federation per-user config editor.
// Unauthenticated / wrong-mode handling is the same as handleAdminFederation:
// no watcher ⇒ redirect to /admin/watcher so the user bootstraps first.
func (d *DeadManSwitch) handleAdminConfigGet(w http.ResponseWriter, r *http.Request) {
	if !d.cfg.FederationV1 {
		http.Error(w, "federation-only", http.StatusServiceUnavailable)
		return
	}
	pubkey := d.sessions.pubkeyFromRequest(r)
	npub, err := formatNpub(pubkey)
	if err != nil {
		http.Error(w, "bad session pubkey", http.StatusInternalServerError)
		return
	}
	if d.registry == nil {
		http.Error(w, "registry unavailable", http.StatusServiceUnavailable)
		return
	}
	watcher := d.registry.Get(npub)
	if watcher == nil {
		http.Redirect(w, r, "/admin/watcher", http.StatusSeeOther)
		return
	}
	uc := watcher.Config()
	if uc == nil {
		http.Redirect(w, r, "/admin/watcher", http.StatusSeeOther)
		return
	}

	initialBytes, err := json.Marshal(uc)
	if err != nil {
		http.Error(w, "encoding config: "+err.Error(), http.StatusInternalServerError)
		return
	}
	var hostRelays []string
	if host := d.registry.Host(); host != nil {
		hostRelays = host.Relays
	}
	hostBytes, _ := json.Marshal(hostRelays)

	data := adminConfigData{
		Npub:       truncateMiddle(npub, 24),
		FullNpub:   npub,
		SubjectHex: pubkey,
		CSRF:       d.sessions.issueCSRFToken(pubkey),
		Initial:    template.JS(initialBytes),
		HostRelays: template.JS(hostBytes),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	adminConfigTemplate.Execute(w, data)
}

type testActionRequest struct {
	Type   string         `json:"type"`
	Config map[string]any `json:"config"`
	Index  int            `json:"index"`
}

type testActionResponse struct {
	Ok    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// handleAdminConfigTestAction fires a single action once and reports the
// result inline. The nostr_event type is a dry run: it checks the signature
// and relays and publishes nothing. Federation-mode only, CSRF-required, per-pubkey cooldown.
// On executor failure the response is HTTP 200 with {ok:false,error:...}
// so the client can render the message inline; 4xx/5xx codes are reserved
// for structural problems (bad JSON, missing session, etc).
func (d *DeadManSwitch) handleAdminConfigTestAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !d.cfg.FederationV1 {
		http.Error(w, "federation-only", http.StatusServiceUnavailable)
		return
	}
	pubkey := d.sessions.pubkeyFromRequest(r)
	if pubkey == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if token := r.Header.Get("X-CSRF-Token"); token == "" || !d.sessions.verifyCSRFToken(pubkey, token) {
		http.Error(w, "invalid csrf token", http.StatusForbidden)
		return
	}
	if !d.testAction.Allow(pubkey, time.Now()) {
		http.Error(w, "rate limited; wait a moment and try again", http.StatusTooManyRequests)
		return
	}
	npub, err := formatNpub(pubkey)
	if err != nil {
		http.Error(w, "bad session pubkey", http.StatusInternalServerError)
		return
	}
	if d.registry == nil {
		http.Error(w, "registry unavailable", http.StatusServiceUnavailable)
		return
	}
	watcher := d.registry.Get(npub)
	if watcher == nil {
		http.Error(w, "no watcher running for your npub", http.StatusNotFound)
		return
	}

	var body testActionRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, adminConfigMaxBytes))
	if err := dec.Decode(&body); err != nil {
		http.Error(w, "invalid json: "+err.Error(), http.StatusBadRequest)
		return
	}
	if body.Config == nil {
		body.Config = map[string]any{}
	}

	stored := watcher.Config()
	if stored != nil && body.Index >= 0 && body.Index < len(stored.Actions) {
		mergeSecretMap(body.Config, stored.Actions[body.Index].Config)
	}

	host := d.registry.Host()
	if body.Type == "nostr_event" {
		// Dry run: verify the signature and that relays resolve. Nothing
		// is published.
		_, _, perr := prepareNostrEvent(host, stored, body.Config)
		w.Header().Set("Content-Type", "application/json")
		resp := testActionResponse{Ok: perr == nil}
		if perr != nil {
			resp.Error = perr.Error()
		}
		json.NewEncoder(w).Encode(resp)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	exec := d.execActionFn
	if exec == nil {
		exec = executeAction
	}
	err = exec(ctx, body.Type, body.Config, host, stored,
		watcher.WatcherPrivHex(), watcher.WatcherPubHex())

	w.Header().Set("Content-Type", "application/json")
	resp := testActionResponse{Ok: err == nil}
	if err != nil {
		resp.Error = err.Error()
	}
	json.NewEncoder(w).Encode(resp)
}

// mergeSecretMasks walks new's actions and, wherever a known-secret field
// holds the maskedDisplay placeholder, substitutes the corresponding value
// from old. This lets the UI render secrets as bullets while still round-
// tripping them on save without the user having to re-type them.
func mergeSecretMasks(newCfg, oldCfg *UserConfig) {
	if oldCfg == nil {
		return
	}
	for i := range newCfg.Actions {
		if i >= len(oldCfg.Actions) {
			continue
		}
		mergeSecretMap(newCfg.Actions[i].Config, oldCfg.Actions[i].Config)
	}
}

func mergeSecretMap(dst, src map[string]any) {
	if dst == nil || src == nil {
		return
	}
	for k, v := range dst {
		switch vv := v.(type) {
		case string:
			if vv == maskedDisplay && isSecretKey(k) {
				if oldV, ok := src[k]; ok {
					dst[k] = oldV
				} else {
					delete(dst, k)
				}
			}
		case map[string]any:
			if sm, ok := src[k].(map[string]any); ok {
				mergeSecretMap(vv, sm)
			}
		}
	}
}

var adminConfigTemplate = template.Must(template.New("adminConfig").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
` + sharedHead + `
<title>Configuration · Dead Man's Switch</title>
<style>` + baseCSS + `
  .container { max-width: 720px; }
  h1 { justify-content: space-between; }
  .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 0.75rem; }
  label { display: block; font-size: var(--text-xs); color: var(--ink-muted); margin-bottom: 0.75rem; }
  label span.k { display: block; margin-bottom: 0.25rem; }
  input, textarea, select { width: 100%; }
  textarea { min-height: 80px; }
  .muted { color: var(--ink-muted); font-size: var(--text-xs); line-height: 1.5; margin-bottom: 0.75rem; }
  button.primary { padding: 0.55rem 0.9rem; border-radius: 3px; border: 1px solid var(--oxblood); background: var(--oxblood); color: var(--paper); font-size: var(--text-sm); font-weight: 600; cursor: pointer; font-family: inherit; }
  button.primary:hover { filter: brightness(1.05); }
  button.secondary { padding: 0.55rem 0.9rem; border-radius: 3px; background: transparent; color: var(--ink); border: 1px solid var(--rule); font-size: var(--text-sm); font-weight: 500; cursor: pointer; font-family: inherit; transition: border-color 120ms ease-out, color 120ms ease-out; }
  button.secondary:hover { border-color: var(--oxblood); color: var(--oxblood); }
  button.danger { padding: 0.55rem 0.9rem; border-radius: 3px; background: transparent; color: var(--red); border: 1px solid rgba(156,36,28,0.4); font-size: var(--text-sm); font-weight: 500; cursor: pointer; font-family: inherit; }
  button.danger:hover { background: rgba(156,36,28,0.08); }
  .action { border: 1px solid var(--rule); border-radius: 3px; padding: 0.9rem; margin-bottom: 0.75rem; }
  .action-head { display: flex; align-items: center; flex-wrap: wrap; gap: 0.5rem 0.75rem; margin-bottom: 0.75rem; }
  .action-head .action-type { flex: 1; min-width: 9rem; }
  .action-head .action-index { font-size: var(--text-xs); color: var(--ink-muted); text-transform: uppercase; letter-spacing: 0.08em; }
  .action-head .spacer { flex: 1; }
  .type-fields { display: none; }
  .type-nostr_event [hidden] { display: none !important; }
  .type-nostr_event textarea[data-k="event_json"] { word-break: break-all; }
  .ev-buttons { display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: center; margin-bottom: 0.5rem; }
  .ev-signed { margin-bottom: 0.5rem; }
  .ev-summary { font-size: var(--text-sm); overflow-wrap: anywhere; margin: 0 0 0.25rem; }
  .ev-hint { margin: 0.2rem 0 0; font-size: 0.7rem; }
  .msg { font-size: var(--text-sm); padding: 0.6rem 0.75rem; border-radius: 3px; margin-bottom: 1rem; display: none; white-space: pre-wrap; }
  .msg.err { display: block; background: rgba(156,36,28,0.08); border: 1px solid rgba(156,36,28,0.4); color: var(--red); }
  .msg.ok { display: block; background: rgba(47,107,58,0.08); border: 1px solid rgba(47,107,58,0.4); color: var(--green); }
  .card-actions { display: flex; gap: 0.5rem; align-items: center; }
  .dur { display: flex; gap: 0.4rem; align-items: stretch; }
  .dur .dur-n { flex: 1; min-width: 0; }
  .dur .dur-u { flex: 0 0 auto; width: auto; }
  .dur .dur-raw { flex: 1; }
  .dur-toggle { background: none; border: none; color: var(--ink-muted); font-size: var(--text-xs); cursor: pointer; padding: 0.2rem 0; margin-top: 0.15rem; font-family: inherit; }
  .dur-toggle:hover { color: var(--oxblood); }
  details { background: var(--paper-2); border: 1px solid var(--rule); border-radius: 3px; padding: 1rem 1.25rem; margin-bottom: 1rem; }
  details > summary { cursor: pointer; font-size: var(--text-sm); color: var(--ink-muted); }
  details[open] > summary { margin-bottom: 0.75rem; color: var(--ink); }
  #raw-json { min-height: 280px; font-size: var(--text-xs); }
  .footer-actions { display: flex; gap: 0.5rem; margin-top: 1rem; }
  .footer-actions > * { flex: 1; }
  .footer-actions form { margin: 0; }
  .footer-actions a, .footer-actions form button { width: 100%; padding: 0.6rem 0.75rem; border-radius: 3px; border: 1px solid var(--rule); background: transparent; color: var(--ink); text-decoration: none; text-align: center; font-size: var(--text-sm); font-weight: 500; cursor: pointer; font-family: inherit; display: block; transition: border-color 120ms ease-out, color 120ms ease-out; }
  .footer-actions a:hover, .footer-actions form button:hover { border-color: var(--oxblood); color: var(--oxblood); }
  @media (max-width: 560px) {
    .grid-2 { grid-template-columns: 1fr; }
    .footer-actions { flex-direction: column; }
  }
</style>
</head>
<body>
<div class="container">
  <h1>Configuration <span class="npub">{{.Npub}}</span></h1>
  <div id="msg" class="msg"></div>

  <div class="card">
    <h2>Timer</h2>
    <div class="grid-2">
      <label>
        <span class="k">Silence threshold</span>
        <div class="dur" data-k="silence_threshold">
          <input class="dur-n" type="number" min="1" step="1">
          <select class="dur-u">
            <option value="m">minutes</option>
            <option value="h">hours</option>
            <option value="d">days</option>
            <option value="w">weeks</option>
          </select>
          <input class="dur-raw" type="text" placeholder="e.g. 1h30m" hidden>
        </div>
        <button type="button" class="dur-toggle" data-for="silence_threshold">Use raw duration</button>
      </label>
      <label>
        <span class="k">Warning interval</span>
        <div class="dur" data-k="warning_interval">
          <input class="dur-n" type="number" min="1" step="1">
          <select class="dur-u">
            <option value="m">minutes</option>
            <option value="h">hours</option>
            <option value="d">days</option>
            <option value="w">weeks</option>
          </select>
          <input class="dur-raw" type="text" placeholder="e.g. 1h30m" hidden>
        </div>
        <button type="button" class="dur-toggle" data-for="warning_interval">Use raw duration</button>
      </label>
      <label><span class="k">Warning count</span><input id="warning_count" type="number" min="0"></label>
      <label>
        <span class="k">Check interval</span>
        <div class="dur" data-k="check_interval">
          <input class="dur-n" type="number" min="1" step="1">
          <select class="dur-u">
            <option value="m">minutes</option>
            <option value="h">hours</option>
            <option value="d">days</option>
            <option value="w">weeks</option>
          </select>
          <input class="dur-raw" type="text" placeholder="e.g. 1h30m" hidden>
        </div>
        <button type="button" class="dur-toggle" data-for="check_interval">Use raw duration</button>
      </label>
    </div>
  </div>

  <div class="card">
    <h2>Relays</h2>
    <div class="muted">One wss:// URL per line. Leave empty to inherit the host's relays.</div>
    <textarea id="relays" spellcheck="false"></textarea>
    <div style="margin-top:0.5rem"><button type="button" class="secondary" id="relays-defaults">Reset to host defaults</button></div>
  </div>

  <div class="card">
    <div style="display:flex;align-items:center;gap:0.5rem;margin-bottom:0.75rem">
      <h2 style="margin:0">Actions</h2>
      <div style="flex:1"></div>
      <button type="button" class="secondary" id="add-action">+ Add action</button>
    </div>
    <div id="actions-list"></div>
  </div>

  <details>
    <summary>Show raw JSON (fallback / power user)</summary>
    <div class="muted">Edits here take precedence over the form fields above when you press Save.</div>
    <textarea id="raw-json" spellcheck="false"></textarea>
  </details>

  <div class="card card-actions">
    <button type="button" class="primary" id="save">Save configuration</button>
    <span class="muted" style="margin:0">Signs as a self-DM and propagates to peer instances.</span>
  </div>

  <div class="footer-actions">
    <a href="/admin">Back to admin</a>
    <form method="POST" action="/logout"><button type="submit">Sign out</button></form>
  </div>

  <template id="action-template">
    <div class="action">
      <div class="action-head">
        <span class="action-index">Action</span>
        <select class="action-type">
          <option value="email">Email</option>
          <option value="webhook">Webhook</option>
          <option value="nostr_note">Nostr note</option>
          <option value="nostr_dm">Nostr DM</option>
          <option value="nostr_event">Nostr event</option>
        </select>
        <div class="spacer"></div>
        <button type="button" class="secondary action-test">Send test action</button>
        <button type="button" class="danger action-remove">Remove action</button>
      </div>
      <div class="action-msg msg"></div>
      <div class="type-fields type-email">
        <div class="grid-2">
          <label><span class="k">SMTP host</span><input data-k="smtp_host" placeholder="smtp.fastmail.com"></label>
          <label><span class="k">SMTP port</span><input data-k="smtp_port" type="number" placeholder="587"></label>
          <label><span class="k">SMTP user</span><input data-k="smtp_user" placeholder="you@example.com"></label>
          <label><span class="k">SMTP password</span><input data-k="smtp_pass" type="text" placeholder="••••••••"></label>
          <label>
            <span class="k">From</span>
            <input data-k="from" placeholder="alerts@example.com">
            <div class="muted" style="margin:0.2rem 0 0;font-size:0.7rem">Defaults to SMTP user if blank.</div>
          </label>
          <label><span class="k">To</span><input data-k="to" placeholder="recipient@example.com"></label>
        </div>
        <label><span class="k">Subject</span><input data-k="subject" placeholder="Dead man's switch triggered"></label>
        <label><span class="k">Body</span><textarea data-k="body" placeholder="If you got this, I haven't posted on nostr in a while."></textarea></label>
      </div>
      <div class="type-fields type-webhook">
        <label><span class="k">URL</span><input data-k="url" placeholder="https://example.com/notify"></label>
        <label><span class="k">Method</span>
          <select data-k="method"><option value="POST">POST</option><option value="GET">GET</option></select>
        </label>
        <label><span class="k">Body</span><textarea data-k="body" placeholder='{"event":"triggered"}'></textarea></label>
      </div>
      <div class="type-fields type-nostr_note">
        <label><span class="k">Content</span><textarea data-k="content" placeholder="If you're reading this, I'm overdue. Here's what I wanted known…"></textarea></label>
      </div>
      <div class="type-fields type-nostr_dm">
        <label>
          <span class="k">Recipient npub</span>
          <input data-k="to_npub" placeholder="npub1…">
          <div class="muted" style="margin:0.2rem 0 0;font-size:0.7rem">NIP-04 encrypted DM from your watcher to this npub.</div>
        </label>
        <label><span class="k">Content</span><textarea data-k="content" placeholder="Private message for this recipient only."></textarea></label>
      </div>
      <div class="type-fields type-nostr_event">
        <div class="ev-form">
          <label>
            <span class="k">Kind</span>
            <select class="ev-kind">
              <option value="1">Short note (kind 1)</option>
              <option value="30023">Long-form article (kind 30023)</option>
            </select>
          </label>
          <div class="ev-30023 grid-2" hidden>
            <label>
              <span class="k">Identifier</span>
              <input class="ev-d" placeholder="last-words">
              <div class="muted ev-hint">The d tag. Re-signing with the same identifier replaces the article on relays.</div>
            </label>
            <label><span class="k">Title (optional)</span><input class="ev-title"></label>
          </div>
          <label><span class="k">Content</span><textarea class="ev-content" placeholder="If you're reading this, I'm overdue. Here's what I wanted known…"></textarea></label>
          <label><span class="k">Extra tags (optional, JSON array)</span><input class="ev-tags" placeholder='[["t","deadman"]]'></label>
          <div class="ev-buttons">
            <button type="button" class="secondary ev-sign">Sign trigger event</button>
            <button type="button" class="dur-toggle ev-cancel" hidden>Cancel</button>
          </div>
        </div>
        <div class="ev-signed" hidden>
          <div class="ev-summary"></div>
          <div class="muted ev-date"></div>
          <div class="muted ev-foreign" hidden>Signed by a different key than your npub.</div>
          <div class="ev-buttons"><button type="button" class="secondary ev-resign">Re-sign</button></div>
        </div>
        <label class="ev-json" hidden>
          <span class="k">Signed event JSON</span>
          <textarea data-k="event_json" spellcheck="false" placeholder='{"id":"...","sig":"...","pubkey":"...","kind":1,"content":"...","tags":[],"created_at":0}'></textarea>
          <div class="muted ev-hint ev-paste-hint" hidden>Sign with <code>nak event --sec nsec1…</code> or any Nostr tool and paste the full JSON.</div>
        </label>
        <div class="ev-msg msg"></div>
        <div><button type="button" class="dur-toggle ev-paste-toggle">Paste signed JSON instead</button></div>
        <label>
          <span class="k">Relays (comma-separated)</span>
          <input data-k="relays" placeholder="wss://relay.damus.io, wss://nos.lol">
          <div class="muted ev-hint">Leave empty to use your relays, then the host's.</div>
        </label>
      </div>
    </div>
  </template>
</div>
<script>
  const csrf = "{{.CSRF}}";
  const subjectNpub = "{{.FullNpub}}";
  const subjectHex = "{{.SubjectHex}}";
  const initial = {{.Initial}};
  const hostRelays = {{.HostRelays}};
  const MASK = "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022";
  const SECRET_RE = /pass|passwd|password|token|secret|nsec|privkey|apikey|api_key/i;

  function $(id) { return document.getElementById(id); }
  function showMsg(cls, text) { const el = $('msg'); el.className = 'msg ' + cls; el.textContent = text; }

  function durWrap(key) { return document.querySelector('.dur[data-k="' + key + '"]'); }

  // parseGoToMinutes returns the total minutes represented by a Go duration
  // string like "720h0m0s". Returns null if s has fractional minutes (sub-
  // minute precision) or fails to parse.
  function parseGoToMinutes(s) {
    if (!s) return null;
    const re = /(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h)/g;
    const mult = { ns: 1/60e9, us: 1/60e6, 'µs': 1/60e6, ms: 1/60e3, s: 1/60, m: 1, h: 60 };
    let total = 0, matched = false, m;
    while ((m = re.exec(s)) !== null) {
      matched = true;
      total += parseFloat(m[1]) * mult[m[2]];
    }
    if (!matched) return null;
    if (Math.abs(total - Math.round(total)) > 1e-9) return null;
    return Math.round(total);
  }

  function bestUnit(minutes) {
    if (minutes <= 0) return null;
    if (minutes % 10080 === 0) return { n: minutes / 10080, u: 'w' };
    if (minutes % 1440 === 0) return { n: minutes / 1440, u: 'd' };
    if (minutes % 60 === 0) return { n: minutes / 60, u: 'h' };
    return { n: minutes, u: 'm' };
  }

  function setDurMode(wrap, mode) {
    wrap.dataset.mode = mode;
    const showUnit = mode === 'unit';
    wrap.querySelector('.dur-n').hidden = !showUnit;
    wrap.querySelector('.dur-u').hidden = !showUnit;
    wrap.querySelector('.dur-raw').hidden = showUnit;
    const toggle = document.querySelector('.dur-toggle[data-for="' + wrap.dataset.k + '"]');
    if (toggle) toggle.textContent = showUnit ? 'Use raw duration' : 'Use picker';
  }

  function setDur(key, s) {
    const wrap = durWrap(key);
    if (!wrap) return;
    const minutes = parseGoToMinutes(s);
    const best = minutes != null ? bestUnit(minutes) : null;
    if (best) {
      wrap.querySelector('.dur-n').value = best.n;
      wrap.querySelector('.dur-u').value = best.u;
      wrap.querySelector('.dur-raw').value = '';
      setDurMode(wrap, 'unit');
    } else {
      wrap.querySelector('.dur-raw').value = s || '';
      setDurMode(wrap, 'raw');
    }
  }

  function getDur(key) {
    const wrap = durWrap(key);
    if (!wrap) return '';
    if (wrap.dataset.mode === 'raw') {
      return wrap.querySelector('.dur-raw').value.trim();
    }
    const n = wrap.querySelector('.dur-n').value.trim();
    const u = wrap.querySelector('.dur-u').value;
    if (!n) return '';
    return n + u;
  }

  function hydrate(uc) {
    setDur('silence_threshold', uc.silence_threshold || '');
    setDur('warning_interval', uc.warning_interval || '');
    $('warning_count').value = (uc.warning_count != null) ? uc.warning_count : 2;
    setDur('check_interval', uc.check_interval || '');
    $('relays').value = (uc.relays || []).join('\n');
    const list = $('actions-list');
    list.innerHTML = '';
    (uc.actions || []).forEach(a => addAction(a));
  }

  // actionDefaults seeds a freshly-added action with non-blank sensibles.
  // Only applied when the caller passes an empty config (i.e. the + Add
  // action button); hydrated-from-server actions pass through untouched.
  const ACTION_DEFAULTS = {
    email: { smtp_port: 587 },
    webhook: { method: 'POST' },
    nostr_note: {},
    nostr_dm: {},
    nostr_event: {},
  };

  function addAction(a, fresh) {
    const tpl = $('action-template').content.firstElementChild.cloneNode(true);
    const sel = tpl.querySelector('.action-type');
    const type = a && a.type ? a.type : 'email';
    sel.value = type;
    const testBtn = tpl.querySelector('.action-test');
    testBtn.dataset.label = testBtn.textContent;
    updateTypeVisibility(tpl);
    sel.addEventListener('change', () => {
      updateTypeVisibility(tpl);
      if (sel.value === 'nostr_event') prefillEventRelays(tpl);
    });
    tpl.querySelector('.action-remove').addEventListener('click', () => {
      tpl.remove();
      renumber();
    });
    tpl.querySelector('.action-test').addEventListener('click', () => testAction(tpl));
    // populate fields from a.config; empty cfg gets type-specific defaults
    let cfg = (a && a.config) || {};
    if (Object.keys(cfg).length === 0 && ACTION_DEFAULTS[type]) {
      cfg = { ...ACTION_DEFAULTS[type] };
    }
    tpl.querySelectorAll('[data-k]').forEach(el => {
      const k = el.dataset.k;
      if (k in cfg) {
        const v = cfg[k];
        if (SECRET_RE.test(k) && typeof v === 'string' && v !== '') {
          el.value = MASK;
        } else if (Array.isArray(v)) {
          el.value = v.join(', ');
        } else if (typeof v === 'object') {
          el.value = JSON.stringify(v);
        } else {
          el.value = v == null ? '' : String(v);
        }
      }
    });
    initEventWizard(tpl, cfg);
    if (fresh && type === 'nostr_event') prefillEventRelays(tpl);
    $('actions-list').append(tpl);
    renumber();
  }

  // prefillEventRelays shows the relays a nostr_event would use when its own
  // list is empty: the user's relays, then the host's. Only a fresh card with
  // no event and an empty relays input is touched.
  function prefillEventRelays(node) {
    const input = node.querySelector('.type-nostr_event [data-k="relays"]');
    const ev = node.querySelector('.type-nostr_event [data-k="event_json"]');
    if (!input || input.value.trim() !== '' || ev.value.trim() !== '') return;
    let list = $('relays').value.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
    if (list.length === 0) list = hostRelays || [];
    input.value = list.join(', ');
  }

  const EV_MISMATCH = "Your extension's active key is not the npub you signed in with. Switch accounts in the extension and sign again. Nothing was stored.";
  const EV_KINDS = [1, 30023];

  function initEventWizard(node, cfg) {
    const box = node.querySelector('.type-nostr_event');
    const q = s => box.querySelector(s);
    const ta = q('[data-k="event_json"]');
    const form = q('.ev-form'), signed = q('.ev-signed'), jsonLabel = q('.ev-json');
    const msg = q('.ev-msg'), kindSel = q('.ev-kind');
    const cancel = q('.ev-cancel'), pasteToggle = q('.ev-paste-toggle'), pasteHint = q('.ev-paste-hint');
    let current = null; // parsed signed event, when the textarea holds one

    function say(text) { msg.className = 'ev-msg msg ' + (text ? 'err' : ''); msg.textContent = text || ''; }
    function parse() {
      try {
        const o = JSON.parse(ta.value);
        return (o && typeof o === 'object' && !Array.isArray(o)) ? o : null;
      } catch (e) { return null; }
    }
    function show(mode) {
      form.hidden = mode !== 'form';
      signed.hidden = mode !== 'signed';
      jsonLabel.hidden = mode === 'form';
      pasteHint.hidden = mode !== 'paste';
      ta.readOnly = mode !== 'paste';
      pasteToggle.textContent = mode === 'paste' ? 'Use the signing form' : 'Paste signed JSON instead';
      pasteToggle.dataset.mode = mode;
      say('');
    }
    function showKind() { q('.ev-30023').hidden = kindSel.value !== '30023'; }
    function renderSigned() {
      const ev = current;
      const known = EV_KINDS.indexOf(ev.kind) >= 0;
      const text = String(ev.content == null ? '' : ev.content);
      q('.ev-summary').textContent = known
        ? 'Kind ' + ev.kind + ', ' + text.slice(0, 80)
        : 'Kind ' + ev.kind + ' (pasted)';
      const signedAt = new Date(Number(ev.created_at) * 1000);
      q('.ev-date').textContent = isFinite(signedAt.getTime())
        ? 'Signed on ' + signedAt.toISOString().slice(0, 10) + '. It will appear dated then, not when the switch fires.'
        : '';
      q('.ev-foreign').hidden = ev.pubkey === subjectHex;
      q('.ev-resign').hidden = !known;
      show('signed');
    }
    function startState() {
      if (ta.value.trim() === '') { current = null; show('form'); return; }
      const o = parse();
      if (o && o.id && o.pubkey && o.sig && typeof o.created_at === 'number') { current = o; renderSigned(); }
      else { current = null; show('paste'); }
    }
    function fillForm(ev) {
      kindSel.value = String(ev.kind);
      let tags = Array.isArray(ev.tags) ? ev.tags.slice() : [];
      let d = '', title = '';
      if (ev.kind === 30023) {
        const di = tags.findIndex(t => t[0] === 'd'); if (di >= 0) { d = String(tags[di][1] || ''); tags.splice(di, 1); }
        const ti = tags.findIndex(t => t[0] === 'title'); if (ti >= 0) { title = String(tags[ti][1] || ''); tags.splice(ti, 1); }
      }
      q('.ev-d').value = d;
      q('.ev-title').value = title;
      q('.ev-content').value = ev.content == null ? '' : String(ev.content);
      q('.ev-tags').value = tags.length ? JSON.stringify(tags) : '';
      showKind();
    }

    kindSel.addEventListener('change', showKind);
    q('.ev-sign').addEventListener('click', async () => {
      say('');
      if (!window.nostr) { say('No Nostr extension detected in this browser.'); return; }
      const kind = parseInt(kindSel.value, 10);
      const content = q('.ev-content').value;
      const d = q('.ev-d').value.trim();
      const title = q('.ev-title').value.trim();
      if (content.trim() === '') { say('Content is empty.'); return; }
      if (kind === 30023 && d === '') { say('Identifier is required for kind 30023.'); return; }
      let extra = [];
      const rawTags = q('.ev-tags').value.trim();
      if (rawTags !== '') {
        try { extra = JSON.parse(rawTags); } catch (e) { extra = null; }
        if (!Array.isArray(extra) || !extra.every(t => Array.isArray(t) && t.every(x => typeof x === 'string'))) {
          say('Extra tags must be a JSON array of arrays.'); return;
        }
      }
      try {
        const pk = await window.nostr.getPublicKey();
        if (pk !== subjectHex) { say(EV_MISMATCH); return; }
        let tags = [];
        if (kind === 30023) {
          tags.push(['d', d]);
          if (title !== '') tags.push(['title', title]);
        }
        tags = tags.concat(extra);
        const ev = await window.nostr.signEvent({kind: kind, created_at: Math.floor(Date.now() / 1000), tags: tags, content: content});
        if (!ev || ev.pubkey !== subjectHex) { say(EV_MISMATCH); return; }
        if (ev.kind !== kind) { say('The extension returned a different event than requested.'); return; }
        ta.value = JSON.stringify(ev);
        current = ev;
        renderSigned();
      } catch (e) {
        say(String((e && e.message) || e));
      }
    });
    q('.ev-resign').addEventListener('click', () => {
      if (current) fillForm(current);
      show('form');
      cancel.hidden = false;
    });
    cancel.addEventListener('click', () => { cancel.hidden = true; startState(); });
    pasteToggle.addEventListener('click', () => {
      cancel.hidden = true;
      if (pasteToggle.dataset.mode === 'paste') startState();
      else show('paste');
    });

    showKind();
    cancel.hidden = true;
    startState();
  }

  function renumber() {
    document.querySelectorAll('#actions-list .action .action-index').forEach((el, i) => {
      el.textContent = 'Action ' + (i+1);
    });
  }

  function updateTypeVisibility(node) {
    const t = node.querySelector('.action-type').value;
    node.querySelectorAll('.type-fields').forEach(f => {
      f.style.display = f.classList.contains('type-' + t) ? 'block' : 'none';
    });
    const tb = node.querySelector('.action-test');
    if (tb && tb.dataset.label) tb.textContent = t === 'nostr_event' ? 'Check event' : tb.dataset.label;
  }

  function collectOne(node) {
    const t = node.querySelector('.action-type').value;
    const cfg = {};
    node.querySelectorAll('.type-fields.type-' + t + ' [data-k]').forEach(el => {
      const k = el.dataset.k;
      const v = el.value;
      if (v === '') return;
      if (el.type === 'number' && !isNaN(Number(v))) cfg[k] = Number(v);
      else if (k === 'relays') cfg[k] = v.split(',').map(s=>s.trim()).filter(Boolean);
      else cfg[k] = v;
    });
    return { type: t, config: cfg };
  }

  function collect() {
    const out = {
      subject_npub: subjectNpub,
      silence_threshold: getDur('silence_threshold'),
      warning_interval: getDur('warning_interval'),
      warning_count: parseInt($('warning_count').value || '0', 10),
      check_interval: getDur('check_interval'),
      relays: $('relays').value.split(/\r?\n/).map(s=>s.trim()).filter(Boolean),
      actions: []
    };
    if (initial && initial.watcher_pubkey_hex) out.watcher_pubkey_hex = initial.watcher_pubkey_hex;
    document.querySelectorAll('#actions-list .action').forEach(n => {
      out.actions.push(collectOne(n));
    });
    return out;
  }

  // What "Send test action" really does, by action type. The test runs the
  // same code as a real trigger, so each line names the real effect.
  // An empty string means no confirm.
  const TEST_CONFIRM = {
    email: c => 'Send this email to ' + (c.to || 'the configured recipient') + ' now? It is the real subject and body, not a sample.',
    webhook: c => 'Send a real ' + (c.method || 'POST') + ' request to ' + (c.url || 'the configured URL') + ' now? The receiver cannot tell it from a real trigger.',
    nostr_note: c => 'Publish this note publicly from your watcher key now? It goes to relays as written and cannot be recalled.',
    nostr_dm: c => 'Send this encrypted DM to ' + (c.to_npub || 'the configured recipient') + ' now? They get the real message, sent from your watcher key.',
    // nostr_event's test is a dry run (Check event): nothing is published, so no confirm.
    nostr_event: () => '',
  };

  function testConfirmFor(type, cfg) {
    const f = TEST_CONFIRM[type];
    return f ? f(cfg || {}) : 'Run this action now? It really fires, it is not a simulation.';
  }

  async function testAction(node) {
    const nodes = Array.from(document.querySelectorAll('#actions-list .action'));
    const index = nodes.indexOf(node);
    const msg = node.querySelector('.action-msg');
    const btn = node.querySelector('.action-test');
    const payload = collectOne(node);
    const question = testConfirmFor(payload.type, payload.config);
    if (question && !confirm(question)) return;
    msg.className = 'action-msg msg';
    msg.textContent = '';
    btn.disabled = true;
    const prev = btn.textContent;
    btn.textContent = payload.type === 'nostr_event' ? 'Checking…' : 'Sending…';
    try {
      const r = await fetch('/admin/config/test-action', {
        method: 'POST',
        headers: {'Content-Type':'application/json','X-CSRF-Token': csrf},
        body: JSON.stringify({type: payload.type, config: payload.config, index: index}),
      });
      if (!r.ok) {
        msg.className = 'action-msg msg err';
        msg.textContent = (await r.text()) || ('HTTP ' + r.status);
        return;
      }
      const data = await r.json();
      if (data.ok) {
        msg.className = 'action-msg msg ok';
        msg.textContent = okMessageFor(payload.type);
      } else {
        msg.className = 'action-msg msg err';
        msg.textContent = data.error || 'action failed';
      }
    } catch (e) {
      msg.className = 'action-msg msg err';
      msg.textContent = String(e);
    } finally {
      btn.disabled = false;
      btn.textContent = prev;
    }
  }

  function okMessageFor(type) {
    switch (type) {
      case 'email': return 'Sent — check the inbox.';
      case 'webhook': return 'Webhook responded OK.';
      case 'nostr_note': return 'Published test note to configured relays.';
      case 'nostr_dm': return 'Encrypted DM published to configured relays.';
      case 'nostr_event': return 'Valid, not published';
      default: return 'Action fired.';
    }
  }

  hydrate(initial || {});

  $('add-action').addEventListener('click', () => { addAction({type:'email', config:{}}, true); });
  $('relays-defaults').addEventListener('click', () => {
    $('relays').value = (hostRelays || []).join('\n');
  });

  document.querySelectorAll('.dur-toggle').forEach(btn => {
    btn.addEventListener('click', (e) => {
      e.preventDefault();
      const wrap = durWrap(btn.dataset.for);
      if (!wrap) return;
      setDurMode(wrap, wrap.dataset.mode === 'raw' ? 'unit' : 'raw');
    });
  });

  $('save').addEventListener('click', async () => {
    let body;
    const rawOverride = $('raw-json').value.trim();
    if (rawOverride) {
      try { body = JSON.parse(rawOverride); }
      catch (e) { showMsg('err', 'invalid raw JSON: ' + e.message); return; }
    } else {
      body = collect();
    }
    try {
      const r = await fetch('/admin/config', {
        method: 'POST',
        headers: {'Content-Type':'application/json','X-CSRF-Token': csrf},
        body: JSON.stringify(body),
        redirect: 'manual'
      });
      if (r.ok || r.type === 'opaqueredirect') { location.reload(); return; }
      showMsg('err', (await r.text()) || ('HTTP ' + r.status));
    } catch (e) {
      showMsg('err', String(e));
    }
  });
</script>
</body>
</html>`))
