package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip19"
)

var (
	errNostrEventBadJSON = errors.New("not a Nostr event (bad JSON)")
	errNostrEventBadSig  = errors.New("invalid signature")
)

// parseSignedEvent decodes event_json and checks its signature.
func parseSignedEvent(eventJSON string) (*nostr.Event, error) {
	var ev nostr.Event
	if err := json.Unmarshal([]byte(eventJSON), &ev); err != nil {
		return nil, errNostrEventBadJSON
	}
	ok, err := ev.CheckSignature()
	if err != nil || !ok {
		return nil, errNostrEventBadSig
	}
	return &ev, nil
}

// prepareNostrEvent is the shared front half of fire and dry run: parse,
// verify, resolve relays. No network.
func prepareNostrEvent(host *HostConfig, uc *UserConfig, config map[string]any) (nostr.Event, []string, error) {
	eventJSON := getString(config, "event_json")

	var ev nostr.Event
	if err := json.Unmarshal([]byte(eventJSON), &ev); err != nil {
		return ev, nil, fmt.Errorf("parsing pre-signed event: %w", err)
	}
	ok, err := ev.CheckSignature()
	if err != nil || !ok {
		return ev, nil, fmt.Errorf("invalid signature on pre-signed event")
	}
	relays := resolveRelays(host, uc, config)
	if len(relays) == 0 {
		return ev, nil, fmt.Errorf("nostr_event: no relays configured (action, user or host)")
	}
	return ev, relays, nil
}

func normalizeEventJSON(s string) string {
	return strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
}

// changedNostrEventError returns a non-nil error naming the first nostr_event
// action whose event_json is new in newCfg and does not pass parseSignedEvent.
// "New" means not equal to the event_json of any stored nostr_event action.
func changedNostrEventError(newCfg, oldCfg *UserConfig) error {
	if newCfg == nil {
		return nil
	}
	old := map[string]bool{}
	if oldCfg != nil {
		for _, a := range oldCfg.Actions {
			if a.Type == "nostr_event" {
				old[normalizeEventJSON(getString(a.Config, "event_json"))] = true
			}
		}
	}
	for i, a := range newCfg.Actions {
		if a.Type != "nostr_event" {
			continue
		}
		s := normalizeEventJSON(getString(a.Config, "event_json"))
		if s == "" || old[s] {
			continue
		}
		if _, err := parseSignedEvent(s); err != nil {
			return fmt.Errorf("Action %d (nostr_event): signed event is not valid: %s. Sign it again or paste a correctly signed event.", i+1, err)
		}
	}
	return nil
}

// nostrEventWarnings returns dashboard warnings for stored nostr_event
// actions that are invalid or signed by a pubkey other than the subject.
func nostrEventWarnings(uc *UserConfig) []configWarning {
	var out []configWarning
	if uc == nil {
		return out
	}
	subjectHex := ""
	if _, v, err := nip19.Decode(uc.SubjectNpub); err == nil {
		if s, ok := v.(string); ok {
			subjectHex = s
		}
	}
	for i, a := range uc.Actions {
		if a.Type != "nostr_event" {
			continue
		}
		s := strings.TrimSpace(getString(a.Config, "event_json"))
		if s == "" {
			continue
		}
		ev, err := parseSignedEvent(s)
		if err != nil {
			out = append(out, configWarning{
				Title:  fmt.Sprintf("Action %d (nostr_event): signed event is not valid", i+1),
				Detail: fmt.Sprintf("The stored event fails its check (%s) and will not publish when the switch fires. Sign it again at /admin/config.", err),
			})
			continue
		}
		if subjectHex != "" && ev.PubKey != subjectHex {
			signer, nerr := nip19.EncodePublicKey(ev.PubKey)
			if nerr != nil {
				signer = ev.PubKey
			}
			out = append(out, configWarning{
				Title:  fmt.Sprintf("Action %d (nostr_event): signed by a different key", i+1),
				Detail: fmt.Sprintf("This event was signed by %s, not your npub. It will publish as that key when the switch fires.", truncateMiddle(signer, 24)),
			})
		}
	}
	return out
}
