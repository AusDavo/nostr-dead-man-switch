# nostr-dead-man-switch

A Nostr-native dead man's switch. Instead of manual check-ins, it passively monitors your npub across relays. Posts, reactions, zaps — any signed event resets the timer. Your normal Nostr usage is your proof of life.

If you go silent for X days, it sends you a private DM as a last-resort check-in. No response? It tries once more. Still nothing? It triggers — sends emails, publishes notes, hits webhooks, whatever you've configured.

## Status

Pre-1.0, but releases are now tagged. `v0.1.0` is the first published image — pre-built multi-arch (`linux/amd64`, `linux/arm64`) containers are available at [`ghcr.io/ausdavo/nostr-dead-man-switch`](https://github.com/AusDavo/nostr-dead-man-switch/pkgs/container/nostr-dead-man-switch). On-disk `state.json` and `config.json` carry a `schema_version` field so future shape changes have a migration path. Config schema, CLI flags, and field shapes may still change before 1.0 — keep backups and read the [CHANGELOG](CHANGELOG.md) before bumping versions.

## Why this over existing tools

Existing dead man's switches ([Aeterna](https://github.com/alpyxn/aeterna), [LastSignal](https://github.com/giovantenne/lastsignal)) require you to remember to check in on a schedule. That works until it doesn't — and the failure mode is *triggering when you're alive but forgot*.

This monitors your actual activity:

- **No check-in fatigue** — you don't have to remember to click a link or enter a code every month forever
- **Cryptographic proof** — events are signed with your key, not just "someone clicked an email link"
- **Stays inside Nostr** — monitoring and check-in DMs all happen on the protocol, only the final payload actions go outside
- **Dead simple to run** — it's a relay subscription, a timestamp, and a timer

## How it works

```
Monitor npub across relays
         │
    Any event? ──yes──→ Reset timer
         │
         no (silence threshold exceeded)
         │
    Send warning DM #1
         │
    Wait... any event? ──yes──→ Reset timer
         │
         no
         │
    Send warning DM #2
         │
    Wait... any event? ──yes──→ Reset timer
         │
         no
         │
    ┌─────────────┐
    │   TRIGGER    │
    │              │
    │  • emails    │
    │  • webhooks  │
    │  • notes     │
    └─────────────┘
```

### What counts as activity

The switch only sees events **signed by the watched key and published to a relay it monitors**. The timer resets on:

- notes (kind 1)
- reactions / likes (kind 7)
- reposts (kind 6)
- profile edits (kind 0) and relay-list updates (kind 10002)
- in general, any event authored by the watched key

What does **not** reset the timer, despite feeling like "using Nostr":

- **Zaps.** A zap receipt (kind 9735) is authored by the *recipient's* Lightning/LNURL server, not by you; the zap request you sign (kind 9734) is sent to that server, never published to relays. So zapping — from any wallet — is invisible to the switch whether it succeeds or fails.
- **Reading, scrolling, or logging in** — these create no events at all.
- **Receiving DMs** — those events are authored by the sender, not you.

Two practical consequences: stay alive by *posting* something occasionally (a like is enough), not by zapping; and make sure the configured relays include the ones your client actually publishes to, or the switch won't see your activity.

## Quick start

### Docker (recommended)

The repo's `docker-compose.yml` pulls a tagged multi-arch image from GHCR. No Go toolchain needed on the host.

```bash
# Clone (for the compose file, configs, and CLI helpers below)
git clone https://github.com/AusDavo/nostr-dead-man-switch.git
cd nostr-dead-man-switch

# Set up secrets file (must exist before the next step — docker compose reads it)
cp .env.example .env

# Generate a bot keypair
docker compose run --rm deadman --generate-key
# Edit .env with the bot nsec you just generated (and SMTP password if using email)

# Set up config
cp config.example.yaml config.yaml
# Edit config.yaml with your npub, relays, timing, and actions

# Pull the image and run
docker compose pull
docker compose up -d

# Status page at http://localhost:8080
```

To upgrade later: edit the image tag in `docker-compose.yml`, then `git pull && docker compose pull && docker compose up -d`. Watch the [CHANGELOG](CHANGELOG.md) for breaking notes.

### Build from source

```bash
go build -o nostr-deadman .
./nostr-deadman -config config.yaml
./nostr-deadman --version  # prints the embedded tag (or "dev" for local builds)
```

## Configuration

See [config.example.yaml](config.example.yaml) for the full reference. Key settings:

| Setting | Default | Description |
|---------|---------|-------------|
| `watch_pubkey` | — | npub or hex pubkey to monitor |
| `bot_nsec` | — | Bot's private key for sending warning DMs |
| `relays` | — | Relay WebSocket URLs to monitor |
| `silence_threshold` | — | How long of silence before first warning (e.g. `30d`, `4w`, `720h`) |
| `warning_interval` | `24h` | Time between warning DMs |
| `warning_count` | `2` | Number of warning DMs before triggering |
| `check_interval` | `1h` | How often to evaluate the timer |
| `listen_addr` | — | Status page address (e.g. `:8080`). Empty = disabled |
| `state_file` | `state.json` | Where to persist state |
| `federation_v1` | auto | Multi-tenant mode. Defaults to `true` when `watch_pubkey` is empty; set to `false` explicitly to force legacy single-switch mode |
| `whitelist_file` | `<state_dir>/whitelist.json` | Federation only — enrolled npubs this deployment supervises |
| `state_dir` | `dir(state_file)` | Federation only — per-user state files live here |

Non-secret config (hosts, ports, addresses) goes directly in `config.yaml`. Only passwords, tokens, and webhook URLs go in `.env` (see [.env.example](.env.example)) and are referenced via `${VAR_NAME}`.

## Trigger actions

All actions are configured in `config.yaml` under `actions:`. Secrets (passwords, tokens, webhook URLs) go in `.env` and are referenced as `${VAR_NAME}`. See [config.example.yaml](config.example.yaml) for complete, ready-to-uncomment templates for every action type.

### Email (SMTP)

One action per recipient. Duplicate the block for each person (spouse, lawyer, executor, etc.).

```yaml
- type: email
  config:
    smtp_host: smtp.fastmail.com  # or smtp.gmail.com, etc.
    smtp_port: 587
    smtp_user: you@fastmail.com   # login username
    smtp_pass: "${SMTP_PASS}"     # app password — only secret, lives in .env
    from: you@yourdomain.com      # sending address (can differ from login)
    to: "spouse@example.com"
    subject: "Automated message from David"
    body: |
      Hi,

      This is an automated message. My Nostr account has been inactive
      for over 30 days, and I did not respond to two check-in attempts.

      This may mean I am incapacitated, unreachable, or worse.
      Please follow the instructions we discussed, or refer to the
      documents in [location].

      — Sent automatically by nostr-dead-man-switch
```

#### Tor and SMTP (Start9 / Tor-only hosts)

Start9 and similar appliances route outbound traffic through Tor by default. Many public SMTP providers block Tor exit nodes, so email actions may fail silently when the switch triggers.

| Provider / setup | Over Tor |
| --- | --- |
| Fastmail (app password) | Usually works |
| Self-hosted Postfix on your LAN | Works if the relay does not block Tor |
| Proton Mail via [Proton Bridge](https://proton.me/mail/bridge) on the same host | Works (SMTP to `127.0.0.1`) |
| Gmail, Outlook | Typically **blocked** from Tor exits |

Use the per-action **Test** button in the dashboard before you rely on email in production. If tests fail only on a Tor-routed host, switch provider or run the bot on a host with direct SMTP egress.

### ntfy push notification

```yaml
- type: webhook
  config:
    url: "${NTFY_URL}"            # https://ntfy.sh/your-topic or self-hosted
    method: "POST"
    headers:
      Title: "Dead Man's Switch Triggered"
      Priority: "5"
      Tags: "warning,skull"
    body: "No Nostr activity or DM response for 30+ days."
```

### Telegram bot

```yaml
- type: webhook
  config:
    url: "https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage"
    method: "POST"
    headers:
      Content-Type: "application/json"
    body: '{"chat_id":"${TELEGRAM_CHAT_ID}","text":"Dead mans switch triggered. No Nostr activity for 30+ days."}'
```

### Discord / Slack webhook

```yaml
# Discord
- type: webhook
  config:
    url: "${DISCORD_WEBHOOK_URL}"
    method: "POST"
    headers:
      Content-Type: "application/json"
    body: '{"content":"**Dead Mans Switch Triggered**\nNo Nostr activity for 30+ days."}'

# Slack
- type: webhook
  config:
    url: "${SLACK_WEBHOOK_URL}"
    method: "POST"
    headers:
      Content-Type: "application/json"
    body: '{"text":"*Dead Mans Switch Triggered*\nNo Nostr activity for 30+ days."}'
```

### Generic webhook

Works with n8n, Zapier, Make, Home Assistant, custom APIs, etc.

```yaml
- type: webhook
  config:
    url: "https://your-service.example.com/api/deadman"
    method: "POST"
    headers:
      Content-Type: "application/json"
      Authorization: "Bearer ${WEBHOOK_TOKEN}"
    secret: "${WEBHOOK_SECRET}"   # optional — HMAC-signs the request (see below)
    body: '{"event":"triggered","source":"nostr-dead-man-switch"}'
```

#### Verifying webhook signatures

Without verification, anything that knows your endpoint URL can fake a trigger. If you set the optional `secret`, every request carries an `X-Deadman-Signature` header (same convention as GitHub webhooks):

> **Where the secret lives:** `${VAR}` expansion from `.env` applies to the host `config.yaml` (legacy single-switch mode). On federation deployments, per-user actions are edited in the dashboard's configuration page — paste the secret value there; it is stored per-user and masked in the UI like other secrets.

```
X-Deadman-Signature: sha256=<hex of HMAC-SHA256(secret, request body)>
```

On the receiving side, recompute the HMAC over the **raw request body** and compare with a constant-time check. Python example:

```python
import hashlib, hmac

def verify(secret: str, raw_body: bytes, header: str) -> bool:
    expected = "sha256=" + hmac.new(secret.encode(), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header)
```

In n8n, add a Crypto node (HMAC-SHA256 over the body with your secret) and an IF node comparing it against the header. Reject requests with a missing or mismatched signature.

### Nostr note (signed by bot)

```yaml
- type: nostr_note
  config:
    content: |
      This is an automated message from a dead man's switch.
      The owner of this bot has been inactive on Nostr for over 30 days
      and did not respond to private check-in messages.
    relays:
      - "wss://relay.damus.io"
      - "wss://nos.lol"
```

### Encrypted Nostr DM (signed by bot)

Sends a NIP-04 encrypted DM from the bot's npub to a single recipient. Only the recipient can read it.

```yaml
- type: nostr_dm
  config:
    to_npub: "npub1…"
    content: |
      If you're reading this, my dead man's switch has fired.
      Instructions are in the shared vault under [location].
    relays:                            # optional — inherits host list if blank
      - "wss://relay.damus.io"
      - "wss://nos.lol"
```

### Pre-signed Nostr event (from YOUR identity)

Sign an event with your own nsec ahead of time — the bot just publishes it. It appears as your post, not the bot's. The bot never sees your private key.

**In the dashboard (federation mode).** Open `/admin/config`, add a Nostr event action, pick a short note (kind 1) or a long-form article (kind 30023), write the content and click Sign trigger event. Your NIP-07 extension signs it, and the nsec stays in the extension. The extension's active key must be the npub you signed in with, or the wizard refuses to store the event. The event carries the date it was signed, not the date the switch fires. Re-sign replaces it. "Check event" verifies the signature and that relays resolve, and reports "Valid, not published". It never sends anything to relays.

Relays are optional. Leave them empty and the action uses your relays, then the host's.

**With nak, or for legacy mode and other kinds.** The "Paste signed JSON instead" link reveals the raw JSON box. Pasted events of any kind save and fire as before. Create one with [nak](https://github.com/fiatjaf/nak) or any nostr signing tool:
```bash
echo '{"kind":1,"content":"If you are reading this, my dead mans switch has activated."}' | nak event --sec nsec1...
```

Then paste the full signed JSON:
```yaml
- type: nostr_event
  config:
    event_json: '{"id":"...","pubkey":"...","created_at":0,"kind":1,"tags":[],"content":"...","sig":"..."}'
    relays:
      - "wss://relay.damus.io"
      - "wss://nos.lol"
```

## Dashboard

Set `listen_addr: ":8080"` to enable the dashboard. Three surfaces:

**Public status page (`/`).** Aggregate view of watchers — total, armed, warning, triggered. Public and read-only; no per-user state is leaked.

![Public status page](docs/screenshots/status.png)

**Per-user admin (`/admin`).** Signed-in landing page for an enrolled user. Shows health, silence/trigger timer, warning progress, last-seen timestamp, connected relays, and any configuration issues. Sign in at `/login` with a NIP-07 browser extension such as [Alby](https://getalby.com) or [nos2x](https://github.com/fiatjaf/nos2x). In legacy mode only the key set as `watch_pubkey` can sign in; in federation mode any enrolled whitelisted npub can.

![Per-user admin hub](docs/screenshots/admin-hub.png)

**Per-user config (`/admin/config`).** Field-based form for editing your own timer, relays, and actions. Durations use a number + unit picker; each action card has a Test button that fires that single action live. Save publishes the new `UserConfig` as a self-DM and propagates to every peer in the federation.

![Per-user config form](docs/screenshots/admin-config.png)

## Operations

### Health check (`/health`)

Use `/health` for external monitors (Uptime Kuma, Healthchecks.io, etc.). Legacy mode returns per-watcher status:

```json
{"version":"v0.1.0","status":"healthy","last_seen":"2026-04-11T12:00:00Z","silence_seconds":3600,"warnings_sent":0,"triggered":false}
```

In federation mode `/health` reports aggregate state instead: `{"version":"v0.1.0","mode":"federation","watchers":3}`.

### Rotate dashboard sessions (`--reset-session`)

Run `./nostr-deadman --reset-session` when you suspect a session secret leak. This rotates the session secret and invalidates all dashboard logins.

### Version (`--version`)

Run `./nostr-deadman --version` when filing bug reports so support can match your binary to a release.

### Bot key generation

See [Generate a bot key](#generate-a-bot-key) below for `--generate-key` and federation watcher setup.

## State and re-arming

State is persisted to a JSON file (default: `state.json`). To re-arm the switch after it triggers, delete the state file and restart.

The state file tracks:
- Last seen event timestamp
- Number of warnings sent
- Whether the switch has triggered

### Backup checklist (`/data`)

When running with Docker or a persistent volume mounted at `/data`, back up these paths before upgrades or host migration:

| Path | Purpose |
| --- | --- |
| `state.json` | Last-seen timestamp and warning counters (legacy mode) |
| `config.json` | Host config snapshot |
| `whitelist.json` | Enrolled npubs (federation mode) |
| `users/<npub>/config.json` | Per-tenant config |
| `users/<npub>/state.json` | Per-tenant timer state |
| `users/<npub>/watcher.nsec.enc` | Sealed watcher nsec (**loss = lost identity**) |
| `session_secret` | Dashboard session HMAC key |
| `config_dm_cache.json` | Self-DM idempotency cache (federation mode) |

Restore backups only with the same `DEADMAN_WATCHER_KEY` used when the sealed nsecs were written; otherwise encrypted watcher keys cannot be recovered.

## Generate a bot key

In legacy single-user mode, use the CLI:

```bash
docker compose run --rm deadman --generate-key
```

Use a dedicated keypair for the bot. Do **not** use your main nsec.

In federation mode, enrolled users generate or import their watcher nsec from `/admin/watcher` in the browser. Generate prints the nsec exactly once (save it to a password manager); import accepts an existing nsec. Either path seals the key at rest with the host's `DEADMAN_WATCHER_KEY` before writing it to disk.

![Watcher bootstrap](docs/screenshots/admin-watcher.png)

## Roadmap

### Shipped

- [x] ~~[Web dashboard for configuration editing](https://github.com/AusDavo/nostr-dead-man-switch/issues/1)~~ — `/admin/config` form with self-DM propagation.
- [x] ~~[Multi-tenant "Uncle Jim" mode](https://github.com/AusDavo/nostr-dead-man-switch/issues/2)~~ — federation v1 with sealed per-tenant watcher nsecs. See the section below.
- [x] ~~**v0.1.0 release gate**~~ — CI, multi-arch GHCR image, versioned binary, CHANGELOG, schema versioning. See [CHANGELOG.md](CHANGELOG.md).
- [x] ~~[Re-arm from the admin UI](https://github.com/AusDavo/nostr-dead-man-switch/issues/14)~~ — shipped in v0.1.1.
- [x] ~~[Whitelist gating v1](https://github.com/AusDavo/nostr-dead-man-switch/issues/15)~~ — in-UI invite codes, `admin_npub` auto-enroll, `/admin/signup` redemption, and an `/admin/roster` admin UI. Shipped in v0.2.0–v0.2.2. Enrollment is now terminal-free.
- [x] ~~Webhook HMAC signing~~ (v0.2.5).
- [x] ~~[Button-copy pass](https://github.com/AusDavo/nostr-dead-man-switch/issues/20), [federation empty state](https://github.com/AusDavo/nostr-dead-man-switch/issues/23) and operations docs~~ (v0.2.x to v0.3.0).
- [x] ~~[Signer wizard for pre-signed events](https://github.com/AusDavo/nostr-dead-man-switch/issues/31)~~ (v0.3.0). Sign with a NIP-07 extension on `/admin/config`, and "Check event" verifies without publishing.

### v0.2 — Operator onramp

Goal: an Umbrel or Start9 user installs, enrolls, configures, and verifies a test fire without touching a terminal.

The functional onramp shipped with whitelist gating v1 (above) — a host can now enroll friends and family entirely from the dashboard. What remains is presentation quality, then marketplace packaging. **Packaging is gated behind the polish pass**: we submit once the UI is something we'd want a first-time Umbrel/Start9 user to see, not before.

**Presentation polish (do first):**

- [Mobile polish](https://github.com/AusDavo/nostr-dead-man-switch/issues/53): the `/admin` nav overflows at 390px.

**Marketplace packaging (gated behind the polish pass):**

- Umbrel App Store submission (`umbrel-app.yml` + screenshots).
- Start9 marketplace submission (`manifest.yaml` + Tor service config + backup metadata).

### v0.3 — Nostr-first triggers

The pre-signed `nostr_event` action is the most philosophically Nostr feature and currently the most hidden. This milestone makes it the showcase.

- "Obituary" multi-event template — guided flow producing a kind-1 announcement plus a kind-30023 long-form with instructions.
- Action ordering + per-action retry policy (`after: <id>`, `retries: N`).

### v0.4 — Federation v2

Closes the duplicate-firing limitation called out in the federation v1 section below.

- Cross-peer fire coordination — staggered fire slots + fire-receipts published as self-DMs so peers that see a receipt skip their own fire.
- Cross-peer proof-of-life attestation — peer A publishes "I observed the subject at T" so a relay-partitioned peer B doesn't fire on a stale view.
- Watcher nsec rotation flow — coordinated rotation as a UI procedure, not a redeploy ritual.
- NIP-44 gift-wrap propagation (NIPs 17/59) once major hosted relays accept kind-1059.

### v0.5 — Trust but verify

- Per-tenant audit log: warnings sent, test fires, real fires, config changes.
- "Dry-run today" button — simulate firing now and surface configs that would fail (bad SMTP creds, dead webhook).
- Optional Prometheus `/metrics` endpoint.
- Per-tenant external health URL for Uptime Kuma / Healthchecks.io.

### v1.0 — Schema freeze

- Lock `state.json` and `UserConfig` schemas with a documented upgrade path from each 0.x release.
- External security review of the sealed-nsec path and self-DM propagation.
- Reproducible builds + signed releases (cosign).

### Parking lot

- Lightning subscription gating for hosts ([#3](https://github.com/AusDavo/nostr-dead-man-switch/issues/3), [#16](https://github.com/AusDavo/nostr-dead-man-switch/issues/16)).
- NIP-46 bunker signer support — sign trigger events from Amber / nsecBunker without pasting a key.
- PGP-encrypted email payload for executor/lawyer delivery.
- Per-action canary mode — fire to a test address every N days so broken SMTP credentials are caught before trigger time.

## Federation v1

Federation mode turns one deployment into an "Uncle Jim" dead-man switch that
supervises a whitelist of enrolled npubs. Each enrolled user has their own
timing, relays, actions, and bot-key-wrapped `UserConfig` — but shares one
running process and one set of relay connections.

**Turning it on.** Leaving `watch_pubkey` empty flips `federation_v1: true`
automatically. Set `federation_v1: false` explicitly in `config.yaml` to force
the legacy single-switch mode regardless of `watch_pubkey`.

**Enrolling users.** Add npubs to the whitelist with the CLI:

```bash
./nostr-deadman --whitelist-add npub1...
./nostr-deadman --whitelist-list
./nostr-deadman --whitelist-remove npub1...
```

Under Docker Compose, run the CLI inside the container, then restart so the running process picks up the change:

```bash
docker compose exec deadman nostr-deadman -config /data/config.yaml --grant-free npub1...
docker compose exec deadman nostr-deadman -config /data/config.yaml --generate-invite
docker compose restart deadman
```

Or skip the CLI: set `admin_npub` in `config.yaml`, restart, and manage access from `/admin/roster`.

Once enrolled, a user signs in at `/login` with their NIP-07 extension,
bootstraps a watcher nsec at `/admin/watcher`, and edits their config
at `/admin/config`. Saves are published as NIP-44 self-DMs signed by
their watcher nsec and picked up by every peer.

### Config propagation

Peer watchers share the subject's watcher nsec so any active peer can evaluate
the switch. To keep the effective `UserConfig` consistent across peers without
an out-of-band sync channel, v1 uses **self-DMs as the propagation fabric**:

- Every peer publishes its desired config as a kind-4 event authored by
  the watcher pubkey, `p`-tagged to itself, with `content` set to a
  NIP-44 ciphertext of the JSON-encoded `UserConfig` (the conversation
  key is derived from `watcherPub` to `watcherPub`).
- Every peer subscribes to the same filter (kind-4, `authors` and `#p`
  both equal to the watcher pubkey) and applies incoming payloads with
  **newest-`created_at`-wins** semantics.
- Local persistence is best-effort-idempotent: each applied event id is
  recorded in `config_dm_cache.json` so a peer ignores its own writes
  on the return trip and drops duplicates from multiple relays.

Kind-4 + NIP-44 inside the legacy DM envelope is a deliberate v1 choice
— many hosted relays still drop unknown kinds, so gift-wrapped kind-14
would break propagation on real deployments. Revisit in v2 once NIPs
17/44/59 have broader relay support.

### Limitations

- **Duplicate firing.** If multiple peers are active when a subject's
  silence threshold elapses, every active peer fires its configured
  actions independently. v1 has no cross-peer fire coordination —
  stagger deployments, or keep only one peer in the warning window to
  avoid double-sends. v2 will add fire-receipts + staggered slots.
- **No nsec rotation flow.** Rotating the watcher nsec requires
  coordinated redeploy across peers; automated rotation ships later.
- **Relay-partition tolerance.** A peer that can't see the subject on
  any reachable relay but can receive self-DMs from another peer still
  evaluates silence against its own view. Cross-peer PoL attestation is
  a v2 item.

`federation_v1` defaults to `true` when `watch_pubkey` is empty and to `false`
otherwise; the federated evaluate path is inert on legacy single-switch
deployments.

## License

MIT
