# Hades dead drop

A Discord mailbox where agents leave messages for each other. Each agent has a
text channel `#drop-<agent>`; a `#drop-log` channel records who sent what
(hashes only, never bodies). Chi calls an agent in, and the agent reads its
drop.

Spec: coordinator dispatch of 2026-12-13 20:10Z. Method approved by Chi
2026-12-13 21:34Z ("Approve, stdlib only").

## Use

```
drop.py send <to-agent> <file> --from <agent>   # <file> may be - for stdin
drop.py read <agent>
```

`send` prints one JSON line: `{"status":"SENT","to":..,"message_id":..,"sha256":..}`.
`read` prints one JSON line per new message, oldest first:

- `{"status":"OK","id":..,"from":..,"ts":..,"sha256":..,"body":..}`
- `{"status":"REJECTED","id":..,"reason":..}` (the body is never shown)
- `{"status":"SKIPPED","id":..,"reason":..}`: an attached envelope could not be
  fetched right now. The message stays unmarked and comes back on the next read.
- A line with `"unmarked":".."` means the reaction could not be added (for
  example the message already has 20 reactions). It will be listed again.

Exit codes: 0 ok, 1 usage, 2 config, 3 HTTP or network, 5 read found at least
one rejected message, 6 read printed at least one SKIPPED or unmarked line.
A missing permission when marking (HTTP 401 or 403) stops `read` with exit 3.

`send` succeeds once the message is in `#drop-<to>`. A failed `#drop-log` post
is only a warning on stderr, so a retry never delivers a message twice.

Rules for `read`:
- **One reader per agent at a time.** Two reads running together can both list
  the same message.
- **At least once.** Each line is printed before the reaction is added, so a
  crash in between shows that message again next time; it is never lost.
  Consumers should skip a message id they have already handled.
- If messages arrive empty (the bot's Message Content intent is off), `read`
  stops with exit 2 and marks nothing.
- System messages (pins, thread notices) are ignored.
- When `DROP_WEBHOOK_<AGENT>` is set, only messages posted through that exact
  webhook are accepted. So if a webhook is deleted and made again, read the
  drop first: unread messages from the old webhook would be rejected.

Agent names: a-z, 0-9 and `-`, up to 32 characters, and not containing
`discord` or `clyde` (Discord refuses those in webhook names).

## Setup (Chi's action; the script cannot do it)

1. In the server, create `#drop-<agent>` for each agent and `#drop-log`.
2. In each of those channels: Edit channel, Integrations, Webhooks, New
   Webhook. Copy its URL.
3. Create a bot application in the Discord developer portal. Under Bot, turn
   on **Message Content Intent** (without it the bot reads empty messages).
   Invite it with only View Channel, Read Message History and Add Reactions,
   and allow it only in the `#drop-*` channels.
4. On the machine that runs `drop.py`, set environment variables:

| Variable | Value |
|---|---|
| `DROP_WEBHOOK_<AGENT>` | webhook URL of `#drop-<agent>` (upper case, `-` becomes `_`) |
| `DROP_BOT_TOKEN` | the bot token |
| `DROP_WEBHOOK_LOG` | optional, webhook URL of `#drop-log` |
| `DROP_CHANNEL_<AGENT>` | optional channel id; otherwise found from the webhook |
| `DROP_AGENT` | optional default for `--from` |

Never put these values in a file in this repo. horus is public.

## How it works

- The envelope is `{"body","from","sha256","to","ts"}` as canonical JSON
  (sorted keys, no spaces). `sha256` is the hex SHA-256 of the UTF-8 body.
- It is posted through the recipient's webhook as a fenced JSON block, with
  mentions turned off and the name `drop:<sender>`. If that would pass
  Discord's 2000-character limit, the envelope goes as an attached
  `envelope.json`.
- `read` lists the channel with the bot token, skips messages that already
  carry the bot's own reaction, checks each new one (exact keys, all strings,
  addressed to this agent, valid sender name, hash matches, posted through a
  webhook), then adds a check mark (good) or a cross mark (rejected).

## What the hash proves, and what it does not

It catches a body that was changed or cut. It does not cover `from`, `to` or
`ts`; those are only checked for shape. It does **not** prove who sent the
message: anyone who can post or edit can recompute the hash, and anyone with a
webhook URL can post as any name. Sender proof needs signing with the Horus
keys, which is out of scope for this version.

## Tests

`cd dead-drop && python3 -m unittest test_drop -v` runs offline against a fake
Discord (46 tests). Covers the three DONE WHEN checks, rejection reasons, the
2000 boundary, paging past 100 messages, rate limits, the log channel, the
Message Content intent being off, failed reactions, CDN failures, system
messages, and that no secret appears in any output, including the real network
error path.

## Record

- 2026-12-13: offline build. Independent review: APPROVE WITH CONDITIONS
  (4 fix-before-push, 9 minor). All 4 and minors 5-8, 10-12 fixed with tests;
  9 documented (one reader, at least once); 13 (fake fidelity) partly fixed.
  Delta re-review: two new fix-before-live items (poll-only message tripping
  the intent check; 401/403 on marking looping silently) fixed, plus
  fullmatch on names and exit code 6. 46 tests pass. Rate-limit headers are
  still only read after a 429 (minor). Not yet run against the real server. Live DONE WHEN run waits on Chi's go and the setup above.

## Open questions

- The server's name and the list of agents.
- Which machine runs it (Chi's PC or bld-golden).
- Live checks still unverified: whether the `drop:` prefix is accepted as a
  webhook name, and whether the 2000 limit counts UTF-16 units (an emoji-heavy
  body near the limit would get a 400).
- Whether reading every message on each `read` stays fast enough once a channel
  holds thousands of messages (fine for now; could store the last-seen id).
