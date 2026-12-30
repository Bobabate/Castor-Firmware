# Castor Firmware

A MeshCore repeater firmware based on [Huebert's repeater-filter fork](https://github.com/jhuebert/MeshCore)
(`v1.19.0-r3`, MIT licensed; see `license.txt`).

Castor adds one feature: the repeater applies signed, expiring **name** and
**repeater** blocks that a list publisher sends over a private Castor channel.
The repeater makes no decisions of its own. Every list is signed with the
publisher's Ed25519 key, whose public half is built into the firmware, so
holding the channel key alone cannot create or change rules.

Everything else is Huebert's repeater-filter firmware, unchanged.

## Install

Builds are produced by GitHub Actions (`.github/workflows/castor-build.yml`)
for:

| Target | Board |
|---|---|
| `Heltec_v3_repeater` | Heltec V3 |
| `heltec_v4_repeater` | Heltec V4 / V4.3 / V4-R2 |
| `heltec_v4_r8_repeater` | Heltec V4-R8 |

Install the matching `.bin` with the usual Wi-Fi OTA (`start ota`) or the
merged image over USB. Then set the Castor channel key you were given:

```
castor key <32 hex characters>
castor status
```

A new repeater starts in **watch** mode: it records what it would block but
forwards everything.

## Commands

| Command | What it does |
|---|---|
| `castor status` | Mode, channel set or not, entry counts, last list sequence, receive counters |
| `castor watch` | Record matches only, never block (default) |
| `castor on` | Block matches |
| `castor off` | Ignore Castor entirely |
| `castor key <hex>` | Set the Castor channel key |
| `castor broad on` / `castor broad off` | Allow broad 1/2-byte matching for entries the publisher marked broad (default off) |
| `castor list` | Active blocks: `n<hash>` = name, `r<id>` = repeater (`b` suffix = broad), hours left, matches |
| `castor last` | Last 4 matches: outcome (`watch`, `drop`, `kept`, `log`) and, for repeaters, how the hop matched (`3b`, `2b-strict`, `1b-broad`, `1b-nomatch`) |
| `castor clear` | Forget the current list until the next update |
| `castor sync` | Ask nearby Castor repeaters for a newer signed list now |
| `castor peer` | Whether a signed list is cached, clock state, peer request/reply counters |

## How it behaves

- **Name blocks** match the sender name of channel messages. Public is read
  automatically; other channels need their keys in the filter channel store
  (`filter chan add`).
- **Repeater blocks** match the first repeater a flooded packet passed through,
  whatever the packet is (channel text, encrypted channel, flood DM, advert).
  The sender chooses 1-, 2- or 3-byte path IDs:
  - **3-byte:** the hop must equal the listed repeater ID.
  - **1- or 2-byte, strict (default):** many repeaters share a short prefix, so
    the repeater blocks only when the packet has exactly one hop (it came
    straight from that repeater) and its only neighbour with that prefix is
    the listed repeater. Neighbours are learned from zero-hop repeater adverts.
  - **1- or 2-byte, broad:** if the publisher marked the entry broad and the
    operator ran `castor broad on`, any matching short prefix blocks. This can
    catch other repeaters that share the prefix; the operator decides.
  - Anything else is logged (`nomatch`) and forwarded.
  A short prefix is never compared with a 3-byte hop, so a 1-byte entry can't
  block 3-byte traffic.
- **The operator always wins.** The repeater's own filter runs first, and an
  explicit `action=forward` rule overrides both kinds of Castor block.
- **Castor's own list messages are never blocked**, so a bad entry cannot cut
  off the update that removes it.
- **Every entry expires.** Lists carry remaining lifetimes, and a repeater
  counts them down. A list that is not refreshed empties itself.
- **A current clock is required.** Lists are aged by the time since they were
  signed, so a replayed old list cannot extend a block. Check `castor peer`
  shows `clock yes`.

## If it comes to that: all 1-byte traffic

Huebert's filter can drop every packet using 1-byte path IDs, with no Castor
involvement:

```
filter add hsize=1
```

1-byte is MeshCore's default, so this also stops ordinary users on that
setting from being relayed by this repeater. It is each operator's call.

## Catch-up between repeaters

The publisher floods each new list and resends it periodically. A repeater
that missed it (just installed, or was off) catches up from a neighbour:

- After accepting a list, a repeater keeps the original signed packet.
- A repeater without a list asks nearby Castor repeaters on startup, when its
  channel is set, and every 15 minutes until answered; one with a list checks
  hourly. `castor sync` asks immediately.
- A holder answers with the original signed packet after a 1 to 5 second delay,
  at most once per 5 minutes. The receiver verifies the publisher's signature
  and ages the entries before applying them, then can serve its own neighbours.
- Requests and replies are zero-hop: they reach only Castor repeaters in direct
  radio range.

## Wire format

One message type: a signed snapshot of the whole active list, sent as
`GRP_DATA` on the Castor channel. Layout and limits are documented at the top
of `examples/simple_repeater/CastorCore.h`. Format `0xC2` (v0.4+) carries the
broad flag in the top bit of each repeater entry's hours byte; format `0xC1` is
still accepted.

## Code

- `examples/simple_repeater/CastorCore.h`: snapshot verify/apply, countdown,
  matching (host-testable; see `test/test_castor_core.cpp`)
- `examples/simple_repeater/CastorManager.{h,cpp}`: channel, persistence,
  signed packet cache, peer exchange, hooks and CLI
- Hook lines in `examples/simple_repeater/MyMesh.{h,cpp}` (search for `castor`)

Host test:

```
g++ -std=c++17 -Wall -Wextra -Werror test/test_castor_core.cpp -o /tmp/test_castor_core && /tmp/test_castor_core
```
