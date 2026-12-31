# Castor Firmware

A MeshCore repeater firmware based on [Huebert's repeater-filter fork](https://github.com/jhuebert/MeshCore)
(`v1.19.0-r3`, MIT licensed; see `license.txt`).

Castor adds one feature: the repeater applies signed, expiring **name** and
**repeater** blocks that a list publisher sends over a private Castor channel.
The repeater makes no decisions of its own. Every list is signed with the
publisher's Ed25519 key, whose public half is built into the firmware, so
holding the channel key alone cannot create or change rules.

Everything else is Huebert's repeater-filter firmware, unchanged.

## What it does, in plain words

- A list maintainer keeps a short list of spammer **names** and the
  **repeaters** spammers use to get onto the mesh.
- That list is sent out, signed, on a private Castor radio channel. Castor
  repeaters check the signature, then use the list. Nobody else can forge one.
- In **watch** mode (the default) the repeater only notes what it would have
  blocked. In **on** mode it stops relaying those messages.
- Every block has an end time and disappears on its own. If the maintainer
  stops sending, the list empties itself.
- Your own filter rules always come first, and you can switch Castor off at
  any time.

## Setup, step by step

### 1. Download the right file

Open the [latest release](https://github.com/Bobabate/Castor-Firmware/releases/latest)
and find your board in the [board list](#board-list). Each board has two kinds of file:

| Board type | File to use for a normal update | File for a fresh / full flash |
|---|---|---|
| ESP32 boards (Heltec V3, Heltec V4 family) | `<board>-v….bin` | `<board>-v…-merged.bin` |
| nRF52 boards (T114, RAK, SenseCAP, ThinkNode) | `<board>-v….uf2` (drag and drop) | `.zip` (Bluetooth DFU / OTA) |

The normal update keeps your repeater's name, identity, radio settings and
filter rules.

### 2. Install it

Use whatever method you normally use to update this repeater, for example:

- **ESP32 (Heltec):** Wi-Fi update with `start ota` and upload the regular
  `.bin`, or flash the `-merged.bin` over USB with a web or desktop flasher.
- **nRF52:** double-tap reset so the board shows up as a USB drive, then copy
  the `.uf2` onto it. Or send the `.zip` with a Bluetooth DFU app.

Coming from stock MeshCore or Huebert's firmware is fine: these boards keep
their settings on a normal update.

### 3. Check your normal settings

Make sure the radio preset, region, name and admin password are what you
expect. Castor does not change any of them.

### 4. Join the Castor channel

Get the Castor channel key from the list maintainer (it is shared privately).
In the repeater's command line (USB serial, or remote admin from the app):

```text
castor key <32 or 64 hex characters>
castor status
castor peer
```

- `castor status` should show `chan set`.
- `castor peer` should show `clock yes`. If not, set the repeater's clock the
  way you normally do or use [mesh clock sync](./MESHCLOCK.md). **Without the
  right time the repeater cannot accept a list.**

### 5. Add your other channels (optional, recommended)

Name blocks only work on channels the repeater can read. **Public** is read
automatically. For any other channel spammers use, add it to the repeater's
channel store with the base firmware's `filter chan add` command:

```text
filter chan add #toronto
filter chan add myclub <32 or 64 hex characters>
filter chan list
```

- **Hashtag channels** (`#name`) need no key: it comes from the name.
- **Private channels** need their key (the same one your app uses for that
  channel).
- `filter chan list` shows what's stored; `filter chan del <name>` removes one.
  The store holds up to 32 channels.

Repeater blocks don't need this: they work on all traffic, readable or not.
See [FILTER.md](./FILTER.md) for more on the channel store.

### 6. Get the list

Run `castor sync` to ask a nearby Castor repeater for the current list, or
wait for the next broadcast (at most a few hours). Then:

- `castor status` shows `rx ok` and a number of names and repeaters.
- `castor list` shows the active entries and how many hours each has left.

### 7. Watch first, then turn it on

New installs start in **watch** mode: everything is still relayed. Give it a
few days and use `castor last` to see what it would have blocked. When you're
comfortable:

```text
castor on
```

To go back: `castor watch` (observe only) or `castor off` (ignore Castor).

### Troubleshooting

| What you see | What to do |
|---|---|
| `castor status` shows `chan none` | Enter the key again with `castor key` |
| `castor peer` says `clock no` | Set the clock, then `castor sync` |
| `rx ok 0` after several hours | Check the key with the maintainer; make sure another Castor repeater or the maintainer's radio is in range |
| A real person is being blocked | `castor watch` stops blocking at once; tell the list maintainer. Your own `action=forward` filter rule also overrides Castor |

### Board list

Choose the filename prefix that matches your board:

| Board | Release filename prefix |
|---|---|
| SenseCAP Solar Node P1 / P1 Pro | `SenseCap_Solar_repeater` |
| ThinkNode M6 | `ThinkNode_M6_repeater` |
| Heltec V3 | `Heltec_v3_repeater` |
| Heltec V4 OLED / screenless, same radio PCB | `heltec_v4_repeater` |
| Heltec V4 expansion kit | `heltec_v4_expansionkit_repeater` |
| Heltec V4 TFT | `heltec_v4_tft_repeater` |
| Heltec V4-R8 OLED | `heltec_v4_r8_repeater` |
| Heltec V4-R8 TFT | `heltec_v4_r8_tft_repeater` |
| Heltec T114 with display | `Heltec_t114_repeater` |
| Heltec T114 without display | `Heltec_t114_without_display_repeater` |
| RAK 1W (RAK3401) | `RAK_3401_repeater` |
| Original WisMesh Repeater Mini V1 (RAK4631) | `RAK_4631_repeater` |

The shared P1/P1 Pro image and screenless V4 mapping have not been bench-tested.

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
