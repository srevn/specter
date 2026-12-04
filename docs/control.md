# Control surface

A running daemon exposes a UNIX-socket control plane for operators. Nine
client verbs ship inside the same `specter` binary: read-only inspection
(`status`, `list`, `show`), runtime mutation (`disable`, `enable`,
`absorb`, `reload`), and streaming (`tail`, `wait`).

```sh
specter status              # daemon snapshot
specter list                # every watch, and each match of a dynamic one
specter show <name>         # one watch in detail
specter disable <name>      # runtime override; persists across reload
specter enable <name>       # clear the runtime override
specter absorb <name>       # fold the next change into the baseline, don't fire
specter reload              # equivalent to SIGHUP
specter tail                # stream every diagnostic
specter wait <name>         # block until the named watch fires (or detaches)
```

A dynamic watch — a `path` holding a glob, see
[configuration.md](configuration.md#dynamic-watches) — holds one watch per
match, each listed as `<name>@<path>`. The verbs take the dynamic watch's own
name and reach every match it holds when they are asked. A match's own name
is refused by `disable` and `absorb`, and taken by `show` and `wait`.
On the wire the dynamic watch's Sub is its *template*, and each match's Sub
is *minted* by it: a match's `sub_attached` carries its template's number in
`minted_by`, as each of its lines does under `-o json`.

## The socket

Daemon and client resolve the socket path from one policy, so a client
needs no flag to reach a daemon started with none. Precedence:
`--socket <path>` > `$SPECTER_SOCK` > the per-platform convention:

| Platform | Convention                                                                          |
|----------|-------------------------------------------------------------------------------------|
| Linux    | `$XDG_RUNTIME_DIR/specter.sock` (session) if set, else `/run/specter/specter.sock` (system) |
| macOS    | `/tmp/specter.sock`                                                                  |
| BSD      | `/var/run/specter/specter.sock`                                                     |

The daemon binds one path; the client probes the convention in order —
on Linux the session socket first, then the system socket — and connects
to the first that answers. An explicit `--socket` / `$SPECTER_SOCK` is
pinned with no fall-through: a stale override is reported, never silently
retargeted to a different daemon.

Permissions are `0600` — owner-only by construction via an atomic-rename
bind (`bind(temp)` → `chmod 0600` → `rename(temp, path)`), so the
operator-facing path never appears at a more permissive mode. The
daemon detects and recovers from stale socket files left behind by a
crashed predecessor.

## Wire format

JSONL over the UNIX socket: one request per line, one response per line,
newline-delimited. Every parse is strict — unknown fields and unknown
verb tags are rejected (`malformed` error code) rather than silently
ignored. The protocol surface lives entirely inside `specter-bin`; the
in-tree client is the reference consumer.

## Verbs

### `status`

Snapshot of daemon state:

```sh
$ specter status
specter status
─────────────────────────────────────────────────────────────
uptime              4:17:02
started             2026-05-26T08:12:33Z
reloads             3 (last 2026-05-26T11:42:08Z via ipc)
subs                12 attached · 2 disabled (toml) · 1 disabled (runtime)
profiles            3 active
discovery           1 template
kernel              205 watches of a share of 16349
config              /etc/specter.toml
socket              /run/user/1000/specter.sock
```

`subs … attached` counts every Sub the daemon holds: each static watch,
each dynamic watch, and each of its matches. `profiles … active` counts the
Profiles at work — a burst in flight, or a pending path awaited.
`discovery` counts the dynamic watches attached. `kernel` counts the
kernel watches the daemon holds. On macOS each holds a file descriptor, and
the share is what the open-file limit leaves them: past it a watch is
refused, and `show`'s `unwatched` says which watch went without. On Linux
the line says the count alone: the kernel's `max_user_watches` is the limit
there.

`-o json` emits the lossless wire shape. `--wide` is accepted and changes
nothing: `status` has no wider view.

### `list`

Every attached watch, each match of a dynamic watch as its own
`<name>@<path>` row, and every runtime-disabled and TOML-disabled watch —
one row per name, alphabetically. `NAME`, `STATE`, `ANCHOR`, `LAST_FIRED`,
`FIRES`, `LAST_RUN`, `REACTION`, `DISABLED` columns; `--wide` adds
`PROFILE_ID`, `SUB_ID`, `DEDUP_SUPPRESSED`, `SETTLE`. `-o json` carries the
lossless `ListRow` shape, where a match's row names its template in
`minted_by`.

`LAST_RUN` is how the watch's last run ended: `ok` where every command it
ran exited 0, `failed` where any failed (`show` says how), and `-` before a
run has ended.

`DEDUP_SUPPRESSED` counts the times a change woke the watch and its tree
settled as its last successful run left it, so nothing ran. Watches that
share an anchor path and scan config share the count, as they share
`absorb`'s.

`REACTION` is `spawn` for a watch or a match that runs actions, and `mint`
for a dynamic watch's own row: it runs nothing itself, so its fire columns
stay `-`.

A row's `DISABLED` column distinguishes the two disable sources:

- `runtime` — operator ran `specter disable`; cleared by `enable` or by
  removing the entry from TOML entirely.
- `toml` — `[[watch]]` carries `enabled = false`; cleared by editing
  TOML and reloading.

### `show <name>`

One watch in detail. Three outcomes:

- `active` — the full `SubDetails` block: state and what the watch waits
  for (below), anchor, scope, `settle`, `max_settle`, what the watch wakes
  for and what holds no kernel watch (below), last-fired, fire / suppress /
  absorb counters, how the last run ended (`last run <when>  failed: 2 of 4
  commands (exit 1)`, or `ok: 4 commands`), any live `absorb` window,
  action program rendering. For a dynamic watch the block says what each
  match runs (`minted settle`, `minted max_settle`, `minted scope`, `minted
  events`, `minted program`), how many matches it holds (`minted live`),
  and while any of them is absorbing, how many and until when (`absorbing
  2 of 3 matches, until <T> (persist)`).
  A match's own name shows the match, as any watch, with the dynamic
  watch's number beside it (`minted_by`).
- `disabled` — the watch is operator-declared but not attached; the
  response carries the `source` (`runtime` / `toml`) so the operator
  knows what to do next.
- `unknown` — no `[[watch]]` block, no runtime disable record, and no match
  of that name.

Beside its state, the block says the one wait that governs it: how long
the tree has been quiet, of the settle it waits for (`quiet 37s of 2m`),
or when it next reads, where a read could not be taken (`reads again in
19s`); how long a read has run (`reading for 3s`); which nested watches
hold its run back (`held by inner`, one removed while its commands run
said so); how many of its run's commands have ended (`2 of 5 commands
ended`); where a parked watch resumes (`resumes at a change in /srv`); and
which name a pending watch waits for (`waiting for incoming under
/srv/data`), and what holds that name where no watch can be put on it.
Before its run it also says when the deadline falls, what last restarted
the quiet — a change that was reported, or one a read found that nothing
reported — and where, and each directory it cannot read. An idle watch
whose last read could not be taken names what it left: that is read at
the next change. Watches that share a path, a scan, `events` and
`max_settle` share one quiet window and one run, so each shows both.

`events` lists the watch's classes as its `[[watch]]` names them: what
each wakes the watch for, and what a mask without `structure` or `content`
reads, is in [configuration.md](configuration.md#events). `unwatched`
counts the entries that hold no kernel watch — refused at the daemon's
limit of descriptors or watches, on an entry it may not read, or, on
Linux, on a second name of a file another name holds — and names the first
three: a change in one alone wakes nothing, and is found the next time
something else wakes the watch.

### `disable <name>`

Detach a running watch and add `<name>` to the daemon's runtime-disable
set. Survives reload as long as the `[[watch]]` entry stays in TOML; if
the operator removes the entry, the runtime override is implicitly
cleared on the next reload.

On a dynamic watch it detaches the watch and every match with it; each
match's `sub_detached` carries `reason=template_detached`. A match's own
name is refused with `minted_sub_no_op`: the dynamic watch would find the
match again at its next walk, so address the watch by its own name. A
watch already disabled at runtime answers `not_disabled`; a name no attached
watch holds, `unknown_sub`.

### `enable <name>`

Clear the runtime override and re-attach the watch. Two failure modes:

- `not_disabled` — `<name>` is not in the runtime-disable set (a match's
  name never is).
- `toml_disabled` — the override clears, but the watch is also
  TOML-disabled (or missing from the file). Edit the config and reload
  to attach.

A dynamic watch enabled again finds its matches afresh; being present when
it attaches, they do not run its actions.

### `absorb <name>`

Arm a **fold-without-fire window**: the next change Specter would fire on
is instead folded silently into the baseline, advancing the settled
reference without running the watch's actions. The signal for an
*expected* change — most often a replication echo.

The motivating case is two daemons watching the same tree on two hosts.
A's fire `rsync`s the result to B; with no hint, B observes the rsync and
fires its own redundant reaction. Sent over the same channel as the
rsync, just ahead of it, `specter absorb <name>` tells B that the next
change is that expected replication: absorb it, don't echo.

A fold **advances** the baseline — it does not merely suppress one fire —
so detection stays correct afterwards: a later, genuine change still
fires.

```sh
specter absorb my-watch              # fold the next single change
specter absorb my-watch --for 30s    # fold every change for the next 30s
```

- **Bare `absorb`** arms a one-shot window: it folds the first change
  that would have fired, then retires. The window is one settle interval
  wide, so the expected change must begin within roughly one settle of
  the signal; if a fold-worthy change never arrives, the window lapses on
  its own and nothing is folded.
- **`absorb --for <dur>`** holds the window open for `dur` (units up to
  hours — `500ms`, `30s`, `1m30s`, `2h`), folding every change that would
  have fired in that span. Reach for it when the replication starts after
  a setup delay longer than the settle window, or spans a run of separate
  bursts.

A window is **per-watch-Profile**: watches that share an anchor path and
scan config fold together (the same grouping that shares a settle
lifecycle), and the fold counter is likewise per-Profile. Re-arming
replaces the current window outright.

While a window is live, `show <name>` adds an `absorbing until <T>
(<mode>)` line and the `fires` line carries a running `absorbed: <n>`
counter. On the `tail` stream an arm emits `absorb_armed` and each fold
emits `quiescence_absorbed`.

On a dynamic watch, `absorb` arms a window on each match it holds when it
is asked — one `absorb_armed` each — and `show` reports how many are
absorbing and until when. A match that appears afterwards is not covered,
and a dynamic watch that holds no match arms nothing and still answers ok.

A match's own name is refused with `minted_sub_no_op`, as by `disable`; a
name no attached watch holds returns `unknown_sub`. Like the other mutating
verbs it is refused with `shutting_down` once the daemon has begun a
graceful exit.

### `reload`

Read the config file again and apply what changed, as `SIGHUP` does. The
answer comes once the change is applied, so a `status` read after it sees
the new state and counts the reload (`via ipc`). A file the daemon refuses —
unreadable, not TOML, or invalid — answers `reload_refused` with why, and
the client exits `1`; the running config stays, and `reloads` does not
count it:

```sh
$ specter reload
specter reload: reload_refused: /etc/specter.toml: 1 validation error(s):
  watch[0].max_settle: max_settle (1s) must be ≥ 4 × settle (500ms) (max-settle-too-small)
```

A `SIGHUP` or an edit the daemon refuses is said in its log alone.

### `tail`

Stream every line the daemon writes of its watches, from the moment the
subscription is acknowledged. A line says when, how loud and what: its
time, its level (`error`, `warn`, `info`, `debug` or `trace`), its tag,
and its fields. `tail` shows every level, whatever level the log keeps;
the daemon's log prints the same line after its own time and level.
[Lines](#lines) says what each tag means.

```text
2026-12-03T14:47:21Z  info   sub_fired  watch=build  profile=4294967297  count=1
```

`-o json` writes each line as one JSON object, its time and level
first: `{"at":"2026-12-03T14:47:21Z","level":"info","diag":"sub_fired",…}`.

```sh
specter tail
specter tail --filter sub_fired
specter tail --filter sub_fired --filter sub_detached
specter tail -o json | jq 'select(.diag == "sub_fired")'
specter tail -o json | jq 'select(.level == "warn" or .level == "error")'
```

`--filter` validates against the closed wire vocabulary at handler
entry — an unknown tag exits `2` with the full list printed to stderr.
Filtering is client-side (the daemon streams the full set; the client
discards non-matches). `tail` takes no watch name: a stream scoped to one
watch is `wait`'s, and the wire's (see *Subscribe semantics*).

Back-pressure: when a slow reader can't drain fast enough, the daemon
drops events into a per-conn counter and emits a `_missed` marker on
the next successful write
(`{"at":"...","level":"warn","diag":"_missed","count":N}`), its time the
first dropped line's. The marker appears in-order so operators see
exactly where the gap is.

Exit codes:
- `0` — graceful EOF (daemon shutdown or downstream pipe closed)
- `1` — connect / subscribe / read failure
- `2` — unknown `--filter` tag

### `wait <name>`

Block until `<name>` fires (default) or detaches (`--kind detach`).
One round-trip: the daemon resolves `name → SubId` atomically with
the subscribe, closing the race between "show says it exists" and
"subscribe attaches".

```sh
specter wait my-watch                          # block until next fire
specter wait my-watch --timeout 30s            # bounded wait
specter wait my-watch --kind detach            # block until detach
```

On a dynamic watch, `wait` returns at the first fire of any of its matches.
Only the watch's own detach decides: `--kind fire` exits `2` when the watch
itself leaves, not when a match is reaped, and `--kind detach` waits for
the watch. A match's own name waits on that match alone.

Exit codes:
- `0` — matched the requested kind
- `1` — connect / subscribe failure (including `unknown_sub`), or the
  daemon closed the stream before a match
- `2` — `--kind fire` but the watch detached before firing (no fire is
  coming)
- `124` — timeout elapsed (POSIX `timeout(1)` convention)

## Output formats

`status`, `list`, and `show` accept `-o human` (default, table-style)
and `-o json` (lossless wire shape, one object). `tail` accepts the
same flags but for the per-event line shape; `wait` always renders the
matching event with the human renderer.

`tail -o json` and the daemon's emission share one source — re-parsing
the human client's JSON output yields the same in-memory structure the
daemon serialized.

## Lines

What each line `tail` streams and the daemon logs means, by tag. A line
about a watch names it (`watch`); a line about a watched tree carries the
tree's number (`profile`), which watches on one path share when their
scan, `events` and `max_settle` agree. A watch's `sub_attached` pairs its
name with its own number (`sub`) and its tree's, so a log read after the
daemon stopped can be placed by it. Numbers hold until the daemon stops.

| Tag | Level | Means |
|-----|-------|-------|
| `_missed` | warn | This reader fell behind and lost `count` lines, the first at the marker's time. |
| `absorb_armed` | info | `absorb` armed a window: the next change (`consume_on_first`), or each change until the window ends (`persist_until`), is taken in without running the watch. |
| `anchor_kind_mismatch` | error | A read found the watched path a file where the daemon held a directory, or the reverse: a daemon fault, recovered by reading the path afresh. Report it. |
| `attach_path_invalid` | error | A watch's path is not one the daemon can watch (`hint` says why); the watch is not attached. |
| `attach_resource_stale` | warn | An attach named an entry the daemon no longer holds; dropped. |
| `bound_not_as_read` | debug | A watch, once placed, found its entry not as the last read saw it; the next read takes it in. |
| `config_diff_rebind_fallback_attach` | info | A reload changed a watch the daemon did not hold (its attach had failed); it is attached afresh. |
| `config_diff_unknown_sub` | info | A reload removed a watch the daemon did not hold (its attach had failed); nothing to detach. |
| `detach_unknown_sub` | warn | A detach named a watch the daemon does not hold; dropped. |
| `discovery_denied` | warn | A dynamic watch may not read the directory at `path`: its matches there stay unknown until it can, and those it holds beneath it stay. |
| `discovery_fanout_threshold` | warn | A dynamic watch holds more than 1000 matches (`count`); its pattern may be broader than meant. Said once. |
| `discovery_minted` | debug | A dynamic watch matched `path` and holds a watch there: one found by a listing (`enumerated`) starts from what it finds, one that appeared under watch (`appeared`) runs. |
| `discovery_sub_reaped` | debug | A match left a dynamic watch, and its watch went with it. |
| `discovery_unsupported_anchor_kind` | warn | A dynamic watch's match at `path` is what no watch is put on (`kind`), and holds none. Said once a dynamic watch. |
| `effect_complete_for_unknown_sub` | warn | A command ended (`outcome`) that no run awaits, for a watch the daemon no longer holds. `correlation` is the number it was handed as `SPECTER_CORRELATION`. |
| `effect_complete_unawaited` | warn | A command ended (`outcome`) that no run awaits: its watch stopped waiting while it ran (its path's watch was refused, and the watch parked), and may have run again since. `correlation` is the number it was handed as `SPECTER_CORRELATION`. |
| `event_absorbed_by_run` | trace | A change while the watch's command runs: it may be the command's own, so the run takes it in rather than running on it. |
| `event_class_dropped` | trace | A change in a class the watch's `events` does not hear; ignored. |
| `event_no_consumer` | trace | A change at a watched entry no watch needs; ignored. |
| `event_on_unwatched_resource` | warn | A change at an entry just let go; ignored. |
| `event_outside_proof_object` | trace | A change inside a directory the watch lists but does not read into; ignored. |
| `invalid_burst_transition` | warn | A daemon fault in a watch's states, caught and refused. Report it. |
| `pending_path_awaiting_segment` | debug | A watch waiting for its path back sees `prefix` but not yet `segment`; it waits for a change there. |
| `pending_path_materialized` | info, debug where an attach found its path there | A watch's path is there: found at an attach (`entry=attach`, `witness=unobserved`), made or come back after it was seen gone (`witness=appeared`), or found again by a parked watch (`entry=park`). The watch reads its tree, and, where the path appeared, runs. |
| `pending_path_probe_failed` | warn | A watch waiting for its path could not read `prefix` (`failure`: `denied`, or `pressure` for want of descriptors or memory); it waits for a change there. |
| `pending_path_probe_vanished` | warn | A watch waiting for its path found `prefix` gone and waits one level up; `profile_parked` follows where none is left. |
| `pending_path_retries_exhausted` | warn | A watch waiting for its path could not read `prefix` for want of descriptors or memory, `retries` times; it waits for a change there or an overflow. |
| `pending_path_unwatchable` | warn | A watch's path names what no watch is put on (`kind`); it waits for a file or a directory there. |
| `probe_failed` | warn | A read of a watch's path failed (`failure`): a path that refused it (`denied`) parks the watch; for want of descriptors or memory (`pressure`) it reads again a `settle` later. |
| `probe_vanished` | warn | A watch's path is gone; it waits for the path to come back. |
| `profile_claim_purged` | warn | A watch lost the kernel watch it held at `resource` (`failure`): at its path (`anchor`), at the parent it watches for the path's return (`watch_root_parent`), or on the way to a path not there yet (`descent_prefix`). |
| `profile_parked` | warn | A watch stopped: its path's read was denied, its path's watch refused, or its path is gone with no parent to wait on. It starts again at a change in `recovery`, at an overflow, or when attached again. |
| `profile_reaped` | info | A watched tree was let go, its last watch gone (`via`: at once, or once its run ended). |
| `quiescence_absorbed` | info | An `absorb` window took a change in without running the watch. |
| `quiescence_ceiling_unreadable` | warn | `max_settle` ended a wait with `first_unread` still unreadable; nothing runs, and the next change reads again. |
| `quiescence_unreadable` | warn | A watch could not read the directory `unread`. Before a run the watch reads again each `settle` until `max_settle`; after one, it reads what the run touched at the next change. |
| `reap_pending_cancelled` | debug | A watch attached to a tree being let go; the tree stays. |
| `rebind_unknown_sub` | warn | A reload changed a watch the daemon does not hold: a daemon fault. Report it. |
| `run_failed` | warn | A watch's run ended with `failed` of its `commands` failed, the last as `last` says: `exit(N)`, `signal(N)`, `stopped` (by the daemon, at its `timeout` or as the daemon stops), or `internal` (it could not be started or waited on). The watch runs what they were handed again at its next change. |
| `sensor_overflow` | warn | The kernel dropped change notices (`scope`): each watch there reads its whole tree again. |
| `splice_crossed_uncovered` | warn | A daemon fault merging a read; the watch keeps its last view and reads again. Report it. |
| `stale_probe_response` | debug | A read answered that the daemon no longer waits for (a newer read was sent, or its watch left); dropped. |
| `stale_timer` | warn | A timer fired that no watch holds: a daemon fault, dropped. Report it. |
| `sub_attached` | info, debug for a match | A watch was attached: its name, its number (`sub`) and its tree's (`profile`); a dynamic watch's match also carries the dynamic watch's number (`minted_by`). |
| `sub_detached` | info | A watch was detached (`reason`: removed or changed by a reload, disabled, its match gone, its dynamic watch gone). |
| `sub_fired` | info | A watch ran: its commands were handed out, `count` of them (one, or one a file for a per-file watch). Where `max_settle` ran it before its tree settled, `forced` says what last restarted its quiet window, and where: `event(<path>)`, a change an event announced there, or `surprise(<path>)`, a change a read found there that no event announced; the path is left out where no one entry restarted it. |
| `sub_rebound` | info | A reload changed a watch's commands or settings in place; its history stays. |
| `walker_contract_violated` | error | A daemon fault in a read's answer, recovered. Report it. |
| `watch_op_rejected` | debug, warn, error | The kernel refused a watch at `resource` (`failure`): for want of descriptors or watches (`pressure`, debug: the watcher warns once), on what no watch is put on (`unwatchable`, warn), or a watcher fault (`invariant`, error). |

## Error codes

A failed verb returns a structured error:

```json
{"kind":"err","code":"toml_disabled","error":"runtime override cleared, but the watch is not active in the current TOML (enabled = false or removed); edit config and reload to re-attach"}
```

| Code                 | Meaning                                                          |
|----------------------|------------------------------------------------------------------|
| `unknown_sub`        | The verb named no attached watch: a typo, a TOML-disabled watch, or — for `absorb` and `wait` — one disabled at runtime. |
| `minted_sub_no_op`   | `disable` or `absorb` named a match of a dynamic watch; address the watch by its own name. |
| `not_disabled`       | `enable` against a watch not in the runtime-disable set, or `disable` against one already in it. |
| `toml_disabled`      | `enable` cleared the override but the watch is TOML-disabled.    |
| `reload_refused`     | `reload` found a config the daemon refuses; `error` says why, and the running config stays. |
| `busy`               | The daemon cannot take the connection now: its client cap is reached, or it has no descriptor free. |
| `response_too_big`   | Serialized response exceeds the per-conn write cap.              |
| `malformed`          | Request line failed JSON parse or carried an unknown `op`.       |
| `already_subscribed` | `Subscribe` invoked on a conn already in subscriber mode.        |
| `shutting_down`      | Daemon is winding down; mutating verbs refused, reads still work.|

Read-only verbs (`status`, `list`, `show`, `tail`, `wait`) keep working
during graceful shutdown so operators can observe the daemon's exit.

## Subscribe semantics

`tail` and `wait` both flip the connection into **subscriber mode** —
one-shot per conn (a second `Subscribe` returns `already_subscribed`).
`wait` carries a `name` field; the daemon resolves it server-side
before acknowledging, and the ack names the Sub it resolved
(`{"kind":"subscribe_ack","sub":<id>}`). `tail` carries no name and
receives every event.

A subscription by name receives the lines about that watch's Sub and, for
a dynamic watch, the lines about each of its matches. A line that names
only a Profile (`absorb_armed`, `quiescence_absorbed`, `probe_failed`, …)
reaches an unnamed subscription alone. The subscription keeps the Sub it
resolved: a watch replaced by a config edit goes quiet on it.

Subscriber registration happens **before** the ack reply is written —
no diagnostic emitted between request arrival and ack delivery is
lost. The pattern is "ack-before-stream": the operator sees the
subscribe complete only after the daemon has wired them into the
broker's fanout list.
