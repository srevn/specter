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
specter absorb <name>       # take the next change in, don't run
specter reload              # read the config file and look at every path again
specter tail                # stream the daemon's lines
specter wait <name>         # block until the named watch fires (or detaches)
```

A dynamic watch — a `path` holding a glob, see
[configuration.md](configuration.md#dynamic-watches) — holds one watch per
match, each listed as `<name>@<path>`: what stands before a match's first
`@` is its dynamic watch's name, on every screen and line. The verbs take
the dynamic watch's own name and reach every match it holds when they are
asked. A match's own name is refused by `disable`, `enable` and `absorb`, and
taken by `show` and `wait`.

## The socket

Daemon and client resolve the socket path from one policy, so a client
needs no flag to reach a daemon started with none. Precedence:
`--socket <path>` > `$SPECTER_SOCK` > the per-platform convention:

| Platform | Convention                                                                          |
|----------|-------------------------------------------------------------------------------------|
| Linux    | `$XDG_RUNTIME_DIR/specter.sock` (session) if set, else `/run/specter/specter.sock` (system) |
| macOS    | `/tmp/specter.sock`                                                                  |
| FreeBSD  | `/var/run/specter/specter.sock`                                                     |

The daemon binds one path; the client probes the convention in order —
on Linux the session socket first, then the system socket — and connects
to the first that answers. An explicit `--socket` / `$SPECTER_SOCK` is
pinned with no fall-through: a stale override is reported, never silently
retargeted to a different daemon.

The socket is its owner's alone (mode `0600`) from the moment its path
appears. A socket file a crashed daemon left behind is replaced when the
next one starts.

## Wire format

JSONL over the UNIX socket: one request per line, one response per line,
newline-delimited; a client's last request needs no newline. Every parse
is strict — unknown fields and unknown verb tags are rejected (`malformed`
error code) rather than silently ignored. The `specter` client's own verbs
are the reference consumer.

A connection may ask more than once. Its requests are done and answered in
turn, each once the response before it is written, so read what you ask
for: a client that does not read waits, and keeps its place, one of eight,
until it reads or closes. It may send 256 KiB of requests ahead of what it
reads, and its own write blocks past that. One that closes before it has
read may leave every request behind its first undone. A client that has
asked its last may shut its write side, as macOS's `nc -U` does where its
input ends: it reads its responses, and then the end. A request longer than
256 KiB ends its connection with no answer.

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
watches             12 attached · 2 disabled (toml) · 1 disabled (runtime)
dynamic             1 watch
active              3
kernel              205 watches of a share of 16349
config              /usr/local/etc/specter.toml (watched)
socket              /var/run/specter/specter.sock
```

`uptime` is counted from `started`, what the machine slept included.

`watches … attached` counts every watch the config declares that the daemon
holds: each static watch, each dynamic watch, and each of its matches;
`dynamic` counts the dynamic ones among them. A watch that is off is
counted once: one that both `specter disable` and the file hold off counts
as `runtime`.
`active` counts the watches at work — settling, reading or running, or
waiting for a path not there yet — the daemon's own on its config file
among them; one removed, disabled or replaced while its commands ran is
counted until they end.
`kernel` counts the kernel watches the daemon holds, the two on its config
file among them. On macOS and FreeBSD each holds a file descriptor, and the
share is what the open-file limit leaves them: past it the next is refused
([what then goes unheard](configuration.md#events)), and `show`'s
`unwatched` counts a watch's entries that went without. On Linux the line
says the count alone: the kernel's `max_user_watches` is the limit there.

`config` is the file the daemon loaded, and whether a change of it
reloads: `(watched)`; `(waiting for <name> under <directory>)` while the
file, or a directory on its way, is not there;
`(parked: resumes at a change in <directory>)` where the daemon may not
read its way to it; `(not watched: …)` under `--no-config-watch`, or where
its path cannot be watched. SIGHUP and `specter reload` reload in each.

`refused` stands under `config` while the last reload was refused,
whatever asked for it: when, and what is wrong with the file, the first
three mistakes and how many more:

```text
refused             2026-05-26T12:02:51Z (the running config stays)
                    line 6: max_settle `1s` must be at least 2s, four times its settle
                    line 9: name `build` is taken at line 2
```

It goes once a reload takes the file. `specter reload` reads the file at
once, and answers with every mistake.

### `list`

Every watch the file declares, on or off, and each match of a dynamic one
as its own `<name>@<path>` row: one row a name, alphabetically.

```text
$ specter list
NAME              STATE            PATH         LAST_FIRED            FIRES  LAST_RUN  KIND
────────────────  ───────────────  ───────────  ────────────────────  ─────  ────────  ───────
build             batching         /srv/repo    2026-05-26T11:43:00Z  7      failed    static
held              disabled (toml)  /srv/spool   -                     -      -         static
logs              idle             /srv/*/logs  -                     -      -         dynamic
logs@/srv/a/logs  awaiting         /srv/*/logs  2026-05-26T11:58:21Z  2      ok        match
```

`STATE` is what the watch is doing ([States](#states)), or, where it is off,
by whose word:

- `disabled (runtime)` — `specter disable`'s, whatever the file says: cleared
  by `enable`, or by taking the block out of the file.
- `disabled (toml)` — the file's own `enabled = false`: cleared by editing
  the file.

`PATH` is the `path` its block writes: for a dynamic watch and for each of
its matches the pattern, a match's own place being in its name. Where a path
through a symlink leads, [`show`](#show-name) says.

`FIRES` counts the commands the watch handed out — one a run, or one a
file for a per-file watch, however many `actions` it holds — and
`LAST_FIRED` says when it last did; `wait` returns at that moment, before
they run. `LAST_RUN` is how the watch's last run ended: `ok` where none of
its commands failed, `failed` where any did (`show` says how), and `-`
before a run has ended.

`KIND` is `static`, `dynamic` or `match`. A dynamic watch runs nothing
itself, so the columns of its runs stay `-`.

`--wide` adds `SUPPRESSED`, how many times a change woke the watch and its
tree settled as the watch last left it — its last successful run, an
`absorb`, or the tree it started from — so nothing ran; and `SETTLE`, the
`settle` its block sets.

Under `-o json` a row holds both, and its `anchor`, the place it watches,
beside its `path`; `state` and `disabled` are two keys, and a key that has
nothing to say of a watch is `null`.

### `show <name>`

One watch in detail: what the daemon knows of it, then its block.

```text
$ specter show build
build
────────────────────────────────────────
state               batching   quiet 37s of 2m
                    deadline in 41m 12s
last                an event announced a change
                    /srv/repo/src/main.c
fires               7 (suppressed: 2, absorbed: 0)
last fired          2026-05-26T11:43:00Z
last run            2026-05-26T11:43:05Z  failed: 1 of 1 command (exit 1)

path                /srv/repo
scope               subtree-root
events              structure, content
include             **/*.{c,h}
exclude             *.tmp, target/**
settle              2m
max_settle          1h
actions             exec ["make", "all"] (timeout 10m)
                    when exec ["test", "-s", "err"] (timeout 4h)
                    then exec ["notify", "failed"] (timeout 4h)
```

First comes what the watch is doing and waits for ([States](#states));
which entries were refused a kernel watch (`unwatched`, below); how often
it ran, when it last did, and how its last run ended (`failed: 2 of 4
commands (exit 1)`, or `ok: 4 commands`); and any `absorb` window
(`absorbing for 28s more (persist)`). `anchor` is the place it watches, and
has a line where the path does not say it: for a path through a symlink, for
a match, and for a dynamic watch, whose anchor is the directory it looks for
matches under.

Then comes its block, in the file's keys, each as it runs: a key the file
leaves out stands at its default, a command's `timeout` too, and
`recursive = false` reads `max_depth 1`. Only `include`, `exclude`, `hidden`
and `max_depth` have no line at their default. A match's block is its
dynamic watch's.

A dynamic watch runs nothing itself, so in place of its runs it says how
many matches it holds (`matches`), and, while any of them is absorbing, how
many and for how long (`absorbing 2 of 3 matches, for 28s more
(persist)`). Its state and its `unwatched` are of its search for matches;
each match says its own.

A watch that is off says by whose word, `disabled (runtime)` or
`disabled (toml)`, as [`list`](#list) has it, and then the block it would
run. A name nothing has is refused, as by every verb
([`unknown_watch`](#error-codes)).

Before its run — `batching`, `verifying`, `draining` — the screen also says
when `max_settle` falls (`deadline in 41m 12s`, or `deadline reached`),
what last restarted the quiet — a change that was reported, or one a read
found that nothing reported — and where, and the directories the watch
cannot read, the first three by name. A `max_settle` edited during a wait
leaves its deadline as it is, and bounds the next wait.

`events` lists the watch's classes as its `[[watch]]` names them: what
each wakes the watch for, and what a mask without `structure` or `content`
reads, is in [configuration.md](configuration.md#events). `unwatched`
counts the entries refused a kernel watch — at the daemon's limit of
descriptors or watches, or on an entry it may not read — and names the
first three: what is written or made in one wakes nothing by itself, and is
found the next time something else wakes the watch.

Under `-o json` the two parts are one object, and every key of the block is
there, at its default too. `watch_kind` is `static`, `dynamic` or `match`;
`status` is `attached`, or `disabled` beside whose word it is; `anchor` is
told of every watch that is on; a duration is in milliseconds (`settle_ms`,
`timeout_ms`); and `actions` holds each action under the file's own keys.

### `disable <name>`

Stop watching `<name>` until `enable`, and keep the name in the daemon's
runtime-disable set. The set survives reload as long as the `[[watch]]`
entry stays in TOML; if the operator removes the entry, it clears at the
next reload. The commands the watch is running run on to their end, each
stopped at its own timeout, as after a removal or an edit
([configuration.md](configuration.md#hot-reload)).

On a dynamic watch it detaches the watch and every match with it, each
saying `removed` on its `watch_detached`. A match's own name is refused
with `is_a_match`: the dynamic watch would find the match again at its next
walk, so address the watch by its own name.

A watch that is off already answers ok, and is held off by this too: a
block that says `enabled = false` then stays off when the file turns it on,
until `enable`.

### `enable <name>`

Clear the runtime override and watch `<name>` again, from the tree it
finds: what changed while it was disabled does not run. A watch that is on
answers ok, and is left as it is. Where the file holds the block off, the
override goes all the same, and `disabled` says that the file's word
stands: edit it and reload.

A dynamic watch enabled again finds its matches afresh; being present when
it attaches, they do not run its actions.

### `absorb <name>`

Take the next change in without running the watch: the watch treats the
tree it settles on as one it ran on, so a later change runs it as usual.
The signal for an *expected* change — most often a replication echo.

The motivating case is two daemons watching the same tree on two hosts.
A's fire `rsync`s the result to B; with no hint, B observes the rsync and
fires its own redundant reaction. Sent over the same channel as the
rsync, just ahead of it, `specter absorb <name>` tells B that the next
change is that expected replication: absorb it, don't echo.

```sh
specter absorb my-watch              # absorb the next single change
specter absorb my-watch --for 30s    # absorb every change for the next 30s
```

- **Bare `absorb`** arms a one-shot window: it takes in the first change
  that would have run the watch, then retires. The window is one settle
  interval wide, so the expected change must begin within roughly one
  settle of the signal; if no such change arrives, the window lapses on
  its own and nothing is taken in.
- **`absorb --for <dur>`** holds the window open for `dur` (units up to
  hours — `500ms`, `30s`, `1m30s`, `2h`), taking in every change that
  would have run the watch in that span. Reach for it when the
  replication starts after a setup delay longer than the settle window,
  comes as several changes with pauses between them, or deletes the
  watched path itself and writes it again: that change begins at the
  path's return.

Arming again replaces the window.

While a window is open, `show <name>` says how long it goes on
(`absorbing for 28s more (persist)`). Once it has ended,
`absorbing until settled` stands while what came inside it has still to
settle: that does not run the watch either. The `fires` line's
`absorbed: <n>` counts the changes windows have taken in. A change made
while the watch's command runs is absorbed by the run instead, and counted
nowhere ([configuration.md](configuration.md#when-a-watch-runs)); where
`max_settle` forced that run, the window takes it in. On the `tail` stream
an arm emits `absorb_armed` and each change taken in emits
`quiescence_absorbed`.

On a dynamic watch, `absorb` arms a window on each match it holds when it
is asked — one `absorb_armed` each — and `show` reports how many are
absorbing and for how long. A match that appears afterwards is not covered,
and a dynamic watch that holds no match arms nothing and still answers ok.
So does a watch that is off: nothing there would run on the change.

A match's own name is refused with `is_a_match`, as by `disable`.

### `reload`

Read the config file again and apply what changed, as `SIGHUP` does; then
look at every watched path again, whatever the file changed, for
[what only a reload finds](configuration.md#path). The answer comes once
both are done, so a `status` read after it sees the new state and counts
the reload (`via ipc`). A file the daemon refuses — unreadable, not TOML,
or invalid — answers `reload_refused` with every mistake at its line, or
the first alone where the text is not TOML, and the client exits `1`; the
running config stays, and `reloads` does not count it:

```sh
$ specter reload
specter reload: reload_refused: /usr/local/etc/specter.toml:6: max_settle `1s` must be at least 2s, four times its settle
/usr/local/etc/specter.toml:9: name `build` is taken at line 2
```

A watched path that cannot be looked up refuses no file: the log says which
and why, and the rest of the file applies
([configuration.md](configuration.md#path)).

Whatever asked for it, what a reload came to is said on `tail` and in the
log: `config_taken`, or `config_refused` for each mistake
([Lines](#lines)).

### `tail`

Stream what the daemon says of its watches and of its config file, from
the moment the subscription is acknowledged: a watch attached, fired,
failed or parked, a file taken or refused. The daemon's log alone says how
a command was stopped, which one could not be started, and why a path
could not be looked up as the file was loaded.

A line says when, how loud and what: its time, its level (`error`, `warn`,
`info`, `debug` or `trace`), its tag, and its fields. `tail` shows every
level, whatever level the log keeps; the daemon's log prints the same line
after its own time and level. [Lines](#lines) says what each tag means.

```text
2026-12-03T14:47:21Z  info   watch_fired  watch=build  count=1
```

`-o json` writes each line as one JSON object, its time and level
first, then the watch it is about:
`{"at":"2026-12-03T14:47:21Z","level":"info","watch":"build","diag":"watch_fired",…}`.
A value's control characters are written as their escapes (`\x1b`,
`\x0a`, `\u{9b}`), here and on every screen, and no line of the daemon's
log holds one either, so a name read off a watched tree starts no line of
its own; `-o json` carries the name itself.

```sh
specter tail
specter tail --filter watch_fired
specter tail --filter watch_fired --filter watch_detached
specter tail -o json | jq 'select(.diag == "watch_fired")'
specter tail -o json | jq 'select(.level == "warn" or .level == "error")'
```

`--filter <tag>` holds the stream to the lines under that tag, and may be
given more than once; an unknown tag exits `2` with the full list printed
to stderr. `tail` takes no watch name: a stream scoped to one watch is
`wait`'s, and the wire's (see *Subscribe semantics*).

A reader that falls 256 KiB behind loses lines, and is told: a `_missed`
line stands where they are missing
(`{"at":"...","level":"warn","diag":"_missed","count":N}`), its time the
first lost line's. It counts lines this reader asked for, and `tail` prints
it under any `--filter`. The lines at `trace` come as fast as a tree
changes under its watch's command, so name the tags you act on.

Exit codes:
- `0` — graceful EOF (daemon shutdown or downstream pipe closed)
- `1` — connect / subscribe / read failure
- `2` — unknown `--filter` tag

### `wait <name>`

Block until `<name>` fires (default) or detaches (`--kind detach`). A
watch fires when its commands are handed out: `wait` returns before they
run, and `show`'s `last run` says, once they end, how they did. The name
is looked up with the request itself, so a watch `show` names cannot
leave between the two.

```sh
specter wait my-watch                          # block until next fire
specter wait my-watch --timeout 30s            # bounded wait
specter wait my-watch --kind detach            # block until detach
```

On a dynamic watch, `wait` returns at the first fire of any of its matches,
and only the watch's own detach decides, never a match's. A match's own
name waits on that match alone.

It goes on across an edit that replaces the watch, and returns at the new
one's first run; `--kind detach` returns at such an edit. An edit whose
pattern leaves a match out leaves a `wait` on that match standing: bound it
with `--timeout`.

Exit codes:
- `0` — it returned: the watch fired, or, under `--kind detach`, was detached
- `1` — connect / subscribe failure (including `unknown_watch`, and
  `disabled`: a watch that is off has nothing to wait for), or the daemon
  closed the stream before it returned
- `2` — `--kind fire` but the watch left before it fired: disabled, its
  block taken out of the file, or, a match, gone
- `124` — timeout elapsed (POSIX `timeout(1)` convention)

## States

`list`'s `STATE` and `show`'s `state` say what a watch is doing; beside
it `show` says what the watch waits for.

- **`idle`** — at rest, until a change it hears. Where its last read could
  not be taken — a directory still unreadable at `max_settle`, or the read
  after a run — `show` says what it left, read at the next change: `5
  paths left unread`, the first three named, or `the whole tree left
  unread`.
- **`pending`** — its path is not there yet: since its attach, since the
  path was deleted or moved away, or while something no path runs through
  holds a name on it: a symlink, a special file, or a file where a
  directory should be. `show` says `waiting for <name> under <directory>`,
  and, at the path's last name, what holds it (`a symlink holds the name`).
  A file or a directory taking the name ends it, and the watch reads it
  ([configuration.md](configuration.md#when-a-watch-runs)).
- **`parked`** — a refusal stopped the watch for now: its path's read was
  denied, the kernel refused a watch on its path or on the directory it
  would wait in, as it does [past the limit](configuration.md#events), or a
  directory on the way may not be searched. It waits in the nearest
  directory above that takes a watch, which `show` names
  (`resumes at a change in <directory>`), and in none where every
  directory up to `/` refuses. An entry made or removed in that directory
  resumes it, as do `specter reload` and a SIGHUP, `disable` and `enable`,
  a kernel watch newly taken on the same path for another watch, and the
  kernel dropping change notices. A repair of the path's permissions alone
  is not heard: reload after it.
- **`batching`** — a change woke the watch, and it rests before its next
  read. While the quiet window governs, `show` says `quiet 37s of 2m`: the
  tree has been quiet that long of the `settle` it waits for, and each
  change it hears starts the count again. Where its next read is due
  later, as one of a directory it could not read, or no window is open, it
  says `reads again in 19s`. Its next read ends it, and `max_settle` takes
  that read at once. A dynamic watch searches for matches the same way, at a
  pace of its own and not its block's: `looking for matches: quiet 0s of
  150ms`.
- **`verifying`** — a read is under way (`reading for 3s`). It ends in a
  run (`awaiting`), in nothing to run (`idle`), in another wait
  (`batching`, `draining`), or, its path gone or refused, in `pending` or
  `parked`. A long one is a large tree, a slow disk, or the reads already
  running (`--probe-concurrency`).
- **`draining`** — the tree settled and changed, but this watch waits
  before it reads and runs: a watch on a path inside it is running its
  commands, or may soon; or commands it started itself, before an edit
  replaced it or it was disabled and enabled again, still run. `show`
  says `held by inner`, three named and `and 12 more`, a removed one
  `(removed; its commands still run)`. The wait passes from watch to
  watch: a path this watch's `exclude` leaves out holds it too, where
  another watch inside its tree takes that path in. A change it hears
  returns it to `batching`, and `max_settle` reads and runs past the
  hold.
- **`awaiting`** — its commands are handed out and not all ended: running,
  waiting their turn behind the watch's earlier ones, or waiting for a
  place among `--concurrency`'s. `show` says `2 of 5 commands ended`. What
  changes meanwhile is absorbed by the run, or, where `max_settle` forced
  it, run on next. Only the last command's end ends it, each command
  bounded by its own timeout: where its path is gone or refused meanwhile,
  the watch waits for it (`pending`, `parked`) only after that. A watch
  removed meanwhile leaves `list` at once; its commands run on, its
  `watch_detached` says how many, and a failed one is said by
  `run_failed`.
- **`rebasing`** — one read after the run, of what the run may have
  touched (`reading for 12ms`); a run that left nothing to read takes
  none. Then the watch rests, or settles again to run on what changed
  after its commands ended, and, where `max_settle` forced the run, while
  they ran.

## Output formats

`status`, `list`, and `show` accept `-o human` (default, table-style)
and `-o json` (lossless wire shape, one object). `tail` takes the same two,
and prints a line, or an object, for each line it streams; `wait` prints
the line it returned at as `tail -o human` does.

## Lines

What each line `tail` streams and the daemon logs means, by tag. A line
about a watch names it (`watch`), a match as `<name>@<path>`, and a place
is its path.

`@config` is the daemon's own watch on its config file: no `[[watch]]`
declares it, `list` does not show it and no verb takes its name. Its
`watch_fired` says the file settled after a change, and a reload follows;
its `run_failed` says the daemon refused the file, for what the
`config_refused` lines before it say.

| Tag | Level | Means |
|-----|-------|-------|
| `_missed` | warn | This reader fell behind and lost `count` lines, the first at the marker's time. |
| `absorb_armed` | info | `absorb` armed a window: the next change (`consume_on_first`), or each change until the window ends (`persist_until`), is taken in without running the watch. |
| `anchor_kind_mismatch` | error | A read found the watched path a file where the daemon held a directory, or the reverse: a daemon fault, recovered by reading the path afresh. Report it. |
| `bound_not_as_read` | debug | A kernel watch, once placed, found its entry not as the last read saw it; the next read takes it in. |
| `config_refused` | warn | A reload refused the config file, and the running config stays: a line a mistake, `line` where it is written and `why`. A file that could not be read has no `line`. |
| `config_taken` | info | A reload took the config file, changed or not. `via` says what asked for it: `sighup`, `auto` (an edit) or `ipc` (`specter reload`). What the file changed is said by the lines after it. |
| `effect_complete_unawaited` | warn | A command's end (`outcome`) that no run of its watch awaits: a daemon fault, ignored. Report it. There is no `watch` where that one has left. `correlation` is the number the command was handed as `SPECTER_CORRELATION`. |
| `event_absorbed_by_run` | trace | A change while the watch's command runs: it may be the command's own, so the run takes it in rather than running on it. A run `max_settle` forced takes nothing in, and says none. |
| `event_on_unwatched_resource` | warn | A change at an entry the daemon had let go of: a daemon fault, ignored. Report it. `resource` is a number no screen shows. |
| `kernel_watch_refused` | debug, warn, error | The kernel refused a watch at `path` (`failure`): for want of descriptors or watches (`pressure`, debug: the log warns once), on what no watch is put on or the daemon cannot read (`unwatchable`, warn), or a watcher fault (`invariant`, error). A watch waiting on the refusal asks again at each change beside it, and nothing is said while the refusal is the same; each watch that parks on it says it on its own `watch_parked`. |
| `many_matches` | warn | A dynamic watch holds more than 1000 matches (`count`); its pattern may be broader than meant. Said once. |
| `match_unwatchable` | warn | A dynamic watch's match at `path` is what no watch is put on (`kind`), and holds none. Said once a dynamic watch. |
| `matches_unknown` | warn | A dynamic watch may not read the directory at `path`: its matches there stay unknown until it can, and those it holds beneath it stay. |
| `pending_path_awaiting_segment` | debug | A watch whose path is not there waits for `awaits`, the next name of it, under the directory `under`. Said once as it comes to wait there; a change in that directory has it look again. |
| `pending_path_look_failed` | warn | A watch could not look up its path under the directory `under` (`failure`: `denied` where a directory on the way may not be searched); it parks, and `watch_parked` follows. |
| `pending_path_materialized` | info | A watch that waited for its path found it. `prior` is what it read until then, `pending` or `parked`; `witness` says whether the path was seen missing since the watch attached (`appeared`) or never (`unobserved`). What it then runs on is in [configuration.md](configuration.md#when-a-watch-runs). |
| `pending_path_unwatchable` | warn | A watch's path names what no watch is put on (`kind`), at `awaits` under the directory `under`; it waits for a file or a directory there. |
| `probe_failed` | warn | A read of a watch's path failed (`failure`): a path that refused it (`denied`) parks the watch; for want of descriptors or memory (`pressure`) it reads again a `settle` later, but for one at `max_settle` and one after a run that leaves the watch at rest, which the next change takes; where the run replaced the watch's own path, the watch reads again at once. |
| `probe_vanished` | warn | A read found nothing at a watch's path; the watch looks for it at once, and waits where it is not there. |
| `quiescence_absorbed` | info | An `absorb` window took a change in without running the watch. |
| `quiescence_ceiling_unreadable` | warn | `max_settle` ended a wait with `first_unread` still unreadable; nothing runs, and the next change reads again. |
| `quiescence_unreadable` | warn | A watch could not read the directory `unread`. Before a run the watch reads again each `settle` until `max_settle`; after one, it reads what the run touched at the next change, or, where the watch settles again at once, each `settle` as before one. |
| `run_failed` | warn | A watch's run ended with `failed` of its `commands` failed, the last as `last` says: `exit(N)`, `signal(N)`, `stopped` (by the daemon, at its `timeout` or as the daemon stops), `unstarted(errno=N)` (the system refused to start it: 2 where its program, or the directory it runs in, is not there, 13 where it may not be run; the log says which command), `unstarted` (its argv could not be filled in: the log says why), or `internal` (the daemon could not wait on it, or hold it to its `timeout`; for `@config`, it refused the file). The watch runs what they were handed again at its next change. |
| `sensor_overflow` | warn | The kernel dropped change notices: each watch reads its whole tree again. |
| `stale_probe_response` | debug | A read answered that the daemon no longer waits for (a newer read was sent, or its watch left); dropped. There is no `watch` where that one has left. |
| `watch_attached` | info, debug for a match | A watch was attached. A dynamic watch's match says how it came (`entry`): one that was there as the dynamic watch attached (`enumerated`) starts from what it finds, one that came since (`appeared`) runs. |
| `watch_claim_purged` | warn | A watch lost the kernel watch it held at `path` (`failure`): its own path (`claim=anchor`), said once its commands have ended where they run, or the directory above it, where it hears its path come and go (`claim=under`). |
| `watch_detached` | info | A watch was detached (`reason`: removed by a reload or `disable`, replaced by a reload, its match gone). A dynamic watch's matches leave with it, for its reason. Where its commands still run, `running` says how many: they run to their end, and `watch_reaped` follows. |
| `watch_fired` | info | A watch ran: its commands were handed out, `count` of them (one, or one a file for a per-file watch). Where `max_settle` ran it before its tree settled, `forced` says what last restarted its quiet window, and where: `event(<path>)`, a change an event announced there, or `surprise(<path>)`, a change a read found there that no event announced; the path is left out where no one entry restarted it. |
| `watch_parked` | warn | A watch stopped at a refusal: its path's read was denied or a lookup on its way failed, as the line before it says, or the kernel refused a watch on its path, at `path` (`failure`). It waits in the directory `under`: [`parked`](#states) says what resumes it. |
| `watch_reaped` | info | The commands a removed watch left running have ended: nothing of it is left. Where one of them failed, its `run_failed` is the line right before this one. |
| `watch_rebound` | info | A reload changed a watch's commands or settings in place; its history stays. |

## Error codes

A verb the daemon refuses prints its code and why, and exits `1`. On the
wire it is answered:

```json
{"kind":"err","code":"disabled","error":"later is off, by specter disable"}
```

| Code                 | Meaning                                                          |
|----------------------|------------------------------------------------------------------|
| `unknown_watch`      | No `[[watch]]` and no match has the name.                        |
| `disabled`           | The watch is off, and `error` says by whose word: `wait` or a subscribe named it, or `enable` cleared the override and the file holds the block off. |
| `is_a_match`         | `disable`, `enable` or `absorb` named a match of a dynamic watch; address the watch by its own name. |
| `reload_refused`     | `reload` found a config the daemon refuses; `error` says why, and the running config stays. |
| `busy`               | The daemon cannot take the connection now: its client cap is reached, or it has no descriptor free. |
| `malformed`          | Request line failed JSON parse or carried an unknown `op`.       |
| `already_subscribed` | A connection that had subscribed asked to subscribe again.      |
| `shutting_down`      | `disable`, `enable`, `absorb` or `reload` once the daemon has begun to stop. |

The other verbs go on answering while the daemon stops, so you can follow
its exit.

## Subscribe semantics

`tail` and `wait` each turn their connection into a subscription: from
its answer on, the daemon writes each line the subscription takes to the
connection, until the client closes it or shuts its write side. A
connection subscribes once: a second subscribe on it answers
`already_subscribed`. A subscribe may name a watch (`name`) and tags
(`tags`); it is answered `{"kind":"ok"}`.

A subscription that names a watch receives the lines about that watch
and, for a dynamic watch, about each of its matches; a line that names
no watch reaches only a subscription that names none. One that names
tags receives the lines under those tags alone; with none, every tag.
`wait` names its watch and the tags it returns at, `watch_fired` and
`watch_detached`. A subscription keeps the name it asked for: it goes on
across an edit that replaces the watch, a `disable` and an `enable`, and a
match gone and made again.

No line is lost to the subscribe itself: the subscription is in place
before its answer is written, so every line after the answer reaches it,
in order.
