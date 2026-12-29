# Configuration

Specter loads a single TOML file. Pass it via `--config` (or `-c`); CLI
overrides win over file values, file values over defaults.

```toml
[log]
level  = "info"                     # trace | debug | info | warn | error
# path = "/var/log/specter.log"     # absolute; without it, the log goes to stderr

[[watch]]
name      = "rebuild"
path      = "/srv/repo/src"
actions   = [{ exec = ["cargo", "build"] }]
```

## `[log]`

The daemon's log. It goes to the file `path` names, or, without one, to
stderr, which the service's supervisor captures (systemd's journal,
launchd's `StandardErrorPath`, FreeBSD `daemon(8)`'s `-o` file). `path` is
absolute, and a file that cannot be opened stops the start. A start that is
refused says why on stderr, wherever the log goes. `--log-level` and
`--log-path` each stand over their key: `--log-path /dev/stderr` brings one
run's log to the terminal. What `specter tail` streams is in it too, each
line at its level: [control.md](control.md#lines) says what each tag means.
How a command was stopped, and which one could not be started, it alone
says.

A command's output never reaches it — see
[Command output](#command-output).

## `[[watch]]`

One block per reaction. `name`, `path`, and `actions` are required;
everything else has a default.

| Field        | Default              | Purpose                                            |
|--------------|----------------------|----------------------------------------------------|
| `name`       | —                    | Identifies the watch in logs and IPC verbs. Unique.|
| `path`       | —                    | Absolute. A path not there yet is waited for. A glob makes the watch [dynamic](#dynamic-watches). |
| `actions`    | —                    | What runs when the watch settles ([Actions](#actions)). |
| `enabled`    | `true`               | `false` ⇒ inert at runtime; toggle without deleting.|
| `settle`     | `200ms`              | Quiet window after the last change; a new entry counts when the watch first sees it. |
| `max_settle` | `1h`, or 4 × `settle` if longer | Runs even if changes keep arriving ([When a watch runs](#when-a-watch-runs)). A command's default `timeout` is four of it ([Actions](#actions)). |
| `scope`      | `subtree-root`       | `subtree-root` \| `per-stable-file`.               |
| `events`     | (depends on scope)   | What wakes the watch — see below.                  |
| `include`    | unset (every file)   | The files to take: globs on a file's path below `path`, where `*.c` matches at any depth and `src/**` is all that `src` holds. A file is taken where any of them matches, and a directory always. |
| `exclude`    | `[]`                 | Globs to leave out, read the same way: `target` is the one directly in `path`, `**/target` any. A directory goes with all it holds. |
| `hidden`     | `false`              | Scan dotfiles.                                     |
| `recursive`  | `true`               | `false` lists one level, as `max_depth = 1`.       |
| `max_depth`  | unbounded            | Levels listed; above 1 only with `recursive`.      |

A duration — `settle`, `max_settle`, an exec's `timeout` — is a number
and a unit up to hours, and may chain: `500ms`, `30s`, `1m30s`,
`1m 30s`, `1.5s`, `2h`, `2 hours 30 minutes`.

### `path`

A symlink on the way is followed as the daemon starts and at each reload,
whether or not what it names is there. Where the path then leads is the
watch's anchor, which `show` names where the path does not say it. After
changing a symlink, reload: the watch stands at the new place, and starts
from the tree it finds there.

A path that cannot be looked up — a directory on the way may not be
searched, or a file or a looping symlink stands where a directory should —
refuses no config: the other watches run, and the log says which watch,
where and why. A watch that was running stays where its path last led; any
other waits ([States](control.md#states)). Mend the path, then
`specter reload`.

**What only a reload finds.** A watch hears its own path, and the
directory it is in. Some things move a path and wake no watch:

- a directory further up renamed or replaced;
- a disk or a network share mounted over the path, or over a directory on
  the way, while the daemon runs;
- the permissions of a directory on the way given back;
- on Linux, an empty directory removed and made again while a process
  sits in it.

The watch goes on reading `idle`, `pending` or `parked` until a change it
still hears has it look at its path, or until it is told to: `specter
reload`, or a SIGHUP, looks at every watched path again, and a watch runs
on what changed there, by its own command too. The reload an edit of the
config file brings does not look. One that reads `idle` or `pending` looks
as well where another watch finds that path, or a directory on the way,
gone from its own tree. Where a path is on a volume mounted at boot, start
specter after it (systemd: `RequiresMountsFor=`).

**A share whose server is gone** holds the daemon once it has to look at a
path there, as it does at its start and at each reload. It waits for as
long as the mount does, and meanwhile answers no verb, runs no watch and
hears no signal, Ctrl-C among them. Then it goes on, and runs what changed
in the meantime. On Linux `kill -9` ends it sooner.

### `scope`

- `subtree-root` (default) — the actions run once each time the watch
  settles, on the whole tree. `${specter.path}` is the anchor.
- `per-stable-file` — the actions run once for each file or symlink
  created, written or renamed into the tree since the watch's last
  successful run; a deletion, a directory and a special file run nothing.
  A watch on a single file runs for that file. `${specter.path}` is the
  file. `${specter.relative}` is its path from the directory the command
  runs in.

### `events`

The watch's mask: what wakes it, class by class. The default is
`["structure", "content"]`, and `per-stable-file` adds `metadata`.

| Class       | Wakes the watch when                                    |
|-------------|---------------------------------------------------------|
| `structure` | An entry is created, deleted or renamed in a watched directory. |
| `content`   | A file is written, truncated, replaced (an editor's atomic save), deleted or renamed, or its modification time is set by hand. |
| `metadata`  | A file's attributes change: permissions, owner, extended attributes, link count. |

Whatever the mask, the watch's own path reports its deletion or rename.
Reading, mapping or running a file wakes no watch, and neither does a change
to the attributes of a directory, a symlink or a special file.

**A change of attributes alone runs nothing.** What a read compares is a
file's size, its modification time and which file it is: a change of
permissions, owner or extended attributes wakes a `metadata` watch,
finds the tree as it was, and counts as suppressed (`SUPPRESSED`).

The platforms differ:

- On macOS and FreeBSD, a truncation and a modification time set by hand
  wake a `metadata` watch as well.
- On FreeBSD, an access time set by hand wakes a `metadata` watch as
  well, but not on tmpfs, where a change of extended attributes wakes no
  watch either.
- On Linux, a `touch`, which sets both times, wakes a `metadata` watch as
  well, and a watch with `metadata` but not `content` hears neither a
  truncation nor a modification time set alone: the kernel reports both as
  writes.
- On Linux, a file opened for writing and closed unwritten wakes a
  `content` watch.

**What a class costs.** `content` and `metadata` put a kernel watch on
each file, `structure` one on each directory. On macOS and FreeBSD each
holds a file descriptor: the daemon raises its open-file limit at start
and keeps a share of it for watches, which `status`'s `kernel` line
counts; where the limit leaves no share, it says so at start and every
watch parks. On FreeBSD a watch also keeps its volume busy: `disable` it
before an unmount, or unmount by force. On Linux each is an inotify watch,
bounded by the kernel's `fs.inotify.max_user_watches`, which every program
of the same user spends; a file's names share one. A kernel watch refused
at an entry of a tree is not asked for again while the entry stays, but by
`disable` and `enable`; one refused at a watch's own path, or at a directory
on the way to it, is asked for again at each change beside it. The daemon
warns at its first refusal for want of a resource, once, and `show`'s
`unwatched` counts the entries refused, watch by watch.

**Past the limit.** Directories take their kernel watches before files.
Where the limit has room for a watch's directories and not for all its
files, its `structure` is heard whole, every entry made, deleted or renamed,
an editor's atomic save among them; what it misses is a write in place to a
file that went without. Once the limit is reached, what comes later goes
without:

- what is made in a directory made since is not heard;
- a watch a reload adds, a path that appears or comes back, and a pattern's
  new match park ([States](control.md#states)).

Several watches share the limit: the first to read its tree takes what it
needs, and may leave another's directories without. To have more heard,
`exclude` what no run needs, set `events = ["structure"]`, which puts no
watch on a file, or raise the limit and start the daemon again.

**A change nothing hears is found later.** Without `structure`, a file
or a directory made, a directory renamed, or an empty one removed wakes
nothing — `content` still hears a file's own deletion and rename, but
not a write to a file made unheard, until the watch has found the file —
and without `content`, a write wakes nothing. On any mask, neither does
a change at an entry whose kernel watch was refused, but for its deletion,
rename or replacement where its directory holds one. Such a change is
not lost: the next time something the watch hears wakes it, its read
finds the change, and it is in that run's lists. A mask that leaves out
`structure` or `content` so costs a read of the whole tree each time the
watch settles, and one after each run.

**Some changes run only beside another.** No watch wakes for them:

- another host's writes on a network or FUSE mount;
- on Linux and FreeBSD, a file system mounted under the tree;
- a symlink's own modification time set by hand;
- on macOS, space preallocated in a file or a hole punched in it
  (`F_PREALLOCATE`, `F_PUNCHHOLE`);
- on FreeBSD, a write through a memory mapping on ZFS or tmpfs, a hole
  punched in a file on ZFS (`fspacectl`), or a range copied into one where
  ZFS clones its blocks (`copy_file_range`).

Such a change waits for the next one the watch hears in the same directory,
and goes with it; on a mask that leaves out `structure` or `content`, for
the next one it hears anywhere. A mapped write on tmpfs goes only with a
change heard some 30 seconds or more after it. On Linux, a write through a
memory mapping wakes the watch only when the last process holding the file
lets it go: where a process a command left behind holds it past the
command's exit, the watch runs again on its own command's write.

**What no read sees.** What a volume mounted inside the tree holds is
neither heard nor read: give it a watch of its own. On macOS, and on
FreeBSD's ZFS, a mapped write never synced is never seen, nor, on FreeBSD's
tmpfs, a hole punched in a file. On a volume whose times are coarser than a
create (HFS+, FAT, some network mounts), an entry made in a directory just
after the watch read it can go unseen until something else changes there.

## When a watch runs

A watch runs its actions once its tree has been quiet for `settle` after
the last change it heard, and only where the tree differs from what its
last successful run left.

- **The tree it starts from.** A watch's first read is the tree it starts
  from, and nothing found there runs: at the daemon's start, at `enable`,
  at the reload that adds the watch or replaces it. What changed while the
  daemon was down, or the watch disabled, does not run. A path not there
  yet is waited for (`pending`), and runs on all it holds when it
  appears.
- **After that, every read is measured against the tree its last
  successful run left.** A path deleted or replaced and back, a watch that
  resumes from `parked`, a read after the kernel dropped change notices:
  each runs on what changed meanwhile. A watch parked from its start has
  read nothing yet: its first read, when it resumes, is the tree it starts
  from.
- **`max_settle`.** Changes that never pause long enough run the watch
  anyway, `max_settle` after the first of them: the command is handed
  `SPECTER_FORCED=1`, and `watch_fired`'s `forced` says what last changed,
  and where. Under a writer that never stops, the watch runs every
  `max_settle` while it writes, and once more when it stops. The watch's
  own path replaced under its name, as an editor or `rsync` saves a file,
  is a change like another. Its deletion is not: it ends the wait, and the
  path's return starts another, so a path deleted and written again
  without a pause runs once that stops.
- **A directory it may not read.** One the watch has to read holds its run
  back: it is read again each `settle`, and if it is still unreadable at
  `max_settle`, nothing runs and the change waits for the next one
  (`quiescence_ceiling_unreadable`). Where the watch's mask holds both
  `structure` and `content`, a directory made unreadable holds nothing back
  until something changes in or below it: the watch runs on what it last
  saw there.
- **While its commands run.** A change in the tree — the command's own, or
  another program's — is absorbed by the run and runs nothing: the watch
  takes the tree as its run left it. A change after the last command ends
  runs the watch again. A run `max_settle` forced absorbs nothing, for the
  tree was still changing as it started: what the watch hears change while
  its commands run, their own writes among it, runs it once more when the
  tree settles. A process a command leaves behind (`&`, `nohup`, a daemon)
  that keeps writing runs the watch again after each run, for as long as
  it writes.
- **Two watches on one tree.** Each hears it by its own `events`, reads
  it, settles and runs for itself. Where the commands of both write into
  it, they run each other: list them as one watch's `actions` to run them
  as one, or `exclude` what they write. So may two on one path where the
  command of either replaces a directory further up, without end: list
  those as one watch too. One watch with several actions reads a large
  tree once, where two watches read it once each.
- **A failed run.** A run fails where one of its commands does
  (`run_failed`, and `show`'s `last run`). Nothing retries it; the next
  change runs the watch on everything since its last successful run, what
  failed included: a per-file watch, the files that failed with the new.

## Dynamic watches

A `path` holding a glob character — `*`, `?`, `[` or `{` — makes the watch
dynamic: it holds one watch per match of the pattern, each match a
directory or a regular file.

```toml
[[watch]]
name    = "logs"
path    = "/srv/*/logs"
actions = [{ exec = ["rotate", "${specter.path}"] }]
```

- **The pattern.** Absolute; a glob matches within one segment, so `**` is
  refused, as is a `..` segment. The literal segments before the first glob
  are the prefix the watch anchors at (`/srv` above), symlinks resolved. A
  prefix that does not exist yet is waited for, as a pending static path is.
  A character that is a name's own takes a `\` before it:
  `path = '/srv/Show \[raw\]'`, in single quotes, is the one directory of
  that name.
- **What the knobs describe.** `actions`, `settle`, `max_settle`, `scope`,
  `events` and the scan knobs (`include`, `exclude`, `hidden`, `recursive`,
  `max_depth`) describe each match's watch, as they would a static watch at
  that path. The walk that finds the matches is the daemon's own: it watches
  entries come and go (`structure`) and debounces at a fixed 150ms, with a
  2s ceiling.
- **What runs.** Matches present when the watch attaches — at start, at the
  reload that adds or replaces it, at `enable` — do not run its actions, and
  are watched from the walk's first read on. A match that appears later runs
  them once it settles. A prefix the daemon saw absent delivers what it
  holds, when it appears, as matches that appeared: they run.
- **What is skipped.** A match that is a symlink or a special file anchors
  nothing; the first one is named (`match_unwatchable`).
- **A directory the daemon may not read** on the way to the matches — as
  root's `cp -a` makes one on Linux, closed until it is full — holds up no
  match beside it. The watch asks for it for two seconds, then names it
  (`matches_unknown`) and goes on without: the matches it holds beneath it
  stay, and any other there is unknown. Once the directory is open,
  `specter reload` finds what is there; the next change there may find it
  sooner. A match found late runs, as any that appears, but for those of a
  directory that was closed already when the watch attached: they count as
  present then.
- **Matches come and go.** A match that vanishes leaves with its watch
  (`watch_detached`, `reason=match_vanished`); one replaced at its path keeps
  its watch, as a static watch keeps its own across a replace. Commands a
  vanished match was running run to their end, and a match made again at
  its path meanwhile waits for them before its first run. Past 1000
  matches the watch warns, once (`many_matches`).
- **The control surface** lists each match as `<name>@<path>`, and takes the
  watch's own name for all of them: [control.md](control.md) says which
  verbs take a match's.
- **An edit** applies in place or replaces the configured watch as
  [Hot reload](#hot-reload) says of any watch: in place, it applies to
  every match; replaced, the watch's matches are found again, and,
  present when it attaches, do not run.

## Actions

`actions` is an array. Its entries run in order, and the first that fails
ends the run, those after it not run: the run has failed
([When a watch runs](#when-a-watch-runs)). A watch runs its commands one
at a time — a per-file watch one file after another, in path order — and
at most `--concurrency` watches run at once, twice the CPUs by default.

The inline form:

```toml
actions = [
  { exec = ["cargo", "test"] },
  { exec = ["./scripts/deploy.sh"] },
]
```

The block-table form reads better for longer entries:

```toml
[[watch.actions]]
exec = ["cargo", "test"]

[[watch.actions]]
exec = ["./scripts/deploy.sh"]
```

Each `exec` slot is argv-only — no shell expansion. For shell semantics,
wrap with `sh -c`.

A command runs in the watched directory; a watch on a single file runs
its command in the directory that holds the file.

An `exec` may set a `timeout`, a duration such as `"5m"`; one that sets
none takes four of its watch's `max_settle`, four hours at the default. If
its process is still running when the timeout elapses, the daemon sends
SIGTERM to it and to every process it started, then SIGKILL if it is still
running 5s later, and logs a warning at each, naming the command by its
program as the file writes it (`exec=cargo`). A process it starts under
`setsid`, or under a shell's `set -m`, is not reached, and once the
command's own process has ended nothing more is sent: a process it started
that survives — one trapping the SIGTERM its command died of, or one left
behind — runs on. A command the daemon stopped has failed, whatever status
it exits with. Each command's timeout counts from its own start, so a long
run is never cut: a per-file watch runs every file it was handed.

Each command leads a process group of its own. Under a terminal, Ctrl-C
and Ctrl-Z reach the daemon alone, and a command that reads or sets the
terminal through `/dev/tty` is stopped there by the kernel until its
timeout kills it.

When the daemon stops, it stops each running command as its timeout
would, and runs nothing more: a command still waiting its turn — a
per-file watch's next file, a run waiting for a place to start — does not
run, then or at the next start, which starts from the tree it finds. A
run whose stopped command was its last says `run_failed … last=stopped`;
one cut with commands still waiting, or between two of its `actions`,
says nothing. A second SIGINT or SIGTERM kills the commands still running
at once, and the daemon exits 130; a third, and it waits for none of them.

### Pipes

A `pipe` action starts `N` processes together, wired stdout→stdin
(shell `a | b | c`). Each stage is a `{ exec = [...] }` table with its
own argv and optional per-stage `timeout`:

```toml
[[watch.actions]]
pipe = [
  { exec = ["find", "${specter.path}", "-name", "*.rs"] },
  { exec = ["xargs", "rustfmt", "--check"], timeout = "30s" },
]
```

- **Pipefail**: the pipe fails when any stage exits non-zero or is
  killed, and ends as its rightmost failed stage ended, as
  `set -o pipefail` reports it.
- When a stage fails, every stage before it that is still running is
  sent SIGTERM: what it writes can no longer reach the pipe's end. The
  stages after it finish on their own: the next one reads what the
  failed stage wrote to the end, which comes once the failed stage, and
  any process it started, has exited.
- Pipes require **at least two stages** — `pipe = [{...}]` is refused;
  use top-level `exec` directly.
- A stage's `timeout` stops that stage and every process it started; a
  `timeout` on the pipe itself is rejected. Stages that set none share
  one, from the pipe's start: give the stage that may hang the shorter
  `timeout`, so the stages after it outlive its stop.

### Conditionals

A `when` / `then` / `else` action runs a predicate first and branches
on its outcome. A failed predicate does not fail the run: `when` is a
branch, not a guard.

```toml
[[watch.actions]]
when = { exec = ["cargo", "test", "--quiet"], timeout = "5m" }
then = [{ exec = ["./scripts/deploy.sh"] }]
else = [{ exec = ["notify-send", "tests failed"] }]
```

- The predicate exits 0 ⇒ `then` runs, in order, ending at the first
  that fails.
- The predicate fails (a non-zero exit, a signal, or its timeout) ⇒
  `else` runs where there is one; without one, the run goes on past the
  conditional.
- The predicate cannot start (a program misspelt or not installed, a
  variable that is not set) ⇒ the run fails there, and neither branch
  runs. To ask whether a program is installed, have a shell ask:
  `when = { exec = ["sh", "-c", "command -v docker"] }`; whether a
  variable is set, `when = { exec = ["test", "-n", "${env.NAME:-}"] }`.
- The predicate carries its own `timeout` inside `when`; the action
  itself does not accept a top-level `timeout`.
- `then` and `else` are full recursive action arrays — nested
  conditionals and pipes are both legal.

### Command output

A command's stdin, stdout and stderr are `/dev/null`: Specter feeds a
command nothing and keeps nothing it prints. A command whose output
matters routes it itself — into a file the daemon's user can write:

```toml
[[watch]]
name    = "rebuild"
path    = "/srv/repo/src"
actions = [{ exec = ["sh", "-c", "exec cargo build >>/srv/repo/build.log 2>&1"] }]
```

or into the system log, tagged, through `logger`:

```toml
[[watch.actions]]
pipe = [
  { exec = ["sh", "-c", "exec cargo build 2>&1"] },
  { exec = ["logger", "-t", "rebuild"] },
]
```

When the build fails, so does the action, and `logger` still relays
every line the build wrote: a failing stage stops only the stages
before it ([Pipes](#pipes)).

In both, `exec` gives the command the shell's place: it is the process
Specter runs, so its exit status is the action's.

## Hot reload

Each of three triggers reads the file again and applies what changed. The
first two, which an operator asks for, also look at every watched path
again, for [what only a reload finds](#path).

| Trigger                   | How                                                     |
|---------------------------|---------------------------------------------------------|
| `SIGHUP`                  | `kill -HUP <pid>`, `systemctl reload specter`, etc.     |
| `specter reload`          | Operator client over the UNIX socket.                   |
| Auto-reload               | Edit-and-save.                                          |

Auto-reload is on by default; turn it off (`--no-config-watch`) where
the file's changes are not seen, as on a network file system. Where the
path is a symlink, the daemon watches the file the link named when it
last loaded: after retargeting the link, reload. A config handed on stdin
is not watched on macOS: reload it with SIGHUP or `specter reload`. A
change of the file's permissions alone reloads nothing. SIGHUP and
`specter reload` always reload, and nothing reloads once the daemon has
begun to stop. `specter reload` answers what came of it
([control.md](control.md#reload)), and whatever asked, `tail` and the log
say it. A file the daemon refuses leaves the running config in place, and
is read again at the next change to it, of its permissions too. Until one
is taken, `specter status` says what is wrong with the last; it says too
whether the file is watched ([control.md](control.md#status)).

A reload leaves each watch the file did not change as it was. An edit of
`actions`, `settle`, `max_settle` or `scope` applies in place, the watch's
history kept — but where `events` is left out, a `scope` edit moves the
default mask, and so replaces the watch. An edit of `path` to another
place, of a scan setting or of `events` replaces the watch, which starts
from the tree it finds: what its last run failed, and a change it was
still settling on, do not run. A watch disabled with `specter disable`
stays disabled across reloads while its `[[watch]]` entry stays in the
file.

A watch removed or edited while its commands run lets them run to their
end, each stopped at its own timeout; `list` no longer shows a removed
one meanwhile. A watch replaced by an edit, or disabled and enabled
again, starts from the tree it finds and holds its first run until
those commands end, or until its own `max_settle`: `show` says
`held by <name> (removed; its commands still run)`. It then runs on
what they changed since it started.

`[log] level` applies at the reload; a new `path` waits for the next
start, and the log says so. Each reload opens the log file again, so a
rotation can move it.

## Placeholders

`exec` argv slots accept `${specter.<name>}` and `${env.<NAME>}`
substitutions; the child process also receives a `SPECTER_*` environment
set. See [placeholders.md](placeholders.md) for the full catalog and
rendering rules.
