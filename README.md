# specter

Specter watches paths and fires commands when the tree settles — not
when "something happened," but when **nothing has happened for long
enough** that the tree is observably stable, or when changes have gone
on for `max_settle` and run it anyway. Each run covers every change up
to the moment the tree settled.

Conventional file-watch tools fire on every kernel event. The result
is a flurry of redundant runs against partially-written files. Specter
inverts that contract:

- **Coarse file-tree settling** — no double-fires on `git checkout`,
  multi-file editor saves, or build outputs writing dozens of artifacts,
  so long as no pause inside them reaches `settle`.
- **Cost follows the change** — a watch reads what a change touched, not
  the whole tree: on a watch that hears both `structure` and `content`,
  what it reads grows with the change, not with the tree. A watch that
  hears only one reads its whole tree each time it settles, and an entry
  the kernel would not watch costs a read of its directory at every
  run's end.
- **Self-event absorption** — the reaction itself usually writes inside
  the watched tree; nothing that changes while it runs fires it again —
  its own writes or another program's — and a change made after it exits
  fires it once more.
- **Hot config reload** — SIGHUP, an operator IPC verb, or edit-and-save
  against a watched config path.
- **Watching non-existent paths** — a watched path, and a dynamic
  watch's prefix, need not exist at startup: Specter waits for it to
  appear, and watches it from then on.
- **Operator control surface** — nine client verbs over a UNIX socket
  (`status`, `list`, `show`, `disable`, `enable`, `absorb`, `reload`,
  `tail`, `wait`) for live inspection and runtime overrides.

Specter runs on Linux (inotify), and on macOS and FreeBSD (kqueue).

## Quick start

```sh
make install-all                 # binary + config + host-OS service template
$EDITOR /usr/local/etc/specter.toml   # ~/.config/specter/specter.toml on macOS
# start the service as the install's last line says
specter status                   # confirm it's up
```

See [docs/install.md](docs/install.md) for variables, scopes, and
service-template details.

## A watch

```toml
[[watch]]
name    = "rebuild"
path    = "/srv/repo/src"
actions = [{ exec = ["cargo", "build"] }]
```

Each `[[watch]]` block declares one reaction: a name, an absolute path,
and an `actions` array. Optional knobs cover settle window, scope
(subtree vs per-file), glob filters, event mask, and recursion. The
actions array supports sequences, pipes (`a | b | c` with pipefail-on),
and conditionals (`when` / `then` / `else`). Argv slots accept
`${specter.*}` and `${env.*}` placeholders; the child process receives
a `SPECTER_*` environment set beside them.

See:

- [docs/configuration.md](docs/configuration.md) — TOML reference,
  actions, pipes, conditionals, scope, events.
- [docs/placeholders.md](docs/placeholders.md) — placeholder catalog,
  environment substitution, child-process env vars.

## Commands

```
specter run --config <file>         # the daemon (typically run by the supervisor)
specter status                      # daemon snapshot
specter list                        # every watch + state
specter show <name>                 # one watch in detail
specter disable <name>              # runtime override (survives reload)
specter enable <name>               # clear the runtime override
specter absorb <name> [--for …]     # take the next change(s) in, don't run
specter reload                      # read the config again, as SIGHUP does
specter tail [--filter <tag> …]     # stream the daemon's lines
specter wait <name> [--timeout …]   # block until the watch fires (or detaches)
```

`specter --help` prints the full surface. Clients reach the daemon by
resolving the same per-platform socket convention it binds, so no flag
is needed in the common case; `--socket <path>` or `$SPECTER_SOCK`
overrides it.

See [docs/control.md](docs/control.md) for the IPC reference — socket
resolution, wire format, error codes, subscribe semantics, exit codes.

## Command output

A command's stdin, stdout and stderr are `/dev/null`. Specter never
parses, stores or forwards what a command prints; see
[Command output](docs/configuration.md#command-output) for how a
command keeps its output.

## Layout

```
crates/
  specter-core      # types, snapshot, diff, traits — pure
  specter-engine    # Engine::step — pure, depends only on core
  specter-sensor    # kqueue/inotify watcher + worker prober pool
  specter-actuator  # subprocess pool, a queue a watch, env vars
  specter-config    # TOML + CLI parse / validate / diff
  specter-bin       # wiring, signals, hot reload, IPC surface
etc/                # systemd / launchd / FreeBSD rc.d templates
docs/               # operator-facing reference
Makefile            # build + install conventions
```

## License

Dual-licensed under MIT or Apache-2.0, at your option.
