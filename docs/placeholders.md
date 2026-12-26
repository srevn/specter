# Placeholders

`exec` argv slots reference Specter's substitution catalog through two
namespaces: `${specter.<name>}` for runtime-derived values and
`${env.<NAME>}` for operator environment variables. Anything else
`$`-shaped — bare `$NAME`, `${VAR}`, `$5`, or an unrecognised namespace
like `${capture.foo}` — passes through to the spawned process verbatim,
so shell, awk, perl, or make idioms inside an `sh -c` slot keep working.

## `${specter.*}`

Single-value placeholders render one string into the surrounding argv slot.

| Placeholder           | Meaning                                                |
|-----------------------|--------------------------------------------------------|
| `${specter.path}`     | Absolute path of the target (`per-stable-file`) or anchor (`subtree-root`) |
| `${specter.relative}` | The file's path from the directory the command runs in (empty for `subtree-root`) |
| `${specter.anchor}`   | Absolute path of the watch's anchor                    |
| `${specter.parent}`   | Parent of `${specter.path}` (empty only for a subtree-root anchored at `/`) |
| `${specter.watch}`    | The watch's name (`[[watch]] name`); a dynamic watch's match is handed `<name>@<path>` |
| `${specter.time}`     | Wall-clock immediately before spawn, RFC 3339 UTC, second-precision (`2026-05-10T12:34:56Z`) |

Multi-value placeholders produce **one argv slot per value**, with any
surrounding literal prefix tiled into each slot; an empty list drops
the entire surrounding slot.

| Placeholder                | Source                                                     |
|----------------------------|------------------------------------------------------------|
| `${specter.created}`       | New entries (paths from the directory the command runs in) |
| `${specter.deleted}`       | Deleted entries                                            |
| `${specter.modified}`      | Entries whose size or modification time moved              |
| `${specter.renamed_from}`  | Source side of each rename                                 |
| `${specter.renamed_to}`    | Target side of each rename                                 |
| `${specter.excluded}`      | The watch's `exclude` patterns                             |

The five change lists say what changed since the watch's last successful
run — before its first, since the tree it found when it attached; an
`absorb` moves that point too. A watched path that appears lists
everything it holds as created. An editor's atomic save replaces the
file: it is in `deleted` and `created`, not `modified`. A per-file
watch's command for each file is handed the run's whole lists, not its
own file's.

The lists are filled where the command's argv names one of the five, or
the watch is per-file; otherwise each is empty, in argv and environment
alike. A script that reads the lists from its environment names one of
them in its command.

Example — `rsync` with one `--exclude=` per pattern:

```toml
actions = [{ exec = ["rsync", "-av", "--exclude=${specter.excluded}", "${specter.anchor}/", "/backup/"] }]
# argv = ["rsync", "-av", "--exclude=*.tmp", "--exclude=cache/**", "/srv/repo/", "/backup/"]
```

A literal **after** a multi-value placeholder (e.g.
`"--flag=${specter.excluded}-end"`) is not appended to each emitted
value — when at least one value emits, the trailing literal becomes its
own standalone argv slot. Place per-value suffixes inside the prefix or
use a wrapper script.

## `${env.*}`

Substitutes the operator's own environment (sampled **once at startup**,
not per spawn). The reference is **strict**: a missing variable with no
default fails the run, and the log's error line names the watch and the
variable — Specter never silently renders the empty string for a
misconfigured TOML. Opt into lenient explicitly with a `:-` default.

| Form                          | Behaviour                                                 |
|-------------------------------|-----------------------------------------------------------|
| `${env.HOME}`                 | strict: unset ⇒ the run fails                             |
| `${env.HOME:-/tmp}`           | unset ⇒ render `/tmp`                                     |
| `${env.HOME:-}`               | unset ⇒ render empty string (explicit lenient opt-in)     |

Names must match `[A-Za-z_][A-Za-z0-9_]*`; defaults are frozen literals
(no nested placeholders). The daemon reads its environment once, at
start — a reload does **not** read it again. Use `${env.<NAME>}` only when
the operator-side env genuinely doesn't change at runtime.

## Child environment

The spawned child receives a `SPECTER_*` set in addition to the
inherited parent environment.

| Variable                | Value                                                                |
|-------------------------|----------------------------------------------------------------------|
| `SPECTER_PATH`          | mirrors `${specter.path}`                                            |
| `SPECTER_RELATIVE_PATH` | mirrors `${specter.relative}`                                        |
| `SPECTER_ANCHOR`        | mirrors `${specter.anchor}`                                          |
| `SPECTER_PARENT`        | mirrors `${specter.parent}`                                          |
| `SPECTER_WATCH`         | mirrors `${specter.watch}`                                           |
| `SPECTER_TIME`          | mirrors `${specter.time}` (the same instant: read once per command)  |
| `SPECTER_EXCLUDED`      | mirrors `${specter.excluded}` (newline-separated, no trailing newline) |
| `SPECTER_CREATED`       | mirrors `${specter.created}` (newline-separated; filled where argv names a change list or the watch is per-file) |
| `SPECTER_DELETED`       | mirrors `${specter.deleted}` (newline-separated; filled where argv names a change list or the watch is per-file) |
| `SPECTER_MODIFIED`      | mirrors `${specter.modified}` (newline-separated; filled where argv names a change list or the watch is per-file) |
| `SPECTER_RENAMED_FROM`  | mirrors `${specter.renamed_from}` (newline-separated; filled where argv names a change list or the watch is per-file) |
| `SPECTER_RENAMED_TO`    | mirrors `${specter.renamed_to}` (newline-separated; filled where argv names a change list or the watch is per-file) |
| `SPECTER_EVENT_KIND`    | `file` where `SPECTER_PATH` is a file, `dir-subtree` where it is a directory |
| `SPECTER_FORCED`        | `0` or `1` — `1` where `max_settle` ran the command before the tree settled; `watch_fired`'s `forced` says what last changed |
| `SPECTER_CORRELATION`   | this command's number, rising; a line about a command no run awaits names it (`correlation`) |
| `SPECTER_DIFF_PATH`     | a file listing the run's changes (below), set where the lists are filled; one file for all the run's commands, removed when the last of them ends |

The diff file holds one change a line, tab-separated: its kind
(`created`, `deleted`, `modified`, or a rename as a `renamed_from` line
and a `renamed_to` line), its path from the directory the command runs
in, and its inode number. The run's commands share the file, and one that
moves, changes or removes it does so for those after it: copy it first. A
daemon killed while a run goes on leaves the file in its temp directory,
as `specter-<its pid>-….diff`. A name holding a newline or a tab breaks
both this file's lines and the lists' variables. On Linux the kernel
refuses a command one of whose variables passes 128 KiB: the run fails
(`unstarted(errno=7)`), and so does each later one while its list stays
that long.

## Escape rules

- `$$` — a literal `$`. Use `$$$$` to pass `$$` through to a shell that
  wants to expand its PID.
- `${specter.<unknown>}` and `${env.<INVALID>}` — typo guards fire
  (fail-loud) only inside the explicit namespaces. `${specter.PATH}`,
  `${specter.}`, `${env.1FOO}` (digit-first), and unterminated
  `${specter.path` error during config validation.

## Pass-through

Anything that doesn't match `${specter.<name>}` or `${env.<NAME>}`
exactly — `$path`, `${specter}` (no dot), `${SPECTER.path}` (uppercase
prefix), `${HOME}` (no namespace) — is literal pass-through. The shell,
if any, sees those bytes unchanged.
