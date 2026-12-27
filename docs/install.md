# Install

```sh
make build               # cargo build --release
make install             # → $(BINDIR)/specter
make install-config      # seeds $(SYSCONFDIR)/specter.toml from etc/specter.example.toml
make install-all         # binary + config + host-OS service template (auto-detect)
```

> FreeBSD: use `gmake` (base `make` is BSD make). macOS and Linux: `make` is GNU make.

Individual service templates:

```sh
make install-systemd     # $(SYSTEMD_DIR)/specter.service
make install-launchd     # $(LAUNCHD_DIR)/io.specter.plist
make install-freebsd     # $(PREFIX)/etc/rc.d/specter
```

Each command prints the platform-specific follow-up (`systemctl daemon-reload`,
`launchctl bootstrap`, `service specter start`).

## Variables

Standard GNU-style overrides honored throughout:

| Variable          | Default                                              |
|-------------------|------------------------------------------------------|
| `PREFIX`          | `/usr/local`                                         |
| `BINDIR`          | `$(PREFIX)/bin`                                      |
| `SYSCONFDIR`      | `$(PREFIX)/etc` (Linux, FreeBSD) · `~/.config/specter` (macOS) |
| `SYSTEMD_DIR`     | `$(PREFIX)/lib/systemd/system` (Linux) · set `/etc/systemd/system` for admin-owned |
| `LAUNCHD_DIR`     | `~/Library/LaunchAgents` (macOS user) · `/Library/LaunchDaemons` (macOS system) |
| `LAUNCHD_DOMAIN`  | `gui/$(id -u)` (macOS user) · `system` (macOS system) |
| `DESTDIR`         | empty (staging-prefix for packaging)                 |
| `SPECTER_USER`    | invoking user (`$SUDO_USER` under sudo)              |
| `SPECTER_GROUP`   | invoking user's primary group                        |
| `SPECTER_LOG_DIR` | `~/Library/Logs` (macOS) · `/var/log` (others)       |

`make help` prints the targets, and the values `PREFIX`, `DESTDIR`,
`BINDIR`, `SYSCONFDIR`, `SYSTEMD_DIR` and `LAUNCHD_DIR` resolve to for the
current invocation.

## macOS — user vs system scope

The defaults install at **user scope** — no `sudo` needed, plist lands in
`~/Library/LaunchAgents`, config in `~/.config/specter`, and
`launchctl bootstrap`/`bootout` use `gui/<uid>`. For a system install,
override explicitly with sudo:

```sh
sudo make install-launchd \
    LAUNCHD_DIR=/Library/LaunchDaemons \
    LAUNCHD_DOMAIN=system \
    SYSCONFDIR=/usr/local/etc
```

Linux and FreeBSD service installs are system-scope only.

## Service template behavior

All three templates run `specter run --config <path>` under the supervisor;
they share a common reload contract:

- **Reload** — `SIGHUP` re-reads the config file in-place. systemd's
  `ExecReload=` and FreeBSD's `service specter reload` both send SIGHUP.
  On launchd, `launchctl kill HUP gui/$(id -u)/io.specter` does the same
  (`system/io.specter` for a system install). `specter reload` does too,
  and answers a config the daemon refuses with why.
- **Restart on failure** — a daemon that stops on its own exits non-zero,
  as one that fails to start does. systemd: `Restart=on-failure` with 5s
  backoff. launchd: `KeepAlive=true`. FreeBSD: not restarted — the rc
  script runs the daemon under `daemon(8)` without its restart flag.
- **A daemon killed outright** — a crash or `kill -9` skips the daemon's
  own stop of its commands: systemd stops them with the service; under
  launchd and on FreeBSD each runs on to its own end.
- **Open files, on macOS** — the daemon may open as many as the kernel
  allows one process (`kern.maxfilesperproc`), and keeps one open for each
  entry it watches. On a Mac of 64 GB or more, one that watches some 200,000
  entries holds most of what the kernel has for every program
  (`kern.maxvnodes`), and another program may then fail to open a file
  (*Too many open files in system*).
- **Logs** — go to the supervisor's journal (systemd), the configured
  `StandardErrorPath` (launchd), or the file in `command_args -o ...`
  (FreeBSD). Where the config's [`[log]`](configuration.md#log) names a
  `path`, they go to that file instead. A command's output is not among
  them — see [Command output](configuration.md#command-output).
- **IPC socket** — the daemon binds `/run/specter/specter.sock`
  (systemd provisions the dir via `RuntimeDirectory=specter`),
  `/var/run/specter/specter.sock` (the FreeBSD rc script provisions it
  in `start_precmd` and passes `--socket`), or the fixed
  `/tmp/specter.sock` (launchd, macOS). Clients resolve the same path
  and need no flag; override with `--socket <path>` or `$SPECTER_SOCK`.

## Uninstall

```sh
make uninstall           # binary only
make uninstall-all       # binary + host-OS service template (config preserved)
make uninstall-config    # removes $(SYSCONFDIR)/specter.toml
```

`uninstall-all` deliberately leaves `$(SYSCONFDIR)/specter.toml` in place —
operator config is preserved across reinstalls.
