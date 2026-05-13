# lrm

`lrm` ("line remove") deletes a single line from a file. It exists primarily
to fix the SSH host-key conflict every developer hits eventually — the one
that emits:

```
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
...
Offending ED25519 key in /Users/me/.ssh/known_hosts:131
Host key verification failed.
```

Instead of opening `~/.ssh/known_hosts` in an editor, counting to line 131,
and deleting it, you let `lrm` do it. It does the one thing.

## Three modes

### 1. Path mode — `lrm <path>:<line>`

Delete a specific line from a file. Asks to confirm before touching anything.

```text
$ lrm /Users/me/.ssh/known_hosts:131
delete line /Users/me/.ssh/known_hosts:131? [y/N] y
deleted /Users/me/.ssh/known_hosts:131
```

Refuses to run without a tty (no piped `y` answers), so a misbehaving script
can't silently delete things.

### 2. Pipe mode — `<ssh-error> | lrm`

Pipe an ssh error in. `lrm` scans for the `Offending ... key in PATH:LINE`
banner and removes that line. No confirmation — the source *is* the evidence.

```text
$ ssh spotifybox.local |& lrm
deleted /Users/me/.ssh/known_hosts:131
```

`|&` (zsh / bash 4+) is shorthand for `2>&1 |`. ssh writes its banner to
stderr, so without one of those redirects the pipe is empty and `lrm` will
tell you so.

### 3. Run mode — `lrm -- <cmd>`

Let `lrm` run the command for you. It captures stderr+stdout, forwards them
to your terminal, and removes the offending line if it finds one. No shell
tricks required.

```text
$ lrm -- ssh spotifybox.local
@@@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@@@
...
Offending ED25519 key in /Users/me/.ssh/known_hosts:131
Host key verification failed.

lrm: deleted /Users/me/.ssh/known_hosts:131
```

Run mode is a **cleanup wrapper, not an ssh replacement** — it buffers output
until the child exits and does not give the child a tty. That's perfect for
fast-failing commands; it's the wrong tool for interactive sessions. After
`lrm --` has cleaned up, run the original command directly.

## Build & install

Requires Zig 0.16.x (uses the new `std.Io` interface).

```sh
zig build                                   # -> zig-out/bin/lrm
zig build test                              # run the tests
install -m 755 zig-out/bin/lrm ~/bin/lrm    # put it on $PATH
```

Use `install` rather than `cp` when replacing an existing binary on macOS —
the code-signing cache will SIGKILL a Mach-O that's been overwritten in place.
`install` writes a new inode and atomically renames it over the destination.

## Exit codes

| Code  | Meaning                                                                |
| ----- | ---------------------------------------------------------------------- |
| `0`   | Success — line deleted, `--help` printed, or wrapped command was fine  |
| `1`   | Expected runtime error — no offending line, delete failed, user said n |
| `2`   | CLI misuse — unparseable args, missing command after `--`, too many args |
| other | Run mode with no offending line: the wrapped command's exit code       |

## Implementation notes

- **`src/root.zig`** is a small library with three pure functions:
  `parsePathLine`, `findOffendingFromSshError`, `deleteLineFromFile`. Tested
  in the same file (`zig build test`).
- **`src/main.zig`** is a thin CLI that picks one of three modes and calls
  into the library. `main` takes a `std.process.Init` and uses the gpa,
  io, and parsed args provided by the runtime.
- Line removal goes through `std.Io.Dir.createFileAtomic` — an unnamed temp
  file is written, then atomically materialized over the target via
  `File.Atomic.replace`, so a crash mid-write can't corrupt `known_hosts`.
- Run mode uses `std.process.run`. It does not stream output; see the
  caveat above.

## License

MIT — do whatever.
