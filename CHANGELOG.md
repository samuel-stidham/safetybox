# Changelog

All notable changes to safetybox are recorded here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
versions follow [Semantic Versioning](https://semver.org/).

## [4.1.0] - 2026-12-19

A dependency refresh. Six direct modules moved to newer releases, and
one of them, age 1.4.0, now treats X25519 keys as legacy. No command,
flag, JSON output, or on-disk format changed, so no migration is
needed. No behavior a user can observe changed.

### Security

- age 1.4.0 marks X25519 keys as legacy because they are not
  post-quantum. Its release notes warn that files encrypted to such
  keys "could become retroactively decryptable in the future".
  safetybox seals every value to an X25519 key, and 4.1.0 keeps that
  key type.
- What this exposes is a copy of the vault file. The vault holds the
  sealed values, so whoever keeps a copy could decrypt them later,
  once a quantum computer can break X25519. The passphrase guards the
  identity file and adds nothing to the encryption of the values.
  safetybox has no server and no network code of its own. The file
  leaves the machine only when something copies it, such as a backup.
- The identity file is a different case. It is sealed with a
  passphrase through scrypt, and age 1.4.0 labels that encryption
  post-quantum.
- The key type stays because it is part of the on-disk format. A
  post-quantum key changes the recipient stored in the vault, every
  envelope, and the key in the identity file.
  [sanctuary](https://github.com/samuel-stidham/sanctuary), the Rust
  version, reads the same vault and identity file and uses X25519 keys
  only. safetybox has no post-quantum key option, and `rekey`
  generates another X25519 key.
- safetybox prints no warning about this. The warning in the age
  release notes comes from the `age` command, which safetybox never
  runs. The age library safetybox links prints nothing.

### Changed

- Direct dependencies: `filippo.io/age` v1.3.2 to v1.4.0,
  `modernc.org/sqlite` v1.62.0 to v1.64.0, `golang.org/x/sys` v0.50.0
  to v0.51.0, `golang.org/x/term` v0.48.0 to v0.49.0,
  `github.com/charmbracelet/lipgloss` v1.1.0 to v1.1.1, and
  `github.com/charmbracelet/log` v1.0.0 to v1.0.1. No indirect module
  changed, and none was added or removed.
- age 1.4.0 reads and writes the same formats for safetybox. The
  X25519 envelope, the scrypt-sealed identity file, and the scrypt
  work factor are unchanged. A vault and identity from 4.0.3 work with
  4.1.0, and the reverse also holds.
- `modernc.org/sqlite` v1.64.0 keeps the bundled SQLite engine at
  3.54.1 and changes the Go driver around it. The driver now scans
  rows through a faster path on Go 1.27 and opens connections without
  SQLite's connection mutex. It also sets SQLite's persistent flag on
  the statement that `rekey` and `migrate` prepare. None of this
  changes what safetybox stores or prints.
- The driver also reads a zero-length BLOB as empty bytes, where it
  read as nil before. safetybox never writes one. A vault edited to
  hold one in place of an envelope is still refused by `get`, `rekey`,
  and `migrate`. The error message is the same as in 4.0.3.
- `modernc.org/libc` stays at v1.80.1 and `modernc.org/memory` at
  v1.12.1. sqlite v1.64.0 is built against the same two versions as
  v1.62.0, so the hold from 4.0.1 stands.
- `golang.org/x/term` v0.49.0 only raises its `golang.org/x/sys`
  requirement. `golang.org/x/sys` v0.51.0 changes none of the calls or
  constants safetybox uses.
- `github.com/charmbracelet/lipgloss` v1.1.1 and
  `github.com/charmbracelet/log` v1.0.1 change no Go code. Each one
  marks its module path deprecated and names a v2 module at
  `charm.land` as the replacement. safetybox stays on the current
  paths, so `go get` now reports both modules as deprecated.
- `.golangci.yml` gains one exclusion. age 1.4.0 deprecates
  `GenerateX25519Identity` and `ParseX25519Recipient`, which safetybox
  calls to create a key and to parse the stored recipient. staticcheck
  SA1019 is silenced for those two functions and still reports every
  other deprecation. This is repository tooling and does not change
  the shipped binary.

## [4.0.3] - 2026-11-19

Five bug fixes, three of them with a security bearing. No command,
flag, JSON output, or on-disk format changed, so no migration is
needed. Usage errors are reworded, so a script that matched the old
`accepts 1 arg(s), received 2` text will not match the new one.

### Security

- `rekey` and `migrate` printed a tampered secret name unescaped. The
  error for a version they could not re-seal took the name from the
  vault file as stored. A name edited to hold a newline forged a log
  line, and one holding an escape sequence drove the terminal. A name
  the grammar does not allow is now quoted and escaped, in the reseal
  errors of both verbs and in the env name reconcile error of
  `migrate`. A valid name prints exactly as before. Editing the vault
  file needs write access to it. (#29)
- `exec` left a stale inherited variable in place when it skipped a
  secret for its value. A secret whose value holds a NUL byte was
  skipped with a warning, and a value the calling shell already held
  under that name stayed visible to the child, which could not tell it
  from the secret. The variable is now cleared, the way it already was
  for a metadata mismatch, and `exec` warns about the clearing only
  when it really held the variable. `reveal --env --format sh` now
  writes `unset NAME` for such a secret, and the fish format writes
  `set --erase NAME`. A reserved name such as `PATH` is never cleared
  or erased on any skip path, so the child and the sourcing shell keep
  the value they had. (#28)
- Usage errors repeated a stray argument. `init`, `passwd`, `rekey`,
  `migrate`, and `stale` take no arguments, and given one they quoted
  it back on stderr and in the JSON log. A value pasted in the wrong
  place is the usual way a secret reaches a command line. Every verb
  now reports only the count it accepts, as in `too many arguments:
  rekey accepts no arguments` and `too many arguments: set accepts 1
  argument`. An unknown verb name at the top level, such as
  `safetybox bogus`, is still echoed. (#26)

### Fixed

- `rekey` committed the vault to the new key and then failed the
  identity swap when `--identity` or `SAFETYBOX_IDENTITY` was not a
  clean path, such as one holding `absent/..`. The vault was left
  sealed to a key that sat in `identity.age.new`, and every read
  failed. The identity and vault paths from a flag or an environment
  variable are now cleaned once, so the load, the staging, and the
  swap agree on one spelling. The default paths were already clean. A
  vault left in this state by an earlier release recovers on the next
  read once the identity path is given in its clean form. (#25)
- `exec` failed for every command when one env-named secret was over
  the per-variable size limit. Linux refuses to start a program when a
  single `NAME=value` string is over 32 pages, which is 131072 bytes
  with 4 KiB pages, and the error did not name the secret. `exec` now
  skips such a secret with a warning that names it and gives the
  largest value the name can hold, and the rest inject. The check runs
  on Linux only, because other systems limit the total size and not
  each string. The total size limit still applies. (#27)

### Changed

- The README now points to
  [sanctuary](https://github.com/samuel-stidham/sanctuary), the Rust
  version of safetybox. Both are developed and actively maintained
  side by side by the same author.
- The documentation moved out of this repository to
  [safetybox-docs](https://github.com/samuel-stidham/safetybox-docs),
  which is served at
  <https://samuel-stidham.github.io/safetybox-docs/> and covers
  safetybox and sanctuary together. The pages under `docs/` are gone
  and the README links to the site. The logo files stay in
  `docs/assets/`. The linting policy now lives as comments in `.golangci.yml`.

## [4.0.2] - 2026-11-18

A one-line fix to an error message. No command, flag, JSON output, or
on-disk format changed, so no migration is needed.

### Fixed

- `safetybox migrate` printed the "identity may not match this vault"
  advice twice when it met an envelope it could not decrypt. The
  reseal callback attached the hint and so did the command around it.
  The hint is now attached once however many layers ask for it, which
  also guards the other commands against the same repeat. Both
  migrate paths are covered: the format upgrade and the
  repair of values stranded in the old frame. The error still wraps
  the same sentinels, so only the repeated text is gone.

## [4.0.1] - 2026-11-17

A dependency and toolchain refresh. Every module in `go.mod` moved to
its latest release, with one deliberate exception noted below, and
the project now builds with Go 1.27. No command, flag,
output, or on-disk format changed, so no migration is needed.

### Security

- `golang.org/x/crypto` moved from v0.52.0 to v0.59.0. govulncheck
  reported four advisories against the old version at the module
  level: GO-2026-6355, GO-2026-6354, GO-2026-6303, and GO-2026-5932.
  They sit in the `ssh` and `openpgp` packages, which safetybox never
  imports, so no shipped code path was affected. The scan now reports
  none of them.
- The move to Go 1.27 clears GO-2026-6859, a `net/http` server race
  in the Go 1.26.10 standard library. safetybox runs no HTTP server,
  so this was also never reachable.

### Added

- Dependabot now watches the Go modules and the GitHub Actions. It
  opens one grouped pull request a week for each against `develop`.
  Its commits use the chore type, which cuts no release tag, so
  dependency updates ship with the next release that has a changelog
  entry. `modernc.org/libc` and `modernc.org/memory` are excluded,
  for the reason given under Changed. This is repository tooling and
  does not change the shipped binary.

### Changed

- Direct dependencies: `filippo.io/age` v1.3.1 to v1.3.2,
  `modernc.org/sqlite` v1.53.0 to v1.62.0, `golang.org/x/sys` v0.45.0
  to v0.50.0, `golang.org/x/term` v0.43.0 to v0.48.0, and the
  test-only `github.com/stretchr/testify` v1.11.1 to v1.12.1.
  memguard, cobra, charmbracelet log and lipgloss, and `creack/pty`
  were already current.
- Indirect dependencies followed, including `github.com/spf13/pflag`
  v1.1.0, `github.com/awnumar/memcall` v0.5.0, and the charm terminal
  stack. `github.com/clipperhouse/displaywidth` and
  `github.com/clipperhouse/uax29/v2` are new indirect modules pulled
  in by that stack. testify dropped `go-spew` and `go-difflib` and
  swapped `gopkg.in/yaml.v3` for `go.yaml.in/yaml/v3`.
- `modernc.org/libc` is held at v1.80.1 and `modernc.org/memory` at
  v1.12.1 instead of their latest releases. `modernc.org/sqlite`
  v1.62.0 is built against exactly those versions, and a mismatched
  libc is unsupported.
- safetybox now builds with Go 1.27. The `go` directive moved from
  `1.26` to `1.27.0`, and `GO_VERSION` in the Makefile and the CI
  toolchain match. Building from source, including `go install`, now
  needs Go 1.27 or later. The release binaries are unaffected.

## [4.0.0] - 2026-08-04

A presentation release. Stderr diagnostics moved to styled, leveled
log records through charmbracelet/log. Scripts that matched the old
`warning:` prefix or the plain `Error:` line will not match the new
records. That changes the output contract, so this is a major
version. The module path moves to
`github.com/samuel-stidham/safetybox/v4`, which Go requires for a v4
release. The on-disk formats and the JSON on stdout are unchanged,
so no migration is needed.

### Security

- The sensitive-key log backstop was exact and case-sensitive, so
  `Password`, `TOKEN`, and `api_key` passed through unredacted. The
  match is now ASCII-case-insensitive and covers compound keys:
  `api_token`, `client_secret`, `DB-Password`, and `ApiToken` all
  redact, and `key` joins the denylist. A whole key, a delimited
  final segment, or an uppercase camelCase hump matches, never a bare
  substring. Operational keys such as `identity_path` keep rendering.
  Lowercase concatenations carried no separator or hump, so `apikey`,
  `authtoken`, `secretkey`, `privatekey`, `privkey`, and `sshkey`
  passed unredacted. They join the denylist as words, alongside
  `passwd`, `credential`, `credentials`, and `creds`, which were
  absent entirely.

### Added

- Styled log output through charmbracelet/log. Warnings and status
  lines on stderr carry leveled badges and structured key=value
  fields. Color follows the terminal and disappears in pipes.
  `--log-json` keeps the stdlib JSON format, and redaction of secret
  material holds on every path.
- Debug records behind `--verbose`: vault opens, identity unlocks,
  advisory locks, newest-version resolutions, batch decrypt
  summaries, and child environment builds.
- A styled help screen. Section headings render in bold yellow,
  command names and flag specs in green. Piped help gains no styling
  bytes, and subcommand help stays byte-identical to stock cobra.
- A pure-ASCII banner replaces the quadrant-glyph logo, which rendered
  unevenly across monospace fonts. The art tints through a
  magenta-to-orange gradient on capable terminals.

### Changed

- The default log level moved from Warn to Info, so status lines such
  as `passphrase changed` stay visible without `--verbose`.
- Stderr diagnostics dropped their `warning:` prose prefix. The WARN
  badge carries that meaning now.
- Fatal errors log as a styled ERRO record instead of a plain `Error:`
  line.
- `init` no longer prints a five-line all-caps backup block. One
  INFO record and one WARN record carry the same instruction.
- `migrate` no longer states the repaired count in prose. The
  repaired record carries it as a `count` attribute.
- `github.com/charmbracelet/log` v1.0.0 and
  `github.com/charmbracelet/lipgloss` v1.1.0 are direct dependencies
  now.

### Fixed

- `--log-json` now holds when the command line itself is malformed.
  The logger that reports a flag-parse failure installs before the
  flags are read. `safetybox --log-json --bogusflag` therefore
  reported the error as styled text in a stream the caller asked to
  keep JSON. A dry-run parse through cobra's own routing now recovers
  the flag first. The exec boundary is respected: a `--log-json`
  among the child command's arguments never switches safetybox's own
  logs.

## [3.0.1] - 2026-07-30

### Security

- A terminating signal at a no-echo prompt no longer echoes what you
  type. `signal.Notify` suppresses the default termination for every
  signal it registers, and the handler only restored the terminal, so a
  `SIGTERM` turned echo back on while the prompt kept reading. The rest
  of the secret or passphrase went to the terminal and the run still
  exited 0. The handler now restores the terminal and exits through
  `memguard.SafeExit`. `SIGHUP` and `SIGQUIT` join the set, so neither
  leaves a shell with echo off.
- A secret can no longer carry an env name that decides what code runs.
  `PATH`, `IFS`, `ENV`, `BASH_ENV`, `SHELL`, `SHELLOPTS`, `BASHOPTS`,
  `CDPATH`, `GLOBIGNORE`, `PROMPT_COMMAND`, `PS4`, and anything starting
  with `LD_` or `DYLD_` are refused by `set` and refused again by `exec`
  and `reveal` at injection. A row can be forged without the passphrase,
  because sealing needs only the stored public recipient, so the second
  check is the one that matters. Injecting `PATH` or `LD_PRELOAD` meant
  code execution in every `exec` child and in any shell sourcing
  `reveal --format` output.
- A vault path containing `#` or `?` no longer relocates the database.
  The DSN concatenated the path, and SQLite opens it with
  `SQLITE_OPEN_URI`, so it ended the filename at the first `#` and began
  the query at the first `?`. The real database was created elsewhere at
  the process umask, world readable, while the 0600 file safetybox made
  stayed an empty decoy that `LoosePermissions` then reported clean. The
  same parse silently dropped `_txlock=immediate`, so concurrent writes
  failed with raw `SQLITE_BUSY`. The path is now escaped into the URI.
- `exec` no longer parses flags after the child command. A trailing
  `--vault`, `--identity`, or `--passphrase-file` bound to safetybox
  instead of the child, so a wrapper shaped like
  `safetybox exec cmd "$@"` let its caller choose which vault was read.
  The child also lost those arguments.
- A `set` racing a `rekey` no longer seals to the retired recipient.
  The recipient was read before the write transaction, so a `set` that
  blocked on rekey's lock inserted a version sealed to the key rekey had
  just replaced. Rekey's reseal loop had already passed that row, so no
  live identity could open it and the write reported success. The
  recipient is now read inside the writing transaction. Writing a secret
  still never asks for the passphrase.
- A skipped secret no longer leaves a stale value behind. A batch verb
  skips a secret whose metadata no longer matches its sealed value,
  which the docs called fail-safe. It was not: `exec` starts from the
  parent environment, so a variable already set stayed visible to the
  child, and a sourcing shell kept its own value. `exec` now removes the
  variable, and the shell formats emit `unset NAME` or
  `set --erase NAME`. A name another secret legitimately supplies is
  left alone.

### Fixed

- `migrate` now repairs a value left in the old format, closing #10. A
  2.x binary racing a migration commits a version 1 frame the moment the
  migration lands, because it checks the format only when it opens the
  vault and takes no part in the migrate lock. Every later read of that
  value failed with a tamper-shaped error, and a second `migrate`
  refused because the vault was already current, so nothing could fix it
  short of retyping the secret. `migrate` now rescans an already-current
  vault and re-seals any old frame it finds. Only a genuine version 1
  frame is repaired, so corruption still fails loudly.
- A read of such a value now says what happened, the other half of #10.
  The refusal named no cause and read like tampering. It now reports
  that an older safetybox most likely wrote the value, and points at
  `migrate`.
- A timestamp column holding a value no safetybox writer produces now
  names the secret and the column, closing #13. An `expires_at` flipped
  to an empty string aborted reads with a bare "parse stored time", so
  an operator could not tell which row was edited. The whole-batch
  failure is unchanged, because corruption must not be quietly skipped.
- Addresses and secret names are quoted in errors and warnings, closing
  #14. A name carrying a newline rendered as its own output line, which
  a vault-write edit could use to fake a warning. All 14 sites in the
  envelope package and the cmd layer's name interpolations now escape.
- The advisory lock files are opened with `O_NOFOLLOW`, the first half
  of #12, so a symlink planted at the `.lock` path cannot redirect the
  file safetybox creates.
- `migrate` refuses a missing vault before taking its lock, the second
  half of #12. Locking first left a stray empty `vault.db.lock` that
  nothing removed. Deleting it afterwards is not an option, since
  removing lock files reopens the fresh-inode race the design avoids.

### Changed

- `docs/security.md` no longer claims the identity loader refuses a
  loose file "the way ssh refuses a loose private key". The check reads
  mode bits, and a POSIX or NFSv4 ACL can grant another user read access
  while the mode still reads 0600. The narrower claim is now stated,
  along with how to check for it.
- `docs/security.md` documents the advisory locks' one known limit,
  which is #11. The lock is keyed by path, so a symlink, a relative
  path, a trailing slash, and a case variant all converge, while two
  hardlinks to one file derive two locks and both runs proceed. Keying
  to the inode would mean flocking the database and mixing flock with
  SQLite's own POSIX locks, a platform risk not worth taking for a
  single-user tool where the aliasing is self-inflicted. Tests now pin
  both the convergence and the limit.

## [3.0.0] - 2026-07-23

A format release. It seals each secret's env name and expiry into the
envelope, so a vault-write attacker who edits those columns without the
value is caught on the next read. That changes the on-disk format, so
this is a major version, and an existing vault needs a one-time
migration. The module path moves to
`github.com/samuel-stidham/safetybox/v3`, which Go requires for a v3
release.

### Added

- A `migrate` command. It re-seals every secret into the version 2
  envelope, binding the env name and expiry into each value, then bumps
  the format. It needs the passphrase, because re-sealing decrypts each
  value, and it accepts `--passphrase-file`, including a process
  substitution like `(secret-get name | psub)`. The identity and the
  recipient do not change.

### Changed

- The envelope format is version 2. Each envelope carries a version
  tag, the address, and the secret's env name and expiry. A read
  returns the env name and expiry and compares them to the plaintext
  columns. A version 1 envelope is refused, which blocks a downgrade to
  the older unbound frame.
- On a metadata mismatch, an explicit read (`get`, `reveal <name>`)
  fails. A batch verb (`exec`, `reveal --env`, `reveal --prefix`) skips
  the one secret with a warning and delivers the rest. This keeps one
  stale secret from denying an entire `exec` run.
- Bug and security tracking moved to GitHub issues. `docs/roadmap.md`
  is closed and kept as a record of the earlier review items.

### Security

- The env name and expiry are bound into each version's envelope. A
  vault-write attacker who edits either column without re-sealing the
  value is caught on the next read, because re-sealing needs the
  plaintext they do not have. An attacker who re-forges the whole
  envelope with a chosen value and matching metadata still passes,
  which is the documented limit of keyless writes. Version state and
  deletion are not bound, because the operations that change them hold
  no plaintext to re-seal.
- Every explicit read refuses a valid-but-empty `env_name` column, a
  tamper state the store never writes. `reveal <name>` previously
  printed the value under that one state while `get` refused it. The
  check now runs on `get` and `reveal <name>` alike, so the plaintext
  verb no longer fails open on a metadata edit.

### Fixed

- migrate serializes against another migrate on the same vault through
  an exclusive `vault.db.lock`. A second run refuses up front instead of
  blocking on the database write lock. On a large vault that block would
  time out with a raw busy error. This mirrors the identity lock rekey
  and passwd use.
- The metadata tamper error names the specific mismatch, the env name or
  the expiry, instead of repeating the summary phrase. That makes an
  explicit-read failure easier to scan.
- `Seal` checks its framed fields, the address, env name, and expiry, in
  a fixed order. A newline in more than one field now names the first
  such field deterministically, where a map range randomized it before.
- migrate's refusal of a recipient-swapped vault now carries the same
  guidance the read verbs give, naming the tampered-vault,
  interrupted-rekey, and wrong-identity causes. It previously printed
  the bare sentinel.

### Upgrading

- A vault from safetybox 2.x opens under 3.0.0 only after
  `safetybox migrate`. Update the binary, then run migrate once. It
  re-seals every envelope in one transaction and bumps the format, so a
  crash mid-migration rolls back and leaves the old vault intact. Back
  up the vault file first.
- Stop anything else that touches the vault before you migrate,
  especially a script or cron job still running the old binary. A 2.x
  `set` racing the migration can strand a version the new format cannot
  read. The next read of that secret then fails with a tamper-shaped
  error. Re-set the secret to repair it.

## [2.0.1] - 2026-07-23

### Added

- A pseudo-terminal test for the no-echo prompt, closing the last
  low-priority roadmap item. It asserts echo is off while the prompt
  reads, the returned line is exact, and the terminal state is
  restored. It adds `github.com/creack/pty` as a test-only dependency,
  which never reaches the shipped binary. CI now runs the suite on a
  macOS runner too, so the darwin termios paths run at runtime, not
  only cross-compiled.

### Security

- The shared wiping reader now also zeroes the unused capacity of the
  slice it returns on a successful read. A reader may leave scratch
  bytes past the count it reports, and for secret input that scratch
  could be plaintext. The readers in use never do this, so the change
  is defense in depth, matching the wipe the error path already does.
- The wiping reader guards its buffer growth against integer overflow.
  A pathologically large input now fails with a clear error instead of
  a panic in `make`. No input a real machine can hold reaches this
  bound, so this matters only to a hypothetical 32-bit build.

## [2.0.0] - 2026-07-22

A security-review release. Several adversarial two-reviewer passes
hardened it. The first found seventeen issues, and later passes over
the v2 changes and the whole release found more. This release fixes
every code-level finding and records the rest on the roadmap. Four
changes alter observable behavior, so this is a major version. The
breaking changes are `exec` exit codes for signal deaths, the
`reveal --json` shape for binary values, the meaning of an empty
`--expires`, and a new refusal when the vault recipient does not
match the identity. The module path also moves to
`github.com/samuel-stidham/safetybox/v2`, which Go requires for a v2
release.

### Added

- Clearing an expiry or an env name. An empty value passed to
  `--expires` or `--env-name` now removes the attribute. Before, an
  empty `--expires` was a silent no-op, and an expiry could never be
  removed at all.
- Base64 output for binary reveal values. A `reveal --json` value that
  is not valid UTF-8 is now base64-encoded and marked with an
  `encoding` field, so a consumer recovers the exact bytes. Before, the
  invalid bytes were replaced with U+FFFD.
- A vulnerability scan in the toolchain. `make vuln` runs a pinned
  govulncheck, the CI test step runs under the race detector, and CI
  gained a govulncheck step.
- A full tutorial and a documentation index under `docs/`. The tutorial
  runs every command in order and covers moving a vault between
  machines.
- A roadmap under `docs/roadmap.md` that tracks the security items the
  review left open for a later release.

### Changed

- `make test` now runs the fast suite for the local loop, and
  `make test-race` runs the same tests under the race detector with
  cgo on. CI runs `make test-race`.
- Lint suppressions moved out of the code. The two gosec G204
  exceptions live in `.golangci.yml` as anchored per-file rules, each
  justified in `docs/linting.md`, and no inline `nolint` comments
  remain.
- The documentation matches the shipped behavior. The security model,
  command reference, tutorial, and configuration guide describe the
  identity lock, the ambiguous-commit handling, and the wiping
  readers. The security model also documents that a vault-write
  attacker can forge a secret's value, which the roadmap's
  authenticated-contents item will address. The command reference
  scopes the recipient guard to the verbs that read the vault, so
  passwd no longer appears under it. The configuration guide documents
  the identity file's `.bak`, `.new`, and `.lock` siblings. The README
  and the security model drop their 1.0-era status text.

### Security

- Read verbs verify the vault recipient against the loaded identity. A
  vault-write attacker could swap the stored recipient so later writes
  seal to their key. safetybox now refuses on a mismatch, so the swap
  surfaces on the next read, even for versions that still decrypt under
  the old key. The write path holds no identity by design, so this is
  detection on read, not prevention at write time.
- A loose vault now warns. safetybox checks the vault file, its
  directory, and the WAL siblings on every run. It warns on stderr when
  any of them grant group or world access. The identity file is still
  refused outright, because it gates key material.
- Decrypted plaintext copies are wiped sooner. `secret.Value` gained a
  `Destroy` method. The reveal, exec, get, set, and rekey paths now call
  it as soon as the value is used, so a copy no longer lingers on the
  heap for the whole run.
- A signal now wipes the identity enclave. `main` installs a memguard
  interrupt handler and routes fatal exits through `SafeExit`, so a
  Ctrl-C during a decrypt scrubs the key before the process exits.
- Every reader that touches secret material wipes each buffer it
  outgrows: the value and passphrase readers, the envelope decrypt
  path, the identity loader, and the interactive prompt, which now
  uses its own no-echo reader instead of `term.ReadPassword`, whose
  line buffer grows without wiping. A failed read wipes its partial
  buffer, including any reader scratch space, and returns nothing. Only
  a bare `io.EOF` counts as end of input, so a wrapped EOF can never
  pass truncated data off as a successful read.
- The interactive prompt restores the terminal on a signal. A Ctrl-C
  during a passphrase entry used to leave the shell with echo disabled,
  because the interrupt handler exited before the deferred restore ran.
- The identity lock resolves symlinks before deriving its path, so two
  spellings of one identity, such as a symlink alias, serialize against
  each other instead of taking two independent locks.
- rekey and passwd now hold an exclusive lock beside the identity file
  for their whole run. Two interleaved rekeys could delete each other's
  staged key and leave the vault sealed to a key that no longer exists
  anywhere. The second run now refuses up front instead.
- A rekey whose commit errors keeps its staged identity. SQLite can
  report a commit error after the commit became durable in the WAL,
  and deleting the staged key then would destroy the only key able to
  read the re-encrypted vault. The error now says to test which key
  opens the vault before deleting either.

### Fixed

- `exec` no longer fails for every command when a single env-named
  secret holds a NUL byte. The offending secret is skipped with a
  warning that names it, and the rest inject.
- A child killed by a signal now exits 128 plus the signal number, not
  255, so a supervisor reads a signal death correctly.
- JSON output no longer exits 0 after a failed stdout write. A full disk
  or a broken pipe returns a write error instead of silently truncating
  the output.
- A half-created vault, the shape a crashed `init` leaves, now reports a
  recovery hint instead of a raw SQL error about a missing table.
- `delete` guards its update against a concurrent delete or purge, so a
  race cannot overwrite the first tombstone's timestamp.
- The `purge` help and the security model now state that a purged secret
  keeps its name in the vault forever.
- A locked or unreadable vault no longer reports as half-created. Open
  reserves the corrupt-vault hint for a missing table or version row,
  and passes operational errors through unwrapped.
- The loose-permission warning now says group or world can access the
  vault, rather than read it. The check flags any group or world bit,
  not only read.
- The module installs at v2. The path now carries the `/v2` suffix that
  Go's semantic import versioning requires. So `go install` and the
  module proxy accept the v2.0.0 tag. The Makefile `PKG` variable, the
  gci import prefix, and the install commands in the README and the
  tutorial carry the suffix too.
- rekey re-encrypts one version at a time instead of holding every
  envelope in memory at once, and prepares its per-version fetch once
  rather than re-parsing it each iteration. This bounds its memory use
  on a large vault.
- CI bumps `actions/setup-go` to v7, moving that step off the deprecated
  Node 20 runtime onto Node 24.
- The vault's exported methods now accept a `context.Context` from the
  caller instead of building their own. This is an internal refactor with
  no behavior change.
- The identity lock reports a filesystem without `flock` support as an
  environment error, instead of claiming another rekey or passwd is
  running. Only a genuine `EWOULDBLOCK` reports contention.
- The no-echo prompt builds on the whole BSD family, not darwin alone.
  The termios constants live in a build-tagged file covering darwin,
  dragonfly, freebsd, netbsd, and openbsd. CI now cross-compiles for
  darwin, so a platform-specific build break surfaces before release.
- rekey no longer reports a false failure when a concurrent read verb
  heals the identity swap. A missing staged key with the identity
  already in place is treated as the swap having completed.
- passwd and rekey on a machine with no config directory now point at
  `safetybox init`, instead of reporting a raw error about a missing
  lock file.

## [1.2.0] - 2026-07-12

### Added

- A version that survives `go install`. Binaries built without the
  ldflags injection now fall back to the module version in the build
  info, so a tagged install reports its tag instead of `dev`.
- Every build path reports the same v-prefixed version. goreleaser
  used to strip the v that git describe and the build info keep, so a
  release archive said 1.2.0 while every other install said v1.2.0.
  All paths now agree on v1.2.0.
- A SAFETYBOX banner and the version at the top of the root help, so
  running the bare command shows what is installed.
- `safetybox --version` continues to print the plain version line.

### Security

- Rekey can no longer destroy the only working key. A rekey that
  committed the vault to its staged key and crashed before the
  identity swap used to leave a trap: the next rekey deleted the
  staged file as stale and every secret was lost forever. Rekey now
  compares the vault's stored recipient against the loaded identity
  before touching anything, refuses when they differ, and names the
  staged file as the live key with recovery steps. A staged key that
  cannot be inspected is reported as its own error rather than as
  absent. Read verbs in that state now hint at the interrupted rekey
  instead of failing with a bare decrypt error.
- The staged identity and the rekey swap are now durable. `Write`
  fsyncs the containing directory after creating a file and the
  post-rekey rename pair is followed by a directory fsync, so a power
  loss can no longer separate the vault from its key.
- `reveal --prefix` and `list` now match whole name segments.
  `projects/myapp` no longer selects the sibling
  `projects/myapp-legacy`, which a raw leading-substring match would
  decrypt and print.
- A blocked WAL scrub is now detected and reported. The checkpoint
  after `purge` and `rekey` reads the pragma's busy result instead of
  discarding it, and both verbs warn on stderr when another process
  pinned the log, instead of silently claiming the old ciphertext was
  destroyed. The warning names the concurrent reader only when the
  checkpoint was actually blocked. Any other failure prints the real
  error, so an I/O or permission problem is not misattributed to
  another process.
- The logger's redaction backstop also covers `password` and `token`
  keys.

### Fixed

- `passwd` now heals an interrupted rekey like every other verb,
  instead of reporting the identity missing and suggesting `init`.
- A failed identity write now removes its partial file, and `passwd`
  clears a stale temp sibling left by a crash, so neither wedges every
  retry on "already exists".
- Two invocations racing the interrupted-rekey heal no longer make
  the loser fail after the winner already fixed things.
- A missing identity in a loose directory reports "run init first"
  before complaining about directory permissions.
- A `passwd` failure after the new passphrase is already live now
  says so, instead of implying the old passphrase still works.
- `reveal <name> --format sh` fails loudly when the named secret has
  no usable env name, instead of exiting 0 with empty output under an
  eval. Filter selections still skip with a warning.
- `reveal --format` and `exec` warn when two secrets share an env
  name, since the later value silently wins.
- `exec` now skips, with a warning, legacy env names that are not
  valid variable names, instead of injecting malformed entries into
  the child environment.
- `reveal` rejects `--json` combined with `--format sh|fish` instead
  of silently ignoring it, and warns when a value is not valid UTF-8
  and JSON output cannot carry it byte for byte.
- The `set` value prompt no longer reports its errors as passphrase
  errors.
- `exec` and `reveal` now share one batch decrypt path with a single
  expiry rule, so the two verbs cannot drift apart.

## [1.1.0] - 2026-07-12

### Added

- Batch reveal. `reveal` now accepts several names, `--env` for every
  secret with an env name, and `--prefix` for every secret under a
  name prefix. The whole batch decrypts with one passphrase read.
- Shell output for reveal. `--format sh` and `--format fish` emit
  quoted assignment lines ready to source into a session, so shell
  startup and direnv can load secrets in one invocation. Secrets
  without a usable env name are skipped with a warning.
- Single-name reveal output now includes envName when the secret has
  one. The one-object output shape is otherwise unchanged.
- Command documentation in `doc.go`, so pkg.go.dev renders a full
  overview with the verb table and the security model.

### Security

- `reveal --prefix` and `list`/`stale` now match by exact,
  case-sensitive prefix. The previous LIKE match treated `_` and `%`
  in a name as wildcards and folded ASCII case, so a prefix built
  from a name containing `_` could decrypt and print secrets the
  caller never selected.
- `purge` and `rekey` now actually destroy old ciphertext. The vault
  enables SQLite `secure_delete` and checkpoints the write-ahead log
  after each, so erased envelopes and pre-rotation envelopes no
  longer linger in free pages or WAL frames. The vault holds a single
  connection, so the checkpoint always truncates the log rather than
  being blocked by another pooled connection.
- The redaction wall is now total. `secret.Value` implements
  `fmt.Formatter` so numeric verbs like `%d` redact, and holds its
  bytes behind a pointer so a Value in another struct's unexported
  field renders as an address, not plaintext, under fmt reflection.
- The identity write is now crash-safe. `Write` fsyncs the file and
  `Replace` fsyncs the directory, so a crash cannot leave the sole
  private key zero-length or missing.
- Identity load no longer wraps the age parse error, which could
  carry fragments of decrypted file content into a printed error.
- The identity's containing directory is refused if group- or
  world-accessible, on both write and load, matching the file check.
- `--passphrase-file` is refused when it is a regular file with
  group or world permission bits. Process-substitution streams are
  still accepted.
- The structured logger redacts any attribute keyed `passphrase`,
  `value`, `plaintext`, `identity`, or `secret` as a backstop.

### Fixed

- `disable` can no longer resurrect a version that a concurrent
  `purge` destroyed between its check and its update.
- An interrupted `rekey` that left the identity at its `.new` sibling
  now self-heals on the next read instead of reporting the identity
  as missing and suggesting `init`.
- A failed `init` self-test removes the identity and vault it created
  so a re-run is not wedged on "already exists."
- `init` no longer treats a permission error while probing for an
  existing identity as permission to create one.
- `--env-name` is validated as a shell identifier at `set` time,
  rather than only warned about when `reveal --format` runs.
- `Value.Expose` documents that the returned slice aliases internal
  storage, and the decrypted envelope payload is wiped after use.
- Vault write transactions take an immediate lock, avoiding a
  spurious busy error when two invocations write concurrently.
- `rekey` now surfaces a real error if it cannot clear a stale staged
  identity, instead of swallowing it and failing later with a
  confusing "already exists" from the identity write.
- `rekey` can no longer lock the vault. The post-commit WAL checkpoint
  in `purge` and `rekey` is now best effort, so a checkpoint failure
  after a committed rekey no longer looks like a rekey failure and no
  longer makes the caller discard the new identity. Discarding it
  would have left the vault re-encrypted to a key that was just
  deleted. The unscrubbed WAL frames are reclaimed by the next
  checkpoint.

## [1.0.1] - 2026-07-12

A documentation wording pass. reveal has always printed plaintext on
purpose, and the docs now say so consistently instead of implying
that nothing ever reaches the terminal.

### Changed

- The README and this changelog now scope the encryption guarantee
  to storage. There is no unencrypted storage mode. `reveal` is named
  as the single verb that prints plaintext, and everything else
  redacts.

### Fixed

- The `secret.Value.Expose` doc comment claimed `get` was a call
  site. It never was. The comment now lists the real ones: the
  reveal output, the exec environment, the envelope seal path, and
  the init self-test.

## [1.0.0] - 2026-07-12

The first release. A single-user, CLI-first secrets manager for
*nix. Values are sealed in age envelopes, metadata lives in SQLite,
and there is no plaintext storage mode.

### Added

- Full verb set: `init`, `set`, `get`, `reveal`, `show`, `list`,
  `stale`, `disable`, `delete`, `purge`, `exec`, `passwd`, and
  `rekey`.
- Asymmetric model. The vault stores the public recipient, so writes
  never need the private identity or a passphrase.
- Versioned secrets. Updates append, version numbers are monotonic
  and never reused, and rotation keeps an overlap window unless
  `--revoke-previous` is passed.
- Address binding. Every envelope carries its canonical
  `api/v1/<name>/<version>` address and decryption fails if the
  ciphertext was moved or swapped.
- Type-enforced redaction. Plaintext lives in one type with one
  exit, and fmt, JSON, and slog all render `[REDACTED]`. `reveal` is
  the single verb that prints a value.
- Identity file encrypted with an scrypt passphrase, written 0600 in
  a 0700 directory, refused on loose permissions, and held in locked
  memory while in use.
- `exec` injects env-named secrets into a child process and
  propagates its exit code.
- Expiry as a staleness flag. Expired secrets warn and appear in
  `stale` but always resolve.
- `rekey` rotates to a fresh identity and re-encrypts every live
  version inside one transaction, keeping the old identity as a
  `.bak` sibling.
- Soft `delete` with revive-on-set, and irreversible `purge` behind
  a `--yes` confirmation.
- JSON output on every verb, pretty by default and compact with
  `--json`. Warnings and prompts go to stderr.
- XDG default paths with flag and `SAFETYBOX_*` environment
  overrides.
- CI with build, lint, test, and gitleaks gates, conventional-commit
  auto-tagging, and GoReleaser releases for Linux and macOS on amd64
  and arm64.
- Documentation set under `docs/` covering getting started, every
  command, configuration, the security model, architecture, and
  development.

[2.0.0]: https://github.com/samuel-stidham/safetybox/releases/tag/v2.0.0
[1.2.0]: https://github.com/samuel-stidham/safetybox/releases/tag/v1.2.0
[1.1.0]: https://github.com/samuel-stidham/safetybox/releases/tag/v1.1.0
[1.0.1]: https://github.com/samuel-stidham/safetybox/releases/tag/v1.0.1
[1.0.0]: https://github.com/samuel-stidham/safetybox/releases/tag/v1.0.0
