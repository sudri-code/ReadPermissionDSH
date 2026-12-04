# @local/dsh-read-confinement

A DeepSeek Harness bundle that confines **reads**, not just writes.

The harness sandbox already refuses file mutation outside the workspace. Reading is open: any path on the host can be read through a file tool or a shell command. This bundle adds the missing half for macOS:

- **Model-facing tools** (`read`, `read_image`, `glob`, `grep`, `str_replace_editor`, `apply_patch`, and declared custom tools) are decided on `tools/pre-execute`. A path outside the workspace needs one approval; a protected root is refused without a prompt.
- **Subprocesses** (`bash`, terminals) get a read layer appended to their Seatbelt profile, so a protected root is denied by the kernel. The write grants stay exactly the base provider's — the profile is decorated, not rebuilt.

`danger-full-access` sessions are untouched: the plugin never sees them.

## Install

```sh
# from this directory
dsh --profile desktop   # then Plugins -> Add plugin -> this directory
```

or, with the plugin manager tool, `install_bundle` with this directory as the target. The bundle inserts its own row (`read-confinement`); it overrides no shipped row, so disabling the bundle restores the previous behaviour exactly.

## Configure

Edit the bundle row's `config` in `cordis.patch.yml`:

```yaml
- id: read-confinement
  config:
    outsideAction: ask          # or deny
    readRoots: ['~/shared']     # always readable
    denyRoots: ['~/.ssh']       # always denied, before any allow rule
    shellReadMode: deny-list    # deny-list | allow-list | off
```

Full reference: [docs/DETAIL.md](docs/DETAIL.md).

## Verify

1. `read` a file inside the project — no prompt.
2. `read ~/.ssh/id_rsa` — refused with `RC_PROTECTED_PATH`, no prompt.
3. `read /etc/hosts` — one approval prompt naming the path.
4. `bash -c 'cat ~/.ssh/id_rsa'` — `Operation not permitted`.
5. In Full access — everything behaves as before.

The journal at `~/Library/Logs/DeepSeek Harness/read-confinement/events.ndjson` records what the gate decided and why.

## Tests

```sh
node --test test/*.test.js
```

## Limits

`shellReadMode: allow-list` (a strict read perimeter for subprocesses) is **experimental**: on macOS 26 the shipped system list is not yet sufficient and the failure is silent. Use `deny-list`, or validate `allow-list` with `compatProbe: true` as described in [docs/DETAIL.md](docs/DETAIL.md).

See "Known limits" in [docs/DETAIL.md](docs/DETAIL.md): environment and Keychain secrets, network exfiltration, and a narrow symlink race are out of scope. The shell layer in `deny-list` mode is a secret blocklist, not a perimeter.

One consequence worth knowing first: CLIs that read a protected root stop working from inside the agent — `gh` reads `~/.config/gh`, `ssh` reads `~/.ssh`. Run them outside the agent, or disable the plugin while you need them.

## Settings page

The bundle ships a client half, so the plugin also adds a **Read confinement** section to Settings: both root lists, editable, applied live (the lists are volatile configuration, no restart). The slash commands remain as the scriptable equivalent.

## Acceptance

The automated suite covers the gate, the policy, the Seatbelt layer and the bundle wiring. The handful of checks that need a human (switching a permission preset, changing the approval policy, pressing Reject) are listed in [docs/TESTING.md](docs/TESTING.md).

## Repository

<https://github.com/sudri-code/ReadPermissionDSH>
