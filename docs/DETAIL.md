# Workspace-only reads

The agent keeps working freely inside the project folder. Reading a file outside it needs your explicit approval, and a short list of secret roots can never be read at all — not by a file tool and not by a shell command.

## What changes

| Situation | Behaviour |
|---|---|
| Read inside the workspace | Unchanged, no prompts |
| Read outside the workspace | One approval prompt showing the path; the same file is remembered for the rest of the session |
| Read a protected root (`~/.ssh`, `~/.dsh`, cloud credentials, keychains) | Refused immediately, without a prompt |
| Shell command that reads a protected root | Refused by the operating system (`Operation not permitted`) |
| Session in Full access | Nothing is confined |

The effective mode is read from the session's sandbox policy, never from tool arguments, so a call cannot widen its own permissions.

## Settings

The plugin adds a **Read confinement** section to Settings. It lists the readable and the protected roots and lets you add or remove them; changes are stored as volatile configuration, so they apply to the next decision without restarting the plugin. Removing every entry from a list restores that list's defaults.

The same lists are editable from a session with `/read-confinement list | allow <path> | deny <path> | remove <path>`.

## Settings reference

All settings live in the bundle row (`Read confinement` in the plugin list) and are edited in `cordis.patch.yml`.

| Key | Default | Meaning |
|---|---|---|
| `fenceModes` | `[read-only, workspace-write]` | Session modes in which reads are confined |
| `outsideAction` | `ask` | `ask` for approval, or `deny` for a hard refusal |
| `readRoots` | install directory | Extra roots that are always readable |
| `denyRoots` | SSH, `.dsh`, cloud credentials, keychains | Roots that are always denied |
| `allowTempRoots` | `true` | Let the agent read temp files without approval |
| `shellReadMode` | `deny-list` | `deny-list` blocks secrets only; `allow-list` is a strict perimeter (experimental, see below); `off` disables the shell layer |
| `compatProbe` | `false` | run the terminal compatibility set at activation and journal every failure |
| `sessionGrant` | `true` | Remember one approved file until the session ends |
| `diagnostics` | `false` | Also journal the calls that were allowed |

## Known limits

- A shell command can still read anything that is not in `denyRoots` under `deny-list`, and it inherits the host environment, so environment secrets and Keychain items are out of scope.
- A file read between the path check and the open (a symlink flipped by a background command) is a residual risk; search results are re-checked after the fact and blocked when they expose a path outside the workspace.
- Tools without a declared path argument are trusted by default; `strictUnknownTools` turns that into a refusal.
- macOS only. The plugin refuses to activate elsewhere rather than giving partial protection.
- Network exfiltration is not addressed.
- Tools and CLIs that need a protected root (`gh` reads `~/.config/gh`, `ssh` reads `~/.ssh`) stop working from inside the agent. Run them outside the agent, or disable this plugin while you need them.

## Strict shell mode is experimental

`allow-list` denies file content everywhere and re-allows the workspace, the configured roots, temp areas and a system list. On macOS 26 the shipped system list is **not sufficient**: a confined `bash` aborts before printing anything, and Seatbelt's denial log does not reach the process stderr, so the missing path is not visible from the failure alone.

Until a per-machine allowlist is validated, the mode stays opt-in and unproven:

1. set `shellReadMode: allow-list` and `compatProbe: true`;
2. restart and open `~/Library/Logs/DeepSeek Harness/read-confinement/events.ndjson`;
3. every `compat` record names a command and its exit status; add the missing system roots to `shellReadMode`'s allowlist until `compat-summary` says `ok`.

`deny-list` — the default — does not have this problem: it only appends deny rules, so the base profile keeps working, which the live checks confirm.

## Diagnostics

Manage the lists from the session: `/read-confinement list`, `allow <path>`, `deny <path>`, `remove <path>`. A change is written to the plugin row through the profile config editor and takes effect after the row restarts.

The journal is `~/Library/Logs/DeepSeek Harness/read-confinement/events.ndjson` (mode 0600). It records activation, the two-way sandbox probe, every refusal, every approval, and coverage gaps, and never contains file contents, command text, or search patterns.
