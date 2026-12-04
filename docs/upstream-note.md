# Design note: read confinement belongs in the policy, not in a plugin

Status: proposal for upstream (DeepSeek Harness). Companion to [TZ v0.2](TZ-v0.2.md).

## Problem

`SandboxExecutionPolicy` describes file *effects*: a mode, a workspace root, and extra writable roots. Reading is not part of the vocabulary, so every consumer treats it as unrestricted:

- the Seatbelt profile allows `(allow default)` and only denies `file-write*`;
- `dsh-fs` emits `fs/write-intent` and `fs/observed` but has no read-intent event;
- permission presets carry two dimensions (sandbox mode, approval policy), not three;
- `read`/`glob`/`grep` each hardcode which argument is a path.

A plugin can shape argv and inspect tool arguments, which is enough for a bridge but leaves two permanent seams: an argument table that drifts with every tool, and a string-append into a provider's profile.

## Proposal

1. **Add the dimension to the policy.**
   `SandboxExecutionPolicy` gains `readMode: 'workspace' | 'unrestricted'` and `additionalReadRoots?: string[]`, mirroring the existing write fields. Providers consume it; `danger-full-access` implies `unrestricted`.

2. **Give `dsh-fs` a read-intent event.**
   `fs/read-intent` with the resolved `FsTarget`, dispatched before the backend reads. One gate then covers every `ctx.fs` consumer instead of a name table. `dsh-fs-local.resolveLocalTarget` already computes the canonical comparison key, so the containment rule does not need a second implementation.

3. **Declare path arguments in tool schemas.**
   A `x-dsh-path` marker (or a `paths` field in `defineTool`) lets the registry expose "which arguments are paths", which removes the plugin's extractor table and makes `strictUnknownTools` unnecessary.

4. **Presets get the third switch.**
   `PresetSpec` carries `read` beside sandbox mode and approval policy, and `/permission` shows it.

5. **Read-only escalation target.**
   `WIDER_MODES` currently jumps from `workspace-write` straight to `danger-full-access`, which widens *write* as a side effect of asking to read one file. A `read-only` widening rung (`workspace-write+reads`) would remove that trade-off and the approval text that has to warn about it.

## What stays plugin-side

Seatbelt/Bubblewrap profile composition, the deny-root blocklist, the approval prompt copy, and the journal. Those are deployment choices, not policy vocabulary.

## Bridge requirements until this lands

The plugin is version-coupled to two internal facts: the `sandbox-exec -p <profile> --` argv shape and the tool argument names. Both are asserted at activation and fail closed, so an upgrade breaks the plugin loudly instead of silently unenforcing it.
