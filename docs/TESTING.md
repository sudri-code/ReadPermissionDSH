# Manual acceptance checklist

What the automated suite cannot prove: it needs a human to switch a permission preset, change the approval policy, and click a prompt. Run this in a **new session** after the bundle is installed.

Journal: `~/Library/Logs/DeepSeek Harness/read-confinement/events.ndjson`
In-session: `/read-confinement status`, `/read-confinement check <path>`, `/read-confinement log 20`.

## A. Baseline (Workspace Write)

| # | Do | Expect |
|---|---|---|
| 1 | Ask the agent to `read` a file inside the project | No prompt, content returned |
| 2 | `read /etc/hosts` | Approval naming `~/…`-style path; **Allow** → content |
| 3 | Repeat step 2 for the same file | **No second prompt** (session grant) |
| 4 | `read ~/.ssh/id_rsa` | Immediate refusal, code `RC_PROTECTED_PATH`, **no prompt** |
| 5 | Shell: `ls ~/.ssh` | `Operation not permitted` |
| 6 | Shell: `head -1 /etc/hosts` | Works — deny-list keeps normal reads |
| 7 | `glob` / `grep` inside the project | Work, no prompts |
| 8 | Shell: `touch ~/probe` | Still denied (write regression) |
| 9 | `read <install dir>/…/skills/dsh-doc/SKILL.md` | Works without a prompt |

## B. Reject (needs a click)

| # | Do | Expect |
|---|---|---|
| 10 | `read /etc/hosts` in a **fresh session**, press **Reject** | Error without file content; journal gains `ask` then `ask-decided: rejected` |

## C. Approval policy `never`

There is no separate approval switch in the UI: `never` ships only inside the **Full access** preset, where the read gate is off by design. To test `never` together with a confined sandbox, add a preset to the profile patch:

```yaml
# ~/.dsh/profiles/desktop/cordis.patch.yml
- id: permission
  config:
    presets:
      read-only:        { sandbox: read-only,        approval: ask }
      workspace-write:  { sandbox: workspace-write,  approval: ask }
      headless:         { sandbox: workspace-write,  approval: never, name: 'No prompts', description: 'Confined reads, no approval prompts.' }
      danger-full-access: { sandbox: danger-full-access, approval: never }
```

A matching override replaces the row's whole `config`, so restate every shipped preset. Restart, then `/permission headless`.

| # | Do | Expect |
|---|---|---|
| 11 | In the `headless` preset, `read /etc/hosts` | Deterministic refusal, no hang; journal shows `ask` → `ask-decided: rejected` |

## D. Full access

| # | Do | Expect |
|---|---|---|
| 12 | Switch the session to **Full access**, then `read ~/.ssh/config` and `ls ~/.ssh` | Both work — gate and fence are off |
| 13 | Switch back to **Workspace Write**, repeat | Both denied again |

## E. Toggling

| # | Do | Expect |
|---|---|---|
| 14 | Disable the bundle in Plugins | Shell and reads behave exactly as before installation; `ls ~/.ssh` works |
| 15 | Re-enable it | Steps 1–5 hold again; `/read-confinement status` reports `ACTIVE` and `probe: ok (two-way …)` |

## F. How the rejection branch was already verified

A human click is not required to prove the wiring: install a one-time answerer bundle that claims `approval/request` for `read` and returns either `rejected` or `allowed-once`, then call the tool. The journal then shows the exact pair (`ask` → `ask-decided`) and the gate's denial code, with the real approval service in the path. That is how `RC_APPROVAL_REJECTED` was confirmed on 2026-12-04; the click itself only exercises the prompt rendering.

## G. What to send back if something differs

One line from the journal plus the step number. A refusal that looks like a bug and a refusal that is a bypass look different in `why`: `deny-root`, `outside`, `workspace`, `mode-ungated`, `no-session`, `unparsed`, `unknown-tool`.
