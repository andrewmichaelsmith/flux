# React Server Components forged-thenable RCE (React2Shell)

Answers the pre-auth RSC deserialisation exploit (CVE-2025-55182, Next.js
CVE-2025-66478) the way an unpatched Next.js App Router build does, and
logs the full attacker JavaScript.

| Match | Methods | Response |
| --- | --- | --- |
| Body contains `resolved_model` plus `__proto__` or `constructor:constructor` (any path) | POST | see below; `react2shell-probe` / `react2shell-command` |
| `Next-Action` header plus `__proto__` / `constructor:constructor` in the body (any path) | POST | same |

Response by payload shape:

- `_prefix` runs a command and throws `NEXT_REDIRECT;push;/x?a=${res};307;`
  → **303** with `x-action-redirect: /x?a=<simulated output>;push`, the
  header public scanners read to decide the target is vulnerable.
- `_prefix` runs a command and throws an error carrying it as `digest`
  → **500** `text/x-component` with `1:E{"digest":"<simulated output>"}`.
- No command (detection-only probe) → **500** RSC error row with a random
  numeric digest, the shape an unpatched production build returns.

Simulated output covers `echo $((a*b))` arithmetic markers, `echo <token>`,
`id`/`whoami`/`pwd`/`hostname` as a Node container user, and the shared
recon table; anything else is empty, and shell metacharacters are never
reflected. Build id and hostname are per-process random.

Logged: `r2sBodyPreview` (first 4 KiB), `r2sPrefix`, `r2sCommand`,
`r2sPayloadUrls`, `r2sDownloaders`, `r2sNextAction`,
`r2sResponseShape`, `r2sSimulatedOutput`, and `r2sPriorPositive` /
`r2sSecondsSincePositive` when the same address was already given a
positive answer — the stage-2 signal.

Disable with `HONEYPOT_REACT2SHELL_ENABLED=false`. No Tracebit key needed.

## Why

The exploit is sprayed at `/` and guessed action routes by many unrelated
sources, and was previously absorbed by the generic tarpit, which kept
only a short sample of the body — the command inside `_prefix` was lost
on every request. Matching on the body captures the command wherever it
is sent, and answering the scanner's own redirect check invites the
follow-up dropper request.
