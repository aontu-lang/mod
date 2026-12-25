# @aontu/mod: agent and contributor guide

`@aontu/mod` is the client half of the aontu package system's proof
contract. It is a TypeScript port of the verifying half of Go's
`golang.org/x/mod/sumdb/tlog` and `sumdb/note`, held to upstream by
golden vectors that a Go program generates from the pinned upstream,
with C2SP `tlog-tiles` addressing and the key provider's proof beside
it. It verifies bytes it is handed; it fetches nothing and signs
nothing.

Read [DEV-PROCESS.md](DEV-PROCESS.md) first: it says how work is done
here (testing, documentation, code comments, and what each folder
holds). This file holds what is particular to this repository.

## Where the detail lives

| Page | What it carries |
|------|-----------------|
| [DEV-PROCESS.md](DEV-PROCESS.md) | how work is done; read first |
| [STYLE-GUIDE.md](STYLE-GUIDE.md) | how documentation is written; normative for every published page |
| [ADR.md](ADR.md) | the decision record, and who may add to it |
| [UPSTREAM_GO_MOD.md](UPSTREAM_GO_MOD.md) | the pin, what is derived from where, the intentional divergences; read before changing `src/` |
| [docs/contributing/verifier.md](docs/contributing/verifier.md) | why the port is shaped as it is: the rules a change keeps |
| [PROOF-CONTRACT.md](PROOF-CONTRACT.md) | what a client verifies, the key proof's encoding, and how a client reads a package's extension lists |
| [SECURITY.md](SECURITY.md) | the security policy and what is in scope |
| [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) | the BSD-3-Clause notice for the derived files |
| [patch/README.md](patch/README.md) | workflow changes waiting for a push with the `workflow` scope |

## Repository layout

```
.
├── AGENTS.md          # this file; CLAUDE.md links to it
├── ADR.md             # the decision record
├── DEV-PROCESS.md     # how work is done
├── STYLE-GUIDE.md     # how documentation is written
├── src/               # the TypeScript port (published)
├── test/              # the node:test suites, compiled to dist-test/
├── vectors/tlog.json  # golden vectors, generated, never edited by hand
├── goref/             # the Go program that generates the vectors
├── docs/contributing/ # contributor documentation
├── admin/scripts/     # the comment and prose gates, and vale-counts
├── patch/             # pending workflow changes, as patches
├── sketch/            # working files, to be ignored
└── .githooks/         # the pre-push hook running the comment gate
```

`dist/` and `dist-test/` are build output and are not committed. The
published tarball is what `files` in `package.json` lists: `dist/`,
`src/`, `vectors/` and the top-level notices. It never takes `admin/`,
`sketch/`, `docs/` or `goref/`.

## Build and test

Node 22 or later. There are no npm lifecycle hooks, and `.npmrc` sets
`ignore-scripts`; a script that needs the build runs it.

```sh
npm ci              # install the toolchain
npm test            # the gates, then build, then the suites against the vectors
npm run gates       # the comment gate and the prose gate alone
npm run vale        # Vale over the gated pages, then the recorded counts
npm run test-cov-check   # the suites under the 100 % coverage floor
npm run vectors     # regenerate vectors/tlog.json from the pinned upstream Go
```

`npm run vectors` needs Go and network access; the regenerated file
must equal the committed one, and CI checks that it does. `npm run
vale` needs [Vale](https://vale.sh) on the path, at the version CI
pins; it runs `vale sync` first, which fetches the Google package that
`.vale.ini` pins by URL.

### Before you push

The quick check, well inside two minutes:

```sh
npm test
```

That runs the comment gate (`node admin/scripts/comment-gate.cjs`),
the prose gate (`node admin/scripts/prose-gate.cjs`), the build and
every suite. Where a page changed, run `npm run vale` too. Where
`goref/` or the pin changed, run `npm run vectors` and read the diff.

`git config core.hooksPath .githooks` points git at the pre-push hook,
which runs the comment gate. It is a convenience: `npm test` in CI is
the enforcement.

### The gates

- **The comment gate** reads `src/`, `test/`, `goref/` and
  `admin/scripts/`, as `admin/scripts/comment-gate.json` sets it, and
  leaves out `vectors/`, `dist/`, `dist-test/` and `node_modules`. A
  file derived from upstream carries the Go copyright notice on one
  line, which the gate reads as a licence header.
- **The prose gate** reads the published pages (README.md,
  PROOF-CONTRACT.md, SECURITY.md, UPSTREAM_GO_MOD.md,
  THIRD_PARTY_NOTICES.md) and `docs/`, as
  `admin/scripts/prose-gate.json` lists them, and checks the links of
  every markdown file outside `sketch/`. `--list` prints the pages Vale
  reads.
- **Vale** runs at error level over the same pages, and
  `node admin/scripts/vale-counts.cjs` checks every count `.vale.ini`
  records. `--write` re-measures them, with the Vale version CI pins.

## Releasing

Releases publish over npm's OIDC trusted publishing, by dispatching
`publish.yml` from `main`, or on a pushed `v*` tag, which publishes
without tagging. The version is the one in `package.json` on the
branch: the bump is a reviewed commit, and the release is a button.
Never publish from a local token, which bypasses the OIDC exchange and
carries no provenance attestation.

## The rules that are easy to get wrong

- **No `<<`, `>>`, `&` or `|` on a tree index.** JavaScript's bitwise
  operators truncate to 32 bits; see
  [docs/contributing/verifier.md](docs/contributing/verifier.md#arithmetic).
- **The vectors are derived, never authored.** A change to an expected
  value comes from `npm run vectors` on the pin, not from an edit.
- **A refusal stays a refusal.** A change that makes the port accept
  what upstream refuses is a security defect; see
  [SECURITY.md](SECURITY.md).
- **Only the verifying half is ported.** No prover, no signer, no
  fetching code.
- **A derived file keeps its one-line Go copyright notice.**
- **Only the maintainer adds a decision to [ADR.md](ADR.md).** An agent
  may propose one.
- **A change under `.github/workflows/` travels as a patch** in
  `patch/` when the pushing credential lacks the `workflow` scope.
- **This repository keeps no prompt log**, in `sketch/` or anywhere
  else.

## Client work

Never mention or identify a private work-tracking repository, even indirectly,
in this repository or in anything the client can see. This includes code,
comments, documentation, configuration, branch names, commits, issues, pull
requests, chat messages, and visible tool calls or output.

Only plain delivery and task identifiers may be shared from internal tracking.
For example, “Delivery `rounds`, task `restart`.” Keep repository names,
URLs, paths, skill names, project and session identifiers, and transcript
references private. Describe the product work and test results normally.

## Set up the client checkout

Create a relative symlink named `CLAUDE.md` at the repository root pointing to
`AGENTS.md` and commit the symlink. On first setup, run `ln -s AGENTS.md CLAUDE.md`
from the root. On repeat setup, verify `readlink CLAUDE.md` prints `AGENTS.md`.
If a regular file already exists there, preserve its instructions in `AGENTS.md`
before replacing it. The target belongs to this client checkout.

## Track the current session

When you start a delivery, rename the active chat to its plain delivery ID if
the chat host supports renaming. Update the title when you switch deliveries.
Keep the private session key stable. If renaming is unavailable, continue
recording the worked tasks in the same session.

In the deliverable description README, link to the session that worked on it.
Use the host's existing client-accessible conversation URL for a client README.
Keep private tracking links inside the private delivery report. Record the
real chat URL privately when available and link every worked task so the
report can link the session record even when the host supplies no URL.
Keep links to earlier sessions when another session takes over.

Record a timestamped session history entry of `working` when work starts or
resumes. Once the final response has been delivered and work is waiting on the
user, record `awaiting_input`. Keep `working` through progress updates. If
the host exposes delivery only after the turn ends, use its completion hook
or record the observed event on resume. Use `unknown` if activity cannot be
confirmed. Refresh the reports after a transition.

Capture each turn once in the session's private `turns.csv`. Use the capture
helper to maintain `requests.idx`, which lists only the physical CSV line
numbers of user requests. Preserve the exact message, role and turn number.

## Describe the goal

For every private node you create or update, keep both fields short and to the
point. Use as many sentences as needed to make the goal or its state clear.

- **`desc`** states the intended outcome. For a project or delivery, name the
  capability it will provide. For a task, name the result that would finish it.
- **`statusDetail`** states where that goal stands. Say what is possible now
  and, if it affects the plan, name the remaining gap, blocker or decision.

Apply the same rule to the overall collection, sessions and messages. A
session summarizes its goal and where the work stood at handoff. A message
annotation captures the request or decision and its disposition. Preserve
the original message verbatim.

For example, a rounds delivery could have `desc` “Let players play a series
of rounds” and `statusDetail` “Players can start another round. The score still
resets between rounds.”

Keep PR and issue details, links, branch names, commit IDs, implementation
steps and test logs out of both fields. Put supporting references and
verification evidence in private history notes. When updating an older
summary that reads like a work log, condense it to the current goal and outcome.
At handoff, keep the task state and its history in sync. Update a parent
summary when the goal it describes has moved forward or its outlook has changed.

## Before and after a product pull request

1. **Before opening the product PR**, set each task whose implementation is
   ready to submit to `awaiting_merge` in its private record. In its history,
   record what was tested, the readiness time, and the branch or commit. Refresh
   the affected delivery and project summaries and reports. Open a private
   tracking PR, merge it, and confirm the update is on the tracking default
   branch. Only then submit the product PR.
2. **During review**, keep those tasks in `awaiting_merge` while the change
   is ready and waiting. If changes are requested that require more work,
   return the affected tasks to `in_progress` and record the reason. If the
   PR closes unmerged, record whether the work has resumed or returned to
   the queue.
3. **After the product PR merges**, verify the merge on the intended target
   branch. Set each task fully delivered by that merge to `done`. Append the
   actual merge time, product PR reference and merge commit to its private
   history. Refresh the summaries and reports, then open and merge a second
   private tracking PR. Confirm the completed tasks are on the tracking
   default branch.

Keep all tracking operations and references private under the sharing rules
above. The product PR describes the product change and its tests.
