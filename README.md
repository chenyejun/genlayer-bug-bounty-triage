# BugBountyTriage

A reusable on-chain bug bounty program: a project owner funds a GEN
pool, anyone submits a vulnerability report with a proof-of-concept
page, validator consensus triages the report against that PoC and the
program's earlier reports, and the pool pays a fixed bounty for the
agreed severity — critical 10 GEN, high 5 GEN, medium 2 GEN, low
0.5 GEN, info 0 GEN. Reports that duplicate an earlier one pay
nothing; reports the pool cannot cover yet are recorded as approved
and can be paid later once the pool is topped up; a rejected report
can be appealed exactly once with a new PoC.

## Why consensus is needed

The two sides of a bounty disagree by construction about severity —
the reporter wants the highest band, the project owner the lowest —
so neither side's word can settle it. Here the triage is produced by
a leader and re-produced independently by every validator, each
fetching the same PoC page and the same list of earlier reports in the
program, and it is only written to state when validity, severity, and
the duplicate link all match exactly. The bounty itself is a fixed
table in the contract, computed by deterministic code from the agreed
severity, so the model's job is only to judge the PoC — it never
decides who gets paid or how much.

## What it does

- `create_program` — create a bounty program and fund its pool
  (payable, value must be greater than zero). Returns the program id.
- `top_up_program` — add GEN to a program's pool (payable). Returns
  the program id with its new pool balance.
- `submit_report` — submit a vulnerability report to an active
  program: title, description, PoC URL, component. Returns the
  report id; the report starts `SUBMITTED`.
- `triage_report` — run validator consensus on a submitted (or
  appealed) report and settle it: `VALID_PAID` when the bounty is
  covered, `VALID_APPROVED` when the pool is short,
  `REJECTED` / `REJECTED_FINAL` for invalid reports, `DUPLICATE` for
  reports that repeat an earlier one.
- `pay_bounty` — pay an approved bounty once the pool can cover it.
  Anyone may call it; the recorded bounty and the pool balance decide.
- `appeal_report` — appeal a rejected report once, with a new PoC URL.
  Only the reporter may appeal.
- `close_program` — close a program and refund the remaining pool to
  the owner. Only the owner, only while no report is still awaiting
  triage.
- Views: `get_program`, `get_report`, `list_programs`,
  `list_reports`, `get_program_reports`, `bounty_table`, `stats`.

A valid report whose severity is `info` has a bounty of 0 GEN and
settles as `VALID_PAID` with nothing to move. A report triaged while
`APPEALED` that comes back duplicate is marked `DUPLICATE`, not
rejected: the appeal was about the evidence, and the duplicate link is
a fact about the report, not a second rejection. The appeal is spent
either way.

## State design

| Field | Type | Purpose |
| --- | --- | --- |
| `programs` | `TreeMap[u256, Program]` | Programs by id |
| `reports` | `TreeMap[u256, Report]` | Reports by id |
| `program_ids` / `report_ids` | `DynArray[u256]` | Insertion order for listing and for scanning a program's reports |
| `program_counter` / `report_counter` | `u256` | Monotonic ids |

`Program` stores the owner, name, description, pool balance, total
paid so far, status (`ACTIVE` / `CLOSED`), and creation time.
`Report` stores the program id, reporter, title, description,
component, PoC URL, status, and the triage record: agreed validity,
severity, duplicate link, bounty, confidence, rationale, appeal count,
and the submitted/triaged timestamps.

Two rules shape the design. First, the bounty table is fixed in the
contract, not per program: the owner funds the pool but cannot
renegotiate the price of a severity after a report is in, and a
severity always costs the program the same amount. Second, a bounty
pays exactly once and only from its own program's pool — a report
that the pool cannot cover is recorded as `VALID_APPROVED` with the
bounty amount stored, so `pay_bounty` knows exactly what is owed once
the pool is topped up.

## How the equivalence check works

Triage runs one consensus round over the same judge code
(`_judge_triage`: fetch the PoC with `gl.nondet.web.get`, ask the
model for one triage verdict with `gl.nondet.exec_prompt` and
`response_format="json"`, validate the answer). The round is
`gl.vm.run_nondet_unsafe(leader_fn, validator_fn)`.

**The leader and the validator each do the whole job.** Both sides
fetch the PoC page, read the report, and see the same list of earlier
reports in the program (id, title, component — at most 20, in id
order), then judge validity, severity, duplication, and confidence,
and compare in deterministic code.

**Agreement is exact on the three fields that decide the outcome.**
The validator requires the same `validity`, the same `severity`, and
the same `duplicate_of` on both sides, compared with plain equality.
`confidence` is recorded for transparency and does not participate in
the comparison — two validators can be differently sure about the
same verdict without breaking consensus.

**The verdict is validated before it can be agreed on.** An invalid
report must have severity `info`; a duplicate report must link one of
the earlier reports in the same program; any other report must have
`duplicate_of` 0; validity, severity, and confidence must be inside
their allowed bands. Any deviation fails with `[LLM_ERROR]`, so a
model that cannot report a verdict in the required shape cannot lock
bad state in.

**A dead PoC page fails the round, not the report.** A PoC that
returns 4xx fails with `[EXTERNAL]`, a 5xx or 429 with `[TRANSIENT]`;
either way the report stays `SUBMITTED` and the triage can be
retried. Nothing is written by a failed round.

**Leader failures.** If the leader fails, the validator re-runs the
judge and compares failure classes: `[EXPECTED]` and `[EXTERNAL]` must
match exactly, `[TRANSIENT]` only has to be transient on both sides,
and `[LLM_ERROR]` never agrees, so a bad model answer rotates the
leader instead of locking bad state in.

Storage is never read inside a nondet block: `triage_report` copies
the report to memory with `gl.storage.copy_to_memory` first and hands
the consensus round plain in-memory values, including the precomputed
list of earlier reports. The leader and validator functions never
reference `self`.

No `strict_eq` is used on any LLM output anywhere in the contract:
the agreed verdict fields are compared with plain equality in
deterministic code.

## Failure paths

| Prefix | Meaning | Examples | Caller should |
| --- | --- | --- | --- |
| `[EXPECTED]` | Bad input or invalid state | Zero funding, empty title, non-http(s) PoC URL, unknown program or report id, triaging a settled report, appealing a report that is not rejected or already appealed, paying a report that is not approved, closing a program with reports still awaiting triage | Fix the input or the state; for an approved bounty, top up the pool first |
| `[EXTERNAL]` | The outside world is at fault, deterministically | PoC URL returns 4xx or an empty body | Retry only if the page comes back; a dead PoC means the report cannot be triaged from this URL — appeal with a working one |
| `[TRANSIENT]` | The outside world failed, possibly temporarily | PoC host returns 5xx or 429 | Retry later; nothing was written |
| `[LLM_ERROR]` | The model answer was unusable | Non-JSON answer, a validity / severity / confidence outside the allowed bands, an invalid report whose severity is not info, a duplicate link to a report outside the program, a non-duplicate report with a duplicate link | Retry; the leader rotates, so a persistent failure means the PoC page is the problem |

A failed `triage_report` writes nothing: the report stays `SUBMITTED`
or `APPEALED` and the call can be retried.

## Methods

| Method | Access | Arguments | Returns |
| --- | --- | --- | --- |
| `create_program` | write, payable | `name: str`, `description: str` | `{program_id, status, pool_balance}` |
| `top_up_program` | write, payable | `program_id: u256` | `{program_id, status, pool_balance}` |
| `submit_report` | write | `program_id: u256`, `title: str`, `description: str`, `poc_url: str`, `component: str` | `{report_id, status}` |
| `triage_report` | write | `report_id: u256` | `{report_id, status, validity, severity, bounty, duplicate_of}` |
| `pay_bounty` | write | `report_id: u256` | `{report_id, status, bounty, paid_to}` |
| `appeal_report` | write | `report_id: u256`, `new_poc_url: str` | `{report_id, status}` |
| `close_program` | write | `program_id: u256` | `{program_id, status, refunded}` |
| `get_program` | view | `program_id: u256` | Program dict |
| `get_report` | view | `report_id: u256` | Report dict |
| `list_programs` | view | — | `{programs: [...]}` |
| `list_reports` | view | — | `{reports: [...]}` |
| `get_program_reports` | view | `program_id: u256` | `{program_id, reports: [...]}` |
| `bounty_table` | view | — | `{critical, high, medium, low, info, unit}` |
| `stats` | view | — | `{programs, reports, open_reports, paid_reports, total_paid}` |

Notes on arguments: numbers arrive from Studio's write form as JSON
strings and are normalized with `int()` before any arithmetic (see
`_as_u256` in the contract); program and report ids are `u256`. The
PoC URL must start with `http://` or `https://`. Amounts are atto GEN
(1 GEN = 10^18).

## Deploying on StudioNet

Prerequisites: a GenLayer Studio account and the Studio app at
https://studio.genlayer.com/contracts.

1. Open Studio, switch to the StudioNet network, and create a new
   contract from `contracts/BugBountyTriage.py` (paste the file
   or upload it).
2. Deploy with **no constructor arguments** — `__init__` takes none.
   The first line of the file pins the runner:
   `# { "Depends": "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6" }`.
   That is the hash the official project boilerplate pins
   (`genlayer-project-boilerplate`, `contracts/football_bets.py`), verified
   against the boilerplate on 2026-11-13. Keep the blank line after it:
   the runner parses the leading `#` lines as one JSON document, and a
   comment glued directly under the Depends line breaks deployment.
3. Note the deployed contract address. The full step-by-step checklist,
   including the exact calls to run after deploy and what each should
   return, is in `DEPLOY_NOTES.md`.

CLI alternative (same network, same file):

```bash
genlayer deploy --contract contracts/BugBountyTriage.py
```

## Verifying after deploy

Run each write method once on Studio and check the result against
`DEPLOY_NOTES.md`. In short: create a 20 GEN program, submit the
stored-XSS report and confirm triage pays 5 GEN, submit the SSRF
report and confirm a 10 GEN payout, submit the invalid report and
confirm rejection, appeal it with a new PoC and confirm the second
triage pays, submit the duplicate report and confirm it links the
first report and pays nothing, then check the small-pool path
(`VALID_APPROVED` → top up → `pay_bounty`) and the close-and-refund
path.

## Tests

Direct tests (mocked web + LLM, no network) live in
`tests/direct/test_bug_bounty_triage.py` and follow the official
`genlayer-test` pattern (`VMContext` / `deploy_contract`, with each
test body inside `with vm.activate():` — the context manager's exit
evicts the SDK modules, which resets the runner's
one-contract-per-process registration; without it the second deploy
in the same pytest process fails). They cover program creation and
its rejections, top-ups, report submission and its rejections, a
valid high report paying immediately, a critical report the pool
cannot cover (`VALID_APPROVED` → top up → `pay_bounty`), a valid
info report settling with no payment, invalid → `REJECTED`, appeal
with a new PoC → valid triage, second rejection after appeal →
`REJECTED_FINAL`, appeal restricted to the reporter and to rejected
reports, duplicate linking the original report and paying nothing,
validator agreement and disagreement (severity, validity, duplicate
link, via mock swapping between leader and replay), malformed model
answers (`[LLM_ERROR]`: unknown duplicate link, invalid report with
non-info severity, non-duplicate with a duplicate link, bad validity
/ severity / confidence, non-integer duplicate link), PoC fetch
failures (`[EXTERNAL]` for 404, `[TRANSIENT]` for 503), double triage
and unknown ids, closing blocked by open reports and the refund on
close, and all views.

```bash
./.venv/bin/python -m pytest tests/direct -q
./.venv/bin/genvm-lint check contracts/BugBountyTriage.py
```

## Limitations

- **Duplicate detection only sees the program's own reports.** The
  model compares a report against earlier reports in the same program
  only (at most 20, id order). The same bug reported to two different
  programs is not linked, and a program with more than 20 earlier
  reports only shows the first 20 to the model.
- **The PoC page must carry the evidence early.** The judge reads at
  most the first 12,000 characters of the PoC page, so a PoC that
  buries the reproduction steps deep in markup (or behind scripts
  that never render server-side) cannot be triaged. Short markdown
  write-ups work best; the four files in `examples/` are written for
  exactly this shape.
- **Closing with an approved-but-unpaid bounty strands it.** `close_program`
  only blocks on reports still awaiting triage (`SUBMITTED` /
  `APPEALED`). A `VALID_APPROVED` report in a closed program can no
  longer be paid, because the pool has been refunded — close only when
  the owner accepts that, or pay the approved bounties first.
- **The pool is the only source of funds.** A bounty is paid from the
  program's pool and nothing else; the contract never mints GEN and
  never pulls funds from anywhere else. A program whose pool runs dry
  stays usable for submissions, but valid reports queue as
  `VALID_APPROVED` until someone tops it up.
- **Runner version.** The contract pins the boilerplate's runner hash
  (`1jb45aa8...`, rc7-era APIs such as `gl.vm.run_nondet_unsafe` and
  `gl.get_contract_at`). The SDK's current docs describe a newer runner
  with renamed APIs (`run_nondet`, `gl.contract.get_at`, and others);
  moving to it requires updating the consensus calls, not just the hash.
