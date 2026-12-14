# BugBountyTriage

A reusable on-chain bug bounty program: a project owner funds a GEN
pool, a reporter registers a commitment to a vulnerability report
from their own wallet and then reveals it, validator consensus
triages the report against its proof-of-concept page and the
program's paid or approved reports, and the pool pays a fixed bounty
for the agreed severity — critical 10 GEN, high 5 GEN, medium 2 GEN,
low 0.5 GEN, info 0 GEN. Reports that duplicate a paid or approved
one pay nothing; reports the pool cannot cover yet are recorded as
approved and can be paid later once the pool is topped up; a rejected
report can be appealed exactly once.

Three payout-safety rules shape the flow. Eligibility is bound to the
registered reporter identity, not to the report content: the
commitment hashes the program, the reporter's address, the report
fields, and a private salt, only that address can reveal against it,
triage runs in registration order so a later copy cannot jump the
queue, and the bounty always pays the registered reporter whoever
triggers it. An early premature or invalid submission can never
block a later valid one: only `VALID_PAID` / `VALID_APPROVED`
reports submitted before the report being triaged can be
duplicated, so a rejected or pending report is never a duplicate
target — and neither is a later-submitted report that happened to
be triaged and paid first — and the legitimate report can always be
registered, evaluated, and paid afterwards. And settlement is bound
to the configured primary source: the PoC URL hashed into the
commitment is the only page triage ever fetches — no method accepts
a caller-selected secondary URL, and an appeal re-triages the same
primary source after the reporter fixes the page at the original
URL. If the primary source fails to load, the failure is recorded
in consensus and the report stays retryable; only a source that
stays unavailable through repeated failures and a seven-day cure
window can be finalized, so a permanently dead PoC cannot lock the
pool forever.

## Why consensus is needed

The two sides of a bounty disagree by construction about severity —
the reporter wants the highest band, the project owner the lowest —
so neither side's word can settle it. Here the triage is produced by
a leader and re-produced independently by every validator, each
fetching the same PoC page and the same list of earlier-submitted
paid or approved reports in the program, and it is only written to
state when validity, severity, and the duplicate link all match
exactly. The bounty itself is a fixed
table in the contract, computed by deterministic code from the agreed
severity, so the model's job is only to judge the PoC — it never
decides who gets paid or how much.

## What it does

- `create_program` — create a bounty program and fund its pool
  (payable, value must be greater than zero). Returns the program id.
- `top_up_program` — add GEN to a program's pool (payable). Returns
  the program id with its new pool balance.
- `compute_commitment` — view that hashes a report (program,
  reporter address, title, description, PoC URL, component, private
  salt) into the commitment to register. Nothing is stored.
- `register_report` — register that commitment to an active program
  from the reporter's own wallet. The caller becomes the registered
  reporter; the registration id fixes the triage queue position.
- `submit_report` — reveal the registered report: registration id,
  title, description, PoC URL, component, salt. Only the registered
  reporter, only once, and only when the revealed fields reproduce
  the commitment. Returns the report id; the report starts
  `SUBMITTED`.
- `triage_report` — run validator consensus on a submitted (or
  appealed) report and settle it: `VALID_PAID` when the bounty is
  covered, `VALID_APPROVED` when the pool is short,
  `REJECTED` / `REJECTED_FINAL` for invalid reports, `DUPLICATE` for
  reports that repeat an earlier-submitted paid or approved one.
  It always fetches the
  report's stored `poc_url` — the primary source bound into the
  commitment; no argument selects a different source. If the
  primary source fails to load for both consensus sides, the round
  agrees on an `unavailable` outcome instead of reverting: the
  failure is recorded (`load_attempts`, first/last failure times,
  `last_load_error`), nothing is paid, the report is not rejected,
  and it stays `SUBMITTED` / `APPEALED` for a retry once the page is
  fixed. Reverts (retryably) while an earlier-registered report in
  the program is still awaiting triage inside its 30-day priority
  window.
- `pay_bounty` — pay an approved bounty once the pool can cover it.
  Anyone may call it; the money always goes to the registered
  reporter.
- `appeal_report` — appeal a rejected report once, inside a 30-day
  appeal window, and only while the program is still active: an
  appeal into a closed program reverts with
  `[EXPECTED] program is not active`, so a report can never be
  appealed into a program with no triage path left. Only the
  registered reporter may appeal. It takes
  no URL: the appeal re-triages the same configured primary source,
  so the reporter fixes or completes the page at the original URL
  first. A caller-selected secondary source can never settle the
  report; different evidence means a fresh registration.
- `finalize_unavailable_report` — finalize a report whose primary
  source is permanently unavailable. Anyone may call it once the
  report has at least 3 recorded load failures and 7 days have
  passed since the first of them. The source is re-checked in
  consensus: if it loads again, nothing is finalized and the
  failure record is reset; if it still does not load, the report
  becomes `REJECTED_FINAL` with no bounty, which unblocks closing
  and refunding the program.
- `close_program` — close a program and refund the remaining pool to
  the owner. Only the owner, and only while no report is awaiting
  triage, no approved bounty is unpaid, and no rejected report is
  inside its appeal window.
- Views: `compute_commitment`, `get_program`, `get_registration`,
  `get_report`, `list_programs`, `list_reports`,
  `get_program_reports`, `bounty_table`, `stats`.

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
| `registrations` | `TreeMap[u256, Registration]` | Reporter commitments by id |
| `reports` | `TreeMap[u256, Report]` | Reports by id |
| `program_ids` / `registration_ids` / `report_ids` | `DynArray[u256]` | Insertion order for listing and for scanning a program's reports |
| `program_counter` / `registration_counter` / `report_counter` | `u256` | Monotonic ids |

`Program` stores the owner, name, description, pool balance, total
paid so far, status (`ACTIVE` / `CLOSED`), and creation time.
`Registration` stores the program id, the registered reporter (the
authenticated caller of `register_report`), the commitment digest,
the registration time, and the report it revealed into. `Report`
stores the program id, registered reporter, registration id and
time, title, description, component, PoC URL (the configured
primary source), status, the triage record (agreed validity,
severity, duplicate link, bounty, confidence, rationale, appeal
count, submitted/triaged timestamps), and the primary-source
load-failure record: `load_attempts`, `first_load_failure_at`,
`last_load_failure_at`, `last_load_error`. The salt is never stored.

Four rules shape the design. First, identity comes from
registration, not content: a report exists only as the reveal of a
commitment registered by its reporter, so copied details revealed
from another address — or against the original registration — revert,
and a copy registered later queues behind the original and is judged
against it once paid or approved. Second, only paid or approved
reports submitted before the report being triaged can be
duplicated — duplicate candidates and `duplicate_of` links only
ever point backwards in submission order — so no premature,
invalid, or pending submission can permanently block a legitimate
report, and a later report paid out of order (priority window
expired, or paid while an earlier report sat rejected) never turns
the earlier report into its duplicate, on first triage or on appeal
re-triage. Third,
settlement requires the configured primary source to load: triage
fetches only the commitment-bound `poc_url`, an appeal re-triages
that same source, and a load failure is recorded as an agreed
`unavailable` outcome that keeps the report retryable until the
finalize threshold (below) makes it final and refundable. Fourth,
the bounty table is fixed in the
contract, not per program: the owner funds the pool but cannot
renegotiate the price of a severity after a report is in, and a
severity always costs the program the same amount. A bounty
pays exactly once and only from its own program's pool — a report
that the pool cannot cover is recorded as `VALID_APPROVED` with the
bounty amount stored, so `pay_bounty` knows exactly what is owed once
the pool is topped up.

**When unavailable becomes final.** `finalize_unavailable_report`
requires both at least 3 recorded, consensus-agreed load failures
and at least 7 days elapsed since the first recorded failure, and
then re-checks the primary source in consensus before writing
`REJECTED_FINAL`. The attempt count rules out one bad afternoon (a
host blip, a rolling deploy); measuring the cure window from the
first observed failure rather than from submission means a page
that dies long after submission still gets its full window to come
back; seven days is long enough to restore a deleted repository or
fix hosting and short enough that a dead report cannot hold the
pool hostage. The consensus re-check means a source that has
recovered can never be finalized out from under its reporter — the
failure record is reset instead, so a later outage starts a fresh
window rather than inheriting a stale one. An appeal likewise
resets the record, giving the appeal round its own cure window.

## How the equivalence check works

Triage runs one consensus round over the same judge code
(`_judge_triage`: fetch the PoC with `gl.nondet.web.get`, ask the
model for one triage verdict with `gl.nondet.exec_prompt` and
`response_format="json"`, validate the answer). The round is
`gl.vm.run_nondet_unsafe(leader_fn, validator_fn)`.

**The leader and the validator each do the whole job.** Both sides
fetch the PoC page, read the report, and see the same list of
earlier-submitted paid or approved reports in the program (id,
title, component — the most recent 20, in id order), then judge
validity, severity, duplication, and confidence,
and compare in deterministic code.

**Agreement is exact on the three fields that decide the outcome.**
The validator requires the same `validity`, the same `severity`, and
the same `duplicate_of` on both sides, compared with plain equality.
`confidence` is recorded for transparency and does not participate in
the comparison — two validators can be differently sure about the
same verdict without breaking consensus.

**The verdict is validated before it can be agreed on.** An invalid
report must have severity `info`; a duplicate report must link one of
the earlier-submitted paid or approved candidate reports (a link to
a rejected, pending, duplicate, or later-submitted report fails
validation); any other report must have
`duplicate_of` 0; validity, severity, and confidence must be inside
their allowed bands. Any deviation fails with `[LLM_ERROR]`, so a
model that cannot report a verdict in the required shape cannot lock
bad state in.

**A dead primary source is an outcome, not a revert.** The fetch
returns its failure as a value (`http_<status>`, `empty_body`, or
`unreachable`) instead of raising, because a raised error inside
the round would roll the transaction back and the attempt could
never be recorded — which is how a dead PoC used to leave a report
`SUBMITTED` forever with the pool locked behind it. The unavailable
verdict (`validity` `unavailable`, severity `info`, `duplicate_of`
0) is built by deterministic code, never by the model: it is not in
the model's allowed validity band, and no model call is made when
the source does not load. It rides on the same exact-agreement
fields, so leader and validator agree on it exactly when both fail
to load the primary source, and never agree with a loaded verdict —
a page that is up for one side and down for the other fails the
round and stays retryable. The error class itself is not compared,
so a 404 on one side and a timeout on the other still record one
agreed failure. Deterministic code after the round records the
attempt and leaves the report `SUBMITTED` / `APPEALED`: no payout,
no rejection. `finalize_unavailable_report` runs the same load
check on its own (agreement on `loaded` only) before finalizing.

**Leader failures.** If the leader fails, the validator re-runs the
judge and compares failure classes: `[EXPECTED]` and `[EXTERNAL]` must
match exactly, `[TRANSIENT]` only has to be transient on both sides,
and `[LLM_ERROR]` never agrees, so a bad model answer rotates the
leader instead of locking bad state in. Primary-source load
failures no longer travel this path; they return as the unavailable
outcome above.

Storage is never read inside a nondet block: `triage_report` copies
the report to memory with `gl.storage.copy_to_memory` first and hands
the consensus round plain in-memory values, including the precomputed
list of earlier-submitted paid or approved candidate reports. The
leader and validator functions never reference `self`.

No `strict_eq` is used on any LLM output anywhere in the contract:
the agreed verdict fields are compared with plain equality in
deterministic code.

## Failure paths

| Prefix | Meaning | Examples | Caller should |
| --- | --- | --- | --- |
| `[EXPECTED]` | Bad input or invalid state | Zero funding, empty title, non-http(s) PoC URL, short salt, malformed or already-registered commitment, revealing from a non-registered address or with fields that do not match the commitment, unknown program / registration / report id, triaging a settled report or one queued behind an earlier-registered pending report, appealing a report that is not rejected, already appealed, past its appeal window, or in a closed program, finalizing a report that is not awaiting triage, has fewer than 3 recorded load failures, or is still inside its 7-day cure window, paying a report that is not approved, closing a program with reports awaiting triage, an approved unpaid bounty, or a live appeal window | Fix the input or the state; triage the earlier report first, top up the pool for an approved bounty, register a fresh report after a closed appeal window, wait out the cure window (or fix the primary page and triage) before finalizing |
| `unavailable` outcome (not an error) | The configured primary source did not load for either consensus side | PoC URL returns non-200 (`http_404`, `http_503`, ...), an empty body, or is unreachable | Nothing to fix in the call: the attempt is recorded and the report stays `SUBMITTED` / `APPEALED`. Fix the page at the primary URL and triage again, or, once 3 failures span the 7-day cure window, call `finalize_unavailable_report` |
| `[LLM_ERROR]` | The model answer was unusable | Non-JSON answer, a validity / severity / confidence outside the allowed bands (including a model claiming `unavailable`), an invalid report whose severity is not info, a duplicate link to a report that is not an earlier-submitted paid or approved candidate, a non-duplicate report with a duplicate link | Retry; the leader rotates, so a persistent failure means the PoC page is the problem |

A `triage_report` whose primary source does not load succeeds as a
transaction and writes exactly one thing: the recorded load
failure. A round that fails consensus or hits `[LLM_ERROR]` writes
nothing. Either way the report stays `SUBMITTED` or `APPEALED` and
the call can be retried.

## Methods

| Method | Access | Arguments | Returns |
| --- | --- | --- | --- |
| `create_program` | write, payable | `name: str`, `description: str` | `{program_id, status, pool_balance}` |
| `top_up_program` | write, payable | `program_id: u256` | `{program_id, status, pool_balance}` |
| `register_report` | write | `program_id: u256`, `commitment: str` | `{registration_id, program_id, reporter, registered_at}` |
| `submit_report` | write | `registration_id: u256`, `title: str`, `description: str`, `poc_url: str`, `component: str`, `salt: str` | `{report_id, program_id, registration_id, reporter, status}` |
| `triage_report` | write | `report_id: u256` | `{report_id, status, validity, severity, bounty, duplicate_of, load_attempts, load_error}` |
| `pay_bounty` | write | `report_id: u256` | `{report_id, status, bounty, paid_to}` |
| `appeal_report` | write | `report_id: u256` | `{report_id, status, poc_url}` |
| `finalize_unavailable_report` | write | `report_id: u256` | `{report_id, status, validity, bounty, load_attempts, load_error}` |
| `close_program` | write | `program_id: u256` | `{program_id, status, refunded}` |
| `compute_commitment` | view | `program_id: u256`, `reporter: Address`, `title: str`, `description: str`, `poc_url: str`, `component: str`, `salt: str` | `{commitment}` |
| `get_program` | view | `program_id: u256` | Program dict |
| `get_registration` | view | `registration_id: u256` | Registration dict |
| `get_report` | view | `report_id: u256` | Report dict |
| `list_programs` | view | — | `{programs: [...]}` |
| `list_reports` | view | — | `{reports: [...]}` |
| `get_program_reports` | view | `program_id: u256` | `{program_id, reports: [...]}` |
| `bounty_table` | view | — | `{critical, high, medium, low, info, unit}` |
| `stats` | view | — | `{programs, registrations, reports, open_reports, paid_reports, total_paid}` |

Notes on arguments: numbers arrive from Studio's write form as JSON
strings and are normalized with `int()` before any arithmetic (see
`_as_u256` in the contract); program and report ids are `u256`. The
PoC URL must start with `http://` or `https://`. The salt is 8–128
characters with no whitespace; keep it private until reveal — losing
it only means registering again, never losing the report. Amounts
are atto GEN (1 GEN = 10^18).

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
`DEPLOY_NOTES.md`. In short: create a 20 GEN program; for each
report, `compute_commitment` → `register_report` → `submit_report`
(reveal) from the reporter wallet. Confirm the stored-XSS report
pays 5 GEN, the SSRF report pays 10 GEN, the invalid report is
rejected and its appeal (no URL argument — the same primary source
is re-triaged) is rejected for good, and the duplicate report links
the first report and pays nothing. Then check the payout-safety
demonstrations — a premature invalid submission followed by the
legitimate report still being paid, an impersonator with copied
details being unable to reveal against the original registration,
jump the triage queue, or collect the bounty, and a report whose
primary source 404s recording its load failures while staying
retryable and unfinalizable inside the cure window — plus the
small-pool path (`VALID_APPROVED` → closing refused while the
approval is unpaid → top up → `pay_bounty` → close and refund) and
the close-and-refund path. The paths a live checklist cannot stage
on demand (finalizing after the 7-day cure window, a fixed primary
page paying on retry, out-of-order triage duplicate candidates,
and appealing after closure) are covered by the direct tests named
in `DEPLOY_NOTES.md`.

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
re-triaging the fixed primary source → valid triage (with the
load-failure record reset), second rejection after appeal →
`REJECTED_FINAL`, appeal restricted to the reporter and to rejected
reports, a caller-selected secondary source being unable to settle
an appeal payout (no URL argument exists, and a valid secondary
page pays nothing while the primary source 404s), duplicate linking
the original report and paying nothing, out-of-order triage never
treating a later-submitted paid report as a duplicate candidate
(first triage after the priority window expires, and appeal
re-triage — the later report is not shown to the model and a
verdict linking it is refused),
a premature invalid submission not blocking the later legitimate
report (including a verdict linking the rejected report being
refused), a finally-rejected report being resubmitted fresh and
paid, an impersonator with copied details and salt being unable to
reveal against the original registration, re-register its
commitment, jump the triage queue, or collect the bounty, reveal
requiring the exact committed fields exactly once, an impersonator
triggering `pay_bounty` paying the registered reporter, the
priority window expiring so a stale pending report cannot gate the
queue forever,
validator agreement and disagreement (severity, validity, duplicate
link, via mock swapping between leader and replay), malformed model
answers (`[LLM_ERROR]`: unknown duplicate link, invalid report with
non-info severity, non-duplicate with a duplicate link, bad validity
/ severity / confidence, non-integer duplicate link), primary-source
load failures recorded as retryable `unavailable` outcomes (404 and
503, including validator agreement when both sides fail to load and
disagreement when the source loads for the validator), failed loads
staying unfinalizable inside the cure window and paying once the
page recovers, a permanently unavailable source finalizing after
the cure window so the program can refund (and a fresh legitimate
report still being paid), the finalize re-check resetting the
failure record when the source has recovered, double triage
and unknown ids, closing blocked by open reports, by an approved
unpaid bounty (then allowed once it is paid), and during a live
appeal window (then allowed after it), appealing after program
closure reverting on the explicit active check, the refund on
close, and all views.

```bash
./.venv/bin/python -m pytest tests/direct -q
./.venv/bin/genvm-lint check contracts/BugBountyTriage.py
```

## Limitations

- **Duplicate detection only sees the program's own
  earlier-submitted paid or approved reports.** The model compares a
  report against the most recent 20 `VALID_PAID` / `VALID_APPROVED`
  reports in the same program that were submitted before it. The
  same bug reported to two different programs is not linked, and a
  duplicate of a paid report older than the most recent 20 may not
  be linked. Rejected, pending, and later-submitted reports are
  deliberately never duplicate targets, so they cannot block a
  legitimate report; if triage runs out of submission order and a
  later report of the same bug is paid first, the earlier report is
  still judged on its own merits and can also be paid.
- **The PoC page must carry the evidence early.** The judge reads at
  most the first 12,000 characters of the PoC page, so a PoC that
  buries the reproduction steps deep in markup (or behind scripts
  that never render server-side) cannot be triaged. Short markdown
  write-ups work best; the five files in `examples/` are written for
  exactly this shape.
- **Triage is a queue, and queues wait.** A report cannot be triaged
  while an earlier-registered report in the same program is pending
  inside its 30-day priority window, even if the two are unrelated
  bugs. Anyone may triage the earlier report to clear the queue, and
  a pending report older than the window stops gating it.
- **The primary source is a URL, not a content hash.** The
  commitment binds the PoC URL, so only that page can settle the
  report — but its content can change between registration and
  triage. That mutability is what lets a reporter fix a broken page
  and appeal; it also means the judged evidence is whatever the
  primary URL serves when triage runs. A reporter who needs the
  evidence frozen should point the primary URL at an immutable
  revision (for example a commit-pinned raw file URL).
- **A dead primary source takes a week to finalize.** The cure
  window deliberately trades speed for fairness: the pool behind a
  permanently unavailable report stays locked until 3 recorded
  failures span 7 days from the first failure and someone calls
  `finalize_unavailable_report`. Nobody is paid in the meantime,
  and the reporter can still restore the page and be triaged
  inside the window.
- **The salt is the reporter's to keep.** A registration whose salt
  is lost cannot be revealed; the reporter registers a fresh
  commitment instead (with a later queue position). Nothing is paid
  or blocked by the abandoned registration.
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
