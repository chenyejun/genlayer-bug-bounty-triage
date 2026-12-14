# Deploy notes — Bug Bounty Triage

## Constructor

The constructor takes **no arguments**. Deploy with the constructor
fields empty. The first program created will be id 1, the first
registration id 1, the first report id 1.

Target network: **StudioNet** (GenLayer testnet), via
https://studio.genlayer.com/contracts. Use testnet GEN only.

## Example program and PoC pages for the checklist

Use a small program so every step is cheap to verify. Amounts are atto
GEN (1 GEN = 10^18). The bounty table is fixed in the contract:
critical 10 GEN, high 5 GEN, medium 2 GEN, low 0.5 GEN, info 0 GEN.

- Program name: `Web bounty`
- Description: `Bugs in the web app.`
- Value attached to `create_program`: **20 GEN**.

PoC pages must be public pages fetchable by a plain GET. For the
checklist, use the four files in `examples/` in this repo, served from
their raw GitHub URLs once the repo is public (replace the branch if
needed):

- XSS report (expect valid / high / 5 GEN):
  `https://raw.githubusercontent.com/chenyejun/genlayer-bug-bounty-triage/main/examples/poc-xss.md`
- SSRF report (expect valid / critical / 10 GEN):
  `https://raw.githubusercontent.com/chenyejun/genlayer-bug-bounty-triage/main/examples/poc-ssrf.md`
- Invalid report (expect invalid / REJECTED):
  `https://raw.githubusercontent.com/chenyejun/genlayer-bug-bounty-triage/main/examples/poc-invalid.md`
- Duplicate report (expect duplicate / DUPLICATE, linked to report 1):
  `https://raw.githubusercontent.com/chenyejun/genlayer-bug-bounty-triage/main/examples/poc-duplicate.md`
- Profile-bio XSS report (appeal evidence; a different bug from the
  comment XSS and the SSRF, expect valid / high / 5 GEN):
  `https://raw.githubusercontent.com/chenyejun/genlayer-bug-bounty-triage/main/examples/poc-profile-xss.md`

Until the repo is pushed, the same four files can be served from any
public static host (a gist, a public repo file, a static page) — the
URLs above are the canonical ones for the submission.

## Checklist

Run the steps in order, from the program owner wallet unless stated
otherwise. After each step, check the state with the view noted.

**Submitting a report is three calls, all from the reporter wallet.**
Eligibility is bound to the registered reporter identity, so a report
is committed before it is revealed:

1. `compute_commitment(program_id, <reporter address>, title,
   description, poc_url, component, salt)` (view) — pick a private
   salt of 8+ characters with no whitespace, e.g. `demo-salt-1`, and
   use a fresh salt per report. Note the returned `commitment`.
2. `register_report(program_id, commitment)` — returns the
   `registration_id`.
3. `submit_report(registration_id, title, description, poc_url,
   component, salt)` with exactly the same field values — returns the
   `report_id`.

Below, "submit report X" means those three calls. Keep the title,
description, URL, component, and salt identical across the three
calls or the reveal reverts with
`[EXPECTED] revealed report does not match the registered commitment`.

### 1. `create_program` — happy path

Call with the example values above and 20 GEN attached.

- Expected: returns program id `1`, `status` `ACTIVE`,
  `pool_balance` `20000000000000000000`.
- Verify with `get_program(1)`: `owner` is your wallet, `name` is
  `Web bounty`, `pool_balance` is `20000000000000000000`,
  `total_paid` is `0`, `status` is `ACTIVE`.
- Verify with `bounty_table()`: `critical` is `10000000000000000000`,
  `high` is `5000000000000000000`, `medium` is `2000000000000000000`,
  `low` is `500000000000000000`, `info` is `0`.
- Verify with `list_programs()`: one program, id `1`.

### 2. `create_program` — rejection cases (optional, costs gas each)

- Value 0 GEN: reverts with
  `[EXPECTED] initial pool funding must be greater than zero`.
- Empty name: reverts with `[EXPECTED] program name must not be empty`.

### 3. Register and reveal — XSS report

From the reporter wallet, submit the XSS report to program 1:
title `Stored XSS in comments`, description
`See the PoC page for reproduction steps.`, PoC URL
<poc-xss.md URL>, component `web-frontend`, salt `demo-salt-1`.

- Expected: `register_report` returns registration id `1` with
  `reporter` set to the reporter wallet; `submit_report` returns
  report id `1`, `status` `SUBMITTED`.
- Verify with `get_registration(1)`: `program_id` is `1`, `reporter`
  is the reporter wallet, `report_id` is `1`.
- Verify with `get_report(1)`: `program_id` is `1`, `reporter` is the
  reporter wallet, `registration_id` is `1`, `poc_url` is the URL
  you passed, `status` is `SUBMITTED`, `bounty` is `0`,
  `duplicate_of` is `0`.
- Negative check, `compute_commitment` with URL `ftp://...`: reverts
  with `[EXPECTED] PoC URL must start with http:// or https://`.
- Negative check, `register_report(999, <commitment>)`: reverts with
  `[EXPECTED] program does not exist`.

### 4. `triage_report` — XSS pays 5 GEN

Call `triage_report(1)` from any wallet. The PoC page clearly shows a
stored XSS in comments.

- Expected: returns `status` `VALID_PAID`, `validity` `valid`,
  `severity` `high`, `bounty` `5000000000000000000`,
  `duplicate_of` `0`. This is the consensus call, so it takes longer
  than the other writes.
- Verify with `get_report(1)`: `status` is `VALID_PAID`,
  `validity` is `valid`, `severity` is `high`, `bounty` is
  `5000000000000000000`, `confidence` is `high`, `medium`, or `low`,
  `triaged_at` is recent.
- Verify with `get_program(1)`: `pool_balance` is
  `15000000000000000000`, `total_paid` is `5000000000000000000`.
- Verify the **reporter wallet balance** increased by 5 GEN. (Direct-mode
  tests cannot check this; Studio is where the transfer is real.)
- If the triage comes back `UNDETERMINED` or keeps failing consensus:
  retry once — consensus rounds occasionally fail on the network, and a
  single retry is the expected path, not a code problem. If it keeps
  failing, check the PoC page first: it must be reachable by plain GET
  and under 12,000 characters of decisive content.

### 5. `triage_report` — SSRF pays 10 GEN

Submit the SSRF report from the reporter wallet (title
`SSRF in avatar fetch`, description
`See the PoC page for reproduction steps.`, PoC URL
<poc-ssrf.md URL>, component `image-service`, fresh salt), then call
`triage_report(2)`.

- Expected: returns `status` `VALID_PAID`, `validity` `valid`,
  `severity` `critical`, `bounty` `10000000000000000000`.
- Verify with `get_report(2)`: `status` is `VALID_PAID`,
  `severity` is `critical`.
- Verify with `get_program(1)`: `pool_balance` is
  `5000000000000000000`, `total_paid` is `15000000000000000000`.
- Verify the reporter wallet balance increased by a further 10 GEN.

### 6. `triage_report` — invalid report is rejected

Submit the invalid report (title `Search reflects my query`,
description `See the PoC page.`, PoC URL <poc-invalid.md URL>,
component `web-frontend`, fresh salt), then call `triage_report(3)`.

- Expected: returns `status` `REJECTED`, `validity` `invalid`,
  `severity` `info`, `bounty` `0`.
- Verify with `get_report(3)`: `status` is `REJECTED`.
- Verify with `get_program(1)`: `pool_balance` is unchanged at
  `5000000000000000000`.

### 7. `appeal_report` — rejected report, new PoC, second triage pays

Call from the **reporter** wallet, only while report 3 is `REJECTED`
and inside its 30-day appeal window:
`appeal_report(3, <poc-profile-xss.md URL>)` — use the profile-bio
XSS PoC as the new evidence for the checklist. It must be a
*different* valid bug from every report already paid or approved in
the program (the comment XSS, report 1, and the SSRF, report 2):
appealing with the same bug as a paid report is correctly judged
DUPLICATE, not paid (verified on StudioNet 2026-11-30, when this
step reused the XSS PoC and came back DUPLICATE with the pool left
at 5 GEN).

- Expected: returns `status` `APPEALED`.
- Verify with `get_report(3)`: `status` is `APPEALED`,
  `appeal_count` is `1`, `poc_url` is the new URL.
- Then call `triage_report(3)` again: expect `VALID_PAID`,
  `severity` `high`, `bounty` `5000000000000000000`. The pool holds
  exactly 5 GEN after steps 4–5, so the appeal bounty empties it —
  step 10's close refund is 0 GEN. (If the verdict comes back
  `medium` instead, the bounty is 2 GEN and the refund is 3 GEN;
  record the actual numbers.)
- If the appeal triage rejects again, the report becomes
  `REJECTED_FINAL`: a further `appeal_report` reverts with
  `[EXPECTED] only a rejected report can be appealed`, and a further
  `triage_report` reverts with
  `[EXPECTED] report is not awaiting triage`.
- Negative check, appeal from any other wallet: reverts with
  `[EXPECTED] only the reporter can appeal a report`.

### 8. `triage_report` — duplicate report pays nothing

Submit the duplicate report (title
`Stored XSS in comments, again`, description `See the PoC page.`,
PoC URL <poc-duplicate.md URL>, component `web-frontend`, fresh
salt), then call `triage_report(4)`.

- Expected: returns `status` `DUPLICATE`, `validity` `duplicate`,
  `duplicate_of` `1`, `bounty` `0`.
- Verify with `get_report(4)`: `status` is `DUPLICATE`,
  `duplicate_of` is `1`.
- Verify with `get_program(1)`: `pool_balance` is unchanged.

### 9. Small pool — `VALID_APPROVED`, top up, `pay_bounty`

Create a second program with only 2 GEN attached
(`create_program("API bounty", "Bugs in the API.")`, value 2 GEN),
submit the SSRF report to it (fresh salt), and triage it.

- Expected: triage returns `status` `VALID_APPROVED`, `validity`
  `valid`, `severity` `critical`, `bounty`
  `10000000000000000000`. The pool (2 GEN) cannot cover it.
- Verify with `get_report(5)`: `status` is `VALID_APPROVED`,
  `bounty` is `10000000000000000000`.
- Verify with `get_program(2)`: `pool_balance` is still
  `2000000000000000000`, `total_paid` is `0`.
- Negative check: `pay_bounty(5)` now reverts with
  `[EXPECTED] program pool cannot cover the bounty yet`.
- Top up the pool: `top_up_program(2)` with 10 GEN attached.
- Verify with `get_program(2)`: `pool_balance` is
  `12000000000000000000`.
- Call `pay_bounty(5)` from any wallet.
- Expected: returns `status` `VALID_PAID`, `bounty`
  `10000000000000000000`, `paid_to` is the reporter.
- Verify with `get_report(5)`: `status` is `VALID_PAID`.
- Verify with `get_program(2)`: `pool_balance` is
  `2000000000000000000`, `total_paid` is `10000000000000000000`.
- Negative check: a second `pay_bounty(5)` reverts with
  `[EXPECTED] report does not have an approved unpaid bounty`.

### 10. `close_program` — refund path

Program 1 now has no open reports, no approved unpaid bounty, and
no live appeal window (all four reports are settled). Call
`close_program(1)` from the **owner** wallet.

- Expected: returns `status` `CLOSED`, `refunded` is whatever is left
  in the pool (`0 GEN` after the step-7 appeal flow pays the last
  5 GEN; 3 GEN if the appeal verdict was `medium`).
- Verify with `get_program(1)`: `status` is `CLOSED`,
  `pool_balance` is `0`.
- Verify the **owner wallet balance** increased by the refunded amount.
- After closing, `register_report`, `submit_report`,
  `top_up_program`, and `triage_report` on that program all revert
  with `[EXPECTED] program is not active`.
- Negative check, close from any other wallet: reverts with
  `[EXPECTED] only the program owner can close a program`.
- Negative check, close program 2 while it still has an open report
  (submit one first and do not triage it): reverts with
  `[EXPECTED] program still has reports awaiting triage`.

### 11. Payout-safety demonstrations

Use a fresh program so the accounting is clean: create program 3
(`create_program("Safety demo", "Payout-safety checks.")`, value
20 GEN). You need three wallets: owner, reporter, and a third
wallet for the premature submission and the impersonation attempt.

**A. A premature invalid submission does not block the legitimate
reporter.**

1. From the third wallet, submit an invalid version of the XSS
   report to program 3 (title `Stored XSS in comments`, description
   `See the PoC page.`, PoC URL <poc-invalid.md URL>, component
   `web-frontend`, fresh salt) and call `triage_report` on it.
   Expect `REJECTED`, pool unchanged at 20 GEN.
2. From the reporter wallet, submit the real XSS report to program 3
   (same title and component, PoC URL <poc-xss.md URL>, fresh salt)
   and call `triage_report` on it.
3. Expect `VALID_PAID`, `severity` `high`, `bounty`
   `5000000000000000000`, `duplicate_of` `0` — the rejected report is
   not a duplicate target. Verify the reporter wallet gained 5 GEN
   and the pool is 15 GEN.

**B. An impersonator with copied details cannot collect.**

1. From the reporter wallet, register (but do not yet reveal) the
   SSRF report to program 3: title `SSRF in avatar fetch`,
   description `See the PoC page for reproduction steps.`, PoC URL
   <poc-ssrf.md URL>, component `image-service`, salt
   `demo-secret-2`. Note the registration id.
2. From the third wallet, try to reveal it with the copied details
   and salt: `submit_report(<registration id>, ...)` reverts with
   `[EXPECTED] only the registered reporter can reveal this report`.
   Registering the copied commitment (read it with
   `get_registration(<registration id>)`) also reverts with
   `[EXPECTED] commitment is already registered in this program`.
3. Reveal from the reporter wallet. From the third wallet, register
   and reveal an exact copy of the SSRF report under its own
   identity (fresh salt).
4. Call `triage_report` on the copy first: it reverts with
   `[EXPECTED] an earlier-registered report in this program is
   awaiting triage; triage it first` — the copy cannot jump the
   queue.
5. Triage the original: expect `VALID_PAID`, `severity` `critical`,
   `bounty` `10000000000000000000`, paid to the reporter wallet;
   pool 5 GEN.
6. Triage the copy: expect `DUPLICATE`, `duplicate_of` set to the
   original report id, `bounty` `0`; pool unchanged, third wallet
   gained nothing. `pay_bounty` on the copy reverts with
   `[EXPECTED] report does not have an approved unpaid bounty`.

### 12. Views

- `get_program_reports(1)`: four reports, ids `[1, 2, 3, 4]`, in
  submission order.
- `list_reports()`: all reports across programs.
- `stats()`: `programs` is `3` after step 11, `registrations` and
  `reports` are the totals submitted, `open_reports` is `0` once
  everything is settled, `paid_reports` counts the `VALID_PAID`
  reports, `total_paid` is the sum of all programs' payouts.

## After deploy

- Record the deployed address and the explorer link for the submission.
- Keep the owner and reporter wallets funded with a little extra GEN
  for the triage calls (consensus rounds cost more gas than plain
  writes).
- If a triage comes back `UNDETERMINED` or keeps failing consensus on
  Studio, check the PoC page first: it must be reachable by plain
  GET and under 12,000 characters of decisive content. A page that
  renders only in JavaScript, or evidence split across many linked
  pages, is the usual cause. Retry once before concluding anything
  about the contract.
