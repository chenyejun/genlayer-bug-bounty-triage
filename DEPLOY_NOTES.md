# Deploy notes — Bug Bounty Triage

## Constructor

The constructor takes **no arguments**. Deploy with the constructor
fields empty. The first program created will be id 1, the first report
id 1.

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

Until the repo is pushed, the same four files can be served from any
public static host (a gist, a public repo file, a static page) — the
URLs above are the canonical ones for the submission.

## Checklist

Run the steps in order, from the program owner wallet unless stated
otherwise. After each step, check the state with the view noted.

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

### 3. `submit_report` — XSS report

Call from any wallet (the reporter): `submit_report(1, "Stored XSS in comments", "See the PoC page for reproduction steps.", <poc-xss.md URL>, "web-frontend")`.

- Expected: returns report id `1`, `status` `SUBMITTED`.
- Verify with `get_report(1)`: `program_id` is `1`, `reporter` is the
  calling wallet, `poc_url` is the URL you passed, `status` is
  `SUBMITTED`, `bounty` is `0`, `duplicate_of` is `0`.
- Negative check, URL `ftp://...`: reverts with
  `[EXPECTED] PoC URL must start with http:// or https://`.
- Negative check, unknown program id `999`: reverts with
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

Submit the SSRF report from any wallet:
`submit_report(1, "SSRF in avatar fetch", "See the PoC page for reproduction steps.", <poc-ssrf.md URL>, "image-service")`,
then call `triage_report(2)`.

- Expected: returns `status` `VALID_PAID`, `validity` `valid`,
  `severity` `critical`, `bounty` `10000000000000000000`.
- Verify with `get_report(2)`: `status` is `VALID_PAID`,
  `severity` is `critical`.
- Verify with `get_program(1)`: `pool_balance` is
  `5000000000000000000`, `total_paid` is `15000000000000000000`.
- Verify the reporter wallet balance increased by a further 10 GEN.

### 6. `triage_report` — invalid report is rejected

Submit the invalid report:
`submit_report(1, "Search reflects my query", "See the PoC page.", <poc-invalid.md URL>, "web-frontend")`,
then call `triage_report(3)`.

- Expected: returns `status` `REJECTED`, `validity` `invalid`,
  `severity` `info`, `bounty` `0`.
- Verify with `get_report(3)`: `status` is `REJECTED`.
- Verify with `get_program(1)`: `pool_balance` is unchanged at
  `5000000000000000000`.

### 7. `appeal_report` — rejected report, new PoC, second triage pays

Call from the **reporter** wallet, only while report 3 is `REJECTED`:
`appeal_report(3, <poc-ssrf.md URL>)` — use the SSRF PoC as the new
evidence for the checklist. It must be a *different* valid bug from
report 1: appealing with the same PoC as another report is correctly
judged DUPLICATE, not paid (verified on StudioNet 2026-11-30, when
this step reused the XSS PoC and came back DUPLICATE with the pool
left at 5 GEN).

- Expected: returns `status` `APPEALED`.
- Verify with `get_report(3)`: `status` is `APPEALED`,
  `appeal_count` is `1`, `poc_url` is the new URL.
- Then call `triage_report(3)` again and verify the new verdict the
  same way as step 5: expect `VALID_PAID`, `severity` `critical`,
  `bounty` `10000000000000000000` — but the pool only holds 5 GEN
  after steps 4–5, so expect `VALID_APPROVED` instead (bounty recorded,
  unpaid) and pay it with `pay_bounty(3)` after topping the pool up
  with `top_up_program(1)` by 10 GEN (see step 9 for the same flow).
  After payment the pool is back to 5 GEN, not 0 — step 10's close
  refund is 5 GEN, not 0.
- If the appeal triage rejects again, the report becomes
  `REJECTED_FINAL`: a further `appeal_report` reverts with
  `[EXPECTED] only a rejected report can be appealed`, and a further
  `triage_report` reverts with
  `[EXPECTED] report is not awaiting triage`.
- Negative check, appeal from any other wallet: reverts with
  `[EXPECTED] only the reporter can appeal a report`.

### 8. `triage_report` — duplicate report pays nothing

Submit the duplicate report:
`submit_report(1, "Stored XSS in comments, again", "See the PoC page.", <poc-duplicate.md URL>, "web-frontend")`,
then call `triage_report(4)`.

- Expected: returns `status` `DUPLICATE`, `validity` `duplicate`,
  `duplicate_of` `1`, `bounty` `0`.
- Verify with `get_report(4)`: `status` is `DUPLICATE`,
  `duplicate_of` is `1`.
- Verify with `get_program(1)`: `pool_balance` is unchanged.

### 9. Small pool — `VALID_APPROVED`, top up, `pay_bounty`

Create a second program with only 2 GEN attached
(`create_program("API bounty", "Bugs in the API.")`, value 2 GEN),
submit the SSRF report to it, and triage it.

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

Program 1 now has no open reports (all four are settled). Call
`close_program(1)` from the **owner** wallet.

- Expected: returns `status` `CLOSED`, `refunded` is whatever is left
  in the pool (`5 GEN` after the step-7 appeal flow: pool 5 GEN, plus
  the 10 GEN top-up, minus the 10 GEN appeal bounty).
- Verify with `get_program(1)`: `status` is `CLOSED`,
  `pool_balance` is `0`.
- Verify the **owner wallet balance** increased by the refunded amount.
- After closing, `submit_report`, `top_up_program`, and
  `triage_report` on that program all revert with
  `[EXPECTED] program is not active`.
- Negative check, close from any other wallet: reverts with
  `[EXPECTED] only the program owner can close a program`.
- Negative check, close program 2 while it still has an open report
  (submit one first and do not triage it): reverts with
  `[EXPECTED] program still has reports awaiting triage`.

### 11. Views

- `get_program_reports(1)`: four reports, ids `[1, 2, 3, 4]`, in
  submission order.
- `list_reports()`: all reports across programs.
- `stats()`: `programs` is `2`, `reports` is the total submitted,
  `open_reports` is `0` once everything is settled, `paid_reports`
  counts the `VALID_PAID` reports, `total_paid` is the sum of both
  programs' payouts.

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
