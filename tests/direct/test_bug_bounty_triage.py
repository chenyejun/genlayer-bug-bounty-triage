"""Direct-mode tests for BugBountyTriage.

Runs the contract in-process with mocked web and LLM responses
(gltest.direct). Two direct-mode limits shape what is asserted here:

- Value movement is NOT simulated: emit_transfer is a no-op in direct
  mode, so payment is asserted through on-chain state (report
  VALID_PAID, program pool_balance, total_paid) rather than balances.
  The Studio checklist in DEPLOY_NOTES.md covers verifying the real
  transfer after deploy.
- Only the leader of a consensus round runs; the validator is captured,
  not executed. Agreement and disagreement are tested explicitly with
  vm.run_validator() after (re)registering the LLM mock, which is how
  the validator's view of the PoC is simulated. On StudioNet a
  disagreeing validator means the round does not finalize and the
  report stays SUBMITTED or APPEALED; in direct mode the leader's
  settlement is already recorded, so the disagreement tests assert
  run_validator() is False rather than re-reading state.

Every test body runs inside `with vm.activate():`. The context
manager's exit evicts the SDK modules, which resets the runner's
one-contract-per-process registration — without it, the second
deploy_contract in the same pytest process fails with
"only one contract is allowed".
"""

import json
import re
from pathlib import Path

from gltest.direct import VMContext, create_address, deploy_contract

from tests.direct.conftest import to_hex

CONTRACT_PATH = Path(__file__).resolve().parents[2] / "contracts" / "BugBountyTriage.py"

ONE_GEN = 10**18

URL_XSS = "https://example.org/poc/xss.md"
URL_SSRF = "https://example.org/poc/ssrf.md"
URL_INVALID = "https://example.org/poc/invalid.md"
URL_SECONDARY = "https://example.org/poc/secondary.md"
URL_DUP = "https://example.org/poc/duplicate.md"

PAGE_XSS = (
    "# Stored XSS in comments\n\n"
    "Posting `<img src=x onerror=alert(document.domain)>` as a comment stores "
    "the payload. Every visitor who opens the thread runs it in their own "
    "session. Reproduced three times on a fresh account.\n"
)
PAGE_SSRF = (
    "# SSRF in avatar URL fetch\n\n"
    "Setting the avatar URL to http://169.254.169.254/latest/meta-data/ "
    "returns the instance metadata document in the response, including "
    "temporary credentials. The fetcher follows redirects and has no "
    "allowlist.\n"
)
PAGE_INVALID = (
    "# Search reflects my query\n\n"
    "Searching for `<script>alert(1)</script>` shows my query back on the "
    "results page, but the output is HTML-encoded and nothing executes. "
    "The page source shows &lt;script&gt;. No script runs.\n"
)
PAGE_PROFILE_XSS = (
    "# Stored XSS in profile bio\n\n"
    "Saving `<svg onload=alert(1)>` as the profile bio stores the payload "
    "and it runs for anyone viewing the profile. Reproduced on two accounts.\n"
)
PAGE_DUP = (
    "# Stored XSS in comments, second report\n\n"
    "Same as the earlier comment XSS: posting an img onerror payload as a "
    "comment stores it and runs for every visitor opening the thread.\n"
)


def _triage_answer(validity, severity, duplicate_of=0, confidence="high", rationale="Judged from the PoC page."):
    return {
        "validity": validity,
        "severity": severity,
        "duplicate_of": duplicate_of,
        "confidence": confidence,
        "rationale": rationale,
    }


def _setup():
    """Fresh VM warped to a fixed time."""
    vm = VMContext()
    vm.warp("2026-11-30T00:00:00Z")
    return vm


def _deploy(vm):
    """Deploy the contract and mint test addresses.

    Addresses must be created AFTER deploy: create_address imports
    Address from the genlayer SDK, which only becomes importable once
    deploy_contract has put the SDK on sys.path. Created earlier, it
    silently falls back to raw bytes, which the contract's Address
    storage rejects.
    """
    contract = deploy_contract(CONTRACT_PATH, vm)
    owner = create_address("owner")
    reporter = create_address("reporter")
    stranger = create_address("stranger")
    return contract, owner, reporter, stranger


def _create_program(contract, vm, owner, value=20 * ONE_GEN, name="Web bounty", description="Bugs in the web app."):
    vm.sender = owner
    vm.value = value
    program_id = contract.create_program(name, description)["program_id"]
    vm.value = 0
    return program_id


_salt_counter = [0]


def _next_salt():
    _salt_counter[0] += 1
    return "test-salt-%d" % _salt_counter[0]


def _register(contract, vm, reporter, program_id, url, title, component, description, salt):
    """Commit to a report from the reporter's own address."""
    commitment = contract.compute_commitment(
        program_id, reporter, title, description, url, component, salt
    )["commitment"]
    vm.sender = reporter
    return contract.register_report(program_id, commitment)["registration_id"]


def _submit(contract, vm, reporter, program_id, url=URL_XSS, title="Stored XSS in comments", component="web-frontend", description="See the PoC page for reproduction steps.", salt=None):
    """Register a commitment, then reveal the report against it."""
    if salt is None:
        salt = _next_salt()
    registration_id = _register(
        contract, vm, reporter, program_id, url, title, component, description, salt
    )
    vm.sender = reporter
    return contract.submit_report(
        registration_id, title, description, url, component, salt
    )["report_id"]


def _mock_triage(vm, url, page, answer):
    """Register one PoC page and one LLM triage answer for a round."""
    vm.clear_mocks()
    vm.mock_web(re.escape(url), {"status": 200, "body": page})
    vm.mock_llm("triaging a vulnerability report", json.dumps(answer))


def _mock_load_failure(vm, url, status=404):
    """Register a primary source that fails to load with `status`.

    An LLM answer is registered too, so a round that wrongly went on
    to judge secondary evidence would have a verdict ready — the
    unavailable outcome must come from the load failure alone.
    """
    vm.clear_mocks()
    vm.mock_web(re.escape(url), {"status": status, "body": ""})
    vm.mock_llm("triaging a vulnerability report", json.dumps(_triage_answer("valid", "high")))


def _triage(vm, contract, report_id):
    return contract.triage_report(report_id)


# -- programs ------------------------------------------------------------


def test_create_program_stores_program():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)

        result = _create_program(contract, vm, owner)

        assert result == 1

        program = contract.get_program(1)
        assert program["owner"] == to_hex(owner)
        assert program["name"] == "Web bounty"
        assert program["description"] == "Bugs in the web app."
        assert program["pool_balance"] == 20 * ONE_GEN
        assert program["total_paid"] == 0
        assert program["status"] == "ACTIVE"
        assert program["created_at"] > 0


def test_create_program_rejects_zero_value():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)

        vm.sender = owner
        vm.value = 0
        with vm.expect_revert("[EXPECTED] initial pool funding must be greater than zero"):
            contract.create_program("Web bounty", "Bugs in the web app.")
        assert contract.stats()["programs"] == 0


def test_create_program_rejects_empty_name():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)

        vm.sender = owner
        vm.value = 5 * ONE_GEN
        with vm.expect_revert("[EXPECTED]"):
            contract.create_program("   ", "Bugs in the web app.")
        vm.value = 0


def test_top_up_adds_to_pool():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)

        vm.sender = stranger
        vm.value = 5 * ONE_GEN
        result = contract.top_up_program(1)
        vm.value = 0

        assert result["program_id"] == 1
        assert result["pool_balance"] == 25 * ONE_GEN
        assert contract.get_program(1)["pool_balance"] == 25 * ONE_GEN


def test_top_up_rejects_zero_value_and_unknown_program():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)

        vm.sender = owner
        vm.value = 0
        with vm.expect_revert("[EXPECTED] top-up value must be greater than zero"):
            contract.top_up_program(1)
        vm.value = ONE_GEN
        with vm.expect_revert("[EXPECTED] program does not exist"):
            contract.top_up_program(999)
        vm.value = 0


def test_top_up_closed_program_rejected():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        vm.sender = owner
        contract.close_program(1)

        vm.value = ONE_GEN
        with vm.expect_revert("[EXPECTED] program is not active"):
            contract.top_up_program(1)
        vm.value = 0


# -- reports -------------------------------------------------------------


def test_submit_report_stores_report():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)

        report_id = _submit(contract, vm, reporter, 1)

        assert report_id == 1
        report = contract.get_report(1)
        assert report["program_id"] == 1
        assert report["reporter"] == to_hex(reporter)
        assert report["registration_id"] == 1
        assert report["registered_at"] > 0
        registration = contract.get_registration(1)
        assert registration["program_id"] == 1
        assert registration["reporter"] == to_hex(reporter)
        assert len(registration["commitment"]) == 64
        assert registration["report_id"] == 1
        assert report["title"] == "Stored XSS in comments"
        assert report["component"] == "web-frontend"
        assert report["poc_url"] == URL_XSS
        assert report["status"] == "SUBMITTED"
        assert report["validity"] == ""
        assert report["severity"] == ""
        assert report["duplicate_of"] == 0
        assert report["bounty"] == 0
        assert report["appeal_count"] == 0
        assert report["submitted_at"] > 0
        assert report["load_attempts"] == 0
        assert report["first_load_failure_at"] == 0
        assert report["last_load_failure_at"] == 0
        assert report["last_load_error"] == ""


def test_submit_report_rejects_bad_url_and_empty_fields():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)

        # Field validation happens when the commitment is computed,
        # before anything is registered.
        with vm.expect_revert("[EXPECTED] PoC URL must start with http:// or https://"):
            contract.compute_commitment(1, reporter, "XSS", "desc", "ftp://example.org/poc.md", "web-frontend", "salt-1234")
        with vm.expect_revert("[EXPECTED]"):
            contract.compute_commitment(1, reporter, "   ", "desc", URL_XSS, "web-frontend", "salt-1234")
        with vm.expect_revert("[EXPECTED]"):
            contract.compute_commitment(1, reporter, "XSS", "desc", URL_XSS, "   ", "salt-1234")
        with vm.expect_revert("[EXPECTED] salt must be"):
            contract.compute_commitment(1, reporter, "XSS", "desc", URL_XSS, "web-frontend", "short")

        # A malformed commitment cannot be registered.
        vm.sender = reporter
        with vm.expect_revert("[EXPECTED] commitment must be a 64-character hex"):
            contract.register_report(1, "not-a-digest")
        assert contract.stats()["registrations"] == 0


def test_submit_report_rejects_unknown_and_closed_program():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)

        # Registering against an unknown program reverts.
        commitment = contract.compute_commitment(
            999, reporter, "XSS", "desc", URL_XSS, "web-frontend", "salt-1234"
        )["commitment"]
        vm.sender = reporter
        with vm.expect_revert("[EXPECTED] program does not exist"):
            contract.register_report(999, commitment)

        # Register while active, then the owner closes (no reports
        # yet): the reveal and any new registration both revert.
        registration_id = _register(
            contract, vm, reporter, 1, URL_XSS, "Stored XSS in comments",
            "web-frontend", "See the PoC page for reproduction steps.", "salt-1234",
        )
        vm.sender = owner
        contract.close_program(1)
        vm.sender = reporter
        with vm.expect_revert("[EXPECTED] program is not active"):
            contract.submit_report(
                registration_id, "Stored XSS in comments",
                "See the PoC page for reproduction steps.", URL_XSS,
                "web-frontend", "salt-1234",
            )
        with vm.expect_revert("[EXPECTED] program is not active"):
            contract.register_report(1, "a" * 64)


# -- triage: valid reports -----------------------------------------------


def test_triage_valid_high_pays_immediately():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, reporter, 1)
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("valid", "high"))

        result = _triage(vm, contract, 1)

        assert result["report_id"] == 1
        assert result["status"] == "VALID_PAID"
        assert result["validity"] == "valid"
        assert result["severity"] == "high"
        assert result["bounty"] == 5 * ONE_GEN
        assert result["duplicate_of"] == 0

        report = contract.get_report(1)
        assert report["status"] == "VALID_PAID"
        assert report["bounty"] == 5 * ONE_GEN
        assert report["confidence"] == "high"
        assert report["triaged_at"] > 0
        program = contract.get_program(1)
        assert program["pool_balance"] == 15 * ONE_GEN
        assert program["total_paid"] == 5 * ONE_GEN


def test_triage_critical_pool_short_approved_then_pay_bounty():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner, value=2 * ONE_GEN)
        _submit(contract, vm, reporter, 1, url=URL_SSRF, title="SSRF in avatar fetch", component="image-service")
        _mock_triage(vm, URL_SSRF, PAGE_SSRF, _triage_answer("valid", "critical"))

        result = _triage(vm, contract, 1)

        assert result["status"] == "VALID_APPROVED"
        assert result["bounty"] == 10 * ONE_GEN
        report = contract.get_report(1)
        assert report["status"] == "VALID_APPROVED"
        assert report["bounty"] == 10 * ONE_GEN
        # The pool is untouched while the bounty is only approved.
        assert contract.get_program(1)["pool_balance"] == 2 * ONE_GEN
        assert contract.get_program(1)["total_paid"] == 0

        # pay_bounty while the pool is still short reverts.
        with vm.expect_revert("[EXPECTED] program pool cannot cover the bounty yet"):
            contract.pay_bounty(1)

        # Top up, then anyone can pay the approved bounty.
        vm.sender = stranger
        vm.value = 10 * ONE_GEN
        contract.top_up_program(1)
        vm.value = 0
        paid = contract.pay_bounty(1)

        assert paid["status"] == "VALID_PAID"
        assert paid["bounty"] == 10 * ONE_GEN
        assert paid["paid_to"] == to_hex(reporter)
        assert contract.get_report(1)["status"] == "VALID_PAID"
        assert contract.get_program(1)["pool_balance"] == 2 * ONE_GEN
        assert contract.get_program(1)["total_paid"] == 10 * ONE_GEN

        # A paid bounty cannot be paid twice.
        with vm.expect_revert("[EXPECTED] report does not have an approved unpaid bounty"):
            contract.pay_bounty(1)


def test_triage_valid_info_pays_nothing_but_settles():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, reporter, 1)
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("valid", "info", confidence="low"))

        result = _triage(vm, contract, 1)

        assert result["status"] == "VALID_PAID"
        assert result["bounty"] == 0
        assert contract.get_program(1)["pool_balance"] == 20 * ONE_GEN
        assert contract.get_program(1)["total_paid"] == 0


# -- triage: invalid, appeal, duplicate ----------------------------------


def test_triage_invalid_rejects():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, reporter, 1, url=URL_INVALID, title="Search reflects my query", component="web-frontend")
        _mock_triage(vm, URL_INVALID, PAGE_INVALID, _triage_answer("invalid", "info"))

        result = _triage(vm, contract, 1)

        assert result["status"] == "REJECTED"
        assert result["validity"] == "invalid"
        assert result["severity"] == "info"
        assert result["bounty"] == 0
        assert contract.get_program(1)["pool_balance"] == 20 * ONE_GEN


def test_appeal_retriages_fixed_primary_source_and_pays():
    """An appeal re-triages the same configured primary source: the
    reporter fixes the page at the original URL, then appeals. No
    new URL is accepted, and poc_url never changes."""
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, reporter, 1, url=URL_INVALID, title="Search reflects my query", component="web-frontend")

        # The primary source is down for the first triage attempt:
        # recorded, not rejected, nothing paid.
        _mock_load_failure(vm, URL_INVALID, status=404)
        result = _triage(vm, contract, 1)
        assert result["status"] == "SUBMITTED"
        assert result["validity"] == "unavailable"
        assert contract.get_report(1)["load_attempts"] == 1

        # It comes back with weak evidence and the report is rejected.
        _mock_triage(vm, URL_INVALID, PAGE_INVALID, _triage_answer("invalid", "info"))
        _triage(vm, contract, 1)
        assert contract.get_report(1)["status"] == "REJECTED"

        vm.sender = reporter
        result = contract.appeal_report(1)

        assert result["status"] == "APPEALED"
        assert result["poc_url"] == URL_INVALID
        report = contract.get_report(1)
        assert report["status"] == "APPEALED"
        assert report["poc_url"] == URL_INVALID
        assert report["appeal_count"] == 1
        # The appeal round starts with a fresh load-failure record.
        assert report["load_attempts"] == 0
        assert report["first_load_failure_at"] == 0
        assert report["last_load_error"] == ""

        # The reporter completes the proof at the same primary URL;
        # the appeal triage judges that page and pays.
        _mock_triage(vm, URL_INVALID, PAGE_PROFILE_XSS, _triage_answer("valid", "medium"))
        result = _triage(vm, contract, 1)

        assert result["status"] == "VALID_PAID"
        assert result["severity"] == "medium"
        assert result["bounty"] == 2 * ONE_GEN
        assert contract.get_program(1)["pool_balance"] == 18 * ONE_GEN


def test_second_rejection_after_appeal_is_final():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, reporter, 1, url=URL_INVALID, title="Search reflects my query", component="web-frontend")
        _mock_triage(vm, URL_INVALID, PAGE_INVALID, _triage_answer("invalid", "info"))
        _triage(vm, contract, 1)

        vm.sender = reporter
        contract.appeal_report(1)
        _mock_triage(vm, URL_INVALID, PAGE_INVALID, _triage_answer("invalid", "info"))
        result = _triage(vm, contract, 1)

        assert result["status"] == "REJECTED_FINAL"

        vm.sender = reporter
        with vm.expect_revert("[EXPECTED] only a rejected report can be appealed"):
            contract.appeal_report(1)
        with vm.expect_revert("[EXPECTED] report is not awaiting triage"):
            contract.triage_report(1)


def test_appeal_only_by_reporter_and_only_when_rejected():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, reporter, 1, url=URL_INVALID, title="Search reflects my query", component="web-frontend")

        # Not rejected yet: no appeal.
        vm.sender = reporter
        with vm.expect_revert("[EXPECTED] only a rejected report can be appealed"):
            contract.appeal_report(1)

        _mock_triage(vm, URL_INVALID, PAGE_INVALID, _triage_answer("invalid", "info"))
        _triage(vm, contract, 1)

        # Not the reporter: no appeal.
        vm.sender = stranger
        with vm.expect_revert("[EXPECTED] only the reporter can appeal a report"):
            contract.appeal_report(1)

        # The reporter appeals once; a second appeal reverts.
        vm.sender = reporter
        contract.appeal_report(1)
        with vm.expect_revert("[EXPECTED] only a rejected report can be appealed"):
            contract.appeal_report(1)


def test_triage_duplicate_links_original_report():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, reporter, 1)
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("valid", "high"))
        _triage(vm, contract, 1)
        assert contract.get_report(1)["status"] == "VALID_PAID"

        _submit(contract, vm, stranger, 1, url=URL_DUP, title="Stored XSS in comments, again", component="web-frontend")
        _mock_triage(vm, URL_DUP, PAGE_DUP, _triage_answer("duplicate", "high", duplicate_of=1))

        result = _triage(vm, contract, 2)

        assert result["status"] == "DUPLICATE"
        assert result["validity"] == "duplicate"
        assert result["duplicate_of"] == 1
        assert result["bounty"] == 0
        report = contract.get_report(2)
        assert report["status"] == "DUPLICATE"
        assert report["duplicate_of"] == 1
        # No bounty moved for a duplicate.
        assert contract.get_program(1)["pool_balance"] == 15 * ONE_GEN
        assert contract.get_program(1)["total_paid"] == 5 * ONE_GEN

        # A duplicate cannot be appealed or paid.
        vm.sender = stranger
        with vm.expect_revert("[EXPECTED] only a rejected report can be appealed"):
            contract.appeal_report(2)
        with vm.expect_revert("[EXPECTED] report does not have an approved unpaid bounty"):
            contract.pay_bounty(2)


def test_out_of_order_triage_later_report_is_not_a_duplicate_candidate():
    """Duplicate candidates are limited to reports submitted before
    the report being triaged. If the priority window expires and a
    later-submitted report is triaged (and paid) first, the earlier
    report is still judged on its own merits: the later report is
    not shown to the model as a candidate, and a verdict linking it
    as duplicate_of is refused."""
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, reporter, 1)
        _submit(contract, vm, stranger, 1, url=URL_DUP, title="Stored XSS in comments, again", component="web-frontend")

        # The priority window expires with report 1 still pending, so
        # the later-submitted report 2 is triaged first and paid.
        vm.warp("2026-12-31T00:00:01Z")
        _mock_triage(vm, URL_DUP, PAGE_DUP, _triage_answer("valid", "high"))
        result = _triage(vm, contract, 2)
        assert result["status"] == "VALID_PAID"
        assert result["bounty"] == 5 * ONE_GEN

        # A verdict calling the earlier report a duplicate of the
        # later one is invalid: report 2 was submitted after report 1,
        # so it is not a duplicate candidate for it.
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("duplicate", "high", duplicate_of=2))
        with vm.expect_revert("[LLM_ERROR] a duplicate report must link a paid or approved report submitted before this report"):
            _triage(vm, contract, 1)
        assert contract.get_report(1)["status"] == "SUBMITTED"

        # The model is not even shown report 2: the prompt's
        # candidate block is empty for report 1. The mock only
        # answers a prompt that says so.
        vm.clear_mocks()
        vm.mock_web(re.escape(URL_XSS), {"status": 200, "body": PAGE_XSS})
        vm.mock_llm(
            r"\(no earlier-submitted paid or approved reports in this program\)",
            json.dumps(_triage_answer("valid", "high")),
        )
        result = _triage(vm, contract, 1)

        assert result["status"] == "VALID_PAID"
        assert result["duplicate_of"] == 0
        assert result["bounty"] == 5 * ONE_GEN
        assert contract.get_program(1)["pool_balance"] == 10 * ONE_GEN
        assert contract.get_program(1)["total_paid"] == 10 * ONE_GEN


def test_appeal_retriage_cannot_duplicate_later_submitted_report():
    """The earlier-submitted restriction also applies on appeal
    re-triage: a report paid after the appealed report was submitted
    is not a duplicate candidate for it."""
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, reporter, 1, url=URL_INVALID, title="Search reflects my query", component="web-frontend")
        _mock_triage(vm, URL_INVALID, PAGE_INVALID, _triage_answer("invalid", "info"))
        _triage(vm, contract, 1)
        assert contract.get_report(1)["status"] == "REJECTED"

        # A later-submitted report of a real bug is paid while
        # report 1 sits rejected.
        _submit(contract, vm, stranger, 1, url=URL_XSS, title="Stored XSS in comments", component="web-frontend")
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("valid", "high"))
        result = _triage(vm, contract, 2)
        assert result["status"] == "VALID_PAID"

        # The reporter fixes the primary page and appeals. A verdict
        # linking the later-submitted paid report is refused...
        vm.sender = reporter
        contract.appeal_report(1)
        _mock_triage(vm, URL_INVALID, PAGE_XSS, _triage_answer("duplicate", "high", duplicate_of=2))
        with vm.expect_revert("[LLM_ERROR] a duplicate report must link a paid or approved report submitted before this report"):
            _triage(vm, contract, 1)
        assert contract.get_report(1)["status"] == "APPEALED"

        # ...and the appeal is judged on its own merits instead.
        vm.clear_mocks()
        vm.mock_web(re.escape(URL_INVALID), {"status": 200, "body": PAGE_XSS})
        vm.mock_llm(
            r"\(no earlier-submitted paid or approved reports in this program\)",
            json.dumps(_triage_answer("valid", "high")),
        )
        result = _triage(vm, contract, 1)

        assert result["status"] == "VALID_PAID"
        assert result["duplicate_of"] == 0
        assert result["bounty"] == 5 * ONE_GEN
        assert contract.get_program(1)["pool_balance"] == 10 * ONE_GEN
        assert contract.get_program(1)["total_paid"] == 10 * ONE_GEN


# -- consensus agreement -------------------------------------------------


def test_validator_agrees_with_leader():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, reporter, 1)
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("valid", "high"))
        _triage(vm, contract, 1)

        # Replays the captured validator with the same mocks.
        assert vm.run_validator() is True


def test_validator_disagrees_on_severity():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, reporter, 1)
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("valid", "high"))
        _triage(vm, contract, 1)

        # The validator reads the same PoC as critical instead of high.
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("valid", "critical"))

        assert vm.run_validator() is False


def test_validator_disagrees_on_validity():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, reporter, 1)
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("valid", "high"))
        _triage(vm, contract, 1)

        # The validator reads the same PoC as invalid.
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("invalid", "info"))

        assert vm.run_validator() is False


def test_validator_disagrees_on_duplicate_link():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, reporter, 1)
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("valid", "high"))
        _triage(vm, contract, 1)

        _submit(contract, vm, stranger, 1, url=URL_DUP, title="Stored XSS in comments, again", component="web-frontend")
        _mock_triage(vm, URL_DUP, PAGE_DUP, _triage_answer("duplicate", "high", duplicate_of=1))
        _triage(vm, contract, 2)

        # The validator disagrees by calling the report valid rather
        # than a duplicate of report 1.
        _mock_triage(vm, URL_DUP, PAGE_DUP, _triage_answer("valid", "high"))

        assert vm.run_validator() is False


# -- malformed model answers and PoC failures ----------------------------


def test_triage_duplicate_of_unknown_report_is_llm_error():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, reporter, 1)
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("duplicate", "high", duplicate_of=99))

        with vm.expect_revert("[LLM_ERROR]"):
            _triage(vm, contract, 1)
        assert contract.get_report(1)["status"] == "SUBMITTED"


def test_triage_invalid_with_non_info_severity_is_llm_error():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, reporter, 1)
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("invalid", "high"))

        with vm.expect_revert("[LLM_ERROR]"):
            _triage(vm, contract, 1)
        assert contract.get_report(1)["status"] == "SUBMITTED"


def test_triage_non_duplicate_with_duplicate_of_is_llm_error():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, reporter, 1)
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("valid", "high", duplicate_of=1))

        with vm.expect_revert("[LLM_ERROR]"):
            _triage(vm, contract, 1)
        assert contract.get_report(1)["status"] == "SUBMITTED"


def test_bad_model_answers_are_llm_errors():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, reporter, 1)

        # No validity field at all.
        _mock_triage(vm, URL_XSS, PAGE_XSS, {"severity": "high", "duplicate_of": 0, "confidence": "high", "rationale": "x"})
        with vm.expect_revert("[LLM_ERROR]"):
            _triage(vm, contract, 1)

        # A validity outside the allowed band.
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("maybe", "high"))
        with vm.expect_revert("[LLM_ERROR]"):
            _triage(vm, contract, 1)

        # A severity outside the allowed band.
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("valid", "severe"))
        with vm.expect_revert("[LLM_ERROR]"):
            _triage(vm, contract, 1)

        # A confidence outside the allowed band.
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("valid", "high", confidence="certain"))
        with vm.expect_revert("[LLM_ERROR]"):
            _triage(vm, contract, 1)

        # duplicate_of is not an integer.
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("valid", "high", duplicate_of="1"))
        with vm.expect_revert("[LLM_ERROR]"):
            _triage(vm, contract, 1)

        assert contract.get_report(1)["status"] == "SUBMITTED"


def test_triage_poc_fetch_failures_are_recorded_and_retryable():
    """A primary source that fails to load is a consensus outcome,
    not a revert: the attempt is recorded, nothing is paid, the
    report is not rejected, and it stays SUBMITTED for a retry."""
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, reporter, 1)

        # PoC page gone (404): recorded as an unavailable outcome.
        _mock_load_failure(vm, URL_XSS, status=404)
        result = _triage(vm, contract, 1)

        assert result["status"] == "SUBMITTED"
        assert result["validity"] == "unavailable"
        assert result["bounty"] == 0
        assert result["load_attempts"] == 1
        assert result["load_error"] == "http_404"
        report = contract.get_report(1)
        assert report["status"] == "SUBMITTED"
        assert report["validity"] == ""
        assert report["load_attempts"] == 1
        assert report["first_load_failure_at"] > 0
        assert report["last_load_failure_at"] == report["first_load_failure_at"]
        assert report["last_load_error"] == "http_404"
        assert contract.get_program(1)["pool_balance"] == 20 * ONE_GEN

        # The validator agrees with the unavailable outcome when its
        # own load of the primary source also fails...
        assert vm.run_validator() is True
        # ...and disagrees when the source loads for it, so a page
        # that is up for one side can never be recorded unavailable.
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("valid", "high"))
        assert vm.run_validator() is False

        # PoC host failing (503): another recorded attempt, still
        # retryable, still nothing paid or rejected.
        _mock_load_failure(vm, URL_XSS, status=503)
        result = _triage(vm, contract, 1)

        assert result["status"] == "SUBMITTED"
        assert result["validity"] == "unavailable"
        assert result["load_attempts"] == 2
        assert result["load_error"] == "http_503"
        report = contract.get_report(1)
        assert report["status"] == "SUBMITTED"
        assert report["load_attempts"] == 2
        assert report["last_load_error"] == "http_503"
        assert contract.get_program(1)["pool_balance"] == 20 * ONE_GEN
        assert contract.get_program(1)["total_paid"] == 0


# -- primary source availability: retryable, then final -------------------


def test_failed_primary_load_is_retryable_until_page_recovers():
    """Failed primary loads never pay and never finally reject:
    inside the cure window the report cannot be finalized, and once
    the page is fixed at the same URL triage pays as usual."""
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, reporter, 1)

        for attempt in (1, 2, 3):
            _mock_load_failure(vm, URL_XSS, status=404)
            result = _triage(vm, contract, 1)
            assert result["status"] == "SUBMITTED"
            assert result["validity"] == "unavailable"
            assert result["load_attempts"] == attempt
            assert contract.get_program(1)["pool_balance"] == 20 * ONE_GEN

        # Three failures, but the seven-day cure window from the
        # first failure has not elapsed: finalization is refused.
        with vm.expect_revert("[EXPECTED] primary PoC source is still inside its cure window"):
            contract.finalize_unavailable_report(1)
        assert contract.get_report(1)["status"] == "SUBMITTED"

        # The reporter restores the page at the primary URL; the
        # retry loads it, judges it, and pays.
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("valid", "high"))
        result = _triage(vm, contract, 1)

        assert result["status"] == "VALID_PAID"
        assert result["bounty"] == 5 * ONE_GEN
        assert contract.get_program(1)["pool_balance"] == 15 * ONE_GEN
        assert contract.get_report(1)["load_attempts"] == 3


def test_unavailable_primary_finalizes_after_cure_window_and_program_refunds():
    """A permanently unavailable primary source reaches a final,
    refundable state: repeated recorded failures plus the cure
    window let anyone finalize it, and the pool is no longer locked
    behind it."""
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, reporter, 1)

        _mock_load_failure(vm, URL_XSS, status=404)
        result = _triage(vm, contract, 1)
        assert result["load_attempts"] == 1

        # One failure is not enough to finalize, even after the
        # cure window has long passed.
        vm.warp("2026-12-08T00:00:00Z")
        with vm.expect_revert("[EXPECTED] primary PoC source has not failed to load enough times"):
            contract.finalize_unavailable_report(1)

        # Two more consensus-agreed failures reach the threshold.
        for attempt in (2, 3):
            _mock_load_failure(vm, URL_XSS, status=404)
            result = _triage(vm, contract, 1)
            assert result["status"] == "SUBMITTED"
            assert result["load_attempts"] == attempt

        # While the dead report is still open the pool stays locked.
        vm.sender = owner
        with vm.expect_revert("[EXPECTED] program still has reports awaiting triage"):
            contract.close_program(1)

        # Anyone finalizes it; the load is re-checked in consensus
        # and still fails, so the report becomes final with no bounty.
        vm.sender = stranger
        _mock_load_failure(vm, URL_XSS, status=404)
        result = contract.finalize_unavailable_report(1)

        assert result["status"] == "REJECTED_FINAL"
        assert result["validity"] == "unavailable"
        assert result["bounty"] == 0
        assert result["load_attempts"] == 4
        assert result["load_error"] == "http_404"
        report = contract.get_report(1)
        assert report["status"] == "REJECTED_FINAL"
        assert report["bounty"] == 0
        assert contract.get_program(1)["pool_balance"] == 20 * ONE_GEN
        assert contract.get_program(1)["total_paid"] == 0

        # A finalized report cannot be triaged, appealed, or
        # finalized again.
        with vm.expect_revert("[EXPECTED] report is not awaiting triage"):
            _triage(vm, contract, 1)
        vm.sender = reporter
        with vm.expect_revert("[EXPECTED] only a rejected report can be appealed"):
            contract.appeal_report(1)
        with vm.expect_revert("[EXPECTED] report is not awaiting triage"):
            contract.finalize_unavailable_report(1)

        # It does not block the legitimate report either: a fresh
        # submission is evaluated and paid.
        _submit(contract, vm, reporter, 1, url=URL_SSRF, title="SSRF in avatar fetch", component="image-service")
        _mock_triage(vm, URL_SSRF, PAGE_SSRF, _triage_answer("valid", "critical"))
        result = _triage(vm, contract, 2)
        assert result["status"] == "VALID_PAID"
        assert result["bounty"] == 10 * ONE_GEN

        # And the program can finally close and refund the rest.
        vm.sender = owner
        result = contract.close_program(1)
        assert result["status"] == "CLOSED"
        assert result["refunded"] == 10 * ONE_GEN
        assert contract.get_program(1)["pool_balance"] == 0


def test_finalize_recheck_resets_attempts_when_primary_recovers():
    """Finalize re-checks the primary source in consensus: a source
    that loads again is not finalized, its failure record is reset,
    and ordinary triage can still pay it."""
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, reporter, 1)

        for _ in range(3):
            _mock_load_failure(vm, URL_XSS, status=404)
            _triage(vm, contract, 1)
        assert contract.get_report(1)["load_attempts"] == 3

        # Past the cure window, but the page is back: the finalize
        # re-check loads it and refuses to finalize.
        vm.warp("2026-12-08T00:00:00Z")
        vm.clear_mocks()
        vm.mock_web(re.escape(URL_XSS), {"status": 200, "body": PAGE_XSS})
        result = contract.finalize_unavailable_report(1)

        assert result["status"] == "SUBMITTED"
        assert result["load_attempts"] == 0
        report = contract.get_report(1)
        assert report["status"] == "SUBMITTED"
        assert report["load_attempts"] == 0
        assert report["first_load_failure_at"] == 0
        assert report["last_load_error"] == ""
        assert contract.get_program(1)["pool_balance"] == 20 * ONE_GEN

        # The recovered report triages and pays normally.
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("valid", "high"))
        result = _triage(vm, contract, 1)
        assert result["status"] == "VALID_PAID"
        assert result["bounty"] == 5 * ONE_GEN


def test_secondary_source_cannot_settle_appeal_payout():
    """No caller-selected secondary source can settle a report:
    appeal_report takes no URL at all, and even with a valid page
    waiting at a secondary URL, an appeal triage whose primary
    source does not load pays nothing."""
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, reporter, 1, url=URL_INVALID, title="Search reflects my query", component="web-frontend")
        _mock_triage(vm, URL_INVALID, PAGE_INVALID, _triage_answer("invalid", "info"))
        _triage(vm, contract, 1)
        assert contract.get_report(1)["status"] == "REJECTED"

        # There is no appeal path that accepts a secondary URL.
        vm.sender = reporter
        try:
            contract.appeal_report(1, URL_SECONDARY)
            raise AssertionError("appeal_report accepted a secondary URL")
        except TypeError:
            pass
        report = contract.get_report(1)
        assert report["status"] == "REJECTED"
        assert report["appeal_count"] == 0
        assert report["poc_url"] == URL_INVALID

        # Appeal on the primary source. The primary page is now gone
        # (404) while a valid proof sits at the secondary URL with a
        # model verdict ready to pay: the appeal triage still settles
        # nothing, because only the primary source is ever fetched.
        result = contract.appeal_report(1)
        assert result["status"] == "APPEALED"
        assert result["poc_url"] == URL_INVALID

        vm.clear_mocks()
        vm.mock_web(re.escape(URL_INVALID), {"status": 404, "body": ""})
        vm.mock_web(re.escape(URL_SECONDARY), {"status": 200, "body": PAGE_PROFILE_XSS})
        vm.mock_llm("triaging a vulnerability report", json.dumps(_triage_answer("valid", "high")))
        result = _triage(vm, contract, 1)

        assert result["status"] == "APPEALED"
        assert result["validity"] == "unavailable"
        assert result["bounty"] == 0
        assert result["load_attempts"] == 1
        assert result["load_error"] == "http_404"
        report = contract.get_report(1)
        assert report["status"] == "APPEALED"
        assert report["poc_url"] == URL_INVALID
        assert report["bounty"] == 0
        assert contract.get_program(1)["pool_balance"] == 20 * ONE_GEN
        assert contract.get_program(1)["total_paid"] == 0


def test_triage_twice_and_unknown_ids_rejected():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, reporter, 1)
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("valid", "high"))
        _triage(vm, contract, 1)

        with vm.expect_revert("[EXPECTED] report is not awaiting triage"):
            _triage(vm, contract, 1)
        with vm.expect_revert("[EXPECTED] report does not exist"):
            _triage(vm, contract, 999)
        with vm.expect_revert("[EXPECTED] report does not exist"):
            contract.get_report(999)
        with vm.expect_revert("[EXPECTED] program does not exist"):
            contract.get_program(999)
        with vm.expect_revert("[EXPECTED] report does not have an approved unpaid bounty"):
            contract.pay_bounty(1)


# -- payout safety: premature submissions and impersonation ---------------


def test_premature_invalid_submission_does_not_block_valid_reporter():
    """An early invalid report about the same bug must not make the
    later legitimate report a duplicate: only paid or approved
    reports can be duplicated."""
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)

        # A premature, invalid version of the same report lands first
        # and is rejected.
        _submit(contract, vm, stranger, 1, url=URL_INVALID, title="Stored XSS in comments", component="web-frontend")
        _mock_triage(vm, URL_INVALID, PAGE_INVALID, _triage_answer("invalid", "info"))
        result = _triage(vm, contract, 1)
        assert result["status"] == "REJECTED"
        assert contract.get_program(1)["pool_balance"] == 20 * ONE_GEN

        # The legitimate reporter registers and reveals the real
        # report afterwards.
        _submit(contract, vm, reporter, 1)

        # Even a verdict trying to link it to the rejected report is
        # refused: a rejected report is not a duplicate target, and
        # the failed round writes nothing.
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("duplicate", "high", duplicate_of=1))
        with vm.expect_revert("[LLM_ERROR] a duplicate report must link a paid or approved report"):
            _triage(vm, contract, 2)
        assert contract.get_report(2)["status"] == "SUBMITTED"

        # Judged on its own evidence, the valid report is paid.
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("valid", "high"))
        result = _triage(vm, contract, 2)

        assert result["status"] == "VALID_PAID"
        assert result["bounty"] == 5 * ONE_GEN
        assert result["duplicate_of"] == 0
        report = contract.get_report(2)
        assert report["reporter"] == to_hex(reporter)
        assert report["status"] == "VALID_PAID"
        assert contract.get_program(1)["pool_balance"] == 15 * ONE_GEN
        assert contract.get_program(1)["total_paid"] == 5 * ONE_GEN


def test_rejected_final_report_can_be_resubmitted_fresh_and_paid():
    """Even the reporter's own finally-rejected attempt does not
    block a fresh registration of the legitimate report."""
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)

        # Premature attempt: rejected, appealed with weak evidence,
        # rejected for good.
        _submit(contract, vm, reporter, 1, url=URL_INVALID, title="Stored XSS in comments", component="web-frontend")
        _mock_triage(vm, URL_INVALID, PAGE_INVALID, _triage_answer("invalid", "info"))
        _triage(vm, contract, 1)
        vm.sender = reporter
        contract.appeal_report(1)
        _mock_triage(vm, URL_INVALID, PAGE_INVALID, _triage_answer("invalid", "info"))
        result = _triage(vm, contract, 1)
        assert result["status"] == "REJECTED_FINAL"

        # A fresh registration with the real PoC is evaluated and
        # paid; the finally-rejected report is not a duplicate target.
        _submit(contract, vm, reporter, 1)
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("valid", "high"))
        result = _triage(vm, contract, 2)

        assert result["status"] == "VALID_PAID"
        assert result["bounty"] == 5 * ONE_GEN
        assert contract.get_program(1)["pool_balance"] == 15 * ONE_GEN


def test_impersonator_with_copied_details_cannot_get_paid():
    """Copied report details buy nothing: the impersonator cannot
    reveal against the original registration, cannot jump the triage
    queue, and is a duplicate once the original is paid."""
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)

        # The real reporter commits, then reveals.
        title = "Stored XSS in comments"
        description = "See the PoC page for reproduction steps."
        salt = "reporter-secret-1"
        registration_id = _register(
            contract, vm, reporter, 1, URL_XSS, title, "web-frontend", description, salt
        )

        # The impersonator copies every detail, salt included, and
        # tries to reveal against the original registration.
        vm.sender = stranger
        with vm.expect_revert("[EXPECTED] only the registered reporter can reveal this report"):
            contract.submit_report(registration_id, title, description, URL_XSS, "web-frontend", salt)

        # The impersonator also cannot re-register the copied
        # commitment under their own address.
        copied_commitment = contract.get_registration(registration_id)["commitment"]
        with vm.expect_revert("[EXPECTED] commitment is already registered in this program"):
            contract.register_report(1, copied_commitment)

        # The real reporter reveals; the impersonator registers and
        # reveals an exact copy under their own identity.
        vm.sender = reporter
        contract.submit_report(registration_id, title, description, URL_XSS, "web-frontend", salt)
        _submit(contract, vm, stranger, 1, description=description, salt="impersonator-salt-1")

        # The copy cannot be rushed through triage ahead of the
        # earlier-registered original.
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("valid", "high"))
        with vm.expect_revert("[EXPECTED] an earlier-registered report in this program is awaiting triage"):
            _triage(vm, contract, 2)
        assert contract.get_report(2)["status"] == "SUBMITTED"

        # The original is triaged and paid to the registered reporter.
        result = _triage(vm, contract, 1)
        assert result["status"] == "VALID_PAID"
        assert result["bounty"] == 5 * ONE_GEN
        assert contract.get_report(1)["reporter"] == to_hex(reporter)
        assert contract.get_program(1)["pool_balance"] == 15 * ONE_GEN

        # The copy is now judged against the paid original and pays
        # the impersonator nothing.
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("duplicate", "high", duplicate_of=1))
        result = _triage(vm, contract, 2)
        assert result["status"] == "DUPLICATE"
        assert result["duplicate_of"] == 1
        assert result["bounty"] == 0
        assert contract.get_program(1)["pool_balance"] == 15 * ONE_GEN
        assert contract.get_program(1)["total_paid"] == 5 * ONE_GEN
        with vm.expect_revert("[EXPECTED] report does not have an approved unpaid bounty"):
            contract.pay_bounty(2)


def test_reveal_must_match_commitment_and_registration_reveals_once():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)

        title = "Stored XSS in comments"
        description = "See the PoC page for reproduction steps."
        registration_id = _register(
            contract, vm, reporter, 1, URL_XSS, title, "web-frontend", description, "reporter-secret-1"
        )

        # Wrong salt or tampered fields do not match the commitment,
        # and the failed reveals consume nothing.
        vm.sender = reporter
        with vm.expect_revert("[EXPECTED] revealed report does not match the registered commitment"):
            contract.submit_report(registration_id, title, description, URL_XSS, "web-frontend", "wrong-salt-99")
        with vm.expect_revert("[EXPECTED] revealed report does not match the registered commitment"):
            contract.submit_report(registration_id, "Stored XSS in profiles", description, URL_XSS, "web-frontend", "reporter-secret-1")
        assert contract.get_registration(registration_id)["report_id"] == 0
        assert contract.stats()["reports"] == 0

        # The correct reveal works, exactly once.
        result = contract.submit_report(
            registration_id, title, description, URL_XSS, "web-frontend", "reporter-secret-1"
        )
        assert result["report_id"] == 1
        assert result["reporter"] == to_hex(reporter)
        with vm.expect_revert("[EXPECTED] registration has already been revealed"):
            contract.submit_report(
                registration_id, title, description, URL_XSS, "web-frontend", "reporter-secret-1"
            )


def test_impersonator_triggering_pay_bounty_pays_registered_reporter():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner, value=2 * ONE_GEN)
        _submit(contract, vm, reporter, 1, url=URL_SSRF, title="SSRF in avatar fetch", component="image-service")
        _mock_triage(vm, URL_SSRF, PAGE_SSRF, _triage_answer("valid", "critical"))
        result = _triage(vm, contract, 1)
        assert result["status"] == "VALID_APPROVED"

        # The impersonator tops up and triggers payment; the bounty
        # still goes to the registered reporter, not the caller.
        vm.sender = stranger
        vm.value = 10 * ONE_GEN
        contract.top_up_program(1)
        vm.value = 0
        paid = contract.pay_bounty(1)

        assert paid["status"] == "VALID_PAID"
        assert paid["paid_to"] == to_hex(reporter)
        assert paid["paid_to"] != to_hex(stranger)


def test_priority_window_expiry_lets_later_report_proceed():
    """A stale pending report stops gating the queue after the
    priority window, so triage can never be blocked forever."""
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, stranger, 1, url=URL_INVALID, title="Search reflects my query", component="web-frontend")
        _submit(contract, vm, reporter, 1)

        # Inside the window the later report queues behind the
        # earlier one.
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("valid", "high"))
        with vm.expect_revert("[EXPECTED] an earlier-registered report in this program is awaiting triage"):
            _triage(vm, contract, 2)

        # After the window the legitimate report proceeds and is paid.
        vm.warp("2026-12-31T00:00:01Z")
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("valid", "high"))
        result = _triage(vm, contract, 2)
        assert result["status"] == "VALID_PAID"
        assert result["bounty"] == 5 * ONE_GEN


# -- closing -------------------------------------------------------------


def test_close_program_blocked_by_open_reports():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, reporter, 1)

        vm.sender = owner
        with vm.expect_revert("[EXPECTED] program still has reports awaiting triage"):
            contract.close_program(1)

        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("valid", "high"))
        _triage(vm, contract, 1)

        result = contract.close_program(1)

        assert result["status"] == "CLOSED"
        assert result["refunded"] == 15 * ONE_GEN
        program = contract.get_program(1)
        assert program["status"] == "CLOSED"
        assert program["pool_balance"] == 0
        assert program["total_paid"] == 5 * ONE_GEN


def test_close_program_only_by_owner_and_only_once():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)

        vm.sender = stranger
        with vm.expect_revert("[EXPECTED] only the program owner can close a program"):
            contract.close_program(1)
        vm.sender = owner
        contract.close_program(1)
        with vm.expect_revert("[EXPECTED] program is not active"):
            contract.close_program(1)


def test_close_blocked_by_approved_unpaid_bounty():
    """Closing cannot strand an approved bounty by refunding the
    pool before it is paid."""
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner, value=2 * ONE_GEN)
        _submit(contract, vm, reporter, 1, url=URL_SSRF, title="SSRF in avatar fetch", component="image-service")
        _mock_triage(vm, URL_SSRF, PAGE_SSRF, _triage_answer("valid", "critical"))
        result = _triage(vm, contract, 1)
        assert result["status"] == "VALID_APPROVED"

        vm.sender = owner
        with vm.expect_revert("[EXPECTED] program still has an approved unpaid bounty"):
            contract.close_program(1)
        assert contract.get_program(1)["status"] == "ACTIVE"
        assert contract.get_program(1)["pool_balance"] == 2 * ONE_GEN

        # Top up, pay the reporter, and only then close.
        vm.value = 10 * ONE_GEN
        contract.top_up_program(1)
        vm.value = 0
        paid = contract.pay_bounty(1)
        assert paid["paid_to"] == to_hex(reporter)
        result = contract.close_program(1)
        assert result["status"] == "CLOSED"
        assert result["refunded"] == 2 * ONE_GEN


def test_close_blocked_during_appeal_window_then_allowed():
    """Closing cannot cut off a live appeal; after the window the
    appeal is closed and the program can close."""
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, reporter, 1, url=URL_INVALID, title="Search reflects my query", component="web-frontend")
        _mock_triage(vm, URL_INVALID, PAGE_INVALID, _triage_answer("invalid", "info"))
        _triage(vm, contract, 1)
        assert contract.get_report(1)["status"] == "REJECTED"

        vm.sender = owner
        with vm.expect_revert("[EXPECTED] program still has a report inside its appeal window"):
            contract.close_program(1)

        # After the appeal window the appeal itself is closed (a
        # fresh report is the way back in) and closing succeeds.
        vm.warp("2026-12-31T00:00:01Z")
        vm.sender = reporter
        with vm.expect_revert("[EXPECTED] the appeal window for this report has closed"):
            contract.appeal_report(1)
        vm.sender = owner
        result = contract.close_program(1)
        assert result["status"] == "CLOSED"
        assert result["refunded"] == 20 * ONE_GEN


def test_appeal_after_program_closure_reverts():
    """An appeal can never enter a closed program, where no triage
    path remains: appeal_report checks the program is still active
    instead of relying only on close_program waiting out the appeal
    window."""
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, reporter, 1, url=URL_INVALID, title="Search reflects my query", component="web-frontend")
        _mock_triage(vm, URL_INVALID, PAGE_INVALID, _triage_answer("invalid", "info"))
        _triage(vm, contract, 1)
        assert contract.get_report(1)["status"] == "REJECTED"

        # Closing waits out the live appeal window first.
        vm.sender = owner
        with vm.expect_revert("[EXPECTED] program still has a report inside its appeal window"):
            contract.close_program(1)

        vm.warp("2026-12-31T00:00:01Z")
        result = contract.close_program(1)
        assert result["status"] == "CLOSED"
        assert result["refunded"] == 20 * ONE_GEN

        # The appeal is refused because the program is closed, and
        # nothing about the report changes.
        vm.sender = reporter
        with vm.expect_revert("[EXPECTED] program is not active"):
            contract.appeal_report(1)
        report = contract.get_report(1)
        assert report["status"] == "REJECTED"
        assert report["appeal_count"] == 0


# -- views ---------------------------------------------------------------


def test_bounty_table():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)

        table = contract.bounty_table()

        assert table["critical"] == 10 * ONE_GEN
        assert table["high"] == 5 * ONE_GEN
        assert table["medium"] == 2 * ONE_GEN
        assert table["low"] == ONE_GEN // 2
        assert table["info"] == 0


def test_views_and_stats():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _create_program(contract, vm, owner, value=3 * ONE_GEN, name="API bounty", description="Bugs in the API.")
        _submit(contract, vm, reporter, 1)
        _submit(contract, vm, stranger, 1, url=URL_SSRF, title="SSRF in avatar fetch", component="image-service")
        _submit(contract, vm, reporter, 2, url=URL_XSS, title="Stored XSS in comments", component="web-frontend")
        _mock_triage(vm, URL_XSS, PAGE_XSS, _triage_answer("valid", "high"))
        _triage(vm, contract, 1)

        programs = contract.list_programs()["programs"]
        assert len(programs) == 2
        assert programs[0]["program_id"] == 1
        assert programs[1]["name"] == "API bounty"

        reports = contract.list_reports()["reports"]
        assert len(reports) == 3

        program_reports = contract.get_program_reports(1)["reports"]
        assert len(program_reports) == 2
        assert [r["report_id"] for r in program_reports] == [1, 2]
        assert contract.get_program_reports(2)["reports"][0]["report_id"] == 3

        stats = contract.stats()
        assert stats["programs"] == 2
        assert stats["registrations"] == 3
        assert stats["reports"] == 3
        assert stats["open_reports"] == 2
        assert stats["paid_reports"] == 1
        assert stats["total_paid"] == 5 * ONE_GEN
