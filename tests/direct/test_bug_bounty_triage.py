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
URL_INVALID_V2 = "https://example.org/poc/invalid-v2.md"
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
PAGE_INVALID_V2 = (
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


def _submit(contract, vm, reporter, program_id, url=URL_XSS, title="Stored XSS in comments", component="web-frontend"):
    vm.sender = reporter
    return contract.submit_report(
        program_id, title, "See the PoC page for reproduction steps.", url, component
    )["report_id"]


def _mock_triage(vm, url, page, answer):
    """Register one PoC page and one LLM triage answer for a round."""
    vm.clear_mocks()
    vm.mock_web(re.escape(url), {"status": 200, "body": page})
    vm.mock_llm("triaging a vulnerability report", json.dumps(answer))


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


def test_submit_report_rejects_bad_url_and_empty_fields():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)

        vm.sender = reporter
        with vm.expect_revert("[EXPECTED] PoC URL must start with http:// or https://"):
            contract.submit_report(1, "XSS", "desc", "ftp://example.org/poc.md", "web-frontend")
        with vm.expect_revert("[EXPECTED]"):
            contract.submit_report(1, "   ", "desc", URL_XSS, "web-frontend")
        with vm.expect_revert("[EXPECTED]"):
            contract.submit_report(1, "XSS", "desc", URL_XSS, "   ")


def test_submit_report_rejects_unknown_and_closed_program():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)

        vm.sender = reporter
        with vm.expect_revert("[EXPECTED] program does not exist"):
            contract.submit_report(999, "XSS", "desc", URL_XSS, "web-frontend")

        vm.sender = owner
        contract.close_program(1)
        vm.sender = reporter
        with vm.expect_revert("[EXPECTED] program is not active"):
            contract.submit_report(1, "XSS", "desc", URL_XSS, "web-frontend")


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


def test_appeal_with_new_poc_then_valid_triage():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, reporter, 1, url=URL_INVALID, title="Search reflects my query", component="web-frontend")
        _mock_triage(vm, URL_INVALID, PAGE_INVALID, _triage_answer("invalid", "info"))
        _triage(vm, contract, 1)
        assert contract.get_report(1)["status"] == "REJECTED"

        vm.sender = reporter
        result = contract.appeal_report(1, URL_INVALID_V2)

        assert result["status"] == "APPEALED"
        report = contract.get_report(1)
        assert report["status"] == "APPEALED"
        assert report["poc_url"] == URL_INVALID_V2
        assert report["appeal_count"] == 1

        _mock_triage(vm, URL_INVALID_V2, PAGE_INVALID_V2, _triage_answer("valid", "medium"))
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
        contract.appeal_report(1, URL_INVALID_V2)
        _mock_triage(vm, URL_INVALID_V2, PAGE_INVALID_V2, _triage_answer("invalid", "info"))
        result = _triage(vm, contract, 1)

        assert result["status"] == "REJECTED_FINAL"

        vm.sender = reporter
        with vm.expect_revert("[EXPECTED] only a rejected report can be appealed"):
            contract.appeal_report(1, URL_XSS)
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
            contract.appeal_report(1, URL_INVALID_V2)

        _mock_triage(vm, URL_INVALID, PAGE_INVALID, _triage_answer("invalid", "info"))
        _triage(vm, contract, 1)

        # Not the reporter: no appeal.
        vm.sender = stranger
        with vm.expect_revert("[EXPECTED] only the reporter can appeal a report"):
            contract.appeal_report(1, URL_INVALID_V2)

        # The reporter appeals once; a second appeal reverts.
        vm.sender = reporter
        contract.appeal_report(1, URL_INVALID_V2)
        with vm.expect_revert("[EXPECTED] only a rejected report can be appealed"):
            contract.appeal_report(1, URL_XSS)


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
            contract.appeal_report(2, URL_XSS)
        with vm.expect_revert("[EXPECTED] report does not have an approved unpaid bounty"):
            contract.pay_bounty(2)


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


def test_triage_poc_fetch_failures():
    vm = _setup()
    with vm.activate():
        contract, owner, reporter, stranger = _deploy(vm)
        _create_program(contract, vm, owner)
        _submit(contract, vm, reporter, 1)

        # PoC page gone: [EXTERNAL].
        vm.clear_mocks()
        vm.mock_web(re.escape(URL_XSS), {"status": 404, "body": ""})
        vm.mock_llm("triaging a vulnerability report", json.dumps(_triage_answer("valid", "high")))
        with vm.expect_revert("[EXTERNAL]"):
            _triage(vm, contract, 1)
        assert contract.get_report(1)["status"] == "SUBMITTED"

        # PoC host failing: [TRANSIENT].
        vm.clear_mocks()
        vm.mock_web(re.escape(URL_XSS), {"status": 503, "body": ""})
        vm.mock_llm("triaging a vulnerability report", json.dumps(_triage_answer("valid", "high")))
        with vm.expect_revert("[TRANSIENT]"):
            _triage(vm, contract, 1)
        assert contract.get_report(1)["status"] == "SUBMITTED"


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
        assert stats["reports"] == 3
        assert stats["open_reports"] == 2
        assert stats["paid_reports"] == 1
        assert stats["total_paid"] == 5 * ONE_GEN
