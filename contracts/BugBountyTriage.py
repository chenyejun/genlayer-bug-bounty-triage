# { "Depends": "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6" }

"""Bug bounty triage with severity consensus and a fixed payout table.

A project owner funds a bounty pool for a program. Anyone can submit a
vulnerability report with a proof-of-concept page. Validator consensus
then reads the PoC, judges whether it shows a real vulnerability, how
severe it is, and whether it duplicates an earlier report in the same
program. The payout is a deterministic function of the agreed severity
and a fixed bounty table — the model never outputs a funding decision,
and no model text is ever executed or treated as an instruction.

Why consensus, and why a fixed table: the two sides of a bounty
disagree by construction about severity — the reporter wants the
highest band, the project owner the lowest — so neither side's word
can settle it. The leader and each validator independently read the
same PoC page and the same list of earlier reports in the program, and
the round only finalizes when validity, severity, and the duplicate
link all match exactly. A report that duplicates an earlier one pays
nothing; a report the pool cannot cover yet is recorded as approved
and can be paid later once the pool is topped up; a rejected report
can be appealed exactly once with a new PoC.

State machine, per report:

    SUBMITTED -> VALID_PAID / VALID_APPROVED / REJECTED / DUPLICATE
              -> APPEALED -> VALID_PAID / VALID_APPROVED
                          -> REJECTED_FINAL / DUPLICATE

A report triaged while APPEALED that comes back duplicate is marked
DUPLICATE, not rejected: the appeal was about the evidence, and the
duplicate link is a fact about the report, not a second rejection.
The appeal is spent either way — a report that reaches REJECTED_FINAL
cannot be appealed again, and a DUPLICATE report cannot be appealed
at all.

Money rules: amounts are atto GEN (1 GEN = 10^18). create_program is
payable and the attached value must be greater than zero; that value
becomes the program's pool. top_up_program adds to the pool. A bounty
pays exactly once, to the reporter, and only from the program's own
pool. close_program refunds whatever is left in the pool to the
project owner, and only while no report is still awaiting triage.
"""

from dataclasses import dataclass
from datetime import datetime, timezone

from genlayer import *


# Error prefixes. Failures are raised as gl.vm.UserError with one of
# these so the leader and the validators can tell deterministic failures
# apart from transient ones: [EXPECTED] and [EXTERNAL] must match
# exactly, [TRANSIENT] only has to be transient on both sides, and
# [LLM_ERROR] never agrees, so a bad model answer rotates the leader
# instead of locking bad state in.
ERR_EXPECTED = "[EXPECTED]"
ERR_EXTERNAL = "[EXTERNAL]"
ERR_TRANSIENT = "[TRANSIENT]"
ERR_LLM = "[LLM_ERROR]"

# Fixed bounty table, in atto GEN (1 GEN = 10^18). Written into the
# contract so the payout for a severity is the same for every report
# and every program — the project owner funds the pool, but cannot
# renegotiate the price of a severity after a report is in.
ONE_GEN = u256(10**18)
BOUNTY_CRITICAL = u256(10) * ONE_GEN
BOUNTY_HIGH = u256(5) * ONE_GEN
BOUNTY_MEDIUM = u256(2) * ONE_GEN
BOUNTY_LOW = ONE_GEN // u256(2)
BOUNTY_INFO = u256(0)

# Upper bound on PoC text placed in the triage prompt. PoC pages can be
# arbitrarily long; the prompt must stay bounded so a triage stays
# comparable across validators. Leader and validator apply the same
# truncation, so it cannot break equivalence.
MAX_POC_CHARS = 12000

# Bounds on the report and program text, and on how many earlier
# reports are shown to the model for duplicate detection. Duplicate
# checking is a same-program comparison, so the list is capped and the
# model sees the most recent reports first in id order.
MAX_PROGRAMS_PER_LIST = 20
MAX_PRIOR_REPORTS = 20
MAX_NAME_CHARS = 200
MAX_DESCRIPTION_CHARS = 2000
MAX_TITLE_CHARS = 200
MAX_REPORT_DESCRIPTION_CHARS = 5000
MAX_COMPONENT_CHARS = 100
MAX_URL_CHARS = 500

PROGRAM_ACTIVE = "ACTIVE"
PROGRAM_CLOSED = "CLOSED"

REPORT_SUBMITTED = "SUBMITTED"
REPORT_APPEALED = "APPEALED"
REPORT_VALID_PAID = "VALID_PAID"
REPORT_VALID_APPROVED = "VALID_APPROVED"
REPORT_REJECTED = "REJECTED"
REPORT_REJECTED_FINAL = "REJECTED_FINAL"
REPORT_DUPLICATE = "DUPLICATE"

VALIDITY_VALID = "valid"
VALIDITY_INVALID = "invalid"
VALIDITY_DUPLICATE = "duplicate"

SEVERITY_CRITICAL = "critical"
SEVERITY_HIGH = "high"
SEVERITY_MEDIUM = "medium"
SEVERITY_LOW = "low"
SEVERITY_INFO = "info"

SEVERITIES = (SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW, SEVERITY_INFO)
VALIDITIES = (VALIDITY_VALID, VALIDITY_INVALID, VALIDITY_DUPLICATE)
CONFIDENCES = ("high", "medium", "low")


@allow_storage
@dataclass
class Program:
    """A funded bounty program: who owns it and what the pool holds."""

    program_id: u256
    owner: Address
    name: str
    description: str
    # GEN currently in the pool, available to pay bounties.
    pool_balance: u256
    # GEN paid out of this program so far.
    total_paid: u256
    status: str
    created_at: u256


@allow_storage
@dataclass
class Report:
    """One vulnerability report, with its triage record."""

    report_id: u256
    program_id: u256
    reporter: Address
    title: str
    description: str
    component: str
    poc_url: str
    status: str
    # Agreed triage outcome, empty until the first triage round.
    validity: str
    severity: str
    # Report id this one duplicates, 0 when it does not duplicate any.
    duplicate_of: u256
    # Bounty from the fixed table for the agreed severity, 0 until
    # triaged. Recorded even when the pool cannot cover it yet, so a
    # later pay_bounty knows exactly what is owed.
    bounty: u256
    confidence: str
    rationale: str
    appeal_count: u256
    submitted_at: u256
    triaged_at: u256


def _fail(prefix: str, detail: str) -> None:
    raise gl.vm.UserError(prefix + " " + detail)


def _now_seconds() -> u256:
    """Current transaction time as unix seconds.

    The GenVM wires the standard library clock to the transaction datetime,
    so every validator observes the same value.
    """
    return u256(int(datetime.now(timezone.utc).timestamp()))


def _as_u256(value, label: str) -> u256:
    """Coerce one numeric argument to u256.

    Studio's write form serializes numbers as JSON strings, and the
    pinned py-genlayer's u256() is a pass-through (typing.NewType), so
    it does not convert them: u256("2000000000000000000") is still the
    string, and the first arithmetic on it crashes with
    TypeError: unsupported operand type(s) for +: 'int' and 'str'. int()
    normalizes both forms (a no-op on values that are already ints). A
    string that is not a whole number raises a clean [EXPECTED] revert
    here instead of letting a bare ValueError escape the contract.
    """
    try:
        return u256(int(value))
    except (TypeError, ValueError):
        raise gl.vm.UserError("[EXPECTED] " + label + " must be a whole number")


def _as_address(value, label: str) -> Address:
    """Coerce one address argument to a real Address object.

    Same class of problem as _as_u256: Studio's write form does not
    send an Address-typed argument through the native calldata address
    encoding, so the hex string typed into the form arrives in the
    method as a plain int, not an Address. The zero-address check does
    not catch that (an int never equals an Address), and the first
    storage write of the value then crashes in AddrDesc.set with
    AttributeError: 'int' object has no attribute 'as_bytes'.

    An int is read as the standard big-endian hex-to-int value (the
    same number Python's int("0x...", 16) and JS BigInt produce), so
    int.to_bytes(20, "big") restores the address bytes. Note the SDK's
    Address.as_int is little-endian and is NOT used here: it is an
    internal quirk, while every wire convention (hex strings, the ABI
    codec, EVM uint160) is big-endian.

    A value that is not an address at all (wrong length, negative int,
    int past 2**160, garbage string) fails here as a clean [EXPECTED]
    revert instead of a bare exception escaping the contract. bool is
    rejected explicitly: it is an int subclass, and True/False must
    never silently become addresses 1 and 0.
    """
    if isinstance(value, Address):
        return value
    if isinstance(value, bool):
        raise gl.vm.UserError("[EXPECTED] " + label + " is not a valid address")
    if isinstance(value, int):
        if value < 0 or value >= (1 << (Address.SIZE * 8)):
            raise gl.vm.UserError("[EXPECTED] " + label + " is not a valid address")
        return Address(value.to_bytes(Address.SIZE, "big"))
    try:
        return Address(value)
    except Exception:
        raise gl.vm.UserError("[EXPECTED] " + label + " is not a valid address")


def _clean_text(text: str, label: str, max_chars: int) -> str:
    """Validate one free-text field: stripped, non-empty, bounded."""
    cleaned = " ".join(str(text).split())
    if len(cleaned) == 0:
        _fail(ERR_EXPECTED, label + " must not be empty")
    if len(cleaned) > max_chars:
        _fail(ERR_EXPECTED, label + " must be " + str(max_chars) + " characters or fewer")
    return cleaned


def _clean_url(url: str) -> str:
    """Validate a proof-of-concept URL: http(s), no whitespace, bounded.

    The PoC is fetched by plain GET inside consensus, so the URL has to
    be fetchable by both sides of the round. URL syntax alone never
    makes a PoC trustworthy — that is what consensus judges.
    """
    text = str(url).strip()
    if len(text) == 0:
        _fail(ERR_EXPECTED, "PoC URL must not be empty")
    if len(text) > MAX_URL_CHARS:
        _fail(ERR_EXPECTED, "PoC URL must be " + str(MAX_URL_CHARS) + " characters or fewer")
    if not (text.startswith("https://") or text.startswith("http://")):
        _fail(ERR_EXPECTED, "PoC URL must start with http:// or https://")
    if text != "".join(text.split()):
        _fail(ERR_EXPECTED, "PoC URL must not contain whitespace")
    return text


def _bounty_for_severity(severity: str) -> u256:
    """Fixed bounty for an agreed severity, in deterministic code.

    The table is the contract's price list: critical 10 GEN, high 5 GEN,
    medium 2 GEN, low 0.5 GEN, info 0 GEN. The model never outputs a
    bounty, only the severity; this function turns the severity into
    the amount.
    """
    if severity == SEVERITY_CRITICAL:
        return BOUNTY_CRITICAL
    if severity == SEVERITY_HIGH:
        return BOUNTY_HIGH
    if severity == SEVERITY_MEDIUM:
        return BOUNTY_MEDIUM
    if severity == SEVERITY_LOW:
        return BOUNTY_LOW
    return BOUNTY_INFO


def _fetch_poc_text(url: str) -> str:
    """Fetch the PoC page for one triage round.

    Runs inside the leader and inside the validator, so both sides observe
    the same URL. Failures carry a stable prefix: 429 and 5xx are
    [TRANSIENT] (worth retrying later), anything else is [EXTERNAL] (the
    URL itself is wrong). Messages are fixed strings, never built from
    fetched content, so both consensus sides raise the identical error.
    """
    response = gl.nondet.web.get(url)
    if response.status == 429 or response.status >= 500:
        raise gl.vm.UserError("[TRANSIENT] PoC host is temporarily unavailable")
    if response.status != 200:
        raise gl.vm.UserError("[EXTERNAL] PoC URL did not return HTTP 200")
    if response.body is None or len(response.body) == 0:
        raise gl.vm.UserError("[EXTERNAL] PoC URL returned an empty body")
    text = response.body.decode("utf-8", errors="replace")
    if len(text) > MAX_POC_CHARS:
        text = text[:MAX_POC_CHARS]
    return text


def _build_triage_prompt(
    title: str,
    description: str,
    component: str,
    poc_url: str,
    poc_text: str,
    prior_reports: list,
) -> str:
    """Build the exact prompt both consensus sides run.

    The prompt is a pure function of the stored report, the fetched PoC
    page, and the earlier reports in the same program, so leader and
    validator judge the same question. It asks for one triage verdict
    — validity, severity, duplicate link, confidence, rationale — and
    never asks for a funding decision, because the contract derives the
    bounty from the agreed severity itself.
    """
    prior_lines = []
    for entry in prior_reports:
        prior_lines.append(
            "  - #" + str(entry["report_id"]) + ": " + entry["title"]
            + " [" + entry["component"] + "]"
        )
    if len(prior_lines) == 0:
        prior_block = "  (no earlier reports in this program)"
    else:
        prior_block = "\n".join(prior_lines)
    return (
        "You are triaging a vulnerability report for a bug bounty program. "
        "Judge ONLY the proof-of-concept page below against the report. "
        "Do not use outside knowledge about the project, and do not infer a "
        "vulnerability that the PoC does not demonstrate.\n"
        "\n"
        "Report title: " + title + "\n"
        "Component: " + component + "\n"
        "Report description: " + description + "\n"
        "PoC source: " + poc_url + "\n"
        "\n"
        "Proof-of-concept page:\n"
        + poc_text
        + "\n\n"
        "Earlier reports in the same program (for duplicate detection — "
        "same underlying bug, not just the same component):\n"
        + prior_block
        + "\n\n"
        "Return ONLY a JSON object with exactly these fields:\n"
        '{"validity": "valid", "severity": "high", "duplicate_of": 0, '
        '"confidence": "high", "rationale": "one or two sentences"}.\n'
        "Rules: validity is valid when the PoC demonstrates a real "
        "vulnerability in the named component, invalid when it shows "
        "expected behaviour, a non-issue, or nothing reproducible, and "
        "duplicate when it is the same underlying bug as one of the "
        "earlier reports listed above. severity is critical for remote "
        "code execution, full account takeover, or SSRF reaching "
        "internal services; high for stored XSS, authentication bypass, "
        "or data exposure of other users; medium for reflected XSS, "
        "CSRF, or limited information disclosure; low for minor issues "
        "with little practical impact; info for valid reports with no "
        "security impact. An invalid report must have severity info. "
        "A duplicate report must have duplicate_of set to the id of "
        "the earlier report it duplicates; any other report must have "
        "duplicate_of 0. confidence is high, medium, or low. rationale "
        "summarizes the judgement in one or two sentences."
    )


def _validate_triage(verdict: dict, prior_ids: list) -> dict:
    """Check the model's triage verdict shape; return a normalized copy.

    Raises [LLM_ERROR] on any deviation: wrong top-level type, a
    validity / severity / confidence value outside the allowed bands,
    a non-integer duplicate_of, an invalid report whose severity is
    not info, a duplicate report whose duplicate_of is not one of the
    earlier reports in the program, or a non-duplicate report whose
    duplicate_of is not 0. Every message is a fixed string, never
    built from model output, so the error is identical on both
    consensus sides.
    """
    if not isinstance(verdict, dict):
        raise gl.vm.UserError("[LLM_ERROR] triage verdict is not a JSON object")
    validity = verdict.get("validity")
    if validity not in VALIDITIES:
        raise gl.vm.UserError("[LLM_ERROR] triage verdict validity is not valid, invalid or duplicate")
    severity = verdict.get("severity")
    if severity not in SEVERITIES:
        raise gl.vm.UserError("[LLM_ERROR] triage verdict severity is not critical, high, medium, low or info")
    duplicate_of = verdict.get("duplicate_of")
    if not isinstance(duplicate_of, int) or isinstance(duplicate_of, bool):
        raise gl.vm.UserError("[LLM_ERROR] triage verdict duplicate_of is not an integer")
    confidence = verdict.get("confidence")
    if confidence not in CONFIDENCES:
        raise gl.vm.UserError("[LLM_ERROR] triage verdict confidence is not high, medium or low")
    rationale = verdict.get("rationale", "")
    if not isinstance(rationale, str):
        raise gl.vm.UserError("[LLM_ERROR] triage verdict rationale is not a string")
    if validity == VALIDITY_INVALID and severity != SEVERITY_INFO:
        raise gl.vm.UserError("[LLM_ERROR] an invalid report must have severity info")
    if validity == VALIDITY_DUPLICATE and duplicate_of not in prior_ids:
        raise gl.vm.UserError("[LLM_ERROR] a duplicate report must link an earlier report in this program")
    if validity != VALIDITY_DUPLICATE and duplicate_of != 0:
        raise gl.vm.UserError("[LLM_ERROR] a non-duplicate report must have duplicate_of 0")
    return {
        "validity": validity,
        "severity": severity,
        "duplicate_of": duplicate_of,
        "confidence": confidence,
        "rationale": rationale,
    }


def _error_text(exc) -> str:
    """Read the message out of a UserError / Result, across the runner
    versions that name the payload `.data` or `.message`."""
    for attr in ("data", "message"):
        value = getattr(exc, attr, None)
        if value is not None:
            return str(value)
    return str(exc)


def _leader_error_is_agreeable(leaders_res, judge) -> bool:
    """Decide whether to agree with a leader that failed. Deterministic
    failures (a bad argument, a 4xx) must match exactly. A transient
    failure only has to be transient on both sides. An LLM failure
    always disagrees, so consensus rotates rather than locking bad
    state."""
    leader_msg = _error_text(leaders_res)
    try:
        judge()
    except gl.vm.UserError as exc:
        validator_msg = _error_text(exc)
        if validator_msg.startswith(ERR_EXPECTED) or validator_msg.startswith(ERR_EXTERNAL):
            return validator_msg == leader_msg
        if validator_msg.startswith(ERR_TRANSIENT) and leader_msg.startswith(ERR_TRANSIENT):
            return True
        return False
    except Exception:
        return False
    # The leader failed where this validator succeeded: disagree.
    return False


# --------------------------------------------------------------------------
# Consensus worker (module level: it takes plain values, touches no
# storage, and is shared by leader and validators, so both sides run
# the same code).
# --------------------------------------------------------------------------
def _judge_triage(
    title: str,
    description: str,
    component: str,
    poc_url: str,
    prior_reports: list,
) -> dict:
    """Fetch the PoC, ask the model for one triage verdict, and validate
    it. Raises a prefixed gl.vm.UserError on failure."""
    poc_text = _fetch_poc_text(poc_url)
    prior_ids = [int(entry["report_id"]) for entry in prior_reports]
    prompt = _build_triage_prompt(title, description, component, poc_url, poc_text, prior_reports)
    try:
        answer = gl.nondet.exec_prompt(prompt, response_format="json")
    except Exception:
        raise gl.vm.UserError("[LLM_ERROR] triage model call failed")
    return _validate_triage(answer, prior_ids)


def _program_to_dict(program: Program) -> dict:
    return {
        "program_id": program.program_id,
        "owner": program.owner.as_hex,
        "name": program.name,
        "description": program.description,
        "pool_balance": program.pool_balance,
        "total_paid": program.total_paid,
        "status": program.status,
        "created_at": program.created_at,
        "found": True,
    }


def _report_to_dict(report: Report) -> dict:
    return {
        "report_id": report.report_id,
        "program_id": report.program_id,
        "reporter": report.reporter.as_hex,
        "title": report.title,
        "description": report.description,
        "component": report.component,
        "poc_url": report.poc_url,
        "status": report.status,
        "validity": report.validity,
        "severity": report.severity,
        "duplicate_of": report.duplicate_of,
        "bounty": report.bounty,
        "confidence": report.confidence,
        "rationale": report.rationale,
        "appeal_count": report.appeal_count,
        "submitted_at": report.submitted_at,
        "triaged_at": report.triaged_at,
        "found": True,
    }


class BugBountyTriage(gl.Contract):
    """Bug bounty programs with consensus triage and fixed bounties.

    Programs hold a GEN pool funded by their owner. Reports are
    triaged by validator consensus against their PoC page and the
    program's earlier reports; the agreed severity decides the bounty
    from a fixed table, and the pool pays it when it can.
    """

    program_counter: u256
    report_counter: u256
    program_ids: DynArray[u256]
    report_ids: DynArray[u256]
    programs: TreeMap[u256, Program]
    reports: TreeMap[u256, Report]

    def __init__(self):
        self.program_counter = u256(0)
        self.report_counter = u256(0)

    def _require_program(self, program_id: u256) -> Program:
        if program_id not in self.programs:
            raise gl.vm.UserError("[EXPECTED] program does not exist")
        return self.programs[program_id]

    def _require_report(self, report_id: u256) -> Report:
        if report_id not in self.reports:
            raise gl.vm.UserError("[EXPECTED] report does not exist")
        return self.reports[report_id]

    def _prior_reports_for(self, program_id: u256, exclude_report_id: u256) -> list:
        """Earlier reports in the same program, for duplicate detection.

        In id order, excluding the report being triaged itself, capped
        at MAX_PRIOR_REPORTS. Only id, title, and component are shown
        to the model: enough to spot the same bug twice, without
        handing it the whole program history.
        """
        prior = []
        for rid in self.report_ids:
            if len(prior) >= MAX_PRIOR_REPORTS:
                break
            if rid == exclude_report_id:
                continue
            candidate = self.reports[rid]
            if candidate.program_id != program_id:
                continue
            prior.append(
                {
                    "report_id": int(candidate.report_id),
                    "title": candidate.title,
                    "component": candidate.component,
                }
            )
        return prior

    def _pay_report(self, program: Program, report: Report) -> None:
        """Move one report's bounty to the reporter and update totals.

        Called only from deterministic code after consensus agreed the
        report is valid and the pool can cover the bounty. The reporter
        is expected to be an externally owned account; a contract
        reporter must accept plain value transfers.
        """
        amount = report.bounty
        if program.pool_balance < amount:
            raise gl.vm.UserError("[EXPECTED] program pool cannot cover the bounty")
        program.pool_balance = program.pool_balance - amount
        program.total_paid = program.total_paid + amount
        gl.get_contract_at(report.reporter).emit_transfer(value=amount)

    # -- public writes --------------------------------------------------
    @gl.public.write.payable
    def create_program(self, name: str, description: str) -> dict:
        """Create a bounty program and fund its pool.

        The caller is the project owner. The attached value must be
        greater than zero; it becomes the program's pool. Returns the
        new program id with its opening pool balance.
        """
        clean_name = _clean_text(name, "program name", MAX_NAME_CHARS)
        clean_description = _clean_text(description, "program description", MAX_DESCRIPTION_CHARS)
        if gl.message.value == u256(0):
            raise gl.vm.UserError("[EXPECTED] initial pool funding must be greater than zero")
        self.program_counter = self.program_counter + u256(1)
        program_id = self.program_counter
        self.programs[program_id] = Program(
            program_id=program_id,
            owner=gl.message.sender_address,
            name=clean_name,
            description=clean_description,
            pool_balance=u256(int(gl.message.value)),
            total_paid=u256(0),
            status=PROGRAM_ACTIVE,
            created_at=_now_seconds(),
        )
        self.program_ids.append(program_id)
        return {"program_id": program_id, "status": PROGRAM_ACTIVE, "pool_balance": u256(int(gl.message.value))}

    @gl.public.write.payable
    def top_up_program(self, program_id: u256) -> dict:
        """Add GEN to a program's pool. Anyone may top up; the attached
        value must be greater than zero. Returns the program id with
        its new pool balance."""
        program_id = _as_u256(program_id, "program id")
        program = self._require_program(program_id)
        if program.status != PROGRAM_ACTIVE:
            raise gl.vm.UserError("[EXPECTED] program is not active")
        if gl.message.value == u256(0):
            raise gl.vm.UserError("[EXPECTED] top-up value must be greater than zero")
        program.pool_balance = program.pool_balance + u256(int(gl.message.value))
        self.programs[program_id] = program
        return {"program_id": program_id, "status": program.status, "pool_balance": program.pool_balance}

    @gl.public.write
    def submit_report(
        self, program_id: u256, title: str, description: str, poc_url: str, component: str
    ) -> dict:
        """Submit a vulnerability report to an active program.

        Anyone may submit. The PoC URL must start with http:// or
        https://. Returns the new report id; the report starts
        SUBMITTED and awaits triage.
        """
        program_id = _as_u256(program_id, "program id")
        program = self._require_program(program_id)
        if program.status != PROGRAM_ACTIVE:
            raise gl.vm.UserError("[EXPECTED] program is not active")
        clean_title = _clean_text(title, "report title", MAX_TITLE_CHARS)
        clean_description = _clean_text(description, "report description", MAX_REPORT_DESCRIPTION_CHARS)
        clean_component = _clean_text(component, "component", MAX_COMPONENT_CHARS)
        clean_url = _clean_url(poc_url)
        self.report_counter = self.report_counter + u256(1)
        report_id = self.report_counter
        self.reports[report_id] = Report(
            report_id=report_id,
            program_id=program_id,
            reporter=gl.message.sender_address,
            title=clean_title,
            description=clean_description,
            component=clean_component,
            poc_url=clean_url,
            status=REPORT_SUBMITTED,
            validity="",
            severity="",
            duplicate_of=u256(0),
            bounty=u256(0),
            confidence="",
            rationale="",
            appeal_count=u256(0),
            submitted_at=_now_seconds(),
            triaged_at=u256(0),
        )
        self.report_ids.append(report_id)
        return {"report_id": report_id, "status": REPORT_SUBMITTED}

    @gl.public.write
    def triage_report(self, report_id: u256) -> dict:
        """Run validator consensus on a submitted report and settle it.

        Anyone may call this: the caller decides nothing, consensus
        does. The report must be SUBMITTED (first triage) or APPEALED
        (triage of an appeal). The leader fetches the PoC page and
        judges validity, severity, and duplication against the
        program's earlier reports; the validator re-runs the same
        judgement and the round only finalizes when validity, severity,
        and duplicate_of all match exactly. If consensus fails, the
        transaction does not finalize and the report stays SUBMITTED or
        APPEALED, so the triage can be retried.

        After consensus, settlement is deterministic code: a valid
        report pays its fixed-table bounty from the pool when the pool
        can cover it (VALID_PAID), or is recorded as approved and
        payable later (VALID_APPROVED) when it cannot. An invalid
        report is REJECTED — REJECTED_FINAL when it was already an
        appeal. A duplicate report is DUPLICATE and pays nothing.
        """
        report_id = _as_u256(report_id, "report id")
        report = self._require_report(report_id)
        program = self._require_program(report.program_id)
        if program.status != PROGRAM_ACTIVE:
            raise gl.vm.UserError("[EXPECTED] program is not active")
        if report.status != REPORT_SUBMITTED and report.status != REPORT_APPEALED:
            raise gl.vm.UserError("[EXPECTED] report is not awaiting triage")
        was_appeal = report.status == REPORT_APPEALED

        # Copy the report out of storage before the nondet block. The
        # leader and validator run in separate VMs and cannot touch storage;
        # they only ever see these plain values. Nothing here references
        # self, so the closures stay serializable.
        report_mem = gl.storage.copy_to_memory(report)
        title = report_mem.title
        description = report_mem.description
        component = report_mem.component
        poc_url = report_mem.poc_url
        prior_reports = self._prior_reports_for(report_mem.program_id, report_mem.report_id)

        def leader_fn() -> dict:
            return _judge_triage(title, description, component, poc_url, prior_reports)

        def validator_fn(leaders_res) -> bool:
            if not isinstance(leaders_res, gl.vm.Return):
                return _leader_error_is_agreeable(
                    leaders_res,
                    lambda: _judge_triage(title, description, component, poc_url, prior_reports),
                )
            try:
                mine = _judge_triage(title, description, component, poc_url, prior_reports)
            except Exception:
                return False
            leader = leaders_res.calldata
            if not isinstance(leader, dict):
                return False
            # Agreement is exact on the three fields that decide the
            # outcome: validity, severity, and the duplicate link.
            # Confidence is recorded for transparency and does not
            # participate in the comparison.
            if mine["validity"] != leader.get("validity"):
                return False
            if mine["severity"] != leader.get("severity"):
                return False
            if mine["duplicate_of"] != leader.get("duplicate_of"):
                return False
            return True

        verdict = gl.vm.run_nondet_unsafe(leader_fn, validator_fn)

        # Consensus agreed. From here on everything is deterministic:
        # the agreed verdict decides the outcome, and no raw model
        # text is ever read as an instruction.
        report.validity = str(verdict["validity"])
        report.severity = str(verdict["severity"])
        report.duplicate_of = u256(int(verdict["duplicate_of"]))
        report.confidence = str(verdict["confidence"])
        report.rationale = str(verdict["rationale"])
        report.triaged_at = _now_seconds()
        if verdict["validity"] == VALIDITY_VALID:
            report.bounty = _bounty_for_severity(report.severity)
            if report.bounty == u256(0):
                # A valid info-level finding has no bounty: it is
                # settled as paid with nothing to move.
                report.status = REPORT_VALID_PAID
            elif program.pool_balance >= report.bounty:
                self._pay_report(program, report)
                report.status = REPORT_VALID_PAID
            else:
                report.status = REPORT_VALID_APPROVED
        elif verdict["validity"] == VALIDITY_INVALID:
            if was_appeal:
                report.status = REPORT_REJECTED_FINAL
            else:
                report.status = REPORT_REJECTED
        else:
            report.status = REPORT_DUPLICATE
        self.programs[report.program_id] = program
        self.reports[report_id] = report
        return {
            "report_id": report_id,
            "status": report.status,
            "validity": report.validity,
            "severity": report.severity,
            "bounty": report.bounty,
            "duplicate_of": report.duplicate_of,
        }

    @gl.public.write
    def pay_bounty(self, report_id: u256) -> dict:
        """Pay an approved bounty once the pool can cover it.

        Anyone may call this: the caller decides nothing, the recorded
        bounty and the pool balance do. Only a VALID_APPROVED report
        can be paid, and only while its program is active and its pool
        holds at least the bounty. The report becomes VALID_PAID.
        """
        report_id = _as_u256(report_id, "report id")
        report = self._require_report(report_id)
        program = self._require_program(report.program_id)
        if program.status != PROGRAM_ACTIVE:
            raise gl.vm.UserError("[EXPECTED] program is not active")
        if report.status != REPORT_VALID_APPROVED:
            raise gl.vm.UserError("[EXPECTED] report does not have an approved unpaid bounty")
        if report.bounty == u256(0):
            raise gl.vm.UserError("[EXPECTED] report bounty is zero")
        if program.pool_balance < report.bounty:
            raise gl.vm.UserError("[EXPECTED] program pool cannot cover the bounty yet")
        self._pay_report(program, report)
        report.status = REPORT_VALID_PAID
        self.programs[report.program_id] = program
        self.reports[report_id] = report
        return {
            "report_id": report_id,
            "status": report.status,
            "bounty": report.bounty,
            "paid_to": report.reporter.as_hex,
        }

    @gl.public.write
    def appeal_report(self, report_id: u256, new_poc_url: str) -> dict:
        """Appeal a rejected report once, with a new PoC.

        Only the reporter may call this, and only while the report is
        REJECTED. The appeal replaces the PoC URL and moves the report
        to APPEALED, where triage_report judges it again. A second
        rejection after an appeal is final: the report moves to
        REJECTED_FINAL and cannot be appealed again.
        """
        report_id = _as_u256(report_id, "report id")
        report = self._require_report(report_id)
        if gl.message.sender_address != report.reporter:
            raise gl.vm.UserError("[EXPECTED] only the reporter can appeal a report")
        if report.status != REPORT_REJECTED:
            raise gl.vm.UserError("[EXPECTED] only a rejected report can be appealed")
        if report.appeal_count != u256(0):
            raise gl.vm.UserError("[EXPECTED] this report has already used its one appeal")
        clean_url = _clean_url(new_poc_url)
        report.poc_url = clean_url
        report.appeal_count = report.appeal_count + u256(1)
        report.status = REPORT_APPEALED
        self.reports[report_id] = report
        return {"report_id": report_id, "status": REPORT_APPEALED}

    @gl.public.write
    def close_program(self, program_id: u256) -> dict:
        """Close a program and refund the remaining pool to the owner.

        Only the project owner may call this, and only while the
        program is ACTIVE and no report is still awaiting triage
        (SUBMITTED or APPEALED). The unspent pool goes back to the
        owner in one transfer. Reports already settled stay settled;
        an approved-but-unpaid bounty in a closed program can no
        longer be paid, so close only when the owner accepts that.
        """
        program_id = _as_u256(program_id, "program id")
        program = self._require_program(program_id)
        if gl.message.sender_address != program.owner:
            raise gl.vm.UserError("[EXPECTED] only the program owner can close a program")
        if program.status != PROGRAM_ACTIVE:
            raise gl.vm.UserError("[EXPECTED] program is not active")
        for rid in self.report_ids:
            candidate = self.reports[rid]
            if candidate.program_id != program_id:
                continue
            if candidate.status == REPORT_SUBMITTED or candidate.status == REPORT_APPEALED:
                raise gl.vm.UserError("[EXPECTED] program still has reports awaiting triage")
        refund = program.pool_balance
        program.pool_balance = u256(0)
        program.status = PROGRAM_CLOSED
        if refund > u256(0):
            gl.get_contract_at(program.owner).emit_transfer(value=refund)
        self.programs[program_id] = program
        return {"program_id": program_id, "status": PROGRAM_CLOSED, "refunded": refund}

    # -- public views ---------------------------------------------------
    @gl.public.view
    def get_program(self, program_id: u256) -> dict:
        program_id = _as_u256(program_id, "program id")
        return _program_to_dict(self._require_program(program_id))

    @gl.public.view
    def get_report(self, report_id: u256) -> dict:
        report_id = _as_u256(report_id, "report id")
        return _report_to_dict(self._require_report(report_id))

    @gl.public.view
    def list_programs(self) -> dict:
        return {"programs": [_program_to_dict(self.programs[pid]) for pid in self.program_ids]}

    @gl.public.view
    def list_reports(self) -> dict:
        return {"reports": [_report_to_dict(self.reports[rid]) for rid in self.report_ids]}

    @gl.public.view
    def get_program_reports(self, program_id: u256) -> dict:
        """All reports submitted to one program, in submission order."""
        program_id = _as_u256(program_id, "program id")
        self._require_program(program_id)
        found = []
        for rid in self.report_ids:
            if self.reports[rid].program_id == program_id:
                found.append(_report_to_dict(self.reports[rid]))
        return {"program_id": program_id, "reports": found}

    @gl.public.view
    def bounty_table(self) -> dict:
        """The fixed bounty table, in atto GEN (1 GEN = 10^18)."""
        return {
            "critical": BOUNTY_CRITICAL,
            "high": BOUNTY_HIGH,
            "medium": BOUNTY_MEDIUM,
            "low": BOUNTY_LOW,
            "info": BOUNTY_INFO,
            "unit": "atto GEN",
        }

    @gl.public.view
    def stats(self) -> dict:
        open_reports = u256(0)
        paid_reports = u256(0)
        total_paid = u256(0)
        for rid in self.report_ids:
            report = self.reports[rid]
            if report.status == REPORT_SUBMITTED or report.status == REPORT_APPEALED:
                open_reports = open_reports + u256(1)
            if report.status == REPORT_VALID_PAID:
                paid_reports = paid_reports + u256(1)
        for pid in self.program_ids:
            total_paid = total_paid + self.programs[pid].total_paid
        return {
            "programs": u256(len(self.program_ids)),
            "reports": u256(len(self.report_ids)),
            "open_reports": open_reports,
            "paid_reports": paid_reports,
            "total_paid": total_paid,
        }
