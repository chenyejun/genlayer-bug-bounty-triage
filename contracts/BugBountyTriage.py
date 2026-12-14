# { "Depends": "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6" }

"""Bug bounty triage with severity consensus and a fixed payout table.

A project owner funds a bounty pool for a program. A reporter first
registers a commitment to a vulnerability report from their own
wallet, then reveals the report against that registration. Validator
consensus then reads the proof-of-concept page, judges whether it
shows a real vulnerability, how severe it is, and whether it
duplicates a report the program has already paid or approved. The
payout is a deterministic function of the agreed severity and a fixed
bounty table — the model never outputs a funding decision, and no
model text is ever executed or treated as an instruction.

Reporter identity is bound before the report content is public. The
commitment is a SHA-256 hash over the program, the reporter's
address, the report fields, and a salt only the reporter knows;
register_report records it under the caller's authenticated address,
and submit_report only accepts the reveal from that same address
when the revealed fields and salt reproduce the commitment. Copying
someone else's revealed report details therefore buys nothing: the
copier cannot reveal against the original registration, and a copy
registered later queues behind the original for triage and is judged
against it once it is paid or approved. The bounty itself always
goes to the registered reporter address, whoever triggers payment.

An early premature or invalid submission cannot block a later valid
one. Only reports already VALID_PAID or VALID_APPROVED can be
duplicated; a rejected, finally rejected, duplicate, or still
pending report is never shown to the model as a duplicate target and
can never be linked as one, so the legitimate report can always be
registered, evaluated, and paid afterwards — including as a fresh
submission by a reporter whose earlier attempt was rejected for
good. Duplicate candidates are further limited to reports submitted
before the report being triaged: if triage runs out of submission
order — the priority window expired, or an appeal is re-triaged
after a later report was paid — the later report is neither shown
as a candidate nor accepted as a duplicate link, so an earlier
report is always judged on its own merits.

Why consensus, and why a fixed table: the two sides of a bounty
disagree by construction about severity — the reporter wants the
highest band, the project owner the lowest — so neither side's word
can settle it. The leader and each validator independently read the
same PoC page and the same list of paid or approved reports in the
program, and
the round only finalizes when validity, severity, and the duplicate
link all match exactly. A report that duplicates a paid or approved one pays
nothing; a report the pool cannot cover yet is recorded as approved
and can be paid later once the pool is topped up; a rejected report
can be appealed exactly once.

The PoC URL bound into the commitment at registration is the
report's configured primary source, and it is the only source that
can ever settle the report. Triage always fetches that stored URL:
no method accepts a caller-selected secondary URL, and an appeal
re-triages the same primary source (the reporter fixes the page at
the original URL, then appeals). A payout therefore requires the
configured primary source itself to load and to be judged valid in
consensus; evidence hosted anywhere else settles nothing.

A primary source that fails to load neither pays nor finally
rejects. The failure is itself a consensus outcome: leader and
validator must both fail to load the primary source for the round
to agree, and the agreed failure is recorded on the report (attempt
count, first and last failure times, error class) while the report
stays SUBMITTED or APPEALED, so triage stays retryable once the
page is fixed. Only a source that stays unavailable — at least
three recorded load failures spanning a seven-day cure window from
the first failure — can be finalized by anyone into
REJECTED_FINAL, and finalize re-checks in consensus that the
primary source still does not load before writing that final
state. A permanently dead PoC therefore cannot lock a program's
pool forever: after finalization the program can close and refund,
while a source that comes back inside the window is triaged (or
has its failure record reset by the finalize re-check) and can
still be paid.

State machine, per report:

    SUBMITTED -> VALID_PAID / VALID_APPROVED / REJECTED / DUPLICATE
              -> APPEALED -> VALID_PAID / VALID_APPROVED
                          -> REJECTED_FINAL / DUPLICATE
    SUBMITTED / APPEALED --primary source unavailable--> same state
              (failure recorded, retryable)
    SUBMITTED / APPEALED --finalize_unavailable_report-->
              REJECTED_FINAL

A report triaged while APPEALED that comes back duplicate is marked
DUPLICATE, not rejected: the appeal was about the evidence, and the
duplicate link is a fact about the report, not a second rejection.
The appeal is spent either way — a report that reaches REJECTED_FINAL
cannot be appealed again, and a DUPLICATE report cannot be appealed
at all.

Money rules: amounts are atto GEN (1 GEN = 10^18). create_program is
payable and the attached value must be greater than zero; that value
becomes the program's pool. top_up_program adds to the pool. A bounty
pays exactly once, to the registered reporter, and only from the
program's own pool. close_program refunds whatever is left in the
pool to the project owner, and only while no report is awaiting
triage, no approved bounty is unpaid, and no rejected report is
still inside its appeal window — closing can never strand a payout
or cut off an appeal. An appeal likewise requires the program to
still be active, so a report can never be appealed into a closed
program where no triage path remains.
"""

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone

from genlayer import *


# Error prefixes. Failures are raised as gl.vm.UserError with one of
# these so the leader and the validators can tell deterministic failures
# apart from transient ones: [EXPECTED] and [EXTERNAL] must match
# exactly, [TRANSIENT] only has to be transient on both sides, and
# [LLM_ERROR] never agrees, so a bad model answer rotates the leader
# instead of locking bad state in. A primary PoC source that fails to
# load is not raised at all: it returns as an unavailable consensus
# outcome so the failure can be recorded (see _try_fetch_poc_text).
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

# Bounds on the report and program text, and on how many paid or
# approved reports are shown to the model for duplicate detection.
# Duplicate checking is a same-program comparison, so the list is
# capped at the most recent qualifying reports, in id order.
MAX_PROGRAMS_PER_LIST = 20
MAX_PRIOR_REPORTS = 20
MAX_NAME_CHARS = 200
MAX_DESCRIPTION_CHARS = 2000
MAX_TITLE_CHARS = 200
MAX_REPORT_DESCRIPTION_CHARS = 5000
MAX_COMPONENT_CHARS = 100
MAX_URL_CHARS = 500
MIN_SALT_CHARS = 8
MAX_SALT_CHARS = 128

# How long a rejected report stays appealable, and how long an
# earlier-registered pending report keeps its place ahead of later
# reports in the triage queue. Both windows are generous on purpose:
# inside them the reporter's opportunity is protected (the program
# cannot close under a live appeal, a later copy cannot jump the
# queue); after them a stale report stops holding the program or the
# queue hostage, and the reporter can still register a fresh report
# while the program is active.
APPEAL_WINDOW_SECONDS = 30 * 24 * 60 * 60
PRIORITY_WINDOW_SECONDS = 30 * 24 * 60 * 60

# When a primary PoC source counts as permanently unavailable. A
# single failed load proves nothing (hosts blip, deploys roll), so
# finalization needs repeated consensus-agreed load failures, and
# the reporter gets a cure window measured from the first recorded
# failure — not from submission, so a page that dies long after
# submission still gets its full window to come back. Three failures
# rule out one bad afternoon; seven days is long enough to restore a
# deleted repository or fix hosting, and short enough that a dead
# report cannot hold the pool hostage. Both conditions must hold,
# and finalize re-checks the load in consensus before finalizing.
PRIMARY_LOAD_MIN_FAILED_ATTEMPTS = 3
PRIMARY_LOAD_CURE_WINDOW_SECONDS = 7 * 24 * 60 * 60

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
# Consensus outcome when the configured primary source does not
# load. Produced only by the fetch path in deterministic code, never
# by the model: it is deliberately not in VALIDITIES below, so a
# model answer claiming it fails validation as [LLM_ERROR].
VALIDITY_UNAVAILABLE = "unavailable"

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
class Registration:
    """A reporter's commitment to a report, recorded before reveal.

    The reporter is the authenticated caller of register_report, never
    a value supplied in the report content. The commitment binds that
    address to the report fields and a private salt; submit_report
    accepts the reveal only from the same address and only when the
    revealed fields reproduce the commitment. Registration ids are
    monotonic and double as the triage priority order.
    """

    registration_id: u256
    program_id: u256
    reporter: Address
    commitment: str
    registered_at: u256
    # Report created from this registration, 0 until revealed. A
    # registration reveals exactly once.
    report_id: u256


@allow_storage
@dataclass
class Report:
    """One vulnerability report, with its triage record."""

    report_id: u256
    program_id: u256
    # The registered reporter: the address that registered the
    # commitment and revealed the report. Bounties pay here and only
    # here, whoever calls triage_report or pay_bounty.
    reporter: Address
    registration_id: u256
    registered_at: u256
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
    # Primary-source load failure record. load_attempts counts
    # consensus-agreed failures to load poc_url (the configured
    # primary source); first/last_load_failure_at bound the cure
    # window; last_load_error is the error class of the most recent
    # failure ("http_404", "empty_body", "unreachable", ...). All
    # zero/empty while the source has never failed to load, and
    # reset when an appeal starts a fresh round or a finalize
    # re-check finds the source loading again.
    load_attempts: u256
    first_load_failure_at: u256
    last_load_failure_at: u256
    last_load_error: str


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


def _clean_salt(salt: str) -> str:
    """Validate the reporter's private salt for a commitment.

    The salt is what keeps a registered commitment from being
    guessable before reveal: without it, anyone who suspects the
    report fields could recompute the hash. It is revealed with the
    report and never stored.
    """
    text = str(salt).strip()
    if len(text) < MIN_SALT_CHARS:
        _fail(ERR_EXPECTED, "salt must be " + str(MIN_SALT_CHARS) + " characters or longer")
    if len(text) > MAX_SALT_CHARS:
        _fail(ERR_EXPECTED, "salt must be " + str(MAX_SALT_CHARS) + " characters or fewer")
    if text != "".join(text.split()):
        _fail(ERR_EXPECTED, "salt must not contain whitespace")
    return text


def _clean_commitment(commitment: str) -> str:
    """Validate a commitment string: 64 lowercase hex characters."""
    text = str(commitment).strip().lower()
    if len(text) != 64:
        _fail(ERR_EXPECTED, "commitment must be a 64-character hex SHA-256 digest")
    for char in text:
        if char not in "0123456789abcdef":
            _fail(ERR_EXPECTED, "commitment must be a 64-character hex SHA-256 digest")
    return text


def _commitment_for(
    program_id: u256,
    reporter: Address,
    title: str,
    description: str,
    poc_url: str,
    component: str,
    salt: str,
) -> str:
    """SHA-256 commitment binding a reporter to one report.

    The preimage names every field, including the reporter's address
    in lowercase hex, so the same report content committed by a
    different address is a different commitment, and copied details
    can never reproduce the original reporter's commitment. Fields
    are the cleaned values exactly as submit_report stores them, so
    compute_commitment, register_report, and submit_report all agree
    on the same digest for the same report.
    """
    preimage = "\n".join(
        [
            "bug-bounty-triage/v1",
            "program_id=" + str(int(program_id)),
            "reporter=" + reporter.as_hex.lower(),
            "title=" + title,
            "description=" + description,
            "poc_url=" + poc_url,
            "component=" + component,
            "salt=" + salt,
        ]
    )
    return hashlib.sha256(preimage.encode("utf-8")).hexdigest()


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


def _try_fetch_poc_text(url: str) -> dict:
    """Try to load the configured primary PoC source once.

    Runs inside the leader and inside the validator, so both sides
    observe the same URL. A load failure is returned as a value, not
    raised: raising inside the consensus round would roll the whole
    transaction back and the failure could never be recorded, which
    is how a dead PoC used to leave a report SUBMITTED forever with
    the pool locked behind it. Returned as a value, the failure is
    an ordinary consensus outcome — leader and validator must both
    fail to load for the round to agree — and deterministic code
    after the round records the attempt and keeps the report
    retryable.

    Returns {"loaded": True, "text": ..., "load_error": ""} on an
    HTTP 200 with a non-empty body, otherwise {"loaded": False,
    "text": "", "load_error": <class>}, where the class is
    "http_<status>" for a non-200 response, "empty_body" for a 200
    with no body, and "unreachable" when the fetch itself fails
    (DNS, connection, timeout). Classes are fixed strings built only
    from the status code, never from fetched content.
    """
    try:
        response = gl.nondet.web.get(url)
    except Exception:
        return {"loaded": False, "text": "", "load_error": "unreachable"}
    if response.status != 200:
        return {"loaded": False, "text": "", "load_error": "http_" + str(int(response.status))}
    if response.body is None or len(response.body) == 0:
        return {"loaded": False, "text": "", "load_error": "empty_body"}
    text = response.body.decode("utf-8", errors="replace")
    if len(text) > MAX_POC_CHARS:
        text = text[:MAX_POC_CHARS]
    return {"loaded": True, "text": text, "load_error": ""}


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
    page, and the earlier-submitted paid or approved reports in the
    same program, so leader and validator judge the same question.
    It asks for one triage verdict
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
        prior_block = "  (no earlier-submitted paid or approved reports in this program)"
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
        "Reports in the same program that were submitted before this "
        "one and are already paid or approved "
        "(the only reports this one can duplicate — same underlying "
        "bug, not just the same component; rejected, invalid, "
        "still-pending, or later-submitted reports never make a "
        "report a duplicate):\n"
        + prior_block
        + "\n\n"
        "Return ONLY a JSON object with exactly these fields:\n"
        '{"validity": "valid", "severity": "high", "duplicate_of": 0, '
        '"confidence": "high", "rationale": "one or two sentences"}.\n'
        "Rules: validity is valid when the PoC demonstrates a real "
        "vulnerability in the named component, invalid when it shows "
        "expected behaviour, a non-issue, or nothing reproducible, and "
        "duplicate when it is the same underlying bug as one of the "
        "earlier-submitted paid or approved reports listed above. severity is critical for remote "
        "code execution, full account takeover, or SSRF reaching "
        "internal services; high for stored XSS, authentication bypass, "
        "or data exposure of other users; medium for reflected XSS, "
        "CSRF, or limited information disclosure; low for minor issues "
        "with little practical impact; info for valid reports with no "
        "security impact. An invalid report must have severity info. "
        "A duplicate report must have duplicate_of set to the id of "
        "the earlier-submitted paid or approved report it duplicates; any other report must have "
        "duplicate_of 0. confidence is high, medium, or low. rationale "
        "summarizes the judgement in one or two sentences."
    )


def _validate_triage(verdict: dict, prior_ids: list) -> dict:
    """Check the model's triage verdict shape; return a normalized copy.

    Raises [LLM_ERROR] on any deviation: wrong top-level type, a
    validity / severity / confidence value outside the allowed bands,
    a non-integer duplicate_of, an invalid report whose severity is
    not info, a duplicate report whose duplicate_of is not one of the
    earlier-submitted paid or approved candidate reports, or a
    non-duplicate report whose duplicate_of is not 0. Every message
    is a fixed string, never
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
        raise gl.vm.UserError("[LLM_ERROR] a duplicate report must link a paid or approved report submitted before this report")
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
    """Load the primary source, ask the model for one triage verdict,
    and validate it.

    poc_url is the URL bound into the report's commitment — the
    configured primary source, and the only source this function
    ever fetches. If it does not load, the verdict is the
    deterministic unavailable outcome (no model call is made, so no
    secondary evidence and no model opinion can settle anything):
    leader and validator agree on it exactly when both fail to load,
    and disagree with any loaded verdict, so a source that loads for
    one side and not the other simply fails the round and stays
    retryable. A bad model answer still raises [LLM_ERROR].
    """
    fetched = _try_fetch_poc_text(poc_url)
    if not fetched["loaded"]:
        return {
            "validity": VALIDITY_UNAVAILABLE,
            "severity": SEVERITY_INFO,
            "duplicate_of": 0,
            "confidence": "low",
            "rationale": "The configured primary PoC source did not load.",
            "load_error": fetched["load_error"],
        }
    prior_ids = [int(entry["report_id"]) for entry in prior_reports]
    prompt = _build_triage_prompt(title, description, component, poc_url, fetched["text"], prior_reports)
    try:
        answer = gl.nondet.exec_prompt(prompt, response_format="json")
    except Exception:
        raise gl.vm.UserError("[LLM_ERROR] triage model call failed")
    verdict = _validate_triage(answer, prior_ids)
    verdict["load_error"] = ""
    return verdict


def _judge_primary_load(poc_url: str) -> dict:
    """Load-check the configured primary source, without judging it.

    Used by finalize_unavailable_report to re-verify in consensus
    that the source is still unavailable before a report is made
    final. Agreement is on "loaded" only: two sides that both fail
    with different error classes (a 404 for one, a timeout for the
    other) still agree the source did not load, while a source that
    loads for either side blocks finalization.
    """
    fetched = _try_fetch_poc_text(poc_url)
    return {"loaded": fetched["loaded"], "load_error": fetched["load_error"]}


def _record_load_failure(report: Report, load_error: str) -> None:
    """Record one consensus-agreed primary-source load failure.

    Deterministic code after the round, never inside it: this is the
    write that a raised fetch error used to roll back. The first
    failure stamps the start of the cure window; later failures only
    move the last-failure time and the attempt count.
    """
    now = _now_seconds()
    if report.first_load_failure_at == u256(0):
        report.first_load_failure_at = now
    report.last_load_failure_at = now
    report.load_attempts = report.load_attempts + u256(1)
    report.last_load_error = load_error


def _reset_load_failures(report: Report) -> None:
    """Clear the load-failure record.

    Done when an appeal starts a fresh triage round and when a
    finalize re-check finds the primary source loading again, so a
    source that recovered never carries a stale failure record into
    a later outage.
    """
    report.load_attempts = u256(0)
    report.first_load_failure_at = u256(0)
    report.last_load_failure_at = u256(0)
    report.last_load_error = ""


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


def _registration_to_dict(registration: Registration) -> dict:
    return {
        "registration_id": registration.registration_id,
        "program_id": registration.program_id,
        "reporter": registration.reporter.as_hex,
        "commitment": registration.commitment,
        "registered_at": registration.registered_at,
        "report_id": registration.report_id,
        "found": True,
    }


def _report_to_dict(report: Report) -> dict:
    return {
        "report_id": report.report_id,
        "program_id": report.program_id,
        "reporter": report.reporter.as_hex,
        "registration_id": report.registration_id,
        "registered_at": report.registered_at,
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
        "load_attempts": report.load_attempts,
        "first_load_failure_at": report.first_load_failure_at,
        "last_load_failure_at": report.last_load_failure_at,
        "last_load_error": report.last_load_error,
        "found": True,
    }


class BugBountyTriage(gl.Contract):
    """Bug bounty programs with consensus triage and fixed bounties.

    Programs hold a GEN pool funded by their owner. Reports are
    triaged by validator consensus against their PoC page and the
    program's earlier-submitted paid or approved reports; the agreed
    severity decides the bounty from a fixed table, and the pool pays
    it when it can.
    """

    program_counter: u256
    registration_counter: u256
    report_counter: u256
    program_ids: DynArray[u256]
    registration_ids: DynArray[u256]
    report_ids: DynArray[u256]
    programs: TreeMap[u256, Program]
    registrations: TreeMap[u256, Registration]
    reports: TreeMap[u256, Report]

    def __init__(self):
        self.program_counter = u256(0)
        self.registration_counter = u256(0)
        self.report_counter = u256(0)

    def _require_program(self, program_id: u256) -> Program:
        if program_id not in self.programs:
            raise gl.vm.UserError("[EXPECTED] program does not exist")
        return self.programs[program_id]

    def _require_registration(self, registration_id: u256) -> Registration:
        if registration_id not in self.registrations:
            raise gl.vm.UserError("[EXPECTED] registration does not exist")
        return self.registrations[registration_id]

    def _require_report(self, report_id: u256) -> Report:
        if report_id not in self.reports:
            raise gl.vm.UserError("[EXPECTED] report does not exist")
        return self.reports[report_id]

    def _prior_reports_for(self, program_id: u256, before_report_id: u256) -> list:
        """Reports a new verdict may duplicate, for duplicate detection.

        Only reports in the same program that were submitted before
        the report being triaged (report ids are assigned in
        submission order, so a smaller id means submitted earlier)
        and are already VALID_PAID or VALID_APPROVED qualify. A
        premature or invalid submission — rejected, finally rejected,
        duplicate, or still pending — is never a duplicate target, so
        it cannot permanently block the legitimate report that comes
        after it; the model is not even shown it, and a verdict
        linking it fails validation. A later-submitted report is
        likewise never a candidate, even if out-of-order triage (an
        expired priority window, an appeal re-triage) paid it first:
        duplicate links only ever point backwards in submission
        order. The most recent MAX_PRIOR_REPORTS qualifying reports
        are shown, in id order. Only id, title, and component are
        shown to the model: enough to spot the same bug twice,
        without handing it the whole program history.
        """
        prior = []
        for rid in self.report_ids:
            if int(rid) >= int(before_report_id):
                continue
            candidate = self.reports[rid]
            if candidate.program_id != program_id:
                continue
            if candidate.status != REPORT_VALID_PAID and candidate.status != REPORT_VALID_APPROVED:
                continue
            prior.append(
                {
                    "report_id": int(candidate.report_id),
                    "title": candidate.title,
                    "component": candidate.component,
                }
            )
        if len(prior) > MAX_PRIOR_REPORTS:
            prior = prior[len(prior) - MAX_PRIOR_REPORTS:]
        return prior

    def _require_triage_priority(self, report: Report) -> None:
        """Keep triage in registration order within a program.

        A report cannot be triaged while an earlier-registered report
        in the same program is still awaiting triage inside its
        priority window. Without this, a copy registered after the
        original could be rushed through triage and paid before the
        original is even judged. The block is retryable, never
        permanent: anyone may triage the earlier report first, and a
        pending report older than the priority window stops gating
        the queue.
        """
        now = int(_now_seconds())
        for rid in self.report_ids:
            candidate = self.reports[rid]
            if candidate.program_id != report.program_id:
                continue
            if int(candidate.registration_id) >= int(report.registration_id):
                continue
            if candidate.status != REPORT_SUBMITTED and candidate.status != REPORT_APPEALED:
                continue
            if now > int(candidate.submitted_at) + PRIORITY_WINDOW_SECONDS:
                continue
            raise gl.vm.UserError(
                "[EXPECTED] an earlier-registered report in this program "
                "is awaiting triage; triage it first"
            )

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
    def register_report(self, program_id: u256, commitment: str) -> dict:
        """Register a commitment to a report before revealing it.

        The caller becomes the registered reporter: eligibility is
        bound to this authenticated address, never to anything inside
        the report content. The commitment (see compute_commitment)
        hides the report fields and a private salt until reveal, and
        the registration id fixes the report's place in the triage
        queue. The same commitment cannot be registered twice in one
        program, so a copied commitment cannot be re-registered under
        another address. Returns the registration id.
        """
        program_id = _as_u256(program_id, "program id")
        program = self._require_program(program_id)
        if program.status != PROGRAM_ACTIVE:
            raise gl.vm.UserError("[EXPECTED] program is not active")
        clean_commitment = _clean_commitment(commitment)
        for reg_id in self.registration_ids:
            existing = self.registrations[reg_id]
            if existing.program_id == program_id and existing.commitment == clean_commitment:
                raise gl.vm.UserError("[EXPECTED] commitment is already registered in this program")
        self.registration_counter = self.registration_counter + u256(1)
        registration_id = self.registration_counter
        registered_at = _now_seconds()
        self.registrations[registration_id] = Registration(
            registration_id=registration_id,
            program_id=program_id,
            reporter=gl.message.sender_address,
            commitment=clean_commitment,
            registered_at=registered_at,
            report_id=u256(0),
        )
        self.registration_ids.append(registration_id)
        return {
            "registration_id": registration_id,
            "program_id": program_id,
            "reporter": gl.message.sender_address.as_hex,
            "registered_at": registered_at,
        }

    @gl.public.write
    def submit_report(
        self,
        registration_id: u256,
        title: str,
        description: str,
        poc_url: str,
        component: str,
        salt: str,
    ) -> dict:
        """Reveal a registered report to its program.

        Only the registered reporter may reveal, only once, and only
        with the exact fields and salt behind the commitment: the
        contract recomputes the commitment from the caller's address
        and the revealed fields and requires an exact match. Copied
        report details revealed from any other address, or against
        the original registration, revert. The PoC URL must start
        with http:// or https://; bound into the commitment, it
        becomes the report's configured primary source — the only
        page triage will ever fetch for this report, on appeal too.
        Returns the new report id; the report starts SUBMITTED and
        awaits triage. A failed reveal
        consumes nothing — the registration stays usable with the
        correct fields, and a reporter who lost the salt can simply
        register again.
        """
        registration_id = _as_u256(registration_id, "registration id")
        registration = self._require_registration(registration_id)
        if gl.message.sender_address != registration.reporter:
            raise gl.vm.UserError(
                "[EXPECTED] only the registered reporter can reveal this report"
            )
        if registration.report_id != u256(0):
            raise gl.vm.UserError("[EXPECTED] registration has already been revealed")
        program = self._require_program(registration.program_id)
        if program.status != PROGRAM_ACTIVE:
            raise gl.vm.UserError("[EXPECTED] program is not active")
        clean_title = _clean_text(title, "report title", MAX_TITLE_CHARS)
        clean_description = _clean_text(description, "report description", MAX_REPORT_DESCRIPTION_CHARS)
        clean_component = _clean_text(component, "component", MAX_COMPONENT_CHARS)
        clean_url = _clean_url(poc_url)
        clean_salt = _clean_salt(salt)
        expected = _commitment_for(
            registration.program_id,
            registration.reporter,
            clean_title,
            clean_description,
            clean_url,
            clean_component,
            clean_salt,
        )
        if expected != registration.commitment:
            raise gl.vm.UserError(
                "[EXPECTED] revealed report does not match the registered commitment"
            )
        self.report_counter = self.report_counter + u256(1)
        report_id = self.report_counter
        self.reports[report_id] = Report(
            report_id=report_id,
            program_id=registration.program_id,
            reporter=registration.reporter,
            registration_id=registration_id,
            registered_at=registration.registered_at,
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
            load_attempts=u256(0),
            first_load_failure_at=u256(0),
            last_load_failure_at=u256(0),
            last_load_error="",
        )
        self.report_ids.append(report_id)
        registration.report_id = report_id
        self.registrations[registration_id] = registration
        return {
            "report_id": report_id,
            "program_id": registration.program_id,
            "registration_id": registration_id,
            "reporter": registration.reporter.as_hex,
            "status": REPORT_SUBMITTED,
        }

    @gl.public.write
    def triage_report(self, report_id: u256) -> dict:
        """Run validator consensus on a submitted report and settle it.

        Anyone may call this: the caller decides nothing, consensus
        does. The report must be SUBMITTED (first triage) or APPEALED
        (triage of an appeal). The leader fetches the PoC page and
        judges validity, severity, and duplication against the
        program's earlier-submitted paid or approved reports; the
        validator re-runs the same
        judgement and the round only finalizes when validity, severity,
        and duplicate_of all match exactly. If consensus fails, the
        transaction does not finalize and the report stays SUBMITTED or
        APPEALED, so the triage can be retried.

        Triage runs in registration order: while an earlier-registered
        report in the same program is still awaiting triage inside its
        priority window, this call reverts and can be retried after
        the earlier report is triaged (anyone may triage it). A later
        copy therefore cannot be rushed to payout ahead of the
        original. Only earlier-submitted paid or approved reports can
        be duplicated, so an earlier invalid or premature submission
        never blocks this report from being evaluated and paid, and a
        later-submitted report paid out of order is never linked as
        this report's duplicate target.

        The fetched page is always the report's stored poc_url — the
        primary source bound into its commitment. No argument of
        this method (or any other) selects a different source, so a
        caller-chosen secondary page can never settle a payout. If
        the primary source fails to load for both consensus sides,
        the round agrees on an unavailable outcome instead of
        reverting: the failure is recorded on the report, nothing is
        paid, the report is not rejected, and it stays SUBMITTED or
        APPEALED so triage can be retried once the page is fixed.
        Repeated failures over the cure window are what
        finalize_unavailable_report later acts on.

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
        self._require_triage_priority(report)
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
            # participate in the comparison. The unavailable outcome
            # rides on the same fields (unavailable / info / 0): it
            # agrees only when this side also failed to load the
            # primary source, and never with a loaded verdict. The
            # load error class itself is not compared, so a 404 on
            # one side and a timeout on the other still record one
            # agreed failure.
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
        if verdict["validity"] == VALIDITY_UNAVAILABLE:
            # The configured primary source did not load for either
            # consensus side. Record the attempt and leave the report
            # exactly as it was — still awaiting triage, still
            # retryable, nothing paid and nothing finally rejected.
            # The recorded validity/severity of any earlier round are
            # left untouched: this round judged nothing.
            _record_load_failure(report, str(verdict["load_error"]))
            self.reports[report_id] = report
            return {
                "report_id": report_id,
                "status": report.status,
                "validity": VALIDITY_UNAVAILABLE,
                "severity": report.severity,
                "bounty": report.bounty,
                "duplicate_of": report.duplicate_of,
                "load_attempts": report.load_attempts,
                "load_error": report.last_load_error,
            }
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
            "load_attempts": report.load_attempts,
            "load_error": "",
        }

    @gl.public.write
    def pay_bounty(self, report_id: u256) -> dict:
        """Pay an approved bounty once the pool can cover it.

        Anyone may call this: the caller decides nothing, the recorded
        bounty and the pool balance do, and the money always goes to
        the registered reporter — an impersonator triggering payment
        pays the real reporter, never themselves. Only a
        VALID_APPROVED report can be paid, and only while its program
        is active and its pool holds at least the bounty. The report
        becomes VALID_PAID.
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
    def appeal_report(self, report_id: u256) -> dict:
        """Appeal a rejected report once, on its primary source.

        Only the registered reporter may call this, and only while
        the program is still active, the report is REJECTED, and it
        is inside its appeal window. The active check is explicit —
        not left to close_program waiting out appeal windows — so an
        appeal can never enter a closed program where no triage path
        remains. The appeal takes no URL: the report is re-triaged
        against the same
        configured primary source bound into its commitment, so the
        reporter fixes or completes the page at the original URL and
        then appeals. A caller-selected secondary source can never
        settle this report — different evidence means registering a
        fresh report, with its own commitment and queue position.
        The load-failure record is reset so the appeal round gets a
        fresh cure window. A second rejection after an appeal is
        final for this report: it moves to REJECTED_FINAL and cannot
        be appealed again, but it never blocks a fresh registration
        and submission of the legitimate report.
        """
        report_id = _as_u256(report_id, "report id")
        report = self._require_report(report_id)
        if gl.message.sender_address != report.reporter:
            raise gl.vm.UserError("[EXPECTED] only the reporter can appeal a report")
        program = self._require_program(report.program_id)
        if program.status != PROGRAM_ACTIVE:
            raise gl.vm.UserError("[EXPECTED] program is not active")
        if report.status != REPORT_REJECTED:
            raise gl.vm.UserError("[EXPECTED] only a rejected report can be appealed")
        if report.appeal_count != u256(0):
            raise gl.vm.UserError("[EXPECTED] this report has already used its one appeal")
        if int(_now_seconds()) > int(report.triaged_at) + APPEAL_WINDOW_SECONDS:
            raise gl.vm.UserError(
                "[EXPECTED] the appeal window for this report has closed; "
                "register and submit a fresh report instead"
            )
        report.appeal_count = report.appeal_count + u256(1)
        report.status = REPORT_APPEALED
        _reset_load_failures(report)
        self.reports[report_id] = report
        return {"report_id": report_id, "status": REPORT_APPEALED, "poc_url": report.poc_url}

    @gl.public.write
    def finalize_unavailable_report(self, report_id: u256) -> dict:
        """Finalize a report whose primary source is permanently gone.

        Anyone may call this: the caller decides nothing, the
        recorded failure history and a fresh consensus load-check do.
        The report must still be awaiting triage (SUBMITTED or
        APPEALED), with at least PRIMARY_LOAD_MIN_FAILED_ATTEMPTS
        recorded load failures and the cure window elapsed since the
        first of them. The primary source is then re-checked in
        consensus: if it loads again, nothing is finalized — the
        failure record is reset and the report stays retryable for
        ordinary triage. If it still does not load for either side,
        the report moves to REJECTED_FINAL with no bounty, which is
        what lets its program close and refund the pool instead of
        staying funded behind a dead PoC forever. A finalized report
        never blocks a fresh registration of the legitimate report.
        """
        report_id = _as_u256(report_id, "report id")
        report = self._require_report(report_id)
        program = self._require_program(report.program_id)
        if program.status != PROGRAM_ACTIVE:
            raise gl.vm.UserError("[EXPECTED] program is not active")
        if report.status != REPORT_SUBMITTED and report.status != REPORT_APPEALED:
            raise gl.vm.UserError("[EXPECTED] report is not awaiting triage")
        if int(report.load_attempts) < PRIMARY_LOAD_MIN_FAILED_ATTEMPTS:
            raise gl.vm.UserError(
                "[EXPECTED] primary PoC source has not failed to load "
                "enough times to finalize; triage it instead"
            )
        if int(_now_seconds()) < int(report.first_load_failure_at) + PRIMARY_LOAD_CURE_WINDOW_SECONDS:
            raise gl.vm.UserError(
                "[EXPECTED] primary PoC source is still inside its "
                "cure window; it may come back and be triaged"
            )
        report_mem = gl.storage.copy_to_memory(report)
        poc_url = report_mem.poc_url

        def leader_fn() -> dict:
            return _judge_primary_load(poc_url)

        def validator_fn(leaders_res) -> bool:
            if not isinstance(leaders_res, gl.vm.Return):
                return _leader_error_is_agreeable(
                    leaders_res,
                    lambda: _judge_primary_load(poc_url),
                )
            try:
                mine = _judge_primary_load(poc_url)
            except Exception:
                return False
            leader = leaders_res.calldata
            if not isinstance(leader, dict):
                return False
            return mine["loaded"] == leader.get("loaded")

        load_check = gl.vm.run_nondet_unsafe(leader_fn, validator_fn)

        if load_check["loaded"]:
            # The primary source is back: finalizing would punish a
            # recovered report. Reset the failure record and leave
            # the report awaiting ordinary triage.
            _reset_load_failures(report)
            self.reports[report_id] = report
            return {
                "report_id": report_id,
                "status": report.status,
                "validity": report.validity,
                "bounty": report.bounty,
                "load_attempts": report.load_attempts,
                "load_error": "",
            }
        _record_load_failure(report, str(load_check["load_error"]))
        report.status = REPORT_REJECTED_FINAL
        report.validity = VALIDITY_UNAVAILABLE
        report.severity = SEVERITY_INFO
        report.duplicate_of = u256(0)
        report.bounty = u256(0)
        report.confidence = "low"
        report.rationale = "The configured primary PoC source stayed unavailable past its cure window."
        report.triaged_at = _now_seconds()
        self.reports[report_id] = report
        return {
            "report_id": report_id,
            "status": report.status,
            "validity": report.validity,
            "bounty": report.bounty,
            "load_attempts": report.load_attempts,
            "load_error": report.last_load_error,
        }

    @gl.public.write
    def close_program(self, program_id: u256) -> dict:
        """Close a program and refund the remaining pool to the owner.

        Only the project owner may call this, and only while the
        program is ACTIVE and nothing is still owed or live: no
        report awaiting triage (SUBMITTED or APPEALED), no
        approved-but-unpaid bounty (VALID_APPROVED), and no rejected
        report still inside its appeal window. Closing can therefore
        never strand an approved payout or cut off an appeal by
        refunding the pool early. A report whose primary source
        stayed unavailable past its cure window is first moved to
        REJECTED_FINAL by finalize_unavailable_report, after which it
        no longer blocks closing. The unspent pool goes back to the
        owner in one transfer; reports already settled stay settled.
        """
        program_id = _as_u256(program_id, "program id")
        program = self._require_program(program_id)
        if gl.message.sender_address != program.owner:
            raise gl.vm.UserError("[EXPECTED] only the program owner can close a program")
        if program.status != PROGRAM_ACTIVE:
            raise gl.vm.UserError("[EXPECTED] program is not active")
        now = int(_now_seconds())
        for rid in self.report_ids:
            candidate = self.reports[rid]
            if candidate.program_id != program_id:
                continue
            if candidate.status == REPORT_SUBMITTED or candidate.status == REPORT_APPEALED:
                raise gl.vm.UserError("[EXPECTED] program still has reports awaiting triage")
            if candidate.status == REPORT_VALID_APPROVED:
                raise gl.vm.UserError("[EXPECTED] program still has an approved unpaid bounty")
            if candidate.status == REPORT_REJECTED and now <= int(candidate.triaged_at) + APPEAL_WINDOW_SECONDS:
                raise gl.vm.UserError("[EXPECTED] program still has a report inside its appeal window")
        refund = program.pool_balance
        program.pool_balance = u256(0)
        program.status = PROGRAM_CLOSED
        if refund > u256(0):
            gl.get_contract_at(program.owner).emit_transfer(value=refund)
        self.programs[program_id] = program
        return {"program_id": program_id, "status": PROGRAM_CLOSED, "refunded": refund}

    # -- public views ---------------------------------------------------
    @gl.public.view
    def compute_commitment(
        self,
        program_id: u256,
        reporter: Address,
        title: str,
        description: str,
        poc_url: str,
        component: str,
        salt: str,
    ) -> dict:
        """Compute the commitment for one report, off the record.

        A view: nothing is stored, so a reporter can work out the
        digest for their own address, fields, and private salt, then
        register only the digest with register_report. The reporter
        argument must be the address that will register and reveal;
        the same fields under any other address give a different
        commitment.
        """
        program_id = _as_u256(program_id, "program id")
        reporter = _as_address(reporter, "reporter")
        clean_title = _clean_text(title, "report title", MAX_TITLE_CHARS)
        clean_description = _clean_text(description, "report description", MAX_REPORT_DESCRIPTION_CHARS)
        clean_component = _clean_text(component, "component", MAX_COMPONENT_CHARS)
        clean_url = _clean_url(poc_url)
        clean_salt = _clean_salt(salt)
        return {
            "commitment": _commitment_for(
                program_id,
                reporter,
                clean_title,
                clean_description,
                clean_url,
                clean_component,
                clean_salt,
            )
        }

    @gl.public.view
    def get_program(self, program_id: u256) -> dict:
        program_id = _as_u256(program_id, "program id")
        return _program_to_dict(self._require_program(program_id))

    @gl.public.view
    def get_registration(self, registration_id: u256) -> dict:
        registration_id = _as_u256(registration_id, "registration id")
        return _registration_to_dict(self._require_registration(registration_id))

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
            "registrations": u256(len(self.registration_ids)),
            "reports": u256(len(self.report_ids)),
            "open_reports": open_reports,
            "paid_reports": paid_reports,
            "total_paid": total_paid,
        }
