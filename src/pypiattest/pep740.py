"""PyPI publish attestation admission: envelope, publisher, subject and policy."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json

ERROR = "invalid pypi attestation"
STAGES = ("attestation", "envelope", "publisher", "subject", "predicate", "policy", "verdict")
POLICIES = ("strict", "relaxed")
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://docs.pypi.org/attestations/publish/v1"
DEFAULT_POLICY = "strict"
ENVIRONMENTS = ("pypi", "testpypi")
MAX_ENTRIES = 3
MAX_FILENAME = 128
MAX_ID = 64
SIGNATURE_BYTES = 64
MAX_CLOCK = 10**10
ATTESTATION_FIELDS = ("version", "verification_material", "envelope")
MATERIAL_FIELDS = ("certificate", "transparency_entries")
CERT_FIELDS = ("issuer", "subject", "not_before", "not_after")
ENVELOPE_FIELDS = ("statement", "signature")
STATEMENT_FIELDS = ("_type", "subject", "predicateType", "predicate")
SUBJECT_FIELDS = ("name", "digest")
PREDICATE_FIELDS = ("repository", "workflow", "environment")


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _hexid(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in "0123456789abcdef" for char in value):
        raise ValueError(ERROR)
    return value


def profile():
    """Report the accepted media types and attestation budgets."""
    return {
        "policy": DEFAULT_POLICY,
        "policies": list(POLICIES),
        "statement_type": STATEMENT_TYPE,
        "predicate_type": PREDICATE_TYPE,
        "environments": list(ENVIRONMENTS),
        "max_entries": MAX_ENTRIES,
        "stages": list(STAGES),
    }


def parse_attestation(document):
    """Validate the attestation wrapper and the material skeleton."""
    if not isinstance(document, dict) or set(document) != set(ATTESTATION_FIELDS):
        raise ValueError(ERROR)
    # The proof object speaks a single version: only version 1 is admitted.
    version = _count(document["version"], 1, 1)
    material = document["verification_material"]
    if not isinstance(material, dict) or set(material) != set(MATERIAL_FIELDS):
        raise ValueError(ERROR)
    certificate = material["certificate"]
    if not isinstance(certificate, dict) or set(certificate) != set(CERT_FIELDS):
        raise ValueError(ERROR)
    claims = {
        "issuer": _text(certificate["issuer"], MAX_FILENAME),
        "subject": _text(certificate["subject"], MAX_FILENAME),
        "not_before": _count(certificate["not_before"], 0, MAX_CLOCK),
        "not_after": _count(certificate["not_after"], 0, MAX_CLOCK),
    }
    if claims["not_before"] >= claims["not_after"]:
        raise ValueError(ERROR)
    raw_entries = material["transparency_entries"]
    if not isinstance(raw_entries, list) or not 1 <= len(raw_entries) <= MAX_ENTRIES:
        raise ValueError(ERROR)
    entries = []
    for item in raw_entries:
        if not isinstance(item, dict) or set(item) != {"log_index", "log_id"}:
            raise ValueError(ERROR)
        entries.append(
            {"log_index": _count(item["log_index"], 0, 10**9), "log_id": _hexid(item["log_id"], 64)}
        )
    for index in range(1, len(entries)):
        if entries[index]["log_index"] <= entries[index - 1]["log_index"]:
            raise ValueError(ERROR)
    envelope = document["envelope"]
    if not isinstance(envelope, dict) or set(envelope) != set(ENVELOPE_FIELDS):
        raise ValueError(ERROR)
    return {
        "state": "attestation",
        "stage": "attestation",
        "stages": list(STAGES[:1]),
        "version": version,
        "claims": claims,
        "entries": entries,
        "rawStatement": envelope["statement"],
        "rawSignature": envelope["signature"],
    }


def _decode(value):
    text = _text(value, 10**6)
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError(ERROR)


def decode_envelope(state):
    """Decode the DSSE envelope and validate the statement shape."""
    if state.get("state") != "attestation":
        return state
    body = _decode(state["rawStatement"])
    signature = _decode(state["rawSignature"])
    # An admitted publish signature is a fixed 64-byte (Ed25519) value;
    # a short or padded-to-other-length signature is refused at this stage.
    if len(signature) != SIGNATURE_BYTES:
        raise ValueError(ERROR)
    try:
        statement = json.loads(body.decode("ascii"))
    except (ValueError, UnicodeError):
        raise ValueError(ERROR)
    if not isinstance(statement, dict) or set(statement) != set(STATEMENT_FIELDS):
        raise ValueError(ERROR)
    if statement["_type"] != STATEMENT_TYPE:
        raise ValueError(ERROR)
    subjects = statement["subject"]
    if not isinstance(subjects, list) or len(subjects) != 1:
        raise ValueError(ERROR)
    entry = subjects[0]
    if not isinstance(entry, dict) or set(entry) != set(SUBJECT_FIELDS):
        raise ValueError(ERROR)
    digest = entry["digest"]
    if not isinstance(digest, dict) or set(digest) != {"sha256"}:
        raise ValueError(ERROR)
    subject = {"name": _text(entry["name"], MAX_FILENAME), "sha256": _hexid(digest["sha256"], 64)}
    predicate = statement["predicate"]
    if not isinstance(predicate, dict) or set(predicate) != set(PREDICATE_FIELDS):
        raise ValueError(ERROR)
    return {
        "state": "envelope",
        "stage": "envelope",
        "stages": list(STAGES[:2]),
        "version": state["version"],
        "claims": dict(state["claims"]),
        "entries": [dict(item) for item in state["entries"]],
        "statementType": statement["predicateType"],
        "subject": subject,
        "predicate": {key: _text(predicate[key], MAX_FILENAME) for key in PREDICATE_FIELDS},
        "signature": signature.hex(),
    }


def check_publisher(state, trusted):
    """Match the certificate claims against the trusted publisher."""
    if state.get("state") != "envelope":
        return state
    if not isinstance(trusted, dict) or set(trusted) != {"issuers", "subjects"}:
        raise ValueError(ERROR)
    issuers = trusted["issuers"]
    subjects = trusted["subjects"]
    if not isinstance(issuers, list) or not issuers or not isinstance(subjects, list) or not subjects:
        raise ValueError(ERROR)
    valid_issuers = [_text(item, MAX_FILENAME) for item in issuers]
    valid_subjects = [_text(item, MAX_FILENAME) for item in subjects]
    # Verbatim equality with the registered identities: a different case, an
    # extra suffix segment or an extra prefix is a different identity.
    if state["claims"]["issuer"] not in valid_issuers:
        raise ValueError(ERROR)
    if state["claims"]["subject"] not in valid_subjects:
        raise ValueError(ERROR)
    return {
        "state": "publisher",
        "stage": "publisher",
        "stages": list(STAGES[:3]),
        "version": state["version"],
        "claims": dict(state["claims"]),
        "entries": [dict(item) for item in state["entries"]],
        "statementType": state["statementType"],
        "subject": dict(state["subject"]),
        "predicate": dict(state["predicate"]),
        "issuer": state["claims"]["issuer"],
        "publisher": state["claims"]["subject"],
    }


def check_subject(state, expected):
    """Match the published filename and its sha256 digest."""
    if state.get("state") != "publisher":
        return state
    if not isinstance(expected, dict) or set(expected) != {"filename", "sha256"}:
        raise ValueError(ERROR)
    filename = _text(expected["filename"], MAX_FILENAME)
    digest = _hexid(expected["sha256"], 64)
    # Same name and same digest value as the file offered for publication.
    if state["subject"]["name"] != filename:
        raise ValueError(ERROR)
    if state["subject"]["sha256"] != digest:
        raise ValueError(ERROR)
    return {
        "state": "subject",
        "stage": "subject",
        "stages": list(STAGES[:4]),
        "version": state["version"],
        "claims": dict(state["claims"]),
        "entries": [dict(item) for item in state["entries"]],
        "statementType": state["statementType"],
        "filename": filename,
        "sha256": digest,
        "predicate": dict(state["predicate"]),
        "issuer": state["issuer"],
        "publisher": state["publisher"],
    }


def check_predicate(state, expected):
    """Match the publish predicate fields against the expected project."""
    if state.get("state") != "subject":
        return state
    if not isinstance(expected, dict) or set(expected) != set(PREDICATE_FIELDS):
        raise ValueError(ERROR)
    wanted = {key: _text(expected[key], MAX_FILENAME) for key in PREDICATE_FIELDS}
    # The predicate type admits exactly one fixed value.
    if state["statementType"] != PREDICATE_TYPE:
        raise ValueError(ERROR)
    # The publishing environment only accepts the two registered values.
    if state["predicate"]["environment"] not in ENVIRONMENTS:
        raise ValueError(ERROR)
    # Repository, workflow and environment must each equal the registered one.
    for key in PREDICATE_FIELDS:
        if state["predicate"][key] != wanted[key]:
            raise ValueError(ERROR)
    return {
        "state": "predicate",
        "stage": "predicate",
        "stages": list(STAGES[:5]),
        "version": state["version"],
        "claims": dict(state["claims"]),
        "entries": [dict(item) for item in state["entries"]],
        "filename": state["filename"],
        "sha256": state["sha256"],
        "predicate": dict(state["predicate"]),
        "issuer": state["issuer"],
        "publisher": state["publisher"],
    }


def judge_policy(state, policy=DEFAULT_POLICY, now=0):
    """Judge certificate validity and the publish environment policy."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "predicate":
        return state
    now = _count(now, 0, MAX_CLOCK)
    claims = state["claims"]
    # Too early (before the effective instant) or at/after the expiry instant
    # is refused; only not_before <= now < not_after is valid.
    if now < claims["not_before"] or now >= claims["not_after"]:
        raise ValueError(ERROR)
    environment = state["predicate"]["environment"]
    # The formal release port is "pypi"; "testpypi" is the informal port and
    # is recorded as a deviation under the relaxed policy.
    weak = [] if environment == "pypi" else ["environment"]
    if policy == "strict" and environment != "pypi":
        raise ValueError(ERROR)
    return {
        "state": "judged",
        "stage": "policy",
        "stages": list(STAGES[:6]),
        "policy": policy,
        "filename": state["filename"],
        "sha256": state["sha256"],
        "environment": state["predicate"]["environment"],
        "weak": weak,
    }


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "filename": "",
        "weak": [],
        "digest": "",
    }


def run_attestation(document, expected, trusted, predicate, policy=DEFAULT_POLICY, now=0):
    """Walk attestation, envelope, publisher, subject, predicate, policy and verdict."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = parse_attestation(document)
    except ValueError:
        return _reject("attestation", "malformed_attestation")
    try:
        envelope = decode_envelope(parsed)
    except ValueError:
        return _reject("envelope", "malformed_envelope")
    try:
        publisher = check_publisher(envelope, trusted)
    except ValueError:
        return _reject("publisher", "publisher_denied")
    try:
        subject = check_subject(publisher, expected)
    except ValueError:
        return _reject("subject", "subject_mismatch")
    try:
        checked = check_predicate(subject, predicate)
    except ValueError:
        return _reject("predicate", "predicate_mismatch")
    try:
        judged = judge_policy(checked, policy, now)
    except ValueError:
        return _reject("policy", "policy_denied")
    joined = f"{judged['filename']}={judged['sha256']}={judged['environment']}"
    return {
        "state": "accepted",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "policy": policy,
        "filename": judged["filename"],
        "weak": list(judged["weak"]),
        "digest": hashlib.sha256(joined.encode("ascii")).hexdigest(),
    }