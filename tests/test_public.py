"""Public smoke tests for PyPI publish attestations."""

from __future__ import annotations

import base64
import hashlib
import json

import pytest

from pypiattest import (
    STAGES,
    check_predicate,
    check_publisher,
    check_subject,
    decode_envelope,
    judge_policy,
    parse_attestation,
    profile,
    run_attestation,
)

FILENAME = "demo-1.0.0-py3-none-any.whl"
SHA256 = "a" * 64
SHA256_B = "b" * 64
ISSUER = "https://token.actions.githubusercontent.com"
PUBLISHER = "repo:acme/demo:environment:pypi"
LOGID = "e" * 64
TRUSTED = {"issuers": [ISSUER], "subjects": [PUBLISHER]}
EXPECTED = {"filename": FILENAME, "sha256": SHA256}
PREDICATE = {"repository": "acme/demo", "workflow": "release.yml", "environment": "pypi"}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def statement(filename=FILENAME, digest=SHA256, predicate_type="https://docs.pypi.org/attestations/publish/v1", predicate=None):
    payload = dict(PREDICATE if predicate is None else predicate)
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": filename, "digest": {"sha256": digest}}],
        "predicateType": predicate_type,
        "predicate": payload,
    }


def attestation(
    body=None,
    signature=None,
    version=1,
    issuer=ISSUER,
    publisher=PUBLISHER,
    not_before=0,
    not_after=1000,
    entries=None,
):
    if body is None:
        body = statement()
    if signature is None:
        signature = base64.b64encode(b"s" * 64).decode("ascii")
    if entries is None:
        entries = [{"log_index": 5, "log_id": LOGID}]
    return {
        "version": version,
        "verification_material": {
            "certificate": {
                "issuer": issuer,
                "subject": publisher,
                "not_before": not_before,
                "not_after": not_after,
            },
            "transparency_entries": list(entries),
        },
        "envelope": {
            "statement": base64.b64encode(canonical(body)).decode("ascii"),
            "signature": signature,
        },
    }


def publisher_state(document=None):
    return check_publisher(decode_envelope(parse_attestation(document or attestation())), TRUSTED)


def subject_state(document=None):
    return check_subject(publisher_state(document), EXPECTED)


def predicate_state(document=None):
    return check_predicate(subject_state(document), PREDICATE)


def test_profile_version_and_wrapper():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["predicate_type"] == "https://docs.pypi.org/attestations/publish/v1"
    assert front["max_entries"] == 3

    parsed = parse_attestation(attestation())
    assert parsed["state"] == "attestation" and parsed["stages"] == list(STAGES[:1])
    assert parsed["claims"]["issuer"] == ISSUER

    for bad in (
        attestation(version=2),
        attestation(version=0),
        attestation(not_before=1000, not_after=1000),
        attestation(entries=[]),
        attestation(entries=[{"log_index": 5, "log_id": LOGID}] * 4),
        dict(attestation(), extra="x"),
        {"version": 1},
    ):
        with pytest.raises(ValueError):
            parse_attestation(bad)


def test_envelope_decoding_and_signature():
    state = decode_envelope(parse_attestation(attestation()))
    assert state["state"] == "envelope" and state["stages"] == list(STAGES[:2])
    assert state["subject"] == {"name": FILENAME, "sha256": SHA256}
    assert state["predicate"] == PREDICATE
    assert len(state["signature"]) == 128

    short = attestation(signature=base64.b64encode(b"s" * 32).decode("ascii"))
    with pytest.raises(ValueError):
        decode_envelope(parse_attestation(short))
    with pytest.raises(ValueError):
        decode_envelope(parse_attestation(attestation(body={"a": 1})))
    with pytest.raises(ValueError):
        decode_envelope(parse_attestation(attestation(body=statement(filename=""))))
    with pytest.raises(ValueError):
        decode_envelope(parse_attestation(attestation(body=statement(digest=SHA256.upper()))))
    broken = attestation()
    broken["envelope"]["statement"] = broken["envelope"]["statement"][:8] + "\n" + broken["envelope"]["statement"][8:]
    with pytest.raises(ValueError):
        decode_envelope(parse_attestation(broken))


def test_publisher_identity_is_exact():
    state = decode_envelope(parse_attestation(attestation()))
    checked = check_publisher(state, TRUSTED)
    assert checked["state"] == "publisher" and checked["stages"] == list(STAGES[:3])
    assert checked["issuer"] == ISSUER and checked["publisher"] == PUBLISHER

    for document in (
        attestation(issuer=ISSUER.upper()),
        attestation(issuer=ISSUER + "/x"),
        attestation(publisher="https://evil.example/" + PUBLISHER),
        attestation(publisher=PUBLISHER + ".attacker"),
        attestation(publisher=PUBLISHER.upper()),
    ):
        with pytest.raises(ValueError):
            publisher_state(document)
    with pytest.raises(ValueError):
        check_publisher(state, {"issuers": [ISSUER]})
    with pytest.raises(ValueError):
        check_publisher(state, {"issuers": [], "subjects": [PUBLISHER]})


def test_published_filename_and_digest():
    checked = subject_state()
    assert checked["state"] == "subject" and checked["stages"] == list(STAGES[:4])
    assert checked["filename"] == FILENAME and checked["sha256"] == SHA256

    for document in (
        attestation(body=statement(filename="Demo-1.0.0-py3-none-any.whl")),
        attestation(body=statement(filename="other-1.0.0.tar.gz")),
        attestation(body=statement(digest=SHA256_B)),
        attestation(body=statement(digest=SHA256.upper())),
    ):
        with pytest.raises(ValueError):
            subject_state(document)
    with pytest.raises(ValueError):
        check_subject(publisher_state(), {"filename": FILENAME, "sha256": SHA256[:32]})


def test_predicate_policy_and_verdict():
    state = subject_state()
    checked = check_predicate(state, PREDICATE)
    assert checked["state"] == "predicate" and checked["stages"] == list(STAGES[:5])

    for bad in (
        {"repository": "acme/other", "workflow": "release.yml", "environment": "pypi"},
        {"repository": "acme/demo", "workflow": "other.yml", "environment": "pypi"},
        {"repository": "acme/demo", "workflow": "release.yml", "environment": "dev"},
    ):
        with pytest.raises(ValueError):
            check_predicate(state, bad)
    with pytest.raises(ValueError):
        check_predicate(state, {"repository": "acme/demo"})
    with pytest.raises(ValueError):
        check_predicate(
            subject_state(attestation(body=statement(predicate_type="https://docs.pypi.org/attestations/other/v1"))),
            PREDICATE,
        )

    judged = judge_policy(checked, "strict", now=10)
    assert judged["state"] == "judged" and judged["stages"] == list(STAGES[:6])
    assert judged["weak"] == []
    with pytest.raises(ValueError):
        judge_policy(checked, "relaxed", now=1000)
    with pytest.raises(ValueError):
        judge_policy(checked, "relaxed", now=-1)
    with pytest.raises(ValueError):
        judge_policy(checked, "loose", now=10)

    testpypi = check_predicate(
        subject_state(attestation(body=statement(predicate=dict(PREDICATE, environment="testpypi")))),
        dict(PREDICATE, environment="testpypi"),
    )
    assert judge_policy(testpypi, "relaxed", now=10)["weak"] == ["environment"]
    with pytest.raises(ValueError):
        judge_policy(testpypi, "strict", now=10)

    out = run_attestation(attestation(), EXPECTED, TRUSTED, PREDICATE, "strict", now=10)
    assert out["state"] == "accepted" and out["stages"] == list(STAGES)
    assert out["filename"] == FILENAME and out["weak"] == []
    joined = f"{FILENAME}={SHA256}=pypi"
    assert out["digest"] == hashlib.sha256(joined.encode("ascii")).hexdigest()

    refused = run_attestation(attestation(publisher=PUBLISHER.upper()), EXPECTED, TRUSTED, PREDICATE)
    assert refused["state"] == "rejected" and refused["stage"] == "publisher"
    assert refused["stages"] == list(STAGES[:3])
    assert refused["filename"] == "" and refused["digest"] == ""