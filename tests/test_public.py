"""Public smoke tests for WebAuthn signature counters."""

from __future__ import annotations

import pytest

from signcount import (
    STAGES,
    classify_authenticator,
    counter_state,
    detect_clone,
    parse_record,
    recover_counter,
    update_counter,
    verify_assertion,
)

RECORD = (
    "credentialId=cred-a1\n"
    "signCount=42\n"
    "rpId=example.org\n"
    "userVerified=1\n"
    "backupEligible=0\n"
    "backupState=0\n"
)
STATE = {"counters": {"cred-a1": 42}}


def _record(**over):
    fields = {
        "credentialId": "cred-a1",
        "signCount": "42",
        "rpId": "example.org",
        "userVerified": "1",
        "backupEligible": "0",
        "backupState": "0",
    }
    fields.update(over)
    return "".join("%s=%s\n" % (key, fields[key]) for key in (
        "credentialId", "signCount", "rpId", "userVerified",
        "backupEligible", "backupState"))


def _state(counter):
    return {"counters": {"cred-a1": counter}}


def test_record_shape_and_counter_bounds() -> None:
    record = parse_record(RECORD)
    assert record["signCount"] == 42
    assert record["userVerified"] is True
    assert record["backupEligible"] is False
    assert parse_record(_record(signCount="4294967295"))["signCount"] == 4294967295
    with pytest.raises(ValueError):
        parse_record(_record(signCount="4294967296"))
    with pytest.raises(ValueError):
        parse_record(_record(signCount="-1"))
    with pytest.raises(ValueError):
        parse_record(_record(signCount="42.0"))
    with pytest.raises(ValueError):
        parse_record(_record(userVerified="true"))
    with pytest.raises(ValueError):
        parse_record(_record(credentialId="CRED-A1"))
    with pytest.raises(ValueError):
        parse_record(_record() + "extra=1\n")


def test_classification_of_backup_flags() -> None:
    assert classify_authenticator(parse_record(RECORD))["kind"] == "single-device"
    eligible = classify_authenticator(parse_record(_record(backupEligible="1")))
    assert eligible["kind"] == "backup-eligible"
    backed = classify_authenticator(parse_record(
        _record(backupEligible="1", backupState="1")))
    assert backed["kind"] == "backed-up"
    broken = classify_authenticator(parse_record(
        _record(signCount="42", backupEligible="0", backupState="1")))
    assert broken["state"] == "rejected"
    assert broken["reason"] == "backup_state_inconsistent"


def test_counter_advance_equal_and_regression() -> None:
    doc = parse_record(_record(signCount="10"))
    assert detect_clone(_state(9), doc)["reason"] == "advanced"
    assert detect_clone(_state(10), doc)["reason"] == "counter-frozen"
    zero = parse_record(_record(signCount="0"))
    assert detect_clone(_state(0), zero)["reason"] == "zero-counter"
    backed = parse_record(_record(signCount="10", backupEligible="1", backupState="1"))
    assert detect_clone(_state(10), backed)["reason"] == "backup-counter"
    lowered = parse_record(_record(signCount="4", backupEligible="1", backupState="1"))
    assert detect_clone(_state(9), lowered)["reason"] == "backup-restored"
    reset = parse_record(_record(signCount="0"))
    assert detect_clone(_state(5), reset)["reason"] == "counter-regressed"


def test_state_mapping_and_recovery() -> None:
    assert counter_state(STATE, "cred-a1") == 42
    with pytest.raises(ValueError):
        counter_state(STATE, "cred-z9")
    with pytest.raises(ValueError):
        counter_state({}, "cred-a1")
    before = {"counters": {"cred-a1": 42}}
    after = update_counter(before, parse_record(_record(signCount="43")))
    assert after == {"counters": {"cred-a1": 43}}
    assert before == {"counters": {"cred-a1": 42}}
    restored = parse_record(_record(signCount="7", backupEligible="1", backupState="1"))
    recovered = recover_counter(_state(42), restored)
    assert recovered["reason"] == "recovered"
    assert recovered["state_after"] == {"counters": {"cred-a1": 7}}
    denied = recover_counter(_state(42), parse_record(_record(signCount="7")))
    assert denied["reason"] == "recovery_denied"


def test_full_walk_and_rollback() -> None:
    state = _state(42)
    accepted = verify_assertion(_record(signCount="43"), state)
    assert accepted["state"] == "accepted"
    assert accepted["stage"] == "verdict"
    assert accepted["stages"] == list(STAGES)
    assert accepted["kind"] == "single-device"
    assert accepted["counter"] == 43
    assert accepted["state_after"] == {"counters": {"cred-a1": 43}}
    assert state == {"counters": {"cred-a1": 42}}
    frozen_state = _state(42)
    frozen = verify_assertion(_record(signCount="42"), frozen_state)
    assert frozen["stage"] == "clone"
    assert frozen["reason"] == "counter-frozen"
    assert frozen["stages"] == ["record", "classify", "update", "clone"]
    assert frozen["counter"] == 0
    assert frozen["kind"] == ""
    assert frozen["credential"] == ""
    assert frozen["state_after"] == {}
    assert frozen_state == {"counters": {"cred-a1": 42}}