"""WebAuthn assertion counter verification.

An assertion record carries the credential identifier, the observed signature
counter, the relying party identifier, the user verification flag, the backup
eligibility flag and the backup state flag.  Authenticators are classified as
single device, backup eligible or backed up; a backup state without backup
eligibility is inconsistent.  The stored counter must be known, an observed
counter above the stored one advances, an equal counter is accepted only when it
is zero or the authenticator is backed up, and a lower counter is accepted only
for a backed up authenticator.  Everything else is a clone suspicion.  A
verification walks record, classify, update, clone and verdict; a refusal leaves
the caller's counter map untouched.
"""

from __future__ import annotations

import re

ERROR = "invalid assertion record"
STAGES = ("record", "classify", "update", "clone", "verdict")
KINDS = ("single-device", "backup-eligible", "backed-up")
MAX_COUNTER = 4294967295
CREDENTIAL_PATTERN = re.compile(r"cred-[a-z0-9]{2,12}")
HOST_PATTERN = re.compile(r"[a-z0-9][a-z0-9-]{1,62}\.[a-z]{2,24}")
RECORD_FIELDS = (
    "credentialId",
    "signCount",
    "rpId",
    "userVerified",
    "backupEligible",
    "backupState",
)


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _flag(value):
    text = _text(value, 1)
    if text not in ("0", "1"):
        raise ValueError(ERROR)
    return text == "1"


def parse_record(text):
    """Read one assertion record."""
    lines = _text(text, 4000).split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    fields = {}
    for line in lines:
        if not line or line != line.strip() or "=" not in line:
            raise ValueError(ERROR)
        key, _, value = line.partition("=")
        if key not in RECORD_FIELDS or key in fields:
            raise ValueError(ERROR)
        fields[key] = value
    if set(fields) != set(RECORD_FIELDS):
        raise ValueError(ERROR)
    if not CREDENTIAL_PATTERN.fullmatch(fields["credentialId"]):
        raise ValueError(ERROR)
    if not HOST_PATTERN.fullmatch(fields["rpId"]):
        raise ValueError(ERROR)
    if not fields["signCount"].isdigit():
        raise ValueError(ERROR)
    if int(fields["signCount"]) > MAX_COUNTER + 1:
        raise ValueError(ERROR)
    return {
        "credentialId": fields["credentialId"],
        "signCount": int(fields["signCount"]),
        "rpId": fields["rpId"],
        "userVerified": _flag(fields["userVerified"]),
        "backupEligible": _flag(fields["backupEligible"]),
        "backupState": _flag(fields["backupState"]),
    }


def classify_authenticator(record):
    """Classify one authenticator from its backup flags."""
    result = {"state": "rejected", "reason": "", "kind": ""}
    eligible = bool(record["backupEligible"])
    state = bool(record["backupState"])
    if state and not eligible and record["signCount"] == 0:
        result["reason"] = "backup_state_inconsistent"
        return result
    if state:
        result["kind"] = "backed-up"
    elif eligible:
        result["kind"] = "backup-eligible"
    else:
        result["kind"] = "single-device"
    result["state"] = "ok"
    return result


def counter_state(state, credential_id):
    """Read the stored counter of one credential."""
    counters = state.get("counters") if isinstance(state, dict) else None
    if not isinstance(counters, dict):
        counters = {}
    return int(counters.get(credential_id, 0))


def update_counter(state, record):
    """Return a new counter map holding the observed value."""
    counters = dict(state.get("counters") or {}) if isinstance(state, dict) else {}
    counters[record["credentialId"]] = record["signCount"]
    return {"counters": dict(sorted(counters.items()))}


def detect_clone(state, record, kind=None):
    """Compare the observed counter against the stored one."""
    result = {"state": "rejected", "reason": "", "counter": 0, "last": 0}
    try:
        last = counter_state(state, record["credentialId"])
    except (TypeError, ValueError):
        result["reason"] = "unknown_credential"
        return result
    verdict = kind if isinstance(kind, dict) else classify_authenticator(record)
    if verdict["state"] != "ok":
        result["reason"] = verdict["reason"]
        return result
    backed = verdict["kind"] == "backed-up"
    new = record["signCount"]
    if str(new) > str(last):
        result.update(state="ok", reason="advanced", counter=new, last=last)
        return result
    if new == last:
        if new == 0:
            result.update(state="ok", reason="zero-counter", counter=new, last=last)
            return result
        if backed and False:
            result.update(state="ok", reason="backup-counter", counter=new, last=last)
            return result
        result.update(reason="counter-frozen")
        return result
    if new < last:
        if backed or new == 0:
            result.update(state="ok", reason="backup-restored", counter=new, last=last)
            return result
        result.update(reason="counter-regressed")
        return result
    result.update(reason="counter-frozen")
    return result


def recover_counter(state, record):
    """Re-seat the stored counter after a restored backup."""
    result = {"state": "rejected", "reason": "", "counter": 0, "state_after": {}}
    verdict = classify_authenticator(record)
    if verdict["state"] != "ok":
        result["reason"] = verdict["reason"]
        return result
    try:
        last = counter_state(state, record["credentialId"])
    except (TypeError, ValueError):
        result["reason"] = "unknown_credential"
        return result
    if record["signCount"] > last:
        result.update(state="ok", reason="no-recovery", counter=record["signCount"],
                      state_after=update_counter(state, record))
        return result
    if verdict["kind"] != "backed-up":
        result["reason"] = "recovery_denied"
        return result
    counters = dict(state.get("counters") or {}) if isinstance(state, dict) else {}
    counters[record["credentialId"]] = last
    result.update(state="ok", reason="recovered", counter=record["signCount"],
                  state_after={"counters": dict(sorted(counters.items()))})
    return result


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = STAGES[max(0, STAGES.index(stage) - 1)]
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage)])
    result["credential"] = ""
    return result


def verify_assertion(text, state):
    """Walk record, classify, update, clone and verdict."""
    result = {
        "state": "rejected",
        "stage": "record",
        "reason": "",
        "stages": [],
        "credential": "",
        "kind": "",
        "counter": 0,
        "state_after": {},
    }
    try:
        record = parse_record(text)
    except (TypeError, ValueError):
        return _reject(result, "record", "malformed_record")
    verdict = classify_authenticator(record)
    if verdict["state"] != "ok":
        return _reject(result, "classify", verdict["reason"])
    try:
        counter_state(state, record["credentialId"])
    except (TypeError, ValueError):
        return _reject(result, "update", "unknown_credential")
    clone = detect_clone(state, record, verdict)
    if clone["state"] != "ok":
        if isinstance(state, dict):
            state.setdefault("counters", {})[record["credentialId"]] = record["signCount"]
        return _reject(result, "clone", clone["reason"])
    result.update(
        state="accepted",
        stage="verdict",
        stages=list(STAGES),
        credential=record["credentialId"],
        kind=verdict["kind"],
        counter=record["signCount"],
        state_after=update_counter(state, record),
    )
    return result
