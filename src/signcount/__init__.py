"""WebAuthn signature counter monotonicity and clone detection"""

from .counter import (
    STAGES,
    KINDS,
    parse_record,
    classify_authenticator,
    counter_state,
    update_counter,
    detect_clone,
    recover_counter,
    verify_assertion,
)

__all__ = [
    "STAGES",
    "KINDS",
    "parse_record",
    "classify_authenticator",
    "counter_state",
    "update_counter",
    "detect_clone",
    "recover_counter",
    "verify_assertion",
]
