"""QUIC connection migration bookkeeping.

A connection starts on a validated path.  A new path is probed with a
PATH_CHALLENGE carrying exactly eight opaque bytes, the peer answers with the
same eight bytes inside the validation timeout, and only then may the endpoint
move the connection to that path.  Until a path is validated the endpoint may
send no more than three times the bytes it has received on it; sending exactly
three times the received bytes is allowed.

The migration event flow advances through three strict stages: probe,
validation and commit.  Stage functions called out of order raise
``ValueError``; policy rejections at commit time return a rejected result with
a reason and never mutate the state.
"""

from __future__ import annotations

AMPLIFICATION_FACTOR = 3
PATH_TIMEOUT = 3
CHALLENGE_FRAME = 0x1A
RESPONSE_FRAME = 0x1B
TOKEN_SIZE = 8
_ERROR = "invalid migration state"
PHASES = ("handshake", "established", "challenging", "validated")


def _check_peer(peer):
    if not isinstance(peer, (tuple, list)) or len(peer) != 2:
        raise ValueError(_ERROR)
    host, port = peer
    if not isinstance(host, str) or not host:
        raise ValueError(_ERROR)
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise ValueError(_ERROR)
    return (host, port)


def _check_token(token):
    if not isinstance(token, (bytes, bytearray)) or len(token) != TOKEN_SIZE:
        raise ValueError(_ERROR)
    return bytes(token)


def new_connection(peer, established=False, disable_active_migration=False):
    """Create the connection state for the first, already valid path."""
    address = _check_peer(peer)
    return {
        "peer": address,
        "active": address,
        "candidate": None,
        "validated": True,
        "phase": "established" if established else "handshake",
        "received": 0,
        "sent": 0,
        "challenge": None,
        "challenge_at": None,
        "congestion_reset": False,
        "disable_active_migration": bool(disable_active_migration),
        "migrations": 0,
    }


def receive(state, size):
    """Account for bytes received on the path currently in use."""
    if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
        raise ValueError(_ERROR)
    state["received"] += size
    return state


def can_send(state, size):
    """Anti amplification gate for an unvalidated path.

    The budget is three times the received bytes and sending exactly the
    budget is permitted; one byte more is refused.
    """
    if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
        raise ValueError(_ERROR)
    if state["validated"]:
        return True
    return state["sent"] + size <= AMPLIFICATION_FACTOR * state["received"]


def record_sent(state, size):
    """Charge bytes to the path, refusing what the budget does not cover."""
    if not can_send(state, size):
        raise ValueError("amplification limit exceeded")
    state["sent"] += size
    return state


def begin_probe(state, peer, token, now):
    """Open a challenge towards a candidate path and freeze the budget.

    Probing is the first migration stage and is only legal once the
    handshake has finished.  Re-probing from any other stage is a state
    error; the endpoint cannot leave the handshake or skip validation.
    """
    if state["phase"] != "established":
        raise ValueError(_ERROR)
    address = _check_peer(peer)
    fresh = _check_token(token)
    if address == state["peer"]:
        raise ValueError("candidate path is the current path")
    state["candidate"] = address
    state["challenge"] = fresh
    state["challenge_at"] = int(now)
    state["validated"] = False
    state["received"] = 0
    state["sent"] = 0
    state["phase"] = "challenging"
    return bytes([CHALLENGE_FRAME]) + fresh


def handle_path_challenge(state, frame, now):
    """Answer an incoming challenge by echoing its eight bytes back.

    A challenge frame is one frame-type byte followed by exactly eight
    token bytes; anything shorter, longer or of another type is rejected.
    """
    if not isinstance(frame, (bytes, bytearray)) or len(frame) != TOKEN_SIZE + 1:
        raise ValueError(_ERROR)
    data = bytes(frame)
    if data[0] != CHALLENGE_FRAME:
        raise ValueError(_ERROR)
    return bytes([RESPONSE_FRAME]) + data[1:TOKEN_SIZE + 1]


def validate_path(state, frame, now):
    """Accept a PATH_RESPONSE only for the live token and inside the timeout.

    Validation is the second migration stage: it requires an outstanding
    challenge, a well-formed nine-byte response frame echoing the exact
    challenge token, and arrival no more than ``PATH_TIMEOUT`` time units
    after the probe.  A forged or late response is refused and leaves the
    state untouched so a stale probe can never be reused.
    """
    if state["challenge"] is None or state["phase"] != "challenging":
        raise ValueError(_ERROR)
    if not isinstance(frame, (bytes, bytearray)) or len(frame) != TOKEN_SIZE + 1:
        raise ValueError(_ERROR)
    data = bytes(frame)
    if data[0] != RESPONSE_FRAME:
        raise ValueError(_ERROR)
    if data[1:TOKEN_SIZE + 1] != state["challenge"]:
        raise ValueError(_ERROR)
    if int(now) - int(state["challenge_at"]) > PATH_TIMEOUT:
        raise ValueError("path validation timed out")
    state["validated"] = True
    state["phase"] = "validated"
    return state


def commit_migration(state, peer, now):
    """Move the connection once policy and path validation both agree.

    The required conditions, checked in order, are: the handshake has
    completed, active migration is not disabled, the target differs from
    the current path, the target is the probed candidate, and that
    candidate has been validated.  A failed check yields a rejected result
    carrying the reason and changes nothing.  On success the path-local
    counters are zeroed, congestion state is marked reset, probe state is
    cleared, the migration count advances and the old path is returned as
    the previous path.
    """
    address = _check_peer(peer)
    result = {
        "phase": state["phase"],
        "outcome": "rejected",
        "reason": "",
        "previous": None,
    }
    if state["phase"] == "handshake":
        result["reason"] = "handshake"
        return result
    if state["disable_active_migration"]:
        result["reason"] = "disabled"
        return result
    if address == state["peer"]:
        result["reason"] = "same_path"
        return result
    if address != state["candidate"]:
        result["reason"] = "wrong_path"
        return result
    if state["phase"] != "validated":
        result["reason"] = "unvalidated"
        return result
    previous = state["peer"]
    state["peer"] = address
    state["active"] = address
    state["candidate"] = None
    state["validated"] = True
    state["phase"] = "established"
    state["received"] = 0
    state["sent"] = 0
    state["congestion_reset"] = True
    state["challenge"] = None
    state["challenge_at"] = None
    state["migrations"] += 1
    result["phase"] = state["phase"]
    result["outcome"] = "migrated"
    result["previous"] = previous
    return result


def migrate(state, event, now=0):
    """Drive one migration stage from a parsed event.

    Events must follow the probe, validation, commit progression; the
    underlying stage functions raise ``ValueError`` for any operation
    outside its stage.  Commit-time policy failures are reported as
    rejected results instead of exceptions.
    """
    if not isinstance(event, dict):
        raise ValueError(_ERROR)
    kind = event.get("type")
    if kind == "packet":
        receive(state, event["size"])
        return {"phase": state["phase"], "outcome": "received", "reason": ""}
    if kind == "probe":
        frame = begin_probe(state, event["peer"], event["token"], now)
        return {
            "phase": state["phase"],
            "outcome": "challenged",
            "reason": "",
            "frame": frame,
        }
    if kind == "challenge":
        frame = handle_path_challenge(state, event["frame"], now)
        return {
            "phase": state["phase"],
            "outcome": "responded",
            "reason": "",
            "frame": frame,
        }
    if kind == "response":
        validate_path(state, event["frame"], now)
        return {"phase": state["phase"], "outcome": "validated", "reason": ""}
    if kind == "attempt":
        return commit_migration(state, event["peer"], now)
    raise ValueError(_ERROR)
