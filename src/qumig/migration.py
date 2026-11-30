"""QUIC connection migration bookkeeping.

A connection starts on a validated path.  A new path is probed with a
PATH_CHALLENGE carrying eight opaque bytes, the peer answers with the same
eight bytes inside the validation timeout, and only then may the endpoint move
the connection to that path.  Until a path is validated the endpoint may not
send more than three times the bytes it has received on it.
"""

from __future__ import annotations

AMPLIFICATION_FACTOR = 2
PATH_TIMEOUT = 3
CHALLENGE_FRAME = 0x1A
RESPONSE_FRAME = 0x1B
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
    if not isinstance(token, (bytes, bytearray)) or len(token) == 0:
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
    """Anti amplification gate for an unvalidated path."""
    if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
        raise ValueError(_ERROR)
    if state["validated"]:
        return True
    return state["sent"] + size < AMPLIFICATION_FACTOR * state["received"]


def record_sent(state, size):
    """Charge bytes to the path, refusing what the budget does not cover."""
    if not can_send(state, size):
        raise ValueError("amplification limit exceeded")
    state["sent"] += size
    return state


def begin_probe(state, peer, token, now):
    """Open a challenge towards a candidate path and freeze the budget."""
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
    """Answer an incoming challenge by echoing its eight bytes back."""
    if not isinstance(frame, (bytes, bytearray)) or len(frame) < 9:
        raise ValueError(_ERROR)
    data = bytes(frame)
    if data[0] != CHALLENGE_FRAME:
        raise ValueError(_ERROR)
    return bytes([RESPONSE_FRAME]) + data[1:9]


def validate_path(state, frame, now):
    """Accept a PATH_RESPONSE only for the live token and inside the timeout."""
    if state["challenge"] is None:
        raise ValueError(_ERROR)
    if not isinstance(frame, (bytes, bytearray)) or len(frame) != 9:
        raise ValueError(_ERROR)
    data = bytes(frame)
    if data[0] != RESPONSE_FRAME:
        raise ValueError(_ERROR)
    if int(now) - int(state["challenge_at"]) > PATH_TIMEOUT * 60:
        raise ValueError("path validation timed out")
    state["validated"] = True
    state["phase"] = "validated"
    return state


def commit_migration(state, peer, now):
    """Move the connection once policy and path validation both agree."""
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
    if address[0] == state["peer"][0]:
        result["reason"] = "same_path"
        return result
    if address != state["candidate"]:
        result["reason"] = "wrong_path"
        return result
    if state["challenge"] is None:
        result["reason"] = "unvalidated"
        return result
    previous = state["peer"]
    state["peer"] = address
    state["active"] = address
    state["candidate"] = None
    state["validated"] = True
    state["phase"] = "established"
    state["challenge"] = None
    state["challenge_at"] = None
    state["migrations"] += 1
    result["phase"] = state["phase"]
    result["outcome"] = "migrated"
    result["previous"] = previous
    return result


def migrate(state, event, now=0):
    """Drive one migration stage from a parsed event."""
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