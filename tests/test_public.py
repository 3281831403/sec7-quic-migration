"""Public smoke tests for QUIC connection migration."""

from __future__ import annotations

import pytest

from qumig import (
    AMPLIFICATION_FACTOR,
    PATH_TIMEOUT,
    begin_probe,
    can_send,
    commit_migration,
    handle_path_challenge,
    new_connection,
    receive,
    record_sent,
    validate_path,
)

PEER = ("192.0.2.10", 4433)
NEW = ("192.0.2.11", 4433)
TOKEN = b"\xa1\xb2\xc3\xd4\xe5\xf6\x07\x18"


def fresh(established=False, disable=False):
    return new_connection(
        PEER, established=established, disable_active_migration=disable
    )


def test_amplification_budget_is_three_times_received() -> None:
    state = fresh(established=True)
    begin_probe(state, NEW, TOKEN, 0)
    receive(state, 100)
    assert can_send(state, 3 * 100) is True
    assert can_send(state, 3 * 100 + 1) is False
    record_sent(state, 3 * 100)
    assert can_send(state, 1) is False
    with pytest.raises(ValueError):
        record_sent(state, 1)


def test_challenge_and_response_echo_eight_bytes() -> None:
    state = fresh(established=True)
    frame = begin_probe(state, NEW, TOKEN, 0)
    assert frame == bytes([0x1A]) + TOKEN
    for bad in (b"", TOKEN[:7], TOKEN + b"\x00"):
        with pytest.raises(ValueError):
            begin_probe(fresh(established=True), NEW, bad, 0)
    answer = handle_path_challenge(state, bytes([0x1A]) + TOKEN, 0)
    assert answer == bytes([0x1B]) + TOKEN
    for bad in (bytes([0x1A]) + TOKEN[:7], bytes([0x1B]) + TOKEN):
        with pytest.raises(ValueError):
            handle_path_challenge(state, bad, 0)


def test_validation_needs_the_live_token_inside_the_timeout() -> None:
    state = fresh(established=True)
    begin_probe(state, NEW, TOKEN, 10)
    with pytest.raises(ValueError):
        validate_path(state, bytes([0x1B]) + b"\x00" * 8, 10)
    with pytest.raises(ValueError):
        validate_path(state, bytes([0x1B]) + TOKEN, 10 + PATH_TIMEOUT + 1)
    validate_path(state, bytes([0x1B]) + TOKEN, 10 + PATH_TIMEOUT)
    assert state["validated"] is True
    assert state["phase"] == "validated"


def test_migration_requires_established_and_validated_paths() -> None:
    handshake = fresh()
    rejected = commit_migration(handshake, NEW, 0)
    assert rejected["outcome"] == "rejected"
    assert rejected["reason"] == "handshake"
    state = fresh(established=True)
    begin_probe(state, NEW, TOKEN, 0)
    early = commit_migration(state, NEW, 0)
    assert early["reason"] == "unvalidated"
    assert state["peer"] == PEER
    assert state["migrations"] == 0
    wrong = commit_migration(state, ("192.0.2.99", 4433), 0)
    assert wrong["reason"] == "wrong_path"
    validate_path(state, bytes([0x1B]) + TOKEN, 0)
    moved = commit_migration(state, NEW, 0)
    assert moved["outcome"] == "migrated"
    assert moved["previous"] == PEER
    assert state["peer"] == NEW


def test_migration_policy_and_state_reset() -> None:
    disabled = fresh(established=True, disable=True)
    begin_probe(disabled, NEW, TOKEN, 0)
    validate_path(disabled, bytes([0x1B]) + TOKEN, 0)
    assert commit_migration(disabled, NEW, 0)["reason"] == "disabled"
    assert disabled["peer"] == PEER
    state = fresh(established=True)
    assert commit_migration(state, PEER, 0)["reason"] == "same_path"
    other_port = ("192.0.2.10", 5555)
    begin_probe(state, other_port, TOKEN, 0)
    validate_path(state, bytes([0x1B]) + TOKEN, 0)
    receive(state, 700)
    moved = commit_migration(state, other_port, 0)
    assert moved["outcome"] == "migrated"
    assert moved["previous"] == PEER
    assert state["received"] == 0
    assert state["sent"] == 0
    assert state["congestion_reset"] is True
    assert state["challenge"] is None
    assert state["migrations"] == 1
    assert AMPLIFICATION_FACTOR == 3