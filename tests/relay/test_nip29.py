import time

import pytest

from pyrelay.nostr.event import EventKind, NostrTag
from pyrelay.nostr.event_builder import EventBuilder
from pyrelay.relay.nip11 import relay_information_document, supported_nips
from pyrelay.relay.nip29 import (
    GROUP_ADMINS,
    GROUP_CREATE_GROUP,
    GROUP_CREATE_INVITE,
    GROUP_DELETE_EVENT,
    GROUP_DELETE_GROUP,
    GROUP_EDIT_METADATA,
    GROUP_JOIN_REQUEST,
    GROUP_LEAVE_REQUEST,
    GROUP_LIVEKIT_PARTICIPANTS,
    GROUP_MEMBERS,
    GROUP_METADATA,
    GROUP_PINNED_EVENTS,
    GROUP_PUT_USER,
    GROUP_REMOVE_USER,
    GROUP_ROLES,
    GROUP_UPDATE_PIN_LIST,
    get_group_id,
    is_group_event,
    validate_group_event,
)
from pyrelay.relay.nip_config import nips_config


@pytest.mark.parametrize(
    "kind,expected",
    [
        (GROUP_PUT_USER, 9000),
        (GROUP_REMOVE_USER, 9001),
        (GROUP_EDIT_METADATA, 9002),
        (GROUP_DELETE_EVENT, 9005),
        (GROUP_CREATE_GROUP, 9007),
        (GROUP_DELETE_GROUP, 9008),
        (GROUP_CREATE_INVITE, 9009),
        (GROUP_UPDATE_PIN_LIST, 9010),
        (GROUP_JOIN_REQUEST, 9021),
        (GROUP_LEAVE_REQUEST, 9022),
        (GROUP_METADATA, 39000),
        (GROUP_ADMINS, 39001),
        (GROUP_MEMBERS, 39002),
        (GROUP_ROLES, 39003),
        (GROUP_LIVEKIT_PARTICIPANTS, 39004),
        (GROUP_PINNED_EVENTS, 39005),
    ],
)
def test_nip29_kind_values(kind, expected):
    assert kind == expected


def test_event_kind_aliases():
    assert EventKind.GroupPutUser == 9000
    assert EventKind.GroupRemoveUser == 9001
    assert EventKind.GroupEditMetadata == 9002
    assert EventKind.GroupMetadata == 39000
    assert EventKind.GroupAdmins == 39001
    assert EventKind.GroupMembers == 39002
    assert EventKind.GroupRoles == 39003
    assert EventKind.GroupJoinRequest == 9021
    assert EventKind.GroupLeaveRequest == 9022


def test_is_group_event():
    builder = EventBuilder.from_generated()

    # User-created group event with h tag
    event = builder.create_event(
        "hello group",
        kind=EventKind(1),
        tags=[NostrTag("h", "my-group-id", [])],
        created_at=int(time.time()),
    )
    assert is_group_event(event) is False  # kind 1 is not a group kind

    # Group management event
    event = builder.create_event(
        "",
        kind=EventKind.GroupPutUser,
        tags=[NostrTag("h", "my-group-id", []), NostrTag("p", "a" * 64, [])],
        created_at=int(time.time()),
    )
    assert is_group_event(event) is True

    # Relay-generated group metadata
    event = builder.create_event(
        "",
        kind=EventKind.GroupMetadata,
        tags=[NostrTag("d", "my-group-id", []), NostrTag("name", "Test Group", [])],
        created_at=int(time.time()),
    )
    assert is_group_event(event) is True


def test_get_group_id_h_tag():
    builder = EventBuilder.from_generated()
    event = builder.create_event(
        "hello group",
        kind=EventKind.GroupPutUser,
        tags=[NostrTag("h", "my-group-id", [])],
        created_at=int(time.time()),
    )
    assert get_group_id(event) == "my-group-id"


def test_get_group_id_d_tag():
    builder = EventBuilder.from_generated()
    event = builder.create_event(
        "",
        kind=EventKind.GroupMetadata,
        tags=[NostrTag("d", "my-group-id", [])],
        created_at=int(time.time()),
    )
    assert get_group_id(event) == "my-group-id"


def test_validate_group_event_user_event_requires_h_tag():
    builder = EventBuilder.from_generated()

    # Missing h tag
    event = builder.create_event(
        "hello",
        kind=EventKind.GroupPutUser,
        tags=[NostrTag("p", "a" * 64, [])],
        created_at=int(time.time()),
    )

    with pytest.raises(Exception, match="missing h tag"):
        validate_group_event(event)


def test_validate_group_event_user_event_with_h_tag():
    builder = EventBuilder.from_generated()
    event = builder.create_event(
        "hello group",
        kind=EventKind.GroupPutUser,
        tags=[NostrTag("h", "my-group-id", []), NostrTag("p", "a" * 64, [])],
        created_at=int(time.time()),
    )
    # Should not raise
    validate_group_event(event)


def test_validate_group_event_relay_event_requires_d_tag():
    builder = EventBuilder.from_generated()

    # Missing d tag
    event = builder.create_event(
        "",
        kind=EventKind.GroupMetadata,
        tags=[NostrTag("name", "Test Group", [])],
        created_at=int(time.time()),
    )

    with pytest.raises(Exception, match="missing d tag"):
        validate_group_event(event)


def test_validate_group_event_relay_event_requires_relay_key():
    builder = EventBuilder.from_generated()
    event = builder.create_event(
        "",
        kind=EventKind.GroupMetadata,
        tags=[NostrTag("d", "my-group-id", [])],
        created_at=int(time.time()),
    )

    # Not a relay key, should raise
    with pytest.raises(Exception, match="relay key"):
        validate_group_event(event, is_relay_key=False)


def test_validate_group_event_relay_event_with_relay_key():
    builder = EventBuilder.from_generated()
    event = builder.create_event(
        "",
        kind=EventKind.GroupMetadata,
        tags=[NostrTag("d", "my-group-id", [])],
        created_at=int(time.time()),
    )
    # Should not raise when is_relay_key=True
    validate_group_event(event, is_relay_key=True)


def test_validate_group_event_join_request():
    builder = EventBuilder.from_generated()
    event = builder.create_event(
        "please let me join",
        kind=EventKind.GroupJoinRequest,
        tags=[NostrTag("h", "my-group-id", []), NostrTag("code", "invite123", [])],
        created_at=int(time.time()),
    )
    validate_group_event(event)


def test_validate_group_event_leave_request():
    builder = EventBuilder.from_generated()
    event = builder.create_event(
        "bye",
        kind=EventKind.GroupLeaveRequest,
        tags=[NostrTag("h", "my-group-id", [])],
        created_at=int(time.time()),
    )
    validate_group_event(event)


def test_nip29_in_supported_nips():
    nips_config.nip_29 = True
    assert 29 in supported_nips()
    nips_config.nip_29 = False
    assert 29 not in supported_nips()


def test_nip11_document_includes_nip29():
    nips_config.nip_29 = True
    doc = relay_information_document()
    assert 29 in doc["supported_nips"]
    assert doc["nip29"] == {"subgroups": True}
    nips_config.nip_29 = False
