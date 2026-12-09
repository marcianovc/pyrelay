"""NIP-29: Relay-based Groups.

Provides validation helpers for group-related events.

See https://github.com/nostr-protocol/nips/blob/master/29.md

Events sent by users to groups MUST have an ``h`` tag with the group id.
Relay-generated group state events (kinds 39000-39005) MUST have a ``d``
tag with the group id and be signed by the relay master key.
"""

from typing import Optional

from pyrelay.nostr.event import EventKind, NostrEvent

# User-created group management events (moderation)
GROUP_PUT_USER = 9000
GROUP_REMOVE_USER = 9001
GROUP_EDIT_METADATA = 9002
GROUP_DELETE_EVENT = 9005
GROUP_CREATE_GROUP = 9007
GROUP_DELETE_GROUP = 9008
GROUP_CREATE_INVITE = 9009
GROUP_UPDATE_PIN_LIST = 9010
GROUP_JOIN_REQUEST = 9021
GROUP_LEAVE_REQUEST = 9022

# Relay-generated group state events
GROUP_METADATA = 39000
GROUP_ADMINS = 39001
GROUP_MEMBERS = 39002
GROUP_ROLES = 39003
GROUP_LIVEKIT_PARTICIPANTS = 39004
GROUP_PINNED_EVENTS = 39005

# User group list (NIP-51 / NIP-29)
GROUP_LIST = 10009


class GroupError(Exception):
    """Raised when a group event fails validation."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def get_group_id(event: NostrEvent) -> Optional[str]:
    """Return the group id from an event.

    For user-created events (kinds 90xx) the group id is in the ``h`` tag.
    For relay-generated state events (kinds 390xx) the group id is in the
    ``d`` tag.
    """
    if event.kind in (
        GROUP_PUT_USER,
        GROUP_REMOVE_USER,
        GROUP_EDIT_METADATA,
        GROUP_DELETE_EVENT,
        GROUP_CREATE_GROUP,
        GROUP_DELETE_GROUP,
        GROUP_CREATE_INVITE,
        GROUP_UPDATE_PIN_LIST,
        GROUP_JOIN_REQUEST,
        GROUP_LEAVE_REQUEST,
    ):
        return event.get_first_tag_value("h")

    if event.kind in (
        GROUP_METADATA,
        GROUP_ADMINS,
        GROUP_MEMBERS,
        GROUP_ROLES,
        GROUP_LIVEKIT_PARTICIPANTS,
        GROUP_PINNED_EVENTS,
    ):
        return event.get_first_tag_value("d")

    return None


def is_group_event(event: NostrEvent) -> bool:
    """Return True if the event is a NIP-29 group event."""
    return event.kind in (
        GROUP_PUT_USER,
        GROUP_REMOVE_USER,
        GROUP_EDIT_METADATA,
        GROUP_DELETE_EVENT,
        GROUP_CREATE_GROUP,
        GROUP_DELETE_GROUP,
        GROUP_CREATE_INVITE,
        GROUP_UPDATE_PIN_LIST,
        GROUP_JOIN_REQUEST,
        GROUP_LEAVE_REQUEST,
        GROUP_METADATA,
        GROUP_ADMINS,
        GROUP_MEMBERS,
        GROUP_ROLES,
        GROUP_LIVEKIT_PARTICIPANTS,
        GROUP_PINNED_EVENTS,
    )


def validate_group_event(event: NostrEvent, *, is_relay_key: bool = False) -> None:
    """Validate a NIP-29 group event.

    - User-created events (kinds 90xx) MUST have an ``h`` tag.
    - Relay-generated state events (kinds 390xx) MUST have a ``d`` tag and
      be signed by the relay master key.
    - Moderation events (kinds 9000-9020) require tag ``h``.
    """
    if not is_group_event(event):
        return

    if event.kind in (
        GROUP_METADATA,
        GROUP_ADMINS,
        GROUP_MEMBERS,
        GROUP_ROLES,
        GROUP_LIVEKIT_PARTICIPANTS,
        GROUP_PINNED_EVENTS,
    ):
        # Relay-generated events: require ``d`` tag and relay signature.
        if not event.get_first_tag_value("d"):
            raise GroupError("invalid: group state event missing d tag")
        if not is_relay_key:
            raise GroupError("invalid: group state event must be signed by relay key")
        return

    # User-created events: require ``h`` tag.
    if not event.get_first_tag_value("h"):
        raise GroupError("invalid: group event missing h tag")
