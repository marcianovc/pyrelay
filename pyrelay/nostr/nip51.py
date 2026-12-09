"""NIP-51: Lists.

Defines kinds and helpers for Nostr lists. Lists allow users to create
collections of references to anything (users, events, relays, etc.), which
can be public (in tags) or private (NIP-44 encrypted content).

Standard lists are replaceable events (one per kind per user).
Sets are addressable events (multiple per kind, distinguished by a ``d`` tag).

See https://github.com/nostr-protocol/nips/blob/master/51.md
"""

from typing import Optional

from pyrelay.nostr.event import EventKind, NostrEvent

# Standard lists (replaceable, one per user per kind)
MUTE_LIST = 10000
PINNED_NOTES = 10001
READ_WRITE_RELAYS = 10002
BOOKMARKS = 10003
COMMUNITIES = 10004
PUBLIC_CHATS = 10005
BLOCKED_RELAYS = 10006
SEARCH_RELAYS = 10007
PROFILE_BADGES = 10008
SIMPLE_GROUPS = 10009  # also NIP-29
RELAY_FEEDS = 10012
PRIVATE_RELAYS = 10013
INTERESTS = 10015
GIT_AUTHORS = 10017
GIT_REPOSITORIES = 10018
MEDIA_FOLLOWS = 10020
FAVORITE_FOLLOW_SETS = 10021
SUBSCRIBED_MUTE_SETS = 10026
EMOJIS = 10030
DM_RELAYS = 10050
FAVORITE_PODCASTS = 10054
AUTHORED_PODCASTS = 10064
GOOD_WIKI_AUTHORS = 10101
GOOD_WIKI_RELAYS = 10102
SLASH_COMMANDS = 10992

# Sets (addressable, multiple per user with d tag)
FOLLOW_SETS = 30000
RELAY_SETS = 30002
BOOKMARK_SETS = 30003
CURATION_SETS = 30004
CURATION_SETS_VIDEOS = 30005
CURATION_SETS_PICTURES = 30006
KIND_MUTE_SETS = 30007
BADGE_SETS = 30008
INTEREST_SETS = 30015
MUTE_SETS = 30029
EMOJI_SETS = 30030
RELEASE_ARTIFACT_SETS = 30063
APP_CURATION_SETS = 30267
CALENDAR = 31924
STARTER_PACKS = 39089
MEDIA_STARTER_PACKS = 39092

# All NIP-51 kinds
STANDARD_LIST_KINDS = frozenset(
    {
        MUTE_LIST,
        PINNED_NOTES,
        READ_WRITE_RELAYS,
        BOOKMARKS,
        COMMUNITIES,
        PUBLIC_CHATS,
        BLOCKED_RELAYS,
        SEARCH_RELAYS,
        PROFILE_BADGES,
        SIMPLE_GROUPS,
        RELAY_FEEDS,
        PRIVATE_RELAYS,
        INTERESTS,
        GIT_AUTHORS,
        GIT_REPOSITORIES,
        MEDIA_FOLLOWS,
        FAVORITE_FOLLOW_SETS,
        SUBSCRIBED_MUTE_SETS,
        EMOJIS,
        DM_RELAYS,
        FAVORITE_PODCASTS,
        AUTHORED_PODCASTS,
        GOOD_WIKI_AUTHORS,
        GOOD_WIKI_RELAYS,
        SLASH_COMMANDS,
    }
)

SET_KINDS = frozenset(
    {
        FOLLOW_SETS,
        RELAY_SETS,
        BOOKMARK_SETS,
        CURATION_SETS,
        CURATION_SETS_VIDEOS,
        CURATION_SETS_PICTURES,
        KIND_MUTE_SETS,
        BADGE_SETS,
        INTEREST_SETS,
        MUTE_SETS,
        EMOJI_SETS,
        RELEASE_ARTIFACT_SETS,
        APP_CURATION_SETS,
        CALENDAR,
        STARTER_PACKS,
        MEDIA_STARTER_PACKS,
    }
)

ALL_LIST_KINDS = STANDARD_LIST_KINDS | SET_KINDS


class ListError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def is_standard_list_kind(kind: int) -> bool:
    return int(kind) in STANDARD_LIST_KINDS


def is_set_kind(kind: int) -> bool:
    return int(kind) in SET_KINDS


def is_list_kind(kind: int) -> bool:
    return int(kind) in ALL_LIST_KINDS


def get_list_id(event: NostrEvent) -> Optional[str]:
    """Return the list identifier for a NIP-51 event.

    For standard lists there is no ``d`` tag (single list per user).
    For sets, the ``d`` tag identifies the specific set.
    """
    if not is_list_kind(event.kind):
        return None

    if is_set_kind(event.kind):
        return event.get_first_tag_value("d")

    return None


def validate_list_event(event: NostrEvent) -> None:
    """Validate a NIP-51 list event.

    - Sets (kinds 300xx/390xx) MUST have a ``d`` tag.
    - Standard lists must NOT have a ``d`` tag (replaceable, single list).
    """
    if not is_list_kind(event.kind):
        return

    if is_set_kind(event.kind):
        if not event.get_first_tag_value("d"):
            raise ListError("invalid: list set missing d tag")
    else:
        # Standard lists are replaceable: a d tag would make them addressable,
        # which contradicts the "one per user per kind" rule.
        if event.get_first_tag_value("d"):
            raise ListError("invalid: standard list must not have d tag")
