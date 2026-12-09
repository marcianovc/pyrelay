import time

import pytest

from pyrelay.nostr.event import EventKind, NostrTag
from pyrelay.nostr.event_builder import EventBuilder
from pyrelay.nostr.nip51 import (
    ALL_LIST_KINDS,
    SET_KINDS,
    STANDARD_LIST_KINDS,
    get_list_id,
    is_list_kind,
    is_set_kind,
    is_standard_list_kind,
    validate_list_event,
)
from pyrelay.relay.nip11 import relay_information_document, supported_nips
from pyrelay.relay.nip_config import nips_config


@pytest.mark.parametrize(
    "kind,expected",
    [
        (10000, True),  # MuteList
        (10001, True),  # PinnedNotes
        (10002, True),  # ReadWriteRelays
        (10003, True),  # Bookmarks
        (10004, True),  # Communities
        (10005, True),  # PublicChats
        (10006, True),  # BlockedRelays
        (10007, True),  # SearchRelays
        (10008, True),  # ProfileBadges
        (10009, True),  # SimpleGroups
        (10012, True),  # RelayFeeds
        (10013, True),  # PrivateRelays
        (10015, True),  # Interests
        (10017, True),  # GitAuthors
        (10018, True),  # GitRepositories
        (10020, True),  # MediaFollows
        (10021, True),  # FavoriteFollowSets
        (10026, True),  # SubscribedMuteSets
        (10030, True),  # Emojis
        (10050, True),  # DMRelays
        (10054, True),  # FavoritePodcasts
        (10064, True),  # AuthoredPodcasts
        (10101, True),  # GoodWikiAuthors
        (10102, True),  # GoodWikiRelays
        (10992, True),  # SlashCommands
        (30000, True),  # FollowSets
        (30002, True),  # RelaySets
        (30003, True),  # BookmarkSets
        (30004, True),  # CurationSets
        (30005, True),  # CurationSetsVideos
        (30006, True),  # CurationSetsPictures
        (30007, True),  # KindMuteSets
        (30008, True),  # BadgeSets
        (30015, True),  # InterestSets
        (30029, True),  # MuteSets
        (30030, True),  # EmojiSets
        (30063, True),  # ReleaseArtifactSets
        (30267, True),  # AppCurationSets
        (31924, True),  # Calendar
        (39089, True),  # StarterPacks
        (39092, True),  # MediaStarterPacks
        (1, False),  # TextNote - not a list
        (3, False),  # ContactList - not a NIP-51 list (NIP-02)
    ],
)
def test_is_list_kind(kind, expected):
    assert is_list_kind(kind) is expected


def test_standard_list_kinds():
    for kind in STANDARD_LIST_KINDS:
        assert is_standard_list_kind(kind) is True
        assert is_set_kind(kind) is False


def test_set_kinds():
    for kind in SET_KINDS:
        assert is_set_kind(kind) is True
        assert is_standard_list_kind(kind) is False


def test_all_list_kinds():
    assert ALL_LIST_KINDS == STANDARD_LIST_KINDS | SET_KINDS


def test_event_kind_aliases():
    assert EventKind.MuteList == 10000
    assert EventKind.PinnedNotes == 10001
    assert EventKind.ReadWriteRelays == 10002
    assert EventKind.Bookmarks == 10003
    assert EventKind.Communities == 10004
    assert EventKind.PublicChats == 10005
    assert EventKind.BlockedRelays == 10006
    assert EventKind.SearchRelays == 10007
    assert EventKind.ProfileBadges == 10008
    assert EventKind.GroupList == 10009  # also SimpleGroups alias
    assert EventKind.RelayFeeds == 10012
    assert EventKind.PrivateRelays == 10013
    assert EventKind.Interests == 10015
    assert EventKind.GitAuthors == 10017
    assert EventKind.GitRepositories == 10018
    assert EventKind.MediaFollows == 10020
    assert EventKind.FavoriteFollowSets == 10021
    assert EventKind.SubscribedMuteSets == 10026
    assert EventKind.Emojis == 10030
    assert EventKind.DMRelays == 10050
    assert EventKind.FavoritePodcasts == 10054
    assert EventKind.AuthoredPodcasts == 10064
    assert EventKind.GoodWikiAuthors == 10101
    assert EventKind.GoodWikiRelays == 10102
    assert EventKind.SlashCommands == 10992
    assert EventKind.FollowSets == 30000
    assert EventKind.RelaySets == 30002
    assert EventKind.BookmarkSets == 30003
    assert EventKind.CurationSets == 30004
    assert EventKind.CurationSetsVideos == 30005
    assert EventKind.CurationSetsPictures == 30006
    assert EventKind.KindMuteSets == 30007
    assert EventKind.BadgeSets == 30008
    assert EventKind.InterestSets == 30015
    assert EventKind.MuteSets == 30029
    assert EventKind.EmojiSets == 30030
    assert EventKind.ReleaseArtifactSets == 30063
    assert EventKind.AppCurationSets == 30267
    assert EventKind.Calendar == 31924
    assert EventKind.StarterPacks == 39089
    assert EventKind.MediaStarterPacks == 39092


def test_get_list_id_standard_list_returns_none():
    builder = EventBuilder.from_generated()
    event = builder.create_event(
        "mute list content",
        kind=EventKind.MuteList,
        tags=[NostrTag("p", "a" * 64, [])],
        created_at=int(time.time()),
    )
    assert get_list_id(event) is None


def test_get_list_id_set_returns_d_tag():
    builder = EventBuilder.from_generated()
    event = builder.create_event(
        "curation set content",
        kind=EventKind.CurationSets,
        tags=[
            NostrTag("d", "my-curation-set", []),
            NostrTag("a", "30023:abc:def", []),
        ],
        created_at=int(time.time()),
    )
    assert get_list_id(event) == "my-curation-set"


def test_validate_standard_list_without_d_tag():
    builder = EventBuilder.from_generated()
    event = builder.create_event(
        "mute list",
        kind=EventKind.MuteList,
        tags=[NostrTag("p", "a" * 64, [])],
        created_at=int(time.time()),
    )
    # Should not raise
    validate_list_event(event)


def test_validate_set_without_d_tag_raises():
    builder = EventBuilder.from_generated()
    event = builder.create_event(
        "curation set",
        kind=EventKind.CurationSets,
        tags=[NostrTag("a", "30023:abc:def", [])],
        created_at=int(time.time()),
    )

    with pytest.raises(Exception, match="missing d tag"):
        validate_list_event(event)


def test_validate_standard_list_with_d_tag_raises():
    builder = EventBuilder.from_generated()
    event = builder.create_event(
        "mute list",
        kind=EventKind.MuteList,
        tags=[
            NostrTag("d", "should-not-have-d", []),
            NostrTag("p", "a" * 64, []),
        ],
        created_at=int(time.time()),
    )

    with pytest.raises(Exception, match="must not have d tag"):
        validate_list_event(event)


def test_validate_set_with_d_tag():
    builder = EventBuilder.from_generated()
    event = builder.create_event(
        "curation set",
        kind=EventKind.CurationSets,
        tags=[
            NostrTag("d", "my-set", []),
            NostrTag("title", "My Set", []),
            NostrTag("a", "30023:abc:def", []),
        ],
        created_at=int(time.time()),
    )
    validate_list_event(event)


def test_validate_non_list_event():
    builder = EventBuilder.from_generated()
    event = builder.create_event(
        "hello world",
        kind=EventKind.TextNote,
        tags=[],
        created_at=int(time.time()),
    )
    # Should not raise - not a list event
    validate_list_event(event)


def test_nip51_in_supported_nips():
    nips_config.nip_51 = True
    assert 51 in supported_nips()
    nips_config.nip_51 = False
    assert 51 not in supported_nips()


def test_nip11_document_includes_nip51():
    nips_config.nip_51 = True
    doc = relay_information_document()
    assert 51 in doc["supported_nips"]
    nips_config.nip_51 = False
