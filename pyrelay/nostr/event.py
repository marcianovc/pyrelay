import enum
import json
from hashlib import sha256
from typing import Any, Collection, Mapping, Optional, Self, TypeAlias

import attr
import secp256k1

JSONValues: TypeAlias = (
    Mapping[str, "JSONValues"]
    | Collection["JSONValues"]
    | str
    | int
    | float
    | bool
    | None
)

EventId: TypeAlias = str  # <32-bytes sha256 of the the serialized event data>
PubKey: TypeAlias = str  # <32-bytes hex-encoded public key of the event creator>,
URL: TypeAlias = str

KINDS: dict[str, range | int] = {
    "Metadata": 0,  # nip  1,5
    "TextNote": 1,  # nip  1
    "RecommendRelay": 2,  # nip  1
    "ContactList": 3,  # nip 2
    "EncryptedDirectMessage": 4,  # nip 4
    "EventDeletion": 5,  # nip 9
    "Repost": 6,  # nip 18
    "Reaction": 7,  # nip 25
    # NIP-94 file metadata
    "FileMetadata": 1063,  # nip 94
    # NIP-17 / NIP-59 private direct messages
    "Seal": 13,  # nip 59
    "PrivateDirectMessage": 14,  # nip 17
    "PrivateFileMessage": 15,  # nip 17
    "GiftWrap": 1059,  # nip 17, nip 59
    "EphemeralGiftWrap": 21059,  # nip 59
    # NIP-42 client authentication
    "Auth": 22242,  # nip 42
    # BUD-11 Blossom authorization
    "BlossomAuth": 24242,  # BUD-11
    # NIP-98 HTTP authorization
    "HttpAuth": 27235,  # nip 98
    # NIP-62 request to vanish
    "VanishRequest": 62,  # nip 62
    # BUD-03 Blossom server list
    "BlossomServerList": 10063,  # BUD-03
    # NIP-03 OpenTimestamps Attestation
    "OpenTimestampsAttestation": 1040,  # nip 03
    # NIP-29 Relay-based Groups - user management events
    "GroupPutUser": 9000,  # nip 29
    "GroupRemoveUser": 9001,  # nip 29
    "GroupEditMetadata": 9002,  # nip 29
    "GroupDeleteEvent": 9005,  # nip 29
    "GroupCreateGroup": 9007,  # nip 29
    "GroupDeleteGroup": 9008,  # nip 29
    "GroupCreateInvite": 9009,  # nip 29
    "GroupUpdatePinList": 9010,  # nip 29
    "GroupJoinRequest": 9021,  # nip 29
    "GroupLeaveRequest": 9022,  # nip 29
    # NIP-29 Relay-based Groups - relay-generated state events
    "GroupMetadata": 39000,  # nip 29
    "GroupAdmins": 39001,  # nip 29
    "GroupMembers": 39002,  # nip 29
    "GroupRoles": 39003,  # nip 29
    "GroupLivekitParticipants": 39004,  # nip 29
    "GroupPinnedEvents": 39005,  # nip 29
    # NIP-51/NIP-29 user group list
    "GroupList": 10009,  # nip 51, nip 29
    # NIP-51 Lists - standard lists (replaceable, one per user)
    "MuteList": 10000,  # nip 51
    "PinnedNotes": 10001,  # nip 51
    "ReadWriteRelays": 10002,  # nip 51
    "Bookmarks": 10003,  # nip 51
    "Communities": 10004,  # nip 51
    "PublicChats": 10005,  # nip 51
    "BlockedRelays": 10006,  # nip 51
    "SearchRelays": 10007,  # nip 51
    "ProfileBadges": 10008,  # nip 51
    "RelayFeeds": 10012,  # nip 51
    "PrivateRelays": 10013,  # nip 51
    "Interests": 10015,  # nip 51
    "GitAuthors": 10017,  # nip 51
    "GitRepositories": 10018,  # nip 51
    "MediaFollows": 10020,  # nip 51
    "FavoriteFollowSets": 10021,  # nip 51
    "SubscribedMuteSets": 10026,  # nip 51
    "Emojis": 10030,  # nip 51
    "DMRelays": 10050,  # nip 51
    "FavoritePodcasts": 10054,  # nip 51
    "AuthoredPodcasts": 10064,  # nip 51
    "GoodWikiAuthors": 10101,  # nip 51
    "GoodWikiRelays": 10102,  # nip 51
    "SlashCommands": 10992,  # nip 51
    # NIP-51 Lists - sets (addressable, multiple per user with d tag)
    "FollowSets": 30000,  # nip 51
    "RelaySets": 30002,  # nip 51
    "BookmarkSets": 30003,  # nip 51
    "CurationSets": 30004,  # nip 51
    "CurationSetsVideos": 30005,  # nip 51
    "CurationSetsPictures": 30006,  # nip 51
    "KindMuteSets": 30007,  # nip 51
    "BadgeSets": 30008,  # nip 51
    "InterestSets": 30015,  # nip 51
    "MuteSets": 30029,  # nip 51
    "EmojiSets": 30030,  # nip 51
    "ReleaseArtifactSets": 30063,  # nip 51
    "AppCurationSets": 30267,  # nip 51
    "Calendar": 31924,  # nip 51
    "StarterPacks": 39089,  # nip 51
    "MediaStarterPacks": 39092,  # nip 51
    # Channels
    "ChannelCreation": 40,  # nip 28
    "ChannelMetadata": 41,  # nip 28
    "ChannelMessage": 42,  # nip 28
    "ChannelHideMessage": 43,  # nip 28
    "ChannelMuteUser": 44,  # nip 28
    # Reserved
    "Replaceable": range(10000, 20000),
    "Ephemeral": range(20000, 30000),
    "Addressable": range(30000, 40000),
}


def is_ephemeral(kind: int) -> bool:
    """NIP-01: kinds in [20000, 30000) are ephemeral and must not be stored."""
    return 20000 <= int(kind) < 30000


def is_replaceable(kind: int) -> bool:
    """NIP-01: kinds 0, 3 and [10000, 20000) are replaceable."""
    kind = int(kind)
    return kind in (0, 3) or 10000 <= kind < 20000


def is_addressable(kind: int) -> bool:
    """NIP-01: kinds in [30000, 40000) are addressable by their d tag."""
    return 30000 <= int(kind) < 40000


def range_dict(d: dict[str, range | int]) -> dict[str, int]:
    new: dict[str, int] = {}
    for key, value in d.items():
        if isinstance(value, range):
            new |= {f"{key}_{v}": v for v in value}
        else:
            new[key] = value

    return new


EventKind = enum.IntEnum("EventKind", range_dict(KINDS))  # type: ignore


def filter_none(attribute: attr.Attribute, value: Any) -> bool:
    return value is not None


@attr.s(auto_attribs=True)
class NostrDataType:
    def serialize(self) -> JSONValues:
        """
        Each datatype should be able to covert into object that can be jsonify
        """

    @classmethod
    def deserialize(cls, **kwargs) -> Self:  # type: ignore
        """
        Each datatype should be able to loaded data into the relevant object
        """
        return cls(**kwargs)

    def dict(self) -> dict:
        return attr.asdict(self, filter=filter_none)


@attr.s(auto_attribs=True)
class NostrTag(NostrDataType):
    type: str
    key: str
    extra: list[str]

    def serialize(self) -> JSONValues:
        return [self.type, self.key] + (self.extra or [])

    def __iter__(self):
        return iter(self.serialize())


def sign_event_id(event_id: EventId, private_key_hex: str) -> str:
    private_key = secp256k1.PrivateKey(bytes.fromhex(private_key_hex))
    sig = private_key.schnorr_sign(bytes.fromhex(event_id), bip340tag=None, raw=True)
    return sig.hex()


def calc_event_id(
    public_key: PubKey, created_at: int, kind_number: int, tags: list, content: str
) -> str:
    data = [0, public_key, created_at, kind_number, tags, content]
    data_str = json.dumps(data, separators=(",", ":"), ensure_ascii=False)
    return sha256(data_str.encode("UTF-8")).hexdigest()


def verify(event_id: str, pubkey: str, sig: str) -> bool:
    pub_key = secp256k1.PublicKey(
        bytes.fromhex("02" + pubkey), True
    )  # add 02 for schnorr (bip340)
    return pub_key.schnorr_verify(
        bytes.fromhex(event_id), bytes.fromhex(sig), None, raw=True
    )


@attr.s(auto_attribs=True)
class BaseNostrEvent(NostrDataType):
    pubkey: PubKey  # <32-bytes hex-encoded public key of the event creator>,
    created_at: int  # <unix timestamp in seconds>,
    kind: EventKind  # <integer>,
    tags: list[NostrTag]
    content: str  # <arbitrary string>

    def calc_id(self) -> str:
        return calc_event_id(
            public_key=self.pubkey,
            created_at=self.created_at,
            kind_number=self.kind,
            tags=[tag.serialize() for tag in self.tags],
            content=self.content,
        )

    def get_tags_keys(self, tag_type: str) -> set[str]:
        return set(tag.key for tag in self.tags if tag.type == tag_type)

    def get_first_tag_value(self, tag_type: str) -> Optional[str]:
        for tag in self.tags:
            if tag.type == tag_type:
                return tag.key

        return None

    @property
    def e_tags(self) -> set[str]:
        return self.get_tags_keys("e")

    @property
    def p_tags(self) -> set[str]:
        return self.get_tags_keys("p")


@attr.s(auto_attribs=True)
class NostrEvent(BaseNostrEvent):
    # <32-bytes sha256 of the the serialized event data>
    id: EventId

    # <64-bytes signature of the sha256 hash of the serialized event data, which is
    # the same as the "id" field>
    sig: str

    def verify(self) -> bool:
        return verify(event_id=self.calc_id(), pubkey=self.pubkey, sig=self.sig)

    def serialize(self) -> JSONValues:
        msg = self.dict()
        return ["EVENT", msg]

    @classmethod
    def deserialize(cls, *, event: dict[str, Any]) -> "NostrEvent":
        event["tags"] = [
            NostrTag(type=tag_type, key=key, extra=extra)
            for tag_type, key, *extra in event["tags"]
        ]
        event["kind"] = EventKind(event["kind"])
        return NostrEvent(**event)

    def dict(self) -> dict[str, Any]:
        msg = super(NostrEvent, self).dict()
        msg["tags"] = [tag.serialize() for tag in self.tags]
        msg["kind"] = self.kind
        return msg


@attr.s(auto_attribs=True)
class UnsignedNostrEvent(BaseNostrEvent):
    def sign(self, private_key_hex: str) -> NostrEvent:
        event_id = self.calc_id()
        return NostrEvent(
            id=event_id,
            pubkey=self.pubkey,
            created_at=self.created_at,
            kind=self.kind,
            tags=self.tags,
            content=self.content,
            sig=sign_event_id(event_id, private_key_hex),
        )
