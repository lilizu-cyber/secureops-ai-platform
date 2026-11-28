"""Active Directory ACL analysis — turning nTSecurityDescriptor into attack edges.

Two layers, both network-free and unit-testable:

  1. `classify_ace()` — given an ACE's access mask + object-type GUID, return the
     set of *dangerous* rights it grants (GenericAll, WriteDacl, WriteOwner,
     GenericWrite, ForceChangePassword, AddMember, GetChanges, GetChangesAll).

  2. `parse_dacl()` — parse the raw binary SECURITY_DESCRIPTOR -> DACL -> ACEs,
     yielding (trustee_sid, access_mask, object_type_guid, ace_type) tuples.

`analyze_descriptor()` combines them: raw SD bytes -> list of dangerous rights
per trustee SID. DCSync is derived one level up (in the collector), because it
requires BOTH GetChanges and GetChangesAll on the domain-root object.

References: [MS-DTYP] ACE/ACL/SECURITY_DESCRIPTOR, and the well-known control-
access-right GUIDs from the AD schema.
"""

from __future__ import annotations

import struct
import uuid

# --- Access mask bits (ADS_RIGHTS_ENUM / [MS-ADTS]) ---------------------------
ADS_RIGHT_DS_CREATE_CHILD = 0x00000001
ADS_RIGHT_DS_DELETE_CHILD = 0x00000002
ADS_RIGHT_DS_SELF = 0x00000008
ADS_RIGHT_DS_READ_PROP = 0x00000010
ADS_RIGHT_DS_WRITE_PROP = 0x00000020
ADS_RIGHT_DS_CONTROL_ACCESS = 0x00000100
ADS_RIGHT_DELETE = 0x00010000
ADS_RIGHT_WRITE_DAC = 0x00040000
ADS_RIGHT_WRITE_OWNER = 0x00080000
ADS_RIGHT_GENERIC_ALL = 0x10000000
ADS_RIGHT_GENERIC_WRITE = 0x40000000

# Fully-expanded "Full Control" mask as stored in AD DACLs.
_FULL_CONTROL = 0x000F01FF

# --- Well-known control-access / property-set GUIDs ---------------------------
GUID_DS_REPL_GET_CHANGES = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
GUID_DS_REPL_GET_CHANGES_ALL = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
GUID_USER_FORCE_CHANGE_PASSWORD = "00299570-246d-11d0-a768-00aa006e0529"
GUID_SELF_MEMBERSHIP = "bf9679c0-0de6-11d0-a285-00aa003049e2"
GUID_WRITE_MEMBER = "bf9679c0-0de6-11d0-a285-00aa003049e2"  # 'member' attribute write

# ACE types we care about (grant only).
ACCESS_ALLOWED_ACE_TYPE = 0x00
ACCESS_ALLOWED_OBJECT_ACE_TYPE = 0x05

_ALL_ZERO_GUID = "00000000-0000-0000-0000-000000000000"


def classify_ace(access_mask: int, object_type_guid: str | None) -> set[str]:
    """Return the set of dangerous rights an ACE grants.

    `object_type_guid` is the ObjectType of an object-ACE (the extended right or
    property being granted); None/all-zero means the mask applies to the whole
    object.
    """
    rights: set[str] = set()
    guid = (object_type_guid or "").lower()
    applies_to_object = guid in ("", _ALL_ZERO_GUID)

    # Full control / GenericAll.
    if access_mask & ADS_RIGHT_GENERIC_ALL or (access_mask & _FULL_CONTROL) == _FULL_CONTROL:
        rights.add("GenericAll")
    if access_mask & ADS_RIGHT_WRITE_DAC:
        rights.add("WriteDacl")
    if access_mask & ADS_RIGHT_WRITE_OWNER:
        rights.add("WriteOwner")
    if access_mask & ADS_RIGHT_GENERIC_WRITE:
        rights.add("GenericWrite")

    # Control-access (extended rights) — meaning depends on the object GUID.
    if access_mask & ADS_RIGHT_DS_CONTROL_ACCESS:
        if guid == GUID_USER_FORCE_CHANGE_PASSWORD:
            rights.add("ForceChangePassword")
        elif guid == GUID_DS_REPL_GET_CHANGES:
            rights.add("GetChanges")
        elif guid == GUID_DS_REPL_GET_CHANGES_ALL:
            rights.add("GetChangesAll")
        elif applies_to_object:
            # ControlAccess over the whole object = all extended rights.
            rights.update({"ForceChangePassword", "GetChanges", "GetChangesAll"})

    # Write-property — AddMember when scoped to the member attribute, else GenericWrite-ish.
    if access_mask & ADS_RIGHT_DS_WRITE_PROP:
        if guid == GUID_WRITE_MEMBER:
            rights.add("AddMember")
        elif applies_to_object:
            rights.add("GenericWrite")
    if access_mask & ADS_RIGHT_DS_SELF and guid == GUID_SELF_MEMBERSHIP:
        rights.add("AddSelfMember")

    return rights


# --- Binary SECURITY_DESCRIPTOR / DACL parsing --------------------------------
def _sid_to_string(data: bytes) -> str:
    """Convert a binary SID to S-1-5-21-... string form."""
    if len(data) < 8:
        return ""
    revision = data[0]
    sub_authority_count = data[1]
    authority = int.from_bytes(data[2:8], byteorder="big")
    sid = f"S-{revision}-{authority}"
    offset = 8
    for _ in range(sub_authority_count):
        if offset + 4 > len(data):
            break
        sub = struct.unpack("<I", data[offset:offset + 4])[0]
        sid += f"-{sub}"
        offset += 4
    return sid


def _guid_to_string(data: bytes) -> str:
    if len(data) < 16:
        return ""
    return str(uuid.UUID(bytes_le=data[:16]))


class ACE:
    __slots__ = ("ace_type", "access_mask", "object_type_guid", "trustee_sid")

    def __init__(self, ace_type: int, access_mask: int,
                 object_type_guid: str | None, trustee_sid: str):
        self.ace_type = ace_type
        self.access_mask = access_mask
        self.object_type_guid = object_type_guid
        self.trustee_sid = trustee_sid


def parse_dacl(security_descriptor: bytes) -> list[ACE]:
    """Parse a binary SECURITY_DESCRIPTOR and return its DACL's ACEs.

    Returns [] if the SD has no DACL or cannot be parsed. Only access-allowed
    ACE types are returned (deny ACEs are not attack edges).
    """
    if not security_descriptor or len(security_descriptor) < 20:
        return []
    try:
        # SECURITY_DESCRIPTOR header (self-relative): offsets at bytes 16..19 = DACL.
        dacl_offset = struct.unpack("<I", security_descriptor[16:20])[0]
        if dacl_offset == 0 or dacl_offset + 8 > len(security_descriptor):
            return []

        # ACL header: revision(1), sbz1(1), size(2), ace_count(2), sbz2(2).
        ace_count = struct.unpack("<H", security_descriptor[dacl_offset + 4:dacl_offset + 6])[0]
        pos = dacl_offset + 8
        aces: list[ACE] = []

        for _ in range(ace_count):
            if pos + 4 > len(security_descriptor):
                break
            ace_type = security_descriptor[pos]
            ace_size = struct.unpack("<H", security_descriptor[pos + 2:pos + 4])[0]
            if ace_size == 0 or pos + ace_size > len(security_descriptor):
                break
            body = security_descriptor[pos:pos + ace_size]

            if ace_type in (ACCESS_ALLOWED_ACE_TYPE, ACCESS_ALLOWED_OBJECT_ACE_TYPE):
                access_mask = struct.unpack("<I", body[4:8])[0]
                if ace_type == ACCESS_ALLOWED_OBJECT_ACE_TYPE:
                    flags = struct.unpack("<I", body[8:12])[0]
                    guid_pos = 12
                    object_type_guid = None
                    if flags & 0x1:  # ACE_OBJECT_TYPE_PRESENT
                        object_type_guid = _guid_to_string(body[guid_pos:guid_pos + 16])
                        guid_pos += 16
                    if flags & 0x2:  # ACE_INHERITED_OBJECT_TYPE_PRESENT
                        guid_pos += 16
                    trustee_sid = _sid_to_string(body[guid_pos:])
                else:
                    object_type_guid = None
                    trustee_sid = _sid_to_string(body[8:])
                aces.append(ACE(ace_type, access_mask, object_type_guid, trustee_sid))

            pos += ace_size
        return aces
    except (struct.error, ValueError, IndexError):
        return []


def analyze_descriptor(security_descriptor: bytes) -> dict[str, set[str]]:
    """Raw SD bytes -> {trustee_sid: {dangerous rights}} (aggregated across ACEs)."""
    result: dict[str, set[str]] = {}
    for ace in parse_dacl(security_descriptor):
        rights = classify_ace(ace.access_mask, ace.object_type_guid)
        if rights and ace.trustee_sid:
            result.setdefault(ace.trustee_sid, set()).update(rights)
    return result
