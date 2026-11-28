"""Unit tests for the AD ACL analysis (app.collectors.ad_acl).

Covers the two pure layers:
  * classify_ace() — access mask + object GUID -> dangerous rights
  * parse_dacl()/analyze_descriptor() — binary SECURITY_DESCRIPTOR -> rights per SID

Binary descriptors are built with the same verified encoders the offline demo
uses, so the parser is tested against known-good input.
"""

from __future__ import annotations

import struct

from app.collectors import ad_acl
from app.collectors.offline_demo import _ace, _security_descriptor, _sid_bytes

_SID_A = "S-1-5-21-1111111111-2222222222-3333333333-1111"
_SID_B = "S-1-5-21-1111111111-2222222222-3333333333-2222"


# --- classify_ace -------------------------------------------------------------
def test_generic_all_bit():
    assert ad_acl.classify_ace(ad_acl.ADS_RIGHT_GENERIC_ALL, None) == {"GenericAll"}


def test_full_control_mask_is_generic_all():
    assert "GenericAll" in ad_acl.classify_ace(ad_acl._FULL_CONTROL, None)


def test_write_dac_and_owner():
    assert ad_acl.classify_ace(ad_acl.ADS_RIGHT_WRITE_DAC, None) == {"WriteDacl"}
    assert ad_acl.classify_ace(ad_acl.ADS_RIGHT_WRITE_OWNER, None) == {"WriteOwner"}


def test_generic_write_bit():
    assert ad_acl.classify_ace(ad_acl.ADS_RIGHT_GENERIC_WRITE, None) == {"GenericWrite"}


def test_force_change_password_extended_right():
    rights = ad_acl.classify_ace(
        ad_acl.ADS_RIGHT_DS_CONTROL_ACCESS, ad_acl.GUID_USER_FORCE_CHANGE_PASSWORD
    )
    assert rights == {"ForceChangePassword"}


def test_replication_rights_are_separate():
    assert ad_acl.classify_ace(
        ad_acl.ADS_RIGHT_DS_CONTROL_ACCESS, ad_acl.GUID_DS_REPL_GET_CHANGES
    ) == {"GetChanges"}
    assert ad_acl.classify_ace(
        ad_acl.ADS_RIGHT_DS_CONTROL_ACCESS, ad_acl.GUID_DS_REPL_GET_CHANGES_ALL
    ) == {"GetChangesAll"}


def test_control_access_over_whole_object_is_all_extended_rights():
    rights = ad_acl.classify_ace(ad_acl.ADS_RIGHT_DS_CONTROL_ACCESS, None)
    assert {"ForceChangePassword", "GetChanges", "GetChangesAll"} <= rights


def test_write_member_property_is_add_member():
    assert ad_acl.classify_ace(
        ad_acl.ADS_RIGHT_DS_WRITE_PROP, ad_acl.GUID_WRITE_MEMBER
    ) == {"AddMember"}


def test_write_prop_over_whole_object_is_generic_write():
    assert ad_acl.classify_ace(ad_acl.ADS_RIGHT_DS_WRITE_PROP, None) == {"GenericWrite"}


def test_self_membership_is_add_self_member():
    assert ad_acl.classify_ace(
        ad_acl.ADS_RIGHT_DS_SELF, ad_acl.GUID_SELF_MEMBERSHIP
    ) == {"AddSelfMember"}


def test_benign_mask_yields_nothing():
    assert ad_acl.classify_ace(ad_acl.ADS_RIGHT_DS_READ_PROP, None) == set()


# --- SID round-trip -----------------------------------------------------------
def test_sid_binary_round_trip():
    assert ad_acl._sid_to_string(_sid_bytes(_SID_A)) == _SID_A


def test_sid_too_short_returns_empty():
    assert ad_acl._sid_to_string(b"\x01\x02") == ""


# --- parse_dacl / analyze_descriptor -----------------------------------------
def test_parse_dacl_empty_input():
    assert ad_acl.parse_dacl(b"") == []
    assert ad_acl.parse_dacl(b"\x00" * 10) == []


def test_parse_dacl_reads_trustee_and_mask():
    sd = _security_descriptor([_ace(ad_acl.ADS_RIGHT_WRITE_DAC, _SID_A)])
    aces = ad_acl.parse_dacl(sd)
    assert len(aces) == 1
    assert aces[0].trustee_sid == _SID_A
    assert aces[0].access_mask == ad_acl.ADS_RIGHT_WRITE_DAC


def test_parse_object_ace_carries_guid():
    sd = _security_descriptor([
        _ace(ad_acl.ADS_RIGHT_DS_CONTROL_ACCESS, _SID_A,
             ad_acl.GUID_USER_FORCE_CHANGE_PASSWORD),
    ])
    aces = ad_acl.parse_dacl(sd)
    assert aces[0].object_type_guid == ad_acl.GUID_USER_FORCE_CHANGE_PASSWORD


def test_analyze_descriptor_aggregates_rights_per_sid():
    sd = _security_descriptor([
        _ace(ad_acl.ADS_RIGHT_WRITE_DAC, _SID_A),
        _ace(ad_acl.ADS_RIGHT_DS_CONTROL_ACCESS, _SID_A,
             ad_acl.GUID_DS_REPL_GET_CHANGES),
        _ace(ad_acl.ADS_RIGHT_DS_CONTROL_ACCESS, _SID_A,
             ad_acl.GUID_DS_REPL_GET_CHANGES_ALL),
        _ace(ad_acl.ADS_RIGHT_GENERIC_ALL, _SID_B),
    ])
    result = ad_acl.analyze_descriptor(sd)
    assert result[_SID_A] == {"WriteDacl", "GetChanges", "GetChangesAll"}
    assert result[_SID_B] == {"GenericAll"}


def test_analyze_descriptor_skips_benign_aces():
    sd = _security_descriptor([_ace(ad_acl.ADS_RIGHT_DS_READ_PROP, _SID_A)])
    assert ad_acl.analyze_descriptor(sd) == {}


# --- malformed / defensive branches ------------------------------------------
def test_guid_too_short_returns_empty():
    assert ad_acl._guid_to_string(b"\x00\x01") == ""


def _header(dacl_offset: int) -> bytes:
    return struct.pack("<BBH", 1, 0, 0x8004) + struct.pack("<IIII", 0, 0, 0, dacl_offset)


def test_no_dacl_offset_returns_empty():
    # Self-relative SD header with DACL offset 0 => no DACL.
    assert ad_acl.parse_dacl(_header(0)) == []


def test_zero_size_ace_stops_parsing():
    sd = _header(20) + struct.pack("<BBHHH", 2, 0, 12, 1, 0) + struct.pack("<BBH", 0, 0, 0)
    assert ad_acl.parse_dacl(sd) == []


def test_truncated_ace_buffer_stops_parsing():
    # ACL claims one ACE but the buffer ends before it can be read.
    sd = _header(20) + struct.pack("<BBHHH", 2, 0, 12, 1, 0) + b"\x00\x00"
    assert ad_acl.parse_dacl(sd) == []
