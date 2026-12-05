"""Read the validity dates and names of a PEM certificate with the standard library only."""
from __future__ import annotations

import base64
import datetime
import re
from typing import Any, Dict, Optional, Tuple

_PEM = re.compile(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", re.S)
_CN_OID = b"\x55\x04\x03"


def _tlv(buf: bytes, pos: int) -> Tuple[int, int, int]:
    """(tag, content_start, content_end) of the element at pos."""
    tag = buf[pos]
    length = buf[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    if pos + length > len(buf):
        raise ValueError("truncated certificate")
    return tag, pos, pos + length


def _children(buf: bytes, start: int, end: int):
    pos = start
    while pos < end:
        tag, s, e = _tlv(buf, pos)
        yield tag, s, e
        pos = e


def _time(buf: bytes, tag: int, s: int, e: int) -> datetime.datetime:
    text = buf[s:e].decode("ascii").rstrip("Z")
    if tag == 0x17:  # UTCTime YYMMDDHHMMSS
        year = int(text[:2])
        year += 2000 if year < 50 else 1900
        text = "%04d%s" % (year, text[2:])
    return datetime.datetime.strptime(text[:14], "%Y%m%d%H%M%S")


def _common_name(buf: bytes, s: int, e: int) -> str:
    for _, rs, re_ in _children(buf, s, e):          # each RDN (SET)
        for _, as_, ae in _children(buf, rs, re_):   # AttributeTypeAndValue (SEQ)
            kids = list(_children(buf, as_, ae))
            if len(kids) == 2 and buf[kids[0][1]:kids[0][2]] == _CN_OID:
                return buf[kids[1][1]:kids[1][2]].decode("utf-8", "replace")
    return ""


def parse_certificate(pem: str) -> Optional[Dict[str, Any]]:
    """{'not_before','not_after' (UTC datetimes), 'subject','issuer' (common names)} or None."""
    m = _PEM.search(pem or "")
    if not m:
        return None
    try:
        der = base64.b64decode("".join(m.group(1).split()))
        _, cs, ce = _tlv(der, 0)                      # Certificate
        _, ts, te = _tlv(der, cs)                     # TBSCertificate
        kids = list(_children(der, ts, te))
        if kids[0][0] == 0xA0:                        # explicit version
            kids = kids[1:]
        # serial, signature alg, issuer, validity, subject
        issuer, validity, subject = kids[2], kids[3], kids[4]
        times = list(_children(der, validity[1], validity[2]))
        return {
            "not_before": _time(der, times[0][0], times[0][1], times[0][2]),
            "not_after": _time(der, times[1][0], times[1][1], times[1][2]),
            "subject": _common_name(der, subject[1], subject[2]),
            "issuer": _common_name(der, issuer[1], issuer[2]),
        }
    except (ValueError, IndexError, UnicodeDecodeError):
        return None


def days_left(not_after: datetime.datetime, now: Optional[datetime.datetime] = None) -> int:
    now = now or datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    return (not_after - now).days
