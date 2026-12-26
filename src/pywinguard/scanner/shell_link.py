"""Read the command a Windows shortcut (.lnk) starts, without resolving or opening it."""

from __future__ import annotations

import struct

_HEADER_SIZE = 0x4C
_HAS_ID_LIST = 0x01
_HAS_LINK_INFO = 0x02
_IS_UNICODE = 0x80
_RELATIVE_PATH = 0x08
_ARGUMENTS = 0x20
# Optional strings follow the link info in exactly this order.
_STRING_FLAGS = (0x04, _RELATIVE_PATH, 0x10, _ARGUMENTS, 0x40)


def _local_base_path(info: bytes) -> str:
    header_size, flags = struct.unpack_from("<II", info, 4)
    if not flags & 1:
        return ""
    if header_size >= 0x24:
        start = struct.unpack_from("<I", info, 0x1C)[0]
        text = info[start:].decode("utf-16-le", errors="ignore")
    else:
        start = struct.unpack_from("<I", info, 0x10)[0]
        text = info[start:].decode("mbcs" if _has_mbcs() else "latin-1", errors="replace")
    return text.split("\0", 1)[0]


def _has_mbcs() -> bool:
    try:
        "".encode("mbcs")
    except LookupError:
        return False
    return True


def shortcut_command(raw: bytes) -> str:
    """Return ``"target" arguments`` for a shortcut, or an empty string if it is malformed."""
    try:
        header_size, flags = struct.unpack_from("<I16xI", raw, 0)
        if header_size != _HEADER_SIZE:
            return ""
        offset = _HEADER_SIZE
        if flags & _HAS_ID_LIST:
            offset += 2 + struct.unpack_from("<H", raw, offset)[0]
        target = ""
        if flags & _HAS_LINK_INFO:
            info_size = struct.unpack_from("<I", raw, offset)[0]
            target = _local_base_path(raw[offset : offset + info_size])
            offset += info_size

        width, encoding = (2, "utf-16-le") if flags & _IS_UNICODE else (1, "latin-1")
        strings: dict[int, str] = {}
        for flag in _STRING_FLAGS:
            if flags & flag:
                length = struct.unpack_from("<H", raw, offset)[0] * width
                offset += 2
                strings[flag] = raw[offset : offset + length].decode(encoding, errors="replace")
                offset += length
    except struct.error:
        return ""
    target = target or strings.get(_RELATIVE_PATH, "")
    return f'"{target}" {strings.get(_ARGUMENTS, "")}'.strip() if target else ""
