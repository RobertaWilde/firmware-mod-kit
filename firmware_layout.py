#!/usr/bin/env python3
"""Infer and validate firmware partition layouts.

The parser intentionally does not fall back to a hard-coded partition layout.
It reports one verified candidate, or a ranked candidate list when the image
cannot be resolved unambiguously.
"""

from __future__ import print_function

import argparse
import json
import os
import struct
import sys
import zlib


SCHEMA_VERSION = 1
TRX_MAGIC = b"HDR0"
UIMAGE_MAGIC = b"\x27\x05\x19\x56"
TP_LINK_MARKER = b"TP-LINK Technologies"
OPENWRT_MARKER = b"OpenWrt"
JFFS2_MAGIC_LE = b"\x85\x19"
JFFS2_MAGIC_BE = b"\x19\x85"
YAFFS_MAGIC = b"\x03\x00\x00\x00\x01\x00\x00\x00\xff\xff"
SQUASHFS_MAGICS = {
    b"hsqs": ("le", None),
    b"sqsh": ("be", None),
    b"sqlz": ("be", "lzma"),
    b"qshs": ("be", "lzma"),
    b"zlsq": ("le", "lzma"),
}
CRAMFS_MAGIC_LE = b"\x45\x3d\xcd\x28"
CRAMFS_MAGIC_BE = b"\x28\xcd\x3d\x45"

JFFS2_NODE_TYPES = {
    0xE001,
    0xE002,
    0x2003,
    0x2004,
    0x2006,
    0xE008,
    0xE009,
}

TRX_ROLES_V1 = ("loader", "kernel", "rootfs")
TRX_ROLES_V2 = ("loader", "kernel", "rootfs", "binary_header")


class LayoutInputError(Exception):
    pass


def _need(data, offset, length):
    return offset >= 0 and length >= 0 and offset + length <= len(data)


def _u16(data, offset, endian):
    if not _need(data, offset, 2):
        return None
    return struct.unpack_from("<H" if endian == "le" else ">H", data, offset)[0]


def _u32(data, offset, endian):
    if not _need(data, offset, 4):
        return None
    return struct.unpack_from("<I" if endian == "le" else ">I", data, offset)[0]


def _u64(data, offset, endian):
    if not _need(data, offset, 8):
        return None
    return struct.unpack_from("<Q" if endian == "le" else ">Q", data, offset)[0]


def _cstring(raw):
    raw = raw.split(b"\x00", 1)[0]
    try:
        return raw.decode("ascii", "replace")
    except Exception:
        return ""


def _trx_crc32(payload):
    """CRC used by TRX headers (initial value 0xffffffff, no final xor)."""
    return (zlib.crc32(payload) ^ 0xFFFFFFFF) & 0xFFFFFFFF


def _uimage_crc(payload):
    return zlib.crc32(payload) & 0xFFFFFFFF


def _add_check(candidate, name, status, detail):
    candidate["validation"].append(
        {"check": name, "status": status, "detail": detail}
    )
    if status == "fail":
        candidate["_failed_checks"].append(name)


def _add_warning(candidate, message):
    if message not in candidate["warnings"]:
        candidate["warnings"].append(message)


def _fs_size_is_reliable(fs):
    return fs.get("filesystem_size") is not None and fs.get("size_reliable", True)


def _probe_squashfs(data, offset):
    magic = data[offset : offset + 4]
    if magic not in SQUASHFS_MAGICS:
        return None
    endian, magic_compression = SQUASHFS_MAGICS[magic]
    if not _need(data, offset, 64):
        return None
    version = _u16(data, offset + 28, endian)
    if version is None or version < 1 or version > 4:
        return None

    if version >= 4:
        filesystem_size = _u64(data, offset + 40, endian)
        blocksize = _u32(data, offset + 12, endian)
        compression_id = _u16(data, offset + 20, endian)
        compression = {
            1: "gzip",
            2: "lzma",
            3: "lzo",
            4: "xz",
        }.get(compression_id, "unknown")
    elif version == 3:
        filesystem_size = _u64(data, offset + 63, endian)
        blocksize = _u32(data, offset + 51, endian)
        compression = magic_compression or "unknown"
    else:
        filesystem_size = _u32(data, offset + 8, endian)
        blocksize = _u16(data, offset + 32, endian)
        compression = magic_compression or "unknown"

    available = len(data) - offset
    size_reliable = (
        filesystem_size is not None
        and 0 < filesystem_size <= available
        and filesystem_size >= 96
    )
    if not size_reliable:
        filesystem_size = None

    return {
        "type": "squashfs",
        "offset": offset,
        "end": offset + filesystem_size if filesystem_size else None,
        "filesystem_size": filesystem_size,
        "size_reliable": size_reliable,
        "endian": endian,
        "version": "%d.%d" % (version, _u16(data, offset + 30, endian) or 0),
        "compression": compression,
        "blocksize": blocksize,
        "signature": magic.decode("ascii", "replace"),
    }


def _probe_cramfs(data, offset):
    magic = data[offset : offset + 4]
    if magic == CRAMFS_MAGIC_LE:
        endian = "le"
    elif magic == CRAMFS_MAGIC_BE:
        endian = "be"
    else:
        return None
    if not _need(data, offset, 64):
        return None
    signature = data[offset + 16 : offset + 32]
    if not signature.startswith(b"Compressed ROMFS"):
        return None

    declared_size = _u32(data, offset + 4, endian)
    available = len(data) - offset
    plausible = (
        declared_size is not None
        and 4096 <= declared_size <= available
        and declared_size != 65536
    )
    return {
        "type": "cramfs",
        "offset": offset,
        "end": offset + declared_size if plausible else None,
        "filesystem_size": declared_size if plausible else None,
        "size_reliable": plausible,
        "declared_size": declared_size,
        "endian": endian,
        "version": "2.x",
        "compression": "none",
        "blocksize": 4096,
        "signature": magic.hex(),
    }


def _probe_jffs2_node(data, offset):
    magic = data[offset : offset + 2]
    if magic == JFFS2_MAGIC_LE:
        endian = "le"
    elif magic == JFFS2_MAGIC_BE:
        endian = "be"
    else:
        return None
    if not _need(data, offset, 12):
        return None
    node_type = _u16(data, offset + 2, endian)
    total_length = _u32(data, offset + 4, endian)
    header_crc = _u32(data, offset + 8, endian)
    if node_type not in JFFS2_NODE_TYPES:
        return None
    if total_length is None or total_length < 12 or offset + total_length > len(data):
        return None
    calculated_crc = (
        zlib.crc32(data[offset : offset + 8], 0xFFFFFFFF) ^ 0xFFFFFFFF
    ) & 0xFFFFFFFF
    if header_crc != calculated_crc:
        return None
    return {
        "type": "jffs2",
        "offset": offset,
        "end": offset + total_length,
        "filesystem_size": None,
        "size_reliable": False,
        "endian": endian,
        "version": "2",
        "compression": "none",
        "blocksize": None,
        "signature": magic.hex(),
        "node_type": node_type,
    }


def _probe_yaffs(data, offset):
    if data[offset : offset + len(YAFFS_MAGIC)] != YAFFS_MAGIC:
        return None
    return {
        "type": "yaffs",
        "offset": offset,
        "end": None,
        "filesystem_size": None,
        "size_reliable": False,
        "endian": "unknown",
        "version": "2",
        "compression": "none",
        "blocksize": None,
        "signature": YAFFS_MAGIC.hex(),
    }


def _all_offsets(data, needle, start=0, end=None):
    if end is None:
        end = len(data)
    position = start
    while position < end:
        position = data.find(needle, position, end)
        if position < 0:
            return
        yield position
        position += 1


def _jffs2_candidates(data):
    nodes = {}
    for magic in (JFFS2_MAGIC_LE, JFFS2_MAGIC_BE):
        for offset in _all_offsets(data, magic):
            node = _probe_jffs2_node(data, offset)
            if node is not None:
                nodes[offset] = node
    if not nodes:
        return []

    offsets = sorted(nodes)
    clusters = []
    cluster = [offsets[0]]
    for offset in offsets[1:]:
        if offset - cluster[-1] <= 4 * 1024 * 1024:
            cluster.append(offset)
        else:
            clusters.append(cluster)
            cluster = [offset]
    clusters.append(cluster)

    result = []
    for cluster in clusters:
        first = cluster[0]
        last_end = max(nodes[offset]["end"] for offset in cluster)
        result.append(
            {
                "type": "jffs2",
                "offset": first,
                "end": last_end,
                "filesystem_size": None,
                "size_reliable": False,
                "observed_end": last_end,
                "endian": nodes[first]["endian"],
                "version": "2",
                "compression": "none",
                "blocksize": None,
                "signature": nodes[first]["signature"],
                "node_count": len(cluster),
            }
        )
    return result


def find_filesystems(data):
    candidates = []
    for magic in SQUASHFS_MAGICS:
        for offset in _all_offsets(data, magic):
            fs = _probe_squashfs(data, offset)
            if fs is not None:
                candidates.append(fs)
    for magic in (CRAMFS_MAGIC_LE, CRAMFS_MAGIC_BE):
        for offset in _all_offsets(data, magic):
            fs = _probe_cramfs(data, offset)
            if fs is not None:
                candidates.append(fs)
    for offset in _all_offsets(data, YAFFS_MAGIC):
        fs = _probe_yaffs(data, offset)
        if fs is not None:
            candidates.append(fs)
    candidates.extend(_jffs2_candidates(data))

    unique = {}
    for fs in candidates:
        key = (fs["type"], fs["offset"])
        if key not in unique:
            unique[key] = fs
    return sorted(unique.values(), key=lambda item: (item["offset"], item["type"]))


def _probe_trx(data, offset):
    if data[offset : offset + 4] != TRX_MAGIC or not _need(data, offset, 28):
        return None
    declared_size = _u32(data, offset + 4, "le")
    stored_crc = _u32(data, offset + 8, "le")
    flags = _u16(data, offset + 12, "le")
    version = _u16(data, offset + 14, "le")
    if version == 2:
        header_size = 32
        roles = TRX_ROLES_V2
    else:
        header_size = 28
        roles = TRX_ROLES_V1
    if not _need(data, offset, header_size):
        return None

    offsets = []
    for index, role in enumerate(roles):
        value = _u32(data, offset + 16 + (index * 4), "le")
        offsets.append(
            {
                "role": role,
                "offset": value,
                "absolute_offset": offset + value if value else None,
            }
        )

    declared_end = offset + declared_size if declared_size else None
    crc_end = min(declared_end or len(data), len(data))
    calculated_crc = None
    checksum_valid = None
    if declared_size and declared_end >= offset + 12 and crc_end >= offset + 12:
        calculated_crc = _trx_crc32(data[offset + 12 : crc_end])
        checksum_valid = stored_crc == calculated_crc

    errors = []
    warnings = []
    if declared_size is None or declared_size < header_size:
        errors.append("declared image length is smaller than the header")
    if declared_end is not None and declared_end > len(data):
        errors.append("declared image length extends beyond the file")
    if stored_crc == 0:
        warnings.append("TRX CRC field is zero; checksum cannot be validated")
    elif checksum_valid is False:
        errors.append("TRX CRC does not match the declared image")

    previous = header_size
    nonzero_offsets = [item for item in offsets if item["offset"]]
    for item in nonzero_offsets:
        value = item["offset"]
        if value < header_size:
            errors.append("%s offset is inside the header" % item["role"])
        if value < previous:
            errors.append("TRX offsets are not monotonically increasing")
        if declared_size and value >= declared_size:
            errors.append("%s offset is outside the declared image" % item["role"])
        previous = value

    return {
        "type": "trx",
        "offset": offset,
        "header_size": header_size,
        "declared_size": declared_size,
        "declared_end": declared_end,
        "version": str(version),
        "flags": flags,
        "offsets": offsets,
        "stored_crc": stored_crc,
        "calculated_crc": calculated_crc,
        "checksum_valid": checksum_valid,
        "errors": errors,
        "warnings": warnings,
    }


def _probe_uimage(data, offset):
    if data[offset : offset + 4] != UIMAGE_MAGIC or not _need(data, offset, 64):
        return None
    stored_hcrc = _u32(data, offset + 4, "be")
    data_size = _u32(data, offset + 12, "be")
    stored_dcrc = _u32(data, offset + 24, "be")
    image_type = data[offset + 30]
    compression = data[offset + 31]
    name = _cstring(data[offset + 32 : offset + 64])
    if data_size is None:
        return None

    data_offset = offset + 64
    data_end = data_offset + data_size
    header_for_crc = bytearray(data[offset : offset + 64])
    header_for_crc[4:8] = b"\x00\x00\x00\x00"
    calculated_hcrc = _uimage_crc(bytes(header_for_crc))
    calculated_dcrc = None
    if data_end <= len(data):
        calculated_dcrc = _uimage_crc(data[data_offset:data_end])

    errors = []
    warnings = []
    if data_end > len(data):
        errors.append("uImage payload extends beyond the file")
    if stored_hcrc and stored_hcrc != calculated_hcrc:
        errors.append("uImage header CRC does not match")
    if stored_dcrc and calculated_dcrc is not None and stored_dcrc != calculated_dcrc:
        errors.append("uImage data CRC does not match")
    if not stored_hcrc:
        warnings.append("uImage header CRC field is zero")
    if not stored_dcrc:
        warnings.append("uImage data CRC field is zero")

    components = []
    if image_type == 4 and data_end <= len(data):
        sizes = []
        table_offset = data_offset
        for _ in range(32):
            if table_offset + 4 > data_end:
                errors.append("uImage multi-file size table is truncated")
                break
            component_size = _u32(data, table_offset, "be")
            table_offset += 4
            if not component_size:
                break
            sizes.append(component_size)
        offsets_start = table_offset
        if sizes and offsets_start + (4 * len(sizes)) <= data_end:
            for index, component_size in enumerate(sizes):
                relative_offset = _u32(
                    data, offsets_start + (4 * index), "be"
                )
                component_offset = data_offset + relative_offset
                component_end = component_offset + component_size
                if component_end > data_end:
                    errors.append(
                        "uImage component %d extends beyond the payload" % index
                    )
                components.append(
                    {
                        "index": index,
                        "offset": component_offset,
                        "size": component_size,
                        "end": component_end,
                    }
                )
        elif sizes:
            errors.append("uImage multi-file offset table is truncated")

    return {
        "type": "uimage",
        "offset": offset,
        "header_size": 64,
        "declared_size": data_size,
        "declared_end": data_end,
        "data_offset": data_offset,
        "version": "uImage",
        "image_type": image_type,
        "compression": {
            0: "none",
            1: "gzip",
            2: "bzip2",
            3: "lzma",
            4: "lzo",
            5: "lz4",
            6: "zstd",
        }.get(compression, "unknown"),
        "image_name": name,
        "components": components,
        "stored_hcrc": stored_hcrc,
        "calculated_hcrc": calculated_hcrc,
        "stored_dcrc": stored_dcrc,
        "calculated_dcrc": calculated_dcrc,
        "checksum_valid": not any("CRC does not match" in error for error in errors),
        "errors": errors,
        "warnings": warnings,
    }


def _probe_tplink(data, offset):
    if not _need(data, offset, 512):
        return None
    if data[offset + 4 : offset + 4 + len(TP_LINK_MARKER)] != TP_LINK_MARKER:
        return None
    header_version = _u32(data, offset, "be")
    fields = {
        "image_length": _u32(data, offset + 0x7C, "be"),
        "kernel_offset": _u32(data, offset + 0x80, "be"),
        "kernel_length": _u32(data, offset + 0x84, "be"),
        "rootfs_offset": _u32(data, offset + 0x88, "be"),
        "rootfs_length": _u32(data, offset + 0x8C, "be"),
        "bootldr_offset": _u32(data, offset + 0x90, "be"),
        "bootldr_length": _u32(data, offset + 0x94, "be"),
    }
    errors = []
    warnings = []
    if header_version != 0x01000000:
        warnings.append(
            "unexpected TP-Link header version 0x%08x" % (header_version or 0)
        )
    if fields["rootfs_offset"] is None or fields["rootfs_length"] is None:
        errors.append("TP-Link rootfs fields are missing")
    if fields["kernel_offset"] is not None and fields["kernel_offset"] < 512:
        errors.append("TP-Link kernel offset overlaps the header")
    if (
        fields["kernel_offset"] is not None
        and fields["rootfs_offset"] is not None
        and fields["rootfs_offset"] < fields["kernel_offset"]
    ):
        errors.append("TP-Link rootfs starts before the kernel")
    declared_size = fields["image_length"]
    declared_end = offset + declared_size if declared_size else None
    if declared_end is not None and declared_end > len(data):
        errors.append("TP-Link declared image length extends beyond the file")

    return {
        "type": "tp-link",
        "offset": offset,
        "header_size": 512,
        "declared_size": declared_size,
        "declared_end": declared_end,
        "version": "0x%08x" % (header_version or 0),
        "fields": fields,
        "errors": errors,
        "warnings": warnings,
    }


def _probe_openwrt(data, offset):
    if data[offset : offset + 4] != b"\x01\x00\x00\x00":
        return None
    if not _need(data, offset, 0x90):
        return None
    if data[offset + 4 : offset + 4 + len(OPENWRT_MARKER)] != OPENWRT_MARKER:
        return None

    max_size = _u32(data, offset + 0x7C, "be")
    kernel_offset = _u32(data, offset + 0x80, "be")
    kernel_length = _u32(data, offset + 0x84, "be")
    rootfs_offset = _u32(data, offset + 0x88, "be")
    rootfs_length = _u32(data, offset + 0x8C, "be")
    errors = []
    warnings = []
    if None in (kernel_offset, kernel_length, rootfs_offset, rootfs_length):
        errors.append("OpenWrt image offsets or lengths are missing")
        header_size = 0x200
    else:
        header_size = kernel_offset
    if header_size < 0x90:
        errors.append("OpenWrt header is too small to contain its partition table")
    if (
        kernel_offset is not None
        and kernel_length is not None
        and rootfs_offset is not None
        and kernel_offset + kernel_length > rootfs_offset
    ):
        errors.append("OpenWrt kernel overlaps the rootfs")
    declared_size = None
    if rootfs_offset is not None and rootfs_length is not None:
        declared_size = rootfs_offset + rootfs_length
    declared_end = offset + declared_size if declared_size else None
    if declared_end is not None and declared_end > len(data):
        errors.append("OpenWrt rootfs extends beyond the file")

    return {
        "type": "openwrt",
        "offset": offset,
        "header_size": header_size,
        "declared_size": declared_size,
        "declared_end": declared_end,
        "version": "c700 v2",
        "fields": {
            "max_size": max_size,
            "kernel_offset": kernel_offset,
            "kernel_length": kernel_length,
            "rootfs_offset": rootfs_offset,
            "rootfs_length": rootfs_length,
        },
        "errors": errors,
        "warnings": warnings,
    }


def _probe_dlob(data, offset):
    if data[offset : offset + 4] != b"\x5e\xa3\xa4\x17":
        return None
    if not _need(data, offset, 12):
        return None
    header_size = _u32(data, offset + 4, "be")
    data_size = _u32(data, offset + 8, "be")
    checksum_header = offset + 12 + header_size + data_size
    if checksum_header >= len(data):
        return None
    return {
        "type": "dlob",
        "offset": offset,
        "header_size": 12,
        "declared_size": 12 + header_size + data_size,
        "declared_end": checksum_header,
        "version": "DLOB",
        "errors": [],
        "warnings": [
            "DLOB checksum header does not expose filesystem boundaries"
        ],
    }


def find_headers(data):
    headers = []
    for offset in _all_offsets(data, TRX_MAGIC):
        header = _probe_trx(data, offset)
        if header is not None:
            headers.append(header)
    for offset in _all_offsets(data, UIMAGE_MAGIC):
        header = _probe_uimage(data, offset)
        if header is not None:
            headers.append(header)
    for marker_offset in _all_offsets(data, TP_LINK_MARKER):
        offset = marker_offset - 4
        if offset >= 0:
            header = _probe_tplink(data, offset)
            if header is not None:
                headers.append(header)
    for marker_offset in _all_offsets(data, OPENWRT_MARKER):
        offset = marker_offset - 4
        if offset >= 0:
            header = _probe_openwrt(data, offset)
            if header is not None:
                headers.append(header)
    for offset in _all_offsets(data, b"\x5e\xa3\xa4\x17"):
        header = _probe_dlob(data, offset)
        if header is not None:
            headers.append(header)

    unique = {}
    for header in headers:
        unique[(header["type"], header["offset"])] = header
    return sorted(unique.values(), key=lambda item: (item["offset"], item["type"]))


def _select_root_headers(headers):
    if not headers:
        return []
    minimum = min(header["offset"] for header in headers)
    if minimum <= 0x100:
        return [header for header in headers if header["offset"] <= 0x100]
    if minimum <= 0x10000:
        return [header for header in headers if header["offset"] <= 0x10000]
    return []


def _fs_at(filesystems, offset):
    for fs in filesystems:
        if fs["offset"] == offset:
            return fs
    return None


def _next_start(starts, current, fallback):
    candidates = [value for value in starts if value > current]
    return min(candidates) if candidates else fallback


def _fs_end(fs, fallback_end, file_size):
    if fs is None:
        return fallback_end
    if _fs_size_is_reliable(fs):
        return min(fs["end"], file_size)
    return fallback_end


def _partition_type(fs, role):
    if fs is not None:
        return fs["type"]
    if role == "header":
        return "container"
    return "raw"


def _build_partitions(header, rootfs_fs, rootfs_override, firmware_end, filesystems):
    parts = []
    header_offset = header["offset"] if header else 0
    header_size = header["header_size"] if header else 0

    starts = []
    roles = {}
    declared_sizes = {}
    if header:
        starts.append(header_offset)
        roles[header_offset] = "header"
        declared_sizes[header_offset] = header_size
        if header_offset:
            starts.append(0)
            roles[0] = "prefix"

        if header["type"] == "trx":
            for item in header["offsets"]:
                value = item.get("absolute_offset") or item["offset"]
                if value:
                    starts.append(value)
                    roles[value] = item["role"]
        elif header["type"] == "uimage":
            data_offset = header["data_offset"]
            starts.append(data_offset)
            roles[data_offset] = (
                "rootfs" if header["image_type"] == 7 else "kernel"
            )
            declared_sizes[data_offset] = header.get("declared_size")
        elif header["type"] == "tp-link":
            fields = header["fields"]
            for name, role in (
                ("kernel_offset", "kernel"),
                ("rootfs_offset", "rootfs"),
            ):
                value = fields.get(name)
                if value:
                    absolute = header_offset + value
                    starts.append(absolute)
                    roles[absolute] = role
                    length_key = name.replace("_offset", "_length")
                    declared_sizes[absolute] = fields.get(length_key)
        elif header["type"] == "openwrt":
            fields = header["fields"]
            for name, role in (
                ("kernel_offset", "kernel"),
                ("rootfs_offset", "rootfs"),
            ):
                value = fields.get(name)
                if value:
                    absolute = header_offset + value
                    starts.append(absolute)
                    roles[absolute] = role
                    length_key = name.replace("_offset", "_length")
                    declared_sizes[absolute] = fields.get(length_key)
    else:
        starts.append(0)
        roles[0] = "prefix"

    if rootfs_fs is not None:
        starts.append(rootfs_fs["offset"])
        roles[rootfs_fs["offset"]] = "rootfs"
    elif rootfs_override is not None:
        starts.append(rootfs_override)
        roles[rootfs_override] = "rootfs"

    starts = sorted(set(starts))
    for index, start in enumerate(starts):
        end = starts[index + 1] if index + 1 < len(starts) else firmware_end
        if end < start:
            end = start
        fs = _fs_at(filesystems, start)
        role = roles.get(start, "data")
        partition_end = end
        if role == "rootfs" and fs is not None:
            partition_end = min(_fs_end(fs, end, firmware_end), end)
        elif (
            start in declared_sizes
            and declared_sizes[start] is not None
            and role in ("kernel", "rootfs")
        ):
            requested_end = start + declared_sizes[start]
            if requested_end <= end:
                partition_end = requested_end
        partition = {
            "name": role,
            "role": role,
            "offset": start,
            "size": partition_end - start,
            "end": partition_end,
            "declared": start in roles and (
                role == "header" or role != "data"
            ),
            "type": _partition_type(fs, role),
        }
        if start in declared_sizes and declared_sizes[start] is not None:
            partition["declared_size"] = declared_sizes[start]
        if fs is not None:
            partition["filesystem"] = {
                key: fs.get(key)
                for key in (
                    "type",
                    "offset",
                    "end",
                    "filesystem_size",
                    "size_reliable",
                    "endian",
                    "version",
                    "compression",
                    "blocksize",
                    "signature",
                )
            }
        parts.append(partition)
        if partition_end < end:
            tail_role = (
                "footer" if index + 1 == len(starts) else "padding"
            )
            parts.append(
                {
                    "name": tail_role,
                    "role": tail_role,
                    "offset": partition_end,
                    "size": end - partition_end,
                    "end": end,
                    "declared": False,
                    "type": "raw",
                }
            )
    return parts


def _new_candidate(header, rootfs_fs, firmware_end, filesystems, source):
    candidate = {
        "id": None,
        "confidence": 0.0,
        "verified": False,
        "container": None,
        "partitions": [],
        "rootfs": None,
        "header_image": {"offset": 0, "size": 0, "end": 0},
        "footer": {"offset": firmware_end, "size": 0},
        "validation": [],
        "warnings": [],
        "evidence": [],
        "_score": 0.0,
        "_failed_checks": [],
        "_source": source,
    }
    if header is not None:
        candidate["container"] = {
            "type": header["type"],
            "offset": header["offset"],
            "header_size": header["header_size"],
            "declared_size": header.get("declared_size"),
            "declared_end": header.get("declared_end"),
            "version": header.get("version"),
        }
    candidate["partitions"] = _build_partitions(
        header,
        rootfs_fs,
        rootfs_fs["offset"] if rootfs_fs else None,
        firmware_end,
        filesystems,
    )
    return candidate


def _set_rootfs(candidate, rootfs_fs, region_end, file_size):
    fs_end = _fs_end(rootfs_fs, region_end, file_size)
    if fs_end < rootfs_fs["offset"]:
        fs_end = rootfs_fs["offset"]
    _adjust_rootfs_partition(candidate, rootfs_fs["offset"], fs_end)
    candidate["rootfs"] = {
        "name": "rootfs",
        "type": rootfs_fs["type"],
        "offset": rootfs_fs["offset"],
        "end": fs_end,
        "filesystem_size": fs_end - rootfs_fs["offset"],
        "declared_size": rootfs_fs.get("declared_size"),
        "size_reliable": rootfs_fs.get("size_reliable", False),
        "endian": rootfs_fs.get("endian"),
        "version": rootfs_fs.get("version"),
        "compression": rootfs_fs.get("compression"),
        "blocksize": rootfs_fs.get("blocksize"),
        "signature": rootfs_fs.get("signature"),
    }
    candidate["header_image"] = {
        "offset": 0,
        "size": rootfs_fs["offset"],
        "end": rootfs_fs["offset"],
    }
    candidate["footer"] = {
        "offset": fs_end,
        "size": max(file_size - fs_end, 0),
    }
    return fs_end


def _adjust_rootfs_partition(candidate, rootfs_offset, fs_end):
    parts = candidate.get("partitions") or []
    for index, partition in enumerate(parts):
        if partition["role"] != "rootfs" or partition["offset"] != rootfs_offset:
            continue
        old_end = partition["end"]
        partition["end"] = fs_end
        partition["size"] = max(fs_end - partition["offset"], 0)
        if fs_end >= old_end:
            return
        has_following = any(
            item["offset"] >= old_end for item in parts[index + 1 :]
        )
        tail_role = "padding" if has_following else "footer"
        parts.insert(
            index + 1,
            {
                "name": tail_role,
                "role": tail_role,
                "offset": fs_end,
                "size": old_end - fs_end,
                "end": old_end,
                "declared": False,
                "type": "raw",
            },
        )
        return


def _evaluate_common(candidate, header, rootfs_fs, declared_rootfs, region_end, file_size):
    score = 0.45
    if header is None:
        _add_check(candidate, "container.header", "warn", "no container header detected")
        _add_check(
            candidate,
            "rootfs.signature",
            "pass",
            "%s at offset %d" % (rootfs_fs["type"], rootfs_fs["offset"]),
        )
        _add_check(
            candidate,
            "rootfs.bounds",
            "pass" if rootfs_fs["offset"] < file_size else "fail",
            "rootfs lies inside the firmware image",
        )
        score += 0.15
    else:
        _add_check(
            candidate,
            "container.header",
            "pass",
            "%s header at offset %d" % (header["type"], header["offset"]),
        )
        for error in header["errors"]:
            _add_check(candidate, "container.header.consistency", "fail", error)
        for warning in header["warnings"]:
            _add_check(candidate, "container.header.consistency", "warn", warning)

        if header.get("checksum_valid") is True:
            _add_check(candidate, "container.checksum", "pass", "header checksum matches")
            score += 0.15
        elif header.get("checksum_valid") is False:
            _add_check(
                candidate, "container.checksum", "fail", "header checksum mismatch"
            )
            score -= 0.15
        else:
            _add_check(
                candidate, "container.checksum", "warn", "checksum not available"
            )

        declared_end = header.get("declared_end")
        if declared_end is not None:
            if declared_end <= file_size:
                _add_check(
                    candidate,
                    "container.bounds",
                    "pass",
                    "declared container end %d <= file size %d"
                    % (declared_end, file_size),
                )
                score += 0.05
                if declared_end == file_size:
                    score += 0.03
            else:
                _add_check(
                    candidate,
                    "container.bounds",
                    "fail",
                    "declared container end %d exceeds file size %d"
                    % (declared_end, file_size),
                )
                score -= 0.25

    if declared_rootfs is None:
        _add_check(
            candidate,
            "rootfs.declared_offset",
            "warn",
            "container does not declare a rootfs offset",
        )
        score += 0.10
    elif declared_rootfs == rootfs_fs["offset"]:
        _add_check(
            candidate,
            "rootfs.declared_offset",
            "pass",
            "rootfs signature is at declared offset %d" % declared_rootfs,
        )
        score += 0.20
    else:
        _add_check(
            candidate,
            "rootfs.declared_offset",
            "fail",
            "declared rootfs offset %d, signature found at %d"
            % (declared_rootfs, rootfs_fs["offset"]),
        )
        score -= 0.20

    fs_end = _fs_end(rootfs_fs, region_end, file_size)
    if rootfs_fs["offset"] <= region_end <= file_size:
        _add_check(
            candidate,
            "rootfs.bounds",
            "pass",
            "rootfs is inside its declared region",
        )
    else:
        _add_check(
            candidate,
            "rootfs.bounds",
            "fail",
            "rootfs region extends outside the declared layout",
        )
        score -= 0.20

    if _fs_size_is_reliable(rootfs_fs):
        if fs_end <= region_end:
            _add_check(
                candidate,
                "rootfs.filesystem_size",
                "pass",
                "declared filesystem size %d fits before offset %d"
                % (rootfs_fs["filesystem_size"], region_end),
            )
            score += 0.10
        else:
            _add_check(
                candidate,
                "rootfs.filesystem_size",
                "fail",
                "declared filesystem size %d crosses the next boundary %d"
                % (rootfs_fs["filesystem_size"], region_end),
            )
            score -= 0.15
    else:
        _add_check(
            candidate,
            "rootfs.filesystem_size",
            "warn",
            "filesystem does not expose a reliable size; using the next boundary",
        )

    if candidate["footer"]["size"] > 0:
        _add_check(
            candidate,
            "footer.bounds",
            "pass",
            "%d trailing bytes preserved after rootfs" % candidate["footer"]["size"],
        )
    else:
        _add_check(candidate, "footer.bounds", "pass", "rootfs ends at end of file")

    candidate["_score"] = max(0.0, min(score, 1.0))
    candidate["confidence"] = round(candidate["_score"], 3)
    candidate["verified"] = not candidate["_failed_checks"]
    return candidate


def _candidates_for_trx(data, header, filesystems, file_size):
    if header["type"] != "trx":
        return []
    declared_offsets = {
        item["role"]: (item.get("absolute_offset") or item["offset"])
        for item in header["offsets"]
        if item["offset"]
    }
    declared_rootfs = declared_offsets.get("rootfs")
    kernel_start = declared_offsets.get("kernel") or header["header_size"]
    container_end = min(header.get("declared_end") or file_size, file_size)
    region_end = container_end
    for value in declared_offsets.values():
        if declared_rootfs is not None and value > declared_rootfs:
            region_end = min(region_end, value)

    exact = _fs_at(filesystems, declared_rootfs) if declared_rootfs else None
    if exact is not None:
        rootfs_list = [exact]
    else:
        rootfs_list = [
            fs
            for fs in filesystems
            if kernel_start <= fs["offset"] < container_end
        ]

    candidates = []
    for rootfs_fs in rootfs_list:
        candidate = _new_candidate(
            header, rootfs_fs, file_size, filesystems, "trx"
        )
        actual_region_end = region_end
        if rootfs_fs["offset"] != declared_rootfs:
            actual_region_end = container_end
        _set_rootfs(candidate, rootfs_fs, actual_region_end, file_size)
        _evaluate_common(
            candidate,
            header,
            rootfs_fs,
            declared_rootfs,
            actual_region_end,
            file_size,
        )
        if rootfs_fs["offset"] != declared_rootfs:
            _add_warning(
                candidate,
                "declared rootfs offset is not a filesystem signature; this candidate uses observed evidence",
            )
        candidates.append(candidate)
    return candidates


def _candidates_for_uimage(data, header, filesystems, file_size):
    if header["type"] != "uimage":
        return []
    payload_start = header["data_offset"]
    payload_end = min(header.get("declared_end") or file_size, file_size)
    components = header.get("components") or []
    component_by_offset = {
        component["offset"]: component for component in components
    }
    rootfs_list = []
    if header["image_type"] == 7:
        fs = _fs_at(filesystems, payload_start)
        if fs is not None:
            rootfs_list.append(fs)
    for component in components:
        fs = _fs_at(filesystems, component["offset"])
        if fs is not None and fs not in rootfs_list:
            rootfs_list.append(fs)
    for fs in filesystems:
        if fs["offset"] >= payload_start and fs not in rootfs_list:
            rootfs_list.append(fs)

    candidates = []
    for rootfs_fs in rootfs_list:
        candidate = _new_candidate(
            header, rootfs_fs, file_size, filesystems, "uimage"
        )
        _set_rootfs(candidate, rootfs_fs, file_size, file_size)
        declared_rootfs = None
        if header["image_type"] == 7:
            declared_rootfs = payload_start
        elif rootfs_fs["offset"] in component_by_offset:
            declared_rootfs = rootfs_fs["offset"]
        _evaluate_common(
            candidate,
            header,
            rootfs_fs,
            declared_rootfs,
            file_size,
            file_size,
        )
        if rootfs_fs["offset"] in component_by_offset:
            component = component_by_offset[rootfs_fs["offset"]]
            _add_check(
                candidate,
                "uimage.component_offset",
                "pass",
                "rootfs signature matches multi-file component %d at offset %d"
                % (component["index"], component["offset"]),
            )
            candidate["_score"] = min(candidate["_score"] + 0.10, 1.0)
        elif payload_start <= rootfs_fs["offset"] < payload_end:
            if header["image_type"] not in (3, 4, 5):
                _add_warning(
                    candidate,
                    "filesystem signature is embedded inside a non-multi uImage payload",
                )
        if rootfs_fs["offset"] > payload_end:
            gap = rootfs_fs["offset"] - payload_end
            if gap <= 0x1000 or rootfs_fs["offset"] % 0x10000 == 0:
                _add_check(
                    candidate,
                    "rootfs.offset_alignment",
                    "pass",
                    "rootfs follows the uImage payload with %d bytes of padding" % gap,
                )
                candidate["_score"] = min(candidate["_score"] + 0.10, 1.0)
            else:
                _add_check(
                    candidate,
                    "rootfs.offset_alignment",
                    "warn",
                    "unusual %d byte gap between uImage payload and rootfs" % gap,
                )
        candidate["confidence"] = round(candidate["_score"], 3)
        candidates.append(candidate)
    return candidates


def _resolve_tplink_block(data, header, file_size):
    fields = header["fields"]
    candidates = []
    blocks = [header]
    if fields.get("bootldr_length"):
        inner = _probe_tplink(data, header["offset"] + 0x20200)
        if inner is not None and inner["fields"].get("rootfs_offset"):
            blocks.append(inner)
    for block in blocks:
        if not block["fields"].get("rootfs_offset"):
            continue
        rootfs_offset = block["offset"] + block["fields"]["rootfs_offset"]
        kernel_offset = block["offset"] + (
            block["fields"].get("kernel_offset") or block["header_size"]
        )
        candidates.append(
            {
                "header": header if block is not header else block,
                "block": block,
                "rootfs_offset": rootfs_offset,
                "kernel_offset": kernel_offset,
                "rootfs_length": block["fields"].get("rootfs_length"),
            }
        )
    return candidates


def _candidates_for_tplink(data, header, filesystems, file_size):
    if header["type"] != "tp-link":
        return []
    resolved = _resolve_tplink_block(data, header, file_size)
    candidates = []
    for item in resolved:
        block = item["block"]
        rootfs_offset = item["rootfs_offset"]
        exact = _fs_at(filesystems, rootfs_offset)
        rootfs_list = [exact] if exact is not None else []
        if exact is None:
            declared_end = min(
                block.get("declared_end") or file_size, file_size
            )
            rootfs_list = [
                fs
                for fs in filesystems
                if item["kernel_offset"] <= fs["offset"] < declared_end
            ]
        for rootfs_fs in rootfs_list:
            candidate = _new_candidate(
                header, rootfs_fs, file_size, filesystems, "tp-link"
            )
            rootfs_end = min(
                block.get("declared_end") or file_size, file_size
            )
            if item["rootfs_length"]:
                rootfs_end = min(
                    rootfs_offset + item["rootfs_length"], file_size
                )
            rootfs_end = min(max(rootfs_end, rootfs_offset), file_size)
            _set_rootfs(candidate, rootfs_fs, rootfs_end, file_size)
            _evaluate_common(
                candidate,
                header,
                rootfs_fs,
                rootfs_offset,
                rootfs_end,
                file_size,
            )
            if block is not header:
                _add_check(
                    candidate,
                    "container.nested_header",
                    "pass",
                    "inner TP-Link header at offset %d" % block["offset"],
                )
            if rootfs_fs["offset"] != rootfs_offset:
                _add_warning(
                    candidate,
                    "TP-Link rootfs offset is not a filesystem signature; candidate uses observed evidence",
                )
            candidates.append(candidate)
    return candidates


def _candidates_for_openwrt(data, header, filesystems, file_size):
    if header["type"] != "openwrt":
        return []
    fields = header["fields"]
    kernel_offset = header["offset"] + (fields.get("kernel_offset") or 0)
    rootfs_offset = header["offset"] + (fields.get("rootfs_offset") or 0)
    rootfs_length = fields.get("rootfs_length") or 0
    region_end = min(rootfs_offset + rootfs_length, file_size)

    exact = _fs_at(filesystems, rootfs_offset)
    rootfs_list = [exact] if exact is not None else []
    if exact is None:
        rootfs_list = [
            fs
            for fs in filesystems
            if kernel_offset <= fs["offset"] < region_end
        ]

    candidates = []
    for rootfs_fs in rootfs_list:
        candidate = _new_candidate(
            header, rootfs_fs, file_size, filesystems, "openwrt"
        )
        _set_rootfs(candidate, rootfs_fs, region_end, file_size)
        _evaluate_common(
            candidate,
            header,
            rootfs_fs,
            rootfs_offset,
            region_end,
            file_size,
        )
        if rootfs_fs["offset"] != rootfs_offset:
            _add_warning(
                candidate,
                "OpenWrt rootfs offset is not a filesystem signature; candidate uses observed evidence",
            )
        candidates.append(candidate)
    return candidates


def _candidates_for_raw(data, filesystems, file_size):
    candidates = []
    for fs in filesystems:
        candidate = _new_candidate(None, fs, file_size, filesystems, "raw")
        _set_rootfs(candidate, fs, file_size, file_size)
        _evaluate_common(
            candidate,
            None,
            fs,
            None,
            file_size,
            file_size,
        )
        candidate["_score"] += 0.10
        candidate["confidence"] = round(min(candidate["_score"], 1.0), 3)
        candidates.append(candidate)
    return candidates


def _dedupe_candidates(candidates):
    unique = {}
    for candidate in candidates:
        container = candidate.get("container") or {}
        rootfs = candidate.get("rootfs") or {}
        key = (
            container.get("type"),
            container.get("offset"),
            rootfs.get("offset"),
            rootfs.get("type"),
            candidate.get("footer", {}).get("offset"),
        )
        if key not in unique or candidate["confidence"] > unique[key]["confidence"]:
            unique[key] = candidate
    return list(unique.values())


def infer_layout(path):
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError as error:
        raise LayoutInputError(str(error))
    if not data:
        raise LayoutInputError("firmware image is empty")

    file_size = len(data)
    headers = find_headers(data)
    root_headers = _select_root_headers(headers)
    filesystems = find_filesystems(data)

    candidates = []
    for header in root_headers:
        if header["type"] == "trx":
            candidates.extend(
                _candidates_for_trx(data, header, filesystems, file_size)
            )
        elif header["type"] == "uimage":
            candidates.extend(
                _candidates_for_uimage(data, header, filesystems, file_size)
            )
        elif header["type"] == "tp-link":
            candidates.extend(
                _candidates_for_tplink(data, header, filesystems, file_size)
            )
        elif header["type"] == "openwrt":
            candidates.extend(
                _candidates_for_openwrt(data, header, filesystems, file_size)
            )

    if not candidates:
        candidates = _candidates_for_raw(data, filesystems, file_size)

    candidates = _dedupe_candidates(candidates)
    candidates.sort(
        key=lambda item: (
            -item["confidence"],
            item.get("rootfs", {}).get("offset", file_size),
            (item.get("container") or {}).get("type") or "",
        )
    )
    for index, candidate in enumerate(candidates, 1):
        candidate["id"] = index
        candidate.pop("_score", None)
        candidate.pop("_failed_checks", None)
        candidate.pop("_source", None)

    if not candidates:
        status = "unsupported"
        reason = "no validated firmware container or filesystem signature found"
    elif len(candidates) == 1 and candidates[0]["verified"]:
        status = "certain"
        reason = "one candidate passed all critical consistency checks"
    else:
        status = "ambiguous"
        if len(candidates) > 1:
            reason = "%d plausible layout candidates; no automatic selection" % len(
                candidates
            )
        else:
            reason = "the only candidate failed one or more critical checks"

    return {
        "schema_version": SCHEMA_VERSION,
        "firmware": {
            "path": os.path.abspath(path),
            "size": file_size,
        },
        "status": status,
        "reason": reason,
        "candidate_count": len(candidates),
        "selected_candidate": None,
        "candidates": candidates,
        "detected_headers": [
            {
                "type": header["type"],
                "offset": header["offset"],
                "header_size": header["header_size"],
                "declared_end": header.get("declared_end"),
                "errors": header["errors"],
                "warnings": header["warnings"],
            }
            for header in headers
        ],
        "detected_filesystems": filesystems,
    }


def select_candidate(document, candidate_id):
    candidates = document.get("candidates") or []
    if candidate_id < 1 or candidate_id > len(candidates):
        raise LayoutInputError(
            "candidate %d does not exist (available: 1..%d)"
            % (candidate_id, len(candidates))
        )
    document["selected_candidate"] = candidate_id
    document["selection"] = "explicit"
    return candidates[candidate_id - 1]


def _shell_quote(value):
    value = "" if value is None else str(value)
    return "'" + value.replace("'", "'\"'\"'") + "'"


def _env_lines(document):
    selected_id = document.get("selected_candidate")
    candidate = None
    if selected_id:
        candidate = document["candidates"][selected_id - 1]
    elif document["status"] == "certain" and len(document["candidates"]) == 1:
        selected_id = 1
        candidate = document["candidates"][0]

    values = {
        "LAYOUT_STATUS": document["status"],
        "LAYOUT_REASON": document["reason"],
        "LAYOUT_CANDIDATE_COUNT": document["candidate_count"],
        "LAYOUT_SELECTED": "1" if candidate else "0",
        "LAYOUT_CANDIDATE": selected_id or "",
    }
    if candidate:
        container = candidate.get("container") or {}
        rootfs = candidate.get("rootfs") or {}
        footer = candidate.get("footer") or {}
        header_image = candidate.get("header_image") or {}
        values.update(
            {
                "LAYOUT_CONFIDENCE": candidate["confidence"],
                "LAYOUT_VERIFIED": "1" if candidate["verified"] else "0",
                "LAYOUT_CONTAINER_TYPE": container.get("type") or "unknown",
                "LAYOUT_CONTAINER_OFFSET": container.get("offset") or 0,
                "LAYOUT_CONTAINER_HEADER_SIZE": container.get("header_size") or 0,
                "LAYOUT_CONTAINER_DECLARED_SIZE": container.get("declared_size") or "",
                "LAYOUT_CONTAINER_DECLARED_END": container.get("declared_end") or "",
                "LAYOUT_HEADER_IMAGE_OFFSET": header_image.get("offset") or 0,
                "LAYOUT_HEADER_IMAGE_SIZE": header_image.get("size") or 0,
                "LAYOUT_ROOTFS_TYPE": rootfs.get("type") or "",
                "LAYOUT_ROOTFS_OFFSET": rootfs.get("offset") or "",
                "LAYOUT_ROOTFS_SIZE": rootfs.get("filesystem_size") or "",
                "LAYOUT_ROOTFS_END": rootfs.get("end") or "",
                "LAYOUT_ROOTFS_ENDIANESS": (
                    "-%s" % rootfs["endian"]
                    if rootfs.get("endian") in ("le", "be")
                    else ""
                ),
                "LAYOUT_ROOTFS_COMPRESSION": rootfs.get("compression") or "unknown",
                "LAYOUT_ROOTFS_BLOCKSIZE": rootfs.get("blocksize") or "",
                "LAYOUT_ROOTFS_VERSION": rootfs.get("version") or "",
                "LAYOUT_FOOTER_OFFSET": footer.get("offset") or "",
                "LAYOUT_FOOTER_SIZE": footer.get("size") or 0,
            }
        )
    return [
        "%s=%s" % (key, _shell_quote(values[key]))
        for key in sorted(values)
    ]


def _format_bytes(value):
    return "{:,}".format(value) if isinstance(value, int) else str(value)


def format_text(document):
    firmware = document["firmware"]
    lines = [
        "Firmware: %s (%s bytes)" % (firmware["path"], _format_bytes(firmware["size"])),
        "Layout status: %s - %s" % (document["status"].upper(), document["reason"]),
    ]
    selected = document.get("selected_candidate")
    for candidate in document["candidates"]:
        marker = " [selected]" if selected == candidate["id"] else ""
        container = candidate.get("container") or {}
        rootfs = candidate.get("rootfs") or {}
        verified = "verified" if candidate["verified"] else "needs review"
        lines.append(
            "Candidate %d%s: confidence %.3f, %s, container=%s@%s, rootfs=%s@%s"
            % (
                candidate["id"],
                marker,
                candidate["confidence"],
                verified,
                container.get("type") or "none",
                container.get("offset", 0),
                rootfs.get("type") or "none",
                rootfs.get("offset", 0),
            )
        )
        lines.append(
            "  %-10s %-12s %-12s %12s %12s"
            % ("offset", "size", "role", "type", "end")
        )
        for partition in candidate["partitions"]:
            lines.append(
                "  %-10d %-12d %-12s %12s %12d"
                % (
                    partition["offset"],
                    partition["size"],
                    partition["role"],
                    partition["type"],
                    partition["end"],
                )
            )
        if candidate["warnings"]:
            for warning in candidate["warnings"]:
                lines.append("  warning: %s" % warning)
        failures = [
            check
            for check in candidate["validation"]
            if check["status"] == "fail"
        ]
        for check in failures:
            lines.append("  FAIL %s: %s" % (check["check"], check["detail"]))

    if document["status"] == "ambiguous" and not selected:
        lines.append(
            "No layout was selected. Inspect the candidates, then rerun with --select N."
        )
    elif selected:
        lines.append(
            "Candidate %d was selected explicitly; this is not an automatic default."
            % selected
        )
    return "\n".join(lines)


def write_output(path, content):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)
        if not content.endswith("\n"):
            handle.write("\n")


def build_parser():
    parser = argparse.ArgumentParser(
        description=(
            "Infer firmware partition layout from headers and filesystem offsets. "
            "Ambiguous layouts are reported as candidates and are not auto-selected."
        )
    )
    parser.add_argument("firmware", help="firmware image to inspect")
    parser.add_argument(
        "--select",
        "--candidate",
        dest="select",
        type=int,
        metavar="N",
        help="explicitly select a 1-based candidate number",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="write the full layout document to stdout as JSON",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "env"),
        default="text",
        help="stdout format (default: text)",
    )
    parser.add_argument(
        "--json-output",
        metavar="FILE",
        help="also write the full layout document to FILE",
    )
    parser.add_argument(
        "--env-output",
        metavar="FILE",
        help="also write shell-compatible LAYOUT_* variables to FILE",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="suppress normal text output",
    )
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        document = infer_layout(args.firmware)
        if args.select is not None:
            select_candidate(document, args.select)
    except LayoutInputError as error:
        print("ERROR: %s" % error, file=sys.stderr)
        return 4

    json_text = json.dumps(document, indent=2, sort_keys=True)
    env_text = "\n".join(_env_lines(document))

    if args.json_output:
        write_output(args.json_output, json_text)
    if args.env_output:
        write_output(args.env_output, env_text)

    output_format = "json" if args.json else args.format
    if not args.quiet:
        if output_format == "json":
            print(json_text)
        elif output_format == "env":
            print(env_text)
        else:
            print(format_text(document))

    if document["selected_candidate"]:
        return 0
    if document["status"] == "certain":
        return 0
    if document["status"] == "ambiguous":
        return 2
    return 3


if __name__ == "__main__":
    sys.exit(main())
