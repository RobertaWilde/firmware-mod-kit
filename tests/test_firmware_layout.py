#!/usr/bin/env python3

import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

import firmware_layout


def trx_crc(payload):
    crc = 0xFFFFFFFF
    for value in payload:
        crc ^= value
        for _ in range(8):
            crc = (crc >> 1) ^ 0xEDB88320 if crc & 1 else crc >> 1
    return crc & 0xFFFFFFFF


def make_squashfs(size, version=4, endian="le", blocksize=65536, compression=2):
    image = bytearray(size)
    pack = "<" if endian == "le" else ">"
    image[0:4] = b"hsqs" if endian == "le" else b"sqsh"
    if version >= 4:
        struct.pack_into(pack + "I", image, 12, blocksize)
        struct.pack_into(pack + "H", image, 20, compression)
        struct.pack_into(pack + "H", image, 28, 4)
        struct.pack_into(pack + "H", image, 30, 0)
        struct.pack_into(pack + "Q", image, 40, size)
    elif version == 3:
        struct.pack_into(pack + "H", image, 28, 3)
        struct.pack_into(pack + "H", image, 30, 0)
        struct.pack_into(pack + "I", image, 51, blocksize)
        struct.pack_into(pack + "Q", image, 63, size)
    else:
        struct.pack_into(pack + "I", image, 8, size)
        struct.pack_into(pack + "H", image, 28, 2)
        struct.pack_into(pack + "H", image, 30, 0)
        struct.pack_into(pack + "H", image, 32, blocksize)
    return bytes(image)


def make_trx():
    image = bytearray(0x18000)
    image[0:4] = b"HDR0"
    struct.pack_into("<I", image, 4, 0x16000)
    struct.pack_into("<I", image, 12, 0x00020000)
    struct.pack_into("<I", image, 16, 32)
    struct.pack_into("<I", image, 20, 0x1000)
    struct.pack_into("<I", image, 24, 0x10000)
    image[0x10000:0x16000] = make_squashfs(0x6000)
    struct.pack_into("<I", image, 8, trx_crc(image[12:0x16000]))
    image[0x16000:0x18000] = b"\xA5" * 0x2000
    return bytes(image)


def make_uimage():
    image = bytearray(0x16000)
    image[0:4] = b"\x27\x05\x19\x56"
    struct.pack_into(">I", image, 12, 0x8000)
    image[30] = 2
    image[31] = 0
    image[32:64] = b"kernel".ljust(32, b"\x00")
    image[64 : 64 + 0x8000] = b"K" * 0x8000
    struct.pack_into(">I", image, 24, zlib.crc32(image[64 : 64 + 0x8000]))
    struct.pack_into(">I", image, 4, 0)
    struct.pack_into(">I", image, 4, zlib.crc32(image[0:64]))
    image[0x10000:0x16000] = make_squashfs(0x6000)
    return bytes(image)


def make_multi_uimage():
    kernel = b"K" * 0x1000
    rootfs = make_squashfs(0x2000)
    table_size = 12 + 8
    kernel_offset = table_size
    rootfs_offset = table_size + len(kernel)
    payload = (
        struct.pack(">III", len(kernel), len(rootfs), 0)
        + struct.pack(">II", kernel_offset, rootfs_offset)
        + kernel
        + rootfs
    )
    image = bytearray(64 + len(payload))
    image[0:4] = b"\x27\x05\x19\x56"
    struct.pack_into(">I", image, 12, len(payload))
    image[30] = 4
    image[64:] = payload
    struct.pack_into(">I", image, 24, zlib.crc32(payload))
    struct.pack_into(">I", image, 4, 0)
    struct.pack_into(">I", image, 4, zlib.crc32(image[0:64]))
    return bytes(image)


def make_tplink():
    image = bytearray(0x16000)
    struct.pack_into(">I", image, 0, 0x01000000)
    image[4 : 4 + len(b"TP-LINK Technologies")] = b"TP-LINK Technologies"
    struct.pack_into(">I", image, 0x7C, 0x16000)
    struct.pack_into(">I", image, 0x80, 0x200)
    struct.pack_into(">I", image, 0x84, 0x4000)
    struct.pack_into(">I", image, 0x88, 0x10000)
    struct.pack_into(">I", image, 0x8C, 0x6000)
    image[0x10000:0x16000] = make_squashfs(0x6000)
    return bytes(image)


def make_openwrt():
    image = bytearray(0x16000)
    image[0:4] = b"\x01\x00\x00\x00"
    image[4:4 + len(b"OpenWrt")] = b"OpenWrt"
    image[0x1C:0x1C + len(b"r-test")] = b"r-test"
    struct.pack_into(">I", image, 0x7C, 0x2000000)
    struct.pack_into(">I", image, 0x80, 0x200)
    struct.pack_into(">I", image, 0x84, 0x4000)
    struct.pack_into(">I", image, 0x88, 0x10000)
    struct.pack_into(">I", image, 0x8C, 0x6000)
    image[0x10000:0x16000] = make_squashfs(0x6000)
    return bytes(image)


class FirmwareLayoutTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tempdir.cleanup()

    def write_firmware(self, name, content):
        path = os.path.join(self.tempdir.name, name)
        with open(path, "wb") as handle:
            handle.write(content)
        return path

    def test_trx_layout_matches_manual_inspection(self):
        path = self.write_firmware("trx.bin", make_trx())
        document = firmware_layout.infer_layout(path)

        self.assertEqual(document["status"], "certain")
        self.assertEqual(document["candidate_count"], 1)
        candidate = document["candidates"][0]
        self.assertTrue(candidate["verified"])
        self.assertEqual(candidate["container"]["type"], "trx")
        self.assertEqual(candidate["rootfs"]["offset"], 0x10000)
        self.assertEqual(candidate["rootfs"]["type"], "squashfs")
        self.assertEqual(candidate["rootfs"]["end"], 0x16000)
        self.assertEqual(candidate["footer"]["offset"], 0x16000)
        self.assertEqual(candidate["footer"]["size"], 0x2000)
        roles = {part["role"]: part for part in candidate["partitions"]}
        self.assertEqual(roles["loader"]["offset"], 0x20)
        self.assertEqual(roles["kernel"]["offset"], 0x1000)
        self.assertEqual(roles["rootfs"]["offset"], 0x10000)

    def test_uimage_layout_matches_manual_inspection(self):
        path = self.write_firmware("uimage.bin", make_uimage())
        document = firmware_layout.infer_layout(path)

        self.assertEqual(document["status"], "certain")
        candidate = document["candidates"][0]
        self.assertTrue(candidate["verified"])
        self.assertEqual(candidate["container"]["type"], "uimage")
        self.assertEqual(candidate["rootfs"]["offset"], 0x10000)
        self.assertEqual(candidate["rootfs"]["end"], 0x16000)
        self.assertEqual(candidate["footer"]["size"], 0)

    def test_tplink_layout_matches_manual_inspection(self):
        path = self.write_firmware("tplink.bin", make_tplink())
        document = firmware_layout.infer_layout(path)

        self.assertEqual(document["status"], "certain")
        candidate = document["candidates"][0]
        self.assertTrue(candidate["verified"])
        self.assertEqual(candidate["container"]["type"], "tp-link")
        self.assertEqual(candidate["rootfs"]["offset"], 0x10000)
        self.assertEqual(candidate["rootfs"]["end"], 0x16000)

    def test_multi_image_uimage_uses_component_offsets(self):
        path = self.write_firmware("multi-uimage.bin", make_multi_uimage())
        document = firmware_layout.infer_layout(path)

        self.assertEqual(document["status"], "certain")
        candidate = document["candidates"][0]
        self.assertEqual(candidate["container"]["type"], "uimage")
        self.assertEqual(candidate["rootfs"]["offset"], 64 + 20 + 0x1000)
        self.assertEqual(candidate["rootfs"]["end"], 64 + 20 + 0x1000 + 0x2000)

    def test_openwrt_header_exposes_kernel_and_rootfs_partitions(self):
        path = self.write_firmware("openwrt.bin", make_openwrt())
        document = firmware_layout.infer_layout(path)

        self.assertEqual(document["status"], "certain")
        candidate = document["candidates"][0]
        self.assertEqual(candidate["container"]["type"], "openwrt")
        self.assertEqual(candidate["rootfs"]["offset"], 0x10000)
        roles = {part["role"]: part for part in candidate["partitions"]}
        self.assertEqual(roles["kernel"]["offset"], 0x200)
        self.assertEqual(roles["kernel"]["end"], 0x4200)

    def test_two_filesystems_produce_candidates_not_default(self):
        image = bytearray(0x18000)
        image[0x1000:0x7000] = make_squashfs(0x6000)
        image[0xA000:0x10000] = make_squashfs(0x6000)
        path = self.write_firmware("ambiguous.bin", bytes(image))

        document = firmware_layout.infer_layout(path)
        self.assertEqual(document["status"], "ambiguous")
        self.assertEqual(document["candidate_count"], 2)
        self.assertIsNone(document["selected_candidate"])
        self.assertEqual(
            sorted(item["rootfs"]["offset"] for item in document["candidates"]),
            [0x1000, 0xA000],
        )

    def test_crc_mismatch_is_not_accepted_as_certain(self):
        image = bytearray(make_trx())
        image[8] ^= 0xFF
        path = self.write_firmware("bad-trx.bin", bytes(image))

        document = firmware_layout.infer_layout(path)
        self.assertEqual(document["status"], "ambiguous")
        self.assertIsNone(document["selected_candidate"])
        failures = [
            check
            for check in document["candidates"][0]["validation"]
            if check["status"] == "fail"
        ]
        self.assertTrue(failures)

    def test_explicit_selection_resolves_ambiguity(self):
        image = bytearray(0x18000)
        image[0x1000:0x7000] = make_squashfs(0x6000)
        image[0xA000:0x10000] = make_squashfs(0x6000)
        path = self.write_firmware("ambiguous.bin", bytes(image))

        document = firmware_layout.infer_layout(path)
        selected = firmware_layout.select_candidate(document, 2)
        self.assertEqual(document["selected_candidate"], 2)
        self.assertEqual(selected["id"], 2)

    def test_cli_returns_two_for_ambiguous_layout(self):
        image = bytearray(0x18000)
        image[0x1000:0x7000] = make_squashfs(0x6000)
        image[0xA000:0x10000] = make_squashfs(0x6000)
        path = self.write_firmware("ambiguous.bin", bytes(image))

        result = subprocess.run(
            [os.path.join(REPO_ROOT, "firmware_layout.py"), path],
            cwd=REPO_ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("Candidate 1", result.stdout)
        self.assertIn("Candidate 2", result.stdout)
        self.assertIn("No layout was selected", result.stdout)

    def test_env_output_keeps_existing_build_contract(self):
        path = self.write_firmware("trx.bin", make_trx())
        env_path = os.path.join(self.tempdir.name, "layout.env")
        result = subprocess.run(
            [
                os.path.join(REPO_ROOT, "firmware_layout.py"),
                "--quiet",
                "--env-output",
                env_path,
                path,
            ],
            cwd=REPO_ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0)
        values = {}
        with open(env_path, "r", encoding="utf-8") as handle:
            for line in handle:
                key, value = line.rstrip("\n").split("=", 1)
                values[key] = value.strip("'")
        self.assertEqual(values["LAYOUT_ROOTFS_OFFSET"], "65536")
        self.assertEqual(values["LAYOUT_ROOTFS_TYPE"], "squashfs")
        self.assertEqual(values["LAYOUT_FOOTER_OFFSET"], "90112")
        self.assertEqual(values["LAYOUT_STATUS"], "certain")


if __name__ == "__main__":
    unittest.main()
