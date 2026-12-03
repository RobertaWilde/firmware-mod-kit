# Layout Acceptance Fixtures

`test_firmware_layout.py` builds deterministic firmware fixtures with valid container headers and filesystem superblocks. The required TRX, uImage, and TP-Link layouts are listed below and were checked by hand from the fixture byte offsets; the tests assert those values directly. An OpenWrt c700 fixture and a multi-image uImage fixture cover additional real-world formats.

| Fixture | Container | Kernel/payload | Rootfs | Rootfs end | Footer |
|:--|:--|:--|:--|:--|:--|
| `trx.bin` | TRX v2 at `0x0`, header `0x20` | `0x1000` | SquashFS at `0x10000` | `0x16000` | `0x16000..0x18000` |
| `uimage.bin` | uImage at `0x0`, header `0x40` | `0x40..0x8040` | SquashFS at `0x10000` | `0x16000` | none |
| `tplink.bin` | TP-Link v1 at `0x0`, header `0x200` | `0x200` | SquashFS at `0x10000` | `0x16000` | none |
| `openwrt.bin` | OpenWrt c700 at `0x0`, header `0x200` | `0x200..0x4200` | SquashFS at `0x10000` | `0x16000` | none |

The suite also verifies that:

- two valid filesystem signatures without a disambiguating container produce two candidates and exit status `2`;
- a TRX with a corrupted header CRC is reported for review instead of being marked certain;
- explicit `--select N` resolves an ambiguous layout;
- `--env-output` provides the fields used by the existing extraction/build scripts.

Run the suite with:

```sh
python3 -m unittest discover -s tests -v
```
