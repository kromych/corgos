# PCI IDs Database (`data/hwdata`)

- **Upstream source**: `https://pci-ids.ucw.cz/v2.2/pci.ids` (The PCI ID Project)
- **Version**: `2026.12.25` (`2026-12-25 03:15:02`)
- **Coverage**: 2,527 vendors, 22,162 devices, 18,317 subsystems, 22 base classes (with subclasses and programming interfaces)
- **License**: Dual-licensed under the 3-clause BSD License or GNU GPL v2+ (as stated in the embedded upstream file header)

## Layout

To stay under the repository 200 KiB per-file ceiling (`tools/check_limits.py`), the deterministic gzip-9 stream is split into 180,000-byte chunks (`pci.ids.gz.00`, `pci.ids.gz.01`, `pci.ids.gz.02`). Rootfs assembly (`run.py::stage_hwdata` and `tools/build_live_media.py`) concatenates and validates the chunks into `/usr/share/hwdata/pci.ids.gz`, which `/bin/lspci` streams via `corgos_pkg::pci_ids`.

To refresh from upstream:

```sh
python3 tools/update_pci_ids.py
```
