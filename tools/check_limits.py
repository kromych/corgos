#!/usr/bin/env python3
"""Enforce CorgOS structural invariants:
1. No project source/config file exceeds 200,000 bytes (200K).
2. No function in Rust/Python/Assembly exceeds 500 lines.
3. No hardware busy-polling loops in runtime kernel or driver crates.
4. Every `unsafe` block/fn/impl/trait in CorgOS Rust sources carries a `// SAFETY:` or `# Safety` proof.
5. No promotional or filler prose adverbs (`cleanly`, `gracefully`, `seamlessly`, etc.) in source or docs.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

import opus_sources
import rtc_sources
import wifi_firmware
import vendor_matrix

MAX_FILE_BYTES = 200_000
MAX_FUNC_LINES = 500

SKIP_DIRS = {
    ".git",
    "target",
    "edk2-uefi",
    "esp",
    "ovmf",
    "__pycache__",
}

SKIP_FILES = {
    "Cargo.lock",
    "disk.img",
    "disk-x86_64.img",
    "disk-aarch64.img",
    "initrd.tar",
    "initrd-x86_64.tar",
    "initrd-aarch64.tar",
    "fw.log",
    "serial1.log",
    "serial2.log",
}

RUST_FN_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:default\s+)?(?:const\s+)?(?:async\s+)?"
    r"(?:unsafe\s+)?(?:extern\s+\"[^\"]*\"\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
PY_DEF_RE = re.compile(r"^(\s*)(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
UNSAFE_ITEM_RE = re.compile(r"\bunsafe\s*(?:\{|fn\b|impl\b|trait\b|extern\b)")
FILLER_PROSE_RE = re.compile(
    r"\b(cleanly|gracefully|seamlessly|smoothly|nicely|neatly|effortlessly|"
    r"elegantly|beautifully|flawless|flawlessly|perfectly|magically|automagically|"
    r"blazing|blazingly|rock[- ]solid|bulletproof|battle[- ]tested|world[- ]class|"
    r"industrial[- ]strength|best[- ]in[- ]class|awesome|amazing|brilliant|cleverly|"
    r"handily|trivially|purely|pure-rust|transparently|effortless|seamless|graceful|"
    r"demand[- ]load(?:ed|ing)?|event[- ]driven|lightweight|high[- ]perf(?:ormance)?|"
    r"zero[- ]poll(?:ing)?)\b",
    re.IGNORECASE,
)


def strip_rust_strings_and_comments(line: str, in_block_comment: bool) -> tuple[str, bool]:
    out = []
    i = 0
    n = len(line)
    in_str = False
    while i < n:
        if in_block_comment:
            if i + 1 < n and line[i : i + 2] == "*/":
                in_block_comment = False
                i += 2
            else:
                i += 1
            continue
        if in_str:
            if line[i] == "\\" and i + 1 < n:
                i += 2
            elif line[i] == '"':
                in_str = False
                i += 1
            else:
                i += 1
            continue
        if i + 1 < n and line[i : i + 2] == "//":
            break
        if i + 1 < n and line[i : i + 2] == "/*":
            in_block_comment = True
            i += 2
            continue
        if line[i] == '"':
            in_str = True
            i += 1
            continue
        if line[i] == "'":
            # Skip char literal like '{' or '\n' (not lifetime 'a)
            if i + 2 < n and line[i + 2] == "'":
                i += 3
                continue
            if i + 3 < n and line[i + 1] == "\\" and line[i + 3] == "'":
                i += 4
                continue
        out.append(line[i])
        i += 1
    return "".join(out), in_block_comment


def check_rust_functions(path: Path) -> list[str]:
    violations: list[str] = []
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    in_block_comment = False
    active: list[tuple[str, int, int]] = []  # (name, start_line, start_depth)
    pending_fn: tuple[str, int] | None = None
    depth = 0

    for lineno, raw in enumerate(lines, start=1):
        cleaned, in_block_comment = strip_rust_strings_and_comments(raw, in_block_comment)
        if pending_fn is None:
            m = RUST_FN_RE.match(cleaned)
            if m:
                pending_fn = (m.group(1), lineno)

        for ch in cleaned:
            if ch == "{":
                if pending_fn is not None:
                    active.append((pending_fn[0], pending_fn[1], depth))
                    pending_fn = None
                depth += 1
            elif ch == "}":
                depth = max(0, depth - 1)
                while active and active[-1][2] == depth:
                    fn_name, start_line, _ = active.pop()
                    length = lineno - start_line + 1
                    if length > MAX_FUNC_LINES:
                        violations.append(
                            f"{path}:{start_line}: fn `{fn_name}` is {length} lines (> {MAX_FUNC_LINES})"
                        )
            elif ch == ";" and pending_fn is not None:
                # Trait/extern declaration without body
                pending_fn = None
    return violations


def check_python_functions(path: Path) -> list[str]:
    violations: list[str] = []
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    stack: list[tuple[str, int, int]] = []  # (name, start_line, indent)

    def close_to(indent: int, end_line: int) -> None:
        while stack and stack[-1][2] >= indent:
            fn_name, start_line, _ = stack.pop()
            length = end_line - start_line + 1
            if length > MAX_FUNC_LINES:
                violations.append(
                    f"{path}:{start_line}: def `{fn_name}` is {length} lines (> {MAX_FUNC_LINES})"
                )

    for lineno, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" \t"))
        close_to(indent, lineno - 1)
        m = PY_DEF_RE.match(raw)
        if m:
            stack.append((m.group(2), lineno, indent))
    close_to(0, len(lines))
    return violations


def check_no_polling(root: Path, path: Path) -> list[str]:
    rel = path.relative_to(root).as_posix()
    # Early boot loader & panic fallback are allowed synchronous serial flush;
    # runtime kernel & userspace drivers must not busy-poll hardware status registers.
    if not (rel.startswith("corgos/kernel/") or rel.startswith("corgos/user/")):
        return []
    if path.suffix != ".rs":
        return []
    text = path.read_text(encoding="utf-8", errors="replace")
    violations: list[str] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if "poll_uart" in line and not line.strip().startswith("//"):
            violations.append(f"{rel}:{lineno}: runtime crate references `poll_uart`")
    return violations


def check_unsafe_safety_docs(root: Path, path: Path) -> tuple[int, list[str]]:
    rel = path.relative_to(root).as_posix()
    if path.suffix != ".rs":
        return 0, []
    if not (rel.startswith("corgos/") or rel.startswith("support/") or rel.startswith("formal/")):
        return 0, []
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    total = 0
    violations: list[str] = []
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
            continue
        code = line.split("//", 1)[0]
        if not UNSAFE_ITEM_RE.search(code):
            continue
        total += 1
        window = "\n".join(lines[max(0, idx - 12) : idx + 1])
        if "SAFETY:" not in window and "# Safety" not in window:
            violations.append(f"{rel}:{idx + 1}: undocumented `unsafe` missing `// SAFETY:` or `# Safety` proof")
    return total, violations


def check_prose_tone(root: Path, path: Path) -> list[str]:
    rel = path.relative_to(root).as_posix()
    if rel == "tools/check_limits.py":
        return []
    if path.suffix not in {".rs", ".py", ".S", ".s", ".md"}:
        return []
    violations: list[str] = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        m = FILLER_PROSE_RE.search(line)
        if m:
            violations.append(f"{rel}:{lineno}: filler/promotional word `{m.group(0)}`")
    return violations


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    file_violations: list[str] = []
    func_violations: list[str] = []
    poll_violations: list[str] = []
    safety_violations: list[str] = []
    prose_violations: list[str] = []
    checked_files = 0
    total_unsafe = 0

    # Only these exact upstream files are exempt from the project source limit.
    try:
        verified = {wifi_firmware.SOURCE / name for name in wifi_firmware.load()}
        verified.update(rtc_sources.verify(name) for name in rtc_sources.BUNDLES)
        verified.add(opus_sources.verify())
        vendor_matrix.verify()
        verified.update(vendor_matrix.OUTPUT.rglob("*"))
    except (OSError, ValueError) as err:
        print(f"[FAIL] Vendored source or firmware: {err}")
        return 1

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        # Skip upstream Cargo sources while still checking local code in vendor/.
        if Path(dirpath) == root / "vendor" and "crates" in dirnames:
            dirnames.remove("crates")
        for fname in filenames:
            if fname in SKIP_FILES or fname.endswith((".log", ".img", ".tar", ".efi")):
                continue
            path = Path(dirpath) / fname
            if path in verified or not path.is_file() or path.is_symlink():
                continue
            checked_files += 1
            size = path.stat().st_size
            if size > MAX_FILE_BYTES:
                file_violations.append(
                    f"{path.relative_to(root)}: {size} bytes (> {MAX_FILE_BYTES})"
                )
            if path.suffix == ".rs":
                func_violations.extend(check_rust_functions(path))
            elif path.suffix == ".py":
                func_violations.extend(check_python_functions(path))
            poll_violations.extend(check_no_polling(root, path))
            u_cnt, u_viols = check_unsafe_safety_docs(root, path)
            total_unsafe += u_cnt
            safety_violations.extend(u_viols)
            prose_violations.extend(check_prose_tone(root, path))

    ok = True
    for label, items in [
        ("FILE SIZE (>200K)", file_violations),
        ("FUNCTION LENGTH (>500 lines)", func_violations),
        ("RUNTIME POLLING", poll_violations),
        ("UNDOCUMENTED UNSAFE", safety_violations),
        ("PROSE TONE", prose_violations),
    ]:
        if items:
            ok = False
            print(f"[FAIL] {label}:")
            for item in items:
                print(f"  - {item}")

    if ok:
        print(
            f"[PASS] Checked {checked_files} files: all <= {MAX_FILE_BYTES} bytes, "
            f"all functions <= {MAX_FUNC_LINES} lines, zero runtime poll_uart uses, "
            f"{total_unsafe}/{total_unsafe} unsafe items documented with SAFETY proofs, "
            f"zero filler prose terms."
        )
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
