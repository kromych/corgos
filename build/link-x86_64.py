#!/usr/bin/env python3
"""Cargo linker wrapper targeting `x86_64-unknown-linux-gnu` via `clang_link`."""

import clang_link
import sys

completed_process = clang_link.link("x86_64-unknown-linux-gnu")
sys.exit(completed_process.returncode)
