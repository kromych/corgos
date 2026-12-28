"""Read Snout's synthetic video pattern from the guest console's ANSI cell updates."""

import re

from .stack import check

MOVE = re.compile(rb"\x1b\[(\d{1,4});(\d{1,4})H")
RUN = re.compile(rb"\x1b\[38;5;(\d{1,3});48;5;\d{1,3}m((?:\xe2\x96\x80)+)")


def intensity(color):
    if 232 <= color <= 255:
        return (color - 232) * 10 + 8
    if 16 <= color <= 231:
        return (0, 95, 135, 175, 215, 255)[(color - 16) // 36]
    return 128


def numbers(output):
    # Screen writes the complete first row on frame one, and only changed
    # runs thereafter. Reconstruct that row and sample each stripe's center.
    first = left = None
    row = []
    sequence = []
    dirty = False
    moves = list(MOVE.finditer(output))
    for move, end in zip(moves, moves[1:]):
        y, x = map(int, move.groups())
        if y != first and dirty:
            dirty = False
            if len(row) < 8:
                continue
            sample = [row[(2 * i + 1) * len(row) // 16] for i in range(8)]
            if sample[0] < 175 or sample[-1] > 70 or any(70 < v < 175 for v in sample):
                continue
            n = sum((v >= 175) << i for i, v in enumerate(sample[1:-1]))
            if not sequence or n != sequence[-1]:
                if sequence and (n - sequence[-1]) % 64 > 12:
                    sequence.clear()
                sequence.append(n)
                if len(sequence) == 10:
                    return sequence
        if first is not None and y != first:
            continue
        data = []
        for run in RUN.finditer(output, move.end(), end.start()):
            data.extend([intensity(int(run[1]))] * (len(run[2]) // 3))
        if not data:
            continue
        if first is None:
            first, left, row = y, x, data
        else:
            check(left <= x and x - left + len(data) <= len(row), "guest video geometry changed")
            row[x - left : x - left + len(data)] = data
        dirty = True
    raise RuntimeError("insufficient moving numbered frames on the guest terminal")
