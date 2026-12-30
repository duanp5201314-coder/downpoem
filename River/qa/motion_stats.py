"""River R13 synthetic motion evidence. Read-only, standard library only.

audit(doc) validates the raw decoded motion.json object, returning the expected
reduced.json. A block contains one run of each timing mode. Summary P95 uses
nearest rank over individual measured frames, excluding the twelve warmups.
All process memory quantities are bytes, and elapsed and raster times use us.
"""
from __future__ import annotations

import re
from statistics import mean


MODES = ("full", "strips", "bands")
NAMES = ("still", "hover", "hover_traffic", "forced")
WIDTH, HEIGHT, FRAMES = 1020, 712, 120
WARMUP, FPS = 12, 60
PEAK_KEYS = ("layout_cycles", "raster_cycles", "cycles", "elapsed_us", "raster_us", "pws", "private_bytes")
COUNTS = ("frame", "w", "h", "rows", "first_row", "envelope_rows", "bands", "cache_bytes",
          "full_buffer", "band_buffer", *PEAK_KEYS)
FRAME_FIELDS = {*COUNTS, "scale", "hit", "force", "memory_readable", "moved", "counter", "x", "y"}
REJECT = (
    ["--check-render", "--motion"],
    ["--check-render", "--motion", "bands"],
    ["--check-render", "invalid", "--motion"],
    ["--check-render", "bands", "--motion", "extra"],
    ["--check-render", "bands", "--motion", "--series"],
)


def _need(ok, reason):
    if not ok:
        raise ValueError("motion evidence mismatch: " + reason)


def _uint(x):
    return type(x) is int and 0 <= x < 2**64


def _keys(obj, keys):
    _need(type(obj) is dict and set(obj) == set(keys), "object fields")


def _length(seq, count):
    _need(type(seq) is list and len(seq) == count, "list length")


def _digest(s):
    return type(s) is str and re.fullmatch(r"[0-9a-f]{64}", s) is not None


def _frame(f, mode, name, index):
    _keys(f, FRAME_FIELDS)
    _need(all(_uint(f[k]) for k in COUNTS), "unsigned frame counters")
    _need(f["frame"] == index and (f["w"], f["h"]) == (WIDTH, HEIGHT)
          and type(f["scale"]) in (int, float) and f["scale"] == 1, "size or frame index")
    moving = name != "still"
    updated = name in ("hover_traffic", "forced") and index in (0, 60)
    forced = name == "forced"
    _need(f["moved"] is moving and f["counter"] is updated and f["force"] is forced, "input phase")
    if moving:
        _need(_uint(f["x"]) and _uint(f["y"]) and f["x"] == 25 + (11 * index) % 780
              and f["y"] == 90 + (29 * index) % 485, "pointer position")
    else:
        _need(f["x"] is None and f["y"] is None, "still pointer")
    _need(f["memory_readable"] is True and f["pws"] > 0 and f["private_bytes"] > 0, "memory")
    _need(f["layout_cycles"] > 0 and f["raster_cycles"] > 0
          and f["cycles"] == f["layout_cycles"] + f["raster_cycles"], "cycle delta")
    _need(f["raster_us"] <= f["elapsed_us"] and f["elapsed_us"] > 0, "wall time")
    _need(f["cache_bytes"] <= 384 * 1024, "cache")
    _need((f["full_buffer"] > 0) == (mode in ("full", "compare"))
          and (f["band_buffer"] > 0) == (mode != "full"), "render buffers")
    y, n, span = f["first_row"], f["rows"], f["envelope_rows"]
    _need(n <= span <= HEIGHT - y and f["hit"] is (n == 0), "draw interval")
    if n == 0:
        _need(y == span == 0 and not updated, "empty interval or missed update")
    if forced or mode in ("full", "strips"):
        _need(n == HEIGHT, "required full frame")
    if mode == "full" or not n:
        _need(f["bands"] == 0, "unexpected bands")
    else:
        _need(1 <= f["bands"] <= min(16, n), "band count")
        if f["bands"] == 1:
            _need(n == span, "single-band extent")
    return y, n, span, f["bands"], f["hit"]


def _stats(rows):
    n = len(rows)
    full = sum(f["rows"] == HEIGHT for f in rows)
    skipped = sum(f["hit"] for f in rows)
    partial = sum(0 < f["rows"] < HEIGHT for f in rows)
    _need(full + skipped + partial == n, "frame classification")
    cycles = sum(f["cycles"] for f in rows)
    wall = sorted(f["elapsed_us"] for f in rows)
    pixels = sum(f["rows"] * f["w"] for f in rows)
    return dict(frames=n, full=full, skipped=skipped, partial=partial,
                counter_updates=sum(f["counter"] for f in rows),
                pixels=pixels, reference_pixels=n * WIDTH * HEIGHT,
                layout_cycles=sum(f["layout_cycles"] for f in rows),
                raster_cycles=sum(f["raster_cycles"] for f in rows),
                cycles=cycles, cycles_per_frame=cycles / n,
                elapsed_us=sum(wall), p95_us=wall[(95 * n + 99) // 100 - 1],
                peak_us=wall[-1], avg_pws=mean(f["pws"] for f in rows),
                peak_pws=max(f["pws"] for f in rows), avg_commit=mean(f["private_bytes"] for f in rows),
                peak_scratch=max(f["cache_bytes"] + f["full_buffer"] + f["band_buffer"] for f in rows))


def _inspect(report, mode, reference=None):
    compare = mode == "compare"
    _keys(report, ("app", "render", "offline", "gdi", "synthetic", "motion", "fps", "warmup",
                   "frames_per_segment", "segments"))
    _need(report["app"] == "0.1.7" and report["render"] == mode and report["offline"] is True
          and report["gdi"] is compare and report["motion"] is True and report["synthetic"] is True,
          "render mode")
    for field, value in (("fps", FPS), ("warmup", WARMUP), ("frames_per_segment", FRAMES)):
        _need(_uint(report[field]) and report[field] == value, "timing plan")
    _length(report["segments"], len(NAMES))
    shapes, grouped = {}, {}
    for name, segment in zip(NAMES, report["segments"]):
        _keys(segment, ("name", "watch_changes", "compared", "pixels", "peak", "frames"))
        _need(segment["name"] == name, "segment order")
        _need(_uint(segment["watch_changes"]) and segment["watch_changes"] == 1, "initial watch")
        _need(_uint(segment["compared"]) and segment["compared"] == (FRAMES if compare else 0)
              and _uint(segment["pixels"]) and segment["pixels"] == segment["compared"] * WIDTH * HEIGHT,
              "pixel comparison")
        deck = segment["frames"]
        _length(deck, FRAMES)
        shapes[name] = [_frame(f, mode, name, i) for i, f in enumerate(deck)]
        if name == "still" and mode in ("bands", "compare"):
            _need(any(f["hit"] for f in deck), "still cache hit")
        if mode == "bands":
            _need(reference is not None and shapes[name] == reference[name], "damage pattern vs. comparison")
        _keys(segment["peak"], PEAK_KEYS)
        for key in PEAK_KEYS:
            peak = segment["peak"][key]
            _need(_uint(peak) and peak == max(f[key] for f in deck), "segment peak")
        grouped[name] = deck
    return grouped, shapes


def _rollup(grouped):
    return dict(total=_stats([f for k in NAMES for f in grouped[k]]),
                segments={name: _stats(grouped[name]) for name in NAMES})


def audit(doc):
    """Rebuild positive, negative, segment, block and pooled mode statistics."""
    _keys(doc, ("format", "app", "extracted", "source_manifest", "source_files",
                "rounds", "negative", "compare", "records"))
    _need(doc["format"] == "river-motion-1" and _digest(doc["app"]) and _digest(doc["source_manifest"])
          and _uint(doc["source_files"]) and doc["source_files"] > 0 and type(doc["extracted"]) is bool,
          "bundle identity")
    rounds = doc["rounds"]
    _need(_uint(rounds) and rounds in (2, 4), "round count")
    _length(doc["negative"], len(REJECT))
    for record, args in zip(doc["negative"], REJECT):
        _keys(record, ("args", "code", "stdout_bytes", "stderr_bytes"))
        _need(record["args"] == args and _uint(record["code"]) and record["code"] == 2
              and all(_uint(record[k]) and record[k] == 0 for k in ("stdout_bytes", "stderr_bytes")),
              "invalid argument rejection")
    proof, patterns = _inspect(doc["compare"], "compare")
    order = [(b, m) for b in range(1, rounds + 1)
             for m in (MODES if b in (1, 4) else MODES[::-1])]
    _length(doc["records"], len(order))
    pooled = {m: {s: [] for s in NAMES} for m in MODES}
    blocks = []
    for record, (block, mode) in zip(doc["records"], order):
        _keys(record, ("block", "mode", "report"))
        _need(_uint(record["block"]) and record["block"] == block and record["mode"] == mode,
              "block or mode order")
        groups, _ = _inspect(record["report"], mode, patterns)
        for name, deck in groups.items():
            pooled[mode][name].extend(deck)
        blocks.append(dict(block=block, mode=mode, **_rollup(groups)))
    compared = sum(s["compared"] for s in doc["compare"]["segments"])
    pixels = sum(s["pixels"] for s in doc["compare"]["segments"])
    return dict(format="river-motion-summary-1", app=doc["app"], extracted=doc["extracted"],
                source_manifest=doc["source_manifest"], source_files=doc["source_files"],
                rounds=rounds, negative_rejected=len(REJECT), synthetic=True, offline=True,
                fps=FPS, warmup_excluded=WARMUP, frames_per_segment=FRAMES,
                measured_frames=rounds * len(MODES) * len(NAMES) * FRAMES,
                compared_frames=compared, compared_pixels=pixels,
                compare=_rollup(proof), blocks=blocks,
                modes={m: _rollup(pooled[m]) for m in MODES})
