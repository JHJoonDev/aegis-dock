"""Estimate sampled zoom timings without claiming precision below the capture interval."""
from __future__ import annotations

import math
import statistics


def analyze_timing(frames, groups, scale, expected_ms):
    events = []
    sample_interval = statistics.median(b.ms - a.ms for a, b in zip(frames, frames[1:]))
    transitions = [i for i in range(1, len(frames)) if frames[i].over_dock() != frames[i - 1].over_dock()]
    for number, start in enumerate(transitions):
        entering = frames[start].over_dock()
        stop = transitions[number + 1] if number + 1 < len(transitions) else len(frames)
        settled = next((begin for begin, end in groups if start <= begin < stop
                        and end - begin >= 3 and frames[begin].over_dock() == entering), None)
        if settled is None:
            continue  # Mouse sweeps cannot isolate temporal settling from changing geometry.
        initial, target = frames[start - 1].peak(), frames[settled].peak()
        if abs(target - initial) < 0.5:
            continue
        moving = next((i for i in range(start, settled + 1) if abs(frames[i].peak() - initial) >= 0.5), start)
        samples = []
        for frame in frames[start - 1:settled + 1]:
            progress = (frame.peak() - initial) / (target - initial)
            samples.append({"ms": frame.ms - frames[start].ms, "peak_logical": frame.peak() / scale,
                            "progress": min(1.0, max(0.0, progress))})
        duration = frames[settled].ms - frames[start].ms
        # The first observed cursor crossing may already contain one partial step.
        # A negative fit offset means an unresolved start within the previous sample,
        # not negative UI latency.
        candidates = range(-math.ceil(sample_interval), max(1, int(duration) + 1))
        def error(delay):
            return statistics.fmean((s["progress"] - min(1.0, max(0.0, (s["ms"] - delay) / expected_ms))) ** 2
                                    for s in samples)
        delay = min(candidates, key=error)
        interior = [s for s in samples if 0.05 < s["progress"] < 0.95]
        ramp_estimate = None
        if len(interior) >= 2:
            mean_x = statistics.fmean(s["ms"] for s in interior)
            mean_y = statistics.fmean(s["progress"] for s in interior)
            denominator = sum((s["ms"] - mean_x) ** 2 for s in interior)
            slope = sum((s["ms"] - mean_x) * (s["progress"] - mean_y) for s in interior) / denominator if denominator else 0
            if slope > 0:
                ramp_estimate = 1.0 / slope
        previous_settle = max(start - 1, settled - 1)
        events.append({
            "kind": "zoom-in" if entering else "zoom-out", "enter_frame": frames[start].index,
            "motion_frame": frames[moving].index, "settled_frame": frames[settled].index,
            "elapsed_ms": duration, "motion_elapsed_ms": frames[settled].ms - frames[moving].ms,
            "elapsed_interval_ms": [max(0.0, frames[previous_settle].ms - frames[start].ms),
                                    frames[settled].ms - frames[start - 1].ms],
            "motion_interval_ms": [max(0.0, frames[previous_settle].ms - frames[moving].ms),
                                   frames[settled].ms - frames[max(0, moving - 1)].ms],
            "linear_delay_fit_ms": delay, "linear_progress_rmse": math.sqrt(error(delay)),
            "interior_ramp_estimate_ms": ramp_estimate, "interior_samples": len(interior),
            "samples": samples,
        })
    return {"expected_linear_ramp_ms": expected_ms,
            "median_sample_interval_ms": sample_interval,
            "events": events}
