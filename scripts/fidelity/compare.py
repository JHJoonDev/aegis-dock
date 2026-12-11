"""Compare settled RocketDock geometry with headless AegisDock captures. Exit 1 for >1 logical px."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
from pathlib import Path
import shutil
import subprocess
import sys
import time
import tomllib

# -I intentionally excludes the script directory; only import our known sibling modules.
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from ground import Rect, read_frames, rectangle_errors, select_frames, stable_groups, summarize
from timing import analyze_timing
from visuals import side_by_side, timing_plot
from allowlist import load_allowlist, evaluate

ROOT = HERE.parent.parent
LAST_OUTPUT = None


def capture(binary, config, output, hover=None):
    command = [str(binary), "--config", str(config), "--capture", str(output)]
    if hover is not None:
        command += ["--hover-at", f"{hover:.8f}"]
    result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
    if result.returncode:
        raise RuntimeError(f"capture failed ({result.returncode}): {result.stderr[-3000:]} {result.stdout[-1000:]}")
    data = json.loads(output.with_suffix(".geometry.json").read_text(encoding="utf-8-sig"))
    if not data.get("items") or data.get("panel") is None:
        raise ValueError("capture geometry needs items[] and panel rectangles")
    return data


def compare_frame(frame, geometry, scale, horizontal):
    ordered = frame.ordered(horizontal)
    actual = geometry["items"]
    if len(ordered) != len(actual):
        raise ValueError(f"frame {frame.index}: ground has {len(ordered)} items, capture has {len(actual)}")
    errors, icon_errors, separator_errors, details, issues = [], [], [], [], []
    for (handle, expected), item in zip(ordered, actual):
        rect = item.get("draw_rect") or item.get("painted_rect")
        if rect is None and item.get("separator"):
            issues.append(f"separator id={item['id']}: capture only exposes slot rect, needs painted draw_rect")
            continue
        rect = rect or item["rect"]
        values = rectangle_errors(expected, Rect.from_list(rect), scale)
        errors.extend(values)
        (separator_errors if item.get("separator") else icon_errors).extend(values)
        details.append({"id": item["id"], "source_hwnd": handle, "separator": item.get("separator", False),
                        "expected_xywh_physical": expected.xywh(), "actual_xywh_physical": Rect.from_list(rect).xywh(),
                        "absolute_errors_logical_xywh": values})
    panel_errors = rectangle_errors(frame.panel, Rect.from_list(geometry["panel"]), scale)
    errors.extend(panel_errors)
    label = None
    if frame.labels and geometry.get("label") is not None:
        values = rectangle_errors(frame.labels[0], Rect.from_list(geometry["label"]), scale)
        label = {**summarize(values), "errors_xywh": values}
    return {"frame": frame.index, "ms": frame.ms, "cursor": frame.cursor, "overall": summarize(errors),
            "icons": summarize(icon_errors), "separators": summarize(separator_errors),
            "background": summarize(panel_errors), "background_errors_xywh": panel_errors,
            "items": details, "issues": issues, "label": label}


def write_report(args, frames, groups, results, timing, metadata, images):
    summary = summarize(e for result in results for item in result["items"]
                        for e in item["absolute_errors_logical_xywh"])
    all_values = [e for r in results for e in r["background_errors_xywh"]]
    all_values += [e for r in results for i in r["items"] for e in i["absolute_errors_logical_xywh"]]
    overall = summarize(all_values)
    label_summary = summarize(e for result in results if result.get("label") for e in result["label"]["errors_xywh"])
    issues = [f"frame {r['frame']}: {i}" for r in results for i in r["issues"]]
    allowlist_path = getattr(args, "allowlist", None)
    rules = load_allowlist(allowlist_path, metadata.get("source_sha256"))
    deviations = evaluate(results, args.threshold, rules)
    status = "INCOMPLETE" if issues else ("FAIL" if deviations["unallowed"] else
              ("PASS_WITH_KNOWN_DEVIATIONS" if deviations["allowed"] else "PASS"))
    lines = [f"# Fidelity geometry: {status}", "",
             f"- Source: `{args.frames}`; {len(frames)} frames, {len(groups)} stable groups; sampled {len(results)} hover frames.",
             f"- Scale: {args.scale:g}; error components = absolute x/y/width/height differences divided by scale.",
             f"- Overall maximum **{overall['max']:.4f} logical px**, mean **{overall['mean']:.4f}**; threshold {args.threshold:g}.",
             f"- Item-only maximum {summary['max']:.4f}; raw components = {overall['count']}.",
             f"- Auxiliary label maximum {label_summary['max']:.4f} logical px ({label_summary['count']} components); labels are not part of the icon/background threshold gate.",
             f"- Threshold violations: {deviations['unallowed']} unallowed, {deviations['allowed']} explicitly allowed; raw metrics above are unchanged.",
             f"- Allowlist: `{allowlist_path}`; unused rules: {', '.join(deviations['unused_rules']) or 'none'}.",
             f"- Binary SHA256: `{metadata['binary_sha256']}`; isolated config: `{metadata['config']}`.",
             "- --hover-at = recorded screen physical axis minus baseline capture origin; no cursor input is sent.",
             "- Items map by source window axis order to capture configuration array order; counts must match.",
             "- Screenshots are visual diagnostics; their wallpaper/alpha raster is not scored as pixel equivalence.",
             "- Recorded crops may clip enlarged panel edges; geometry uses the complete CSV rectangles.", "",
             "| Frame | ms | max | mean | icons max | separators max | background max |", "|---|---:|---:|---:|---:|---:|---:|"]
    for r in results:
        icons = f"{r['icons']['max']:.4f}" if r["icons"]["count"] else "n/a"
        separators = f"{r['separators']['max']:.4f}" if r["separators"]["count"] else "n/a"
        lines.append(f"| {r['frame']} | {r['ms']:.0f} | {r['overall']['max']:.4f} | {r['overall']['mean']:.4f} | {icons} | {separators} | {r['background']['max']:.4f} |")
    lines += ["", "## Sampled zoom timing", "",
              f"- Static reference: docs/analysis/04-rendering.md, linear peak ramp ~{timing['expected_linear_ramp_ms']:g}ms (ZoomTicks).",
              f"- Median capture interval {timing['median_sample_interval_ms']:.1f}ms; sub-frame timing is unresolved.",
              "- Entries use cursor crossing the union of panel/item rectangles; not an instrumented internal hover event.",
              "- Initial already-hovered segment and moving sweeps cannot establish zoom-in latency.",
              "- Linear fit normalizes the largest item extent; integrated layout size is a proxy for internal peak.", "",
              "- Fitted start offset may be negative within one capture interval; this is unresolved sampling phase, not negative latency.", "",
              "| Event | enter/motion/settled frame | total ms | motion ms | motion interval ms | fitted start offset | ramp estimate ms | linear RMSE |",
              "|---|---|---:|---:|---|---:|---:|---:|"]
    for event in timing["events"]:
        lo, hi = event["motion_interval_ms"]
        estimate = event["interior_ramp_estimate_ms"]
        estimate = f"{estimate:.1f} ({event['interior_samples']} points)" if estimate else "unresolved"
        lines.append(f"| {event['kind']} | {event['enter_frame']}/{event['motion_frame']}/{event['settled_frame']} | {event['elapsed_ms']:.1f} | {event['motion_elapsed_ms']:.1f} | {lo:.1f}..{hi:.1f} | {event['linear_delay_fit_ms']} | {estimate} | {event['linear_progress_rmse']:.4f} |")
    lines += ["", "Full per-item/curve samples: `results.json`; frame aggregates: `metrics.csv`.", ""]
    if deviations["violations"]:
        lines += ["## Threshold violations (all retained)", "",
                  "| Frame | Target | Component | Raw error | Allowed by | Reason / evidence |",
                  "|---|---|---|---:|---|---|"]
        for v in deviations["violations"]:
            reason = f"{v['reason']} / {v['evidence']}" if v["allowed_by"] else "unexplained; not waived"
            lines.append(f"| {v['frame']} | {v['target']} | {v['component']} | {v['error_logical']:.6f} | {v['allowed_by'] or 'no'} | {reason} |")
        lines += [""]
    for image in images:
        lines.append(f"![{image.stem}]({image.name})")
    if issues:
        lines += ["", "## Missing capture metadata", ""] + [f"- {i}" for i in issues[:12]]
    (args.output / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (args.output / "results.json").write_text(json.dumps({"status": status, "overall": overall,
        "metadata": metadata, "timing": timing, "frames": results, "deviations": deviations}, indent=2), encoding="utf-8")
    with (args.output / "metrics.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow(["frame", "ms", "max_logical", "mean_logical", "icons_max", "separators_max", "background_max"])
        for r in results:
            writer.writerow([r["frame"], r["ms"], r["overall"]["max"], r["overall"]["mean"],
                             r["icons"]["max"], r["separators"]["max"] if r["separators"]["count"] else "", r["background"]["max"]])
    return (2 if issues else int(deviations["unallowed"] > 0)), overall, status


def main():
    global LAST_OUTPUT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--frames", type=Path, default=ROOT / "analysis-work/head/visual/hover/frames.csv")
    parser.add_argument("--jdock", type=Path, default=ROOT / "target/debug/aegis-dock.exe")
    parser.add_argument("--config", type=Path, help="Existing config to copy; otherwise import into a new isolated scratch config")
    parser.add_argument("--output", type=Path, default=ROOT / "analysis-work/t175/fidelity")
    parser.add_argument("--scale", type=float, default=1.25)
    parser.add_argument("--crop-origin", type=int, nargs=2, default=(350, 1000))
    parser.add_argument("--sample", type=int, default=20)
    parser.add_argument("--stable-count", type=int, default=3)
    parser.add_argument("--threshold", type=float, default=1.0)
    parser.add_argument("--worst-images", type=int, default=3)
    parser.add_argument("--replay", type=Path, help="Recompute an existing results.json using its cached captures, without running the app")
    parser.add_argument("--allowlist", type=Path, help="Optional JSON of explicitly bounded, source-pinned known deviations")
    args = parser.parse_args()
    if not math.isfinite(args.scale) or not math.isfinite(args.threshold) or args.scale <= 0 or args.sample < 1 or args.stable_count < 3 or args.threshold < 0:
        parser.error("invalid scale/sample/stable-count/threshold")
    for name in ["frames", "jdock", "output"]:
        setattr(args, name, getattr(args, name).resolve())
    args.output.mkdir(parents=True, exist_ok=True)
    LAST_OUTPUT = args.output
    (args.output / "report.md").write_text("# Fidelity geometry: INCOMPLETE\n\nHarness is running or did not finish.\n", encoding="utf-8")
    frames = read_frames(args.frames)
    groups = stable_groups(frames, args.stable_count)
    selected = select_frames(frames, groups, args.sample, args.stable_count)
    if args.replay:
        prior = json.loads(args.replay.read_text(encoding="utf-8-sig"))
        metadata = dict(prior["metadata"])
        if metadata["source_sha256"] != hashlib.sha256(args.frames.read_bytes()).hexdigest():
            raise ValueError("replay source CSV has changed")
        config = Path(metadata["config"])
        if metadata["config_sha256"] != hashlib.sha256(config.read_bytes()).hexdigest():
            raise ValueError("replay config has changed")
        baseline = metadata["baseline"]
        capture_dir = args.replay.resolve().parent
        metadata["replayed_from"] = str(args.replay.resolve())
    else:
        run_id = time.time_ns()
        original_binary = args.jdock
        args.jdock = args.output / f"jdock-{run_id}.exe"
        shutil.copyfile(original_binary, args.jdock)
        config = args.output / f"config-{run_id}.toml"
        if args.config:
            shutil.copyfile(args.config.resolve(), config)
        baseline = capture(args.jdock, config, args.output / "baseline.png")
        capture_dir = args.output
        metadata = {"binary_sha256": hashlib.sha256(args.jdock.read_bytes()).hexdigest(), "original_binary": str(original_binary),
                    "source_sha256": hashlib.sha256(args.frames.read_bytes()).hexdigest(), "config": str(config),
                    "config_sha256": hashlib.sha256(config.read_bytes()).hexdigest(), "baseline": baseline}
    if abs(float(baseline["dpi_scale"]) - args.scale) > 0.001:
        raise ValueError(f"capture DPI {baseline['dpi_scale']} differs from source scale {args.scale}")
    document = tomllib.loads(config.read_text(encoding="utf-8-sig"))
    horizontal = document.get("edge", "Bottom") in ["Bottom", "Top"]
    expected_ms = float(document.get("appearance", {}).get("zoom_duration_ms", 200)) or 200.0
    timing = analyze_timing(frames, groups, args.scale, expected_ms)
    results, captures = [], {}
    for index in selected:
        frame = frames[index]
        axis = frame.cursor[0 if horizontal else 1] - baseline["x" if horizontal else "y"]
        output = capture_dir / f"jdock-f{frame.index:04d}.png"
        geometry = json.loads(output.with_suffix(".geometry.json").read_text(encoding="utf-8-sig")) if args.replay else capture(args.jdock, config, output, axis)
        result = compare_frame(frame, geometry, args.scale, horizontal)
        results.append(result)
        captures[frame.index] = (output, geometry)
        print(f"frame {frame.index}: max={result['overall']['max']:.4f} logical px", flush=True)
    images, seen_geometry = [], set()
    for result in sorted(results, key=lambda r: r["overall"]["max"], reverse=True):
        frame = next(f for f in frames if f.index == result["frame"])
        if len(images) >= max(0, args.worst_images):
            break
        if frame.signature() in seen_geometry:
            continue
        seen_geometry.add(frame.signature())
        output, geometry = captures[frame.index]
        destination = args.output / f"worst-f{frame.index:04d}.png"
        side_by_side(frame, output, geometry, args.frames.parent, destination, args.crop_origin, result["overall"]["max"])
        images.append(destination)
    plot = timing_plot(timing, args.output / "timing-curve.png")
    if plot:
        images.append(plot)
    code, overall, status = write_report(args, frames, groups, results, timing, metadata, images)
    print(f"{status}: max={overall['max']:.4f}, mean={overall['mean']:.4f}; {args.output / 'report.md'}")
    return code


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        if LAST_OUTPUT:
            with (LAST_OUTPUT / "report.md").open("a", encoding="utf-8") as stream:
                stream.write(f"\nError: {error}\n")
        print(f"Fidelity harness error: {error}", file=sys.stderr)
        sys.exit(2)
