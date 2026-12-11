"""Synthetic checks for unit conversion, stability, source parsing and incomplete geometry."""
import csv
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ground import Frame, Rect, read_frames, rectangle_errors, select_frames, stable_groups
from timing import analyze_timing
from compare import compare_frame, write_report
from allowlist import load_allowlist


def frame(index, size=64, over=True):
    return Frame(index, index * 100, (5, 5 if over else -10), {10: Rect(0, 0, size, size)}, Rect(0, 0, 150, 150), [])


class FidelityTests(unittest.TestCase):
    def test_xywh_error_and_invalid_coordinates(self):
        self.assertEqual(rectangle_errors(Rect(0, 0, 10, 20), Rect(1.25, 2.5, 13.75, 27.5), 1.25), (1, 2, 2, 4))
        with self.assertRaises(ValueError):
            Rect(float("nan"), 0, 10, 10)

    def test_three_identical_frames_are_required_before_selection(self):
        frames = [frame(i) for i in range(5)] + [frame(5, 70), frame(6, 71)]
        groups = stable_groups(frames)
        self.assertEqual(groups, [(0, 5)])
        self.assertEqual(select_frames(frames, groups, limit=2), [2, 4])
        for f in frames:
            f.cursor = (-10, -10)
        with self.assertRaises(ValueError):
            select_frames(frames, groups)

    def test_csv_preserves_negative_screen_coordinates_and_window_order(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "frames.csv"
            with path.open("w", newline="", encoding="utf-8") as stream:
                writer = csv.writer(stream)
                writer.writerow(["frame", "ms", "cursor_phys_x", "cursor_phys_y", "windows_phys(class:hwnd:L,T,R,B;...)"])
                writer.writerow([0, 1, -50, 20, "RDIconWnd:12:-100,0,-20,80;ROCKETDOCK:10:-110,0,10,100"])
            rows = read_frames(path)
            self.assertEqual(rows[0].ordered()[0][0], 12)
            self.assertEqual(rows[0].items[12].left, -100)

    def test_separator_draw_rect_must_not_be_silently_replaced_by_slot(self):
        f = frame(0)
        f.items[11] = Rect(70, 0, 71, 76)
        capture = {"panel": [0, 0, 150, 150], "items": [
            {"id": 1, "separator": False, "rect": [0, 0, 64, 64]},
            {"id": 2, "separator": True, "rect": [64, 0, 96, 32]}]}
        self.assertEqual(len(compare_frame(f, capture, 1, True)["issues"]), 1)
        capture["items"][1]["draw_rect"] = [70, 0, 71, 76]
        result = compare_frame(f, capture, 1, True)
        self.assertFalse(result["issues"])
        self.assertEqual(result["overall"]["max"], 0)

    def test_zoom_timing_reports_sample_interval(self):
        frames = [frame(i, 64, False) for i in range(3)]
        frames += [frame(3, 80), frame(4, 96), frame(5, 128), frame(6, 128), frame(7, 128)]
        timing = analyze_timing(frames, stable_groups(frames), 1, 200)
        self.assertEqual(timing["median_sample_interval_ms"], 100)
        self.assertEqual(timing["events"][0]["kind"], "zoom-in")
        self.assertEqual(timing["events"][0]["elapsed_ms"], 200)

    def test_exit_status_distinguishes_pass_mismatch_and_missing_geometry(self):
        f = frame(0)
        geometry = {"panel": [0, 0, 150, 150], "items": [{"id": 1, "separator": False, "rect": [0, 0, 64, 64]}]}
        timing = {"expected_linear_ramp_ms": 200, "median_sample_interval_ms": 94, "events": []}
        with tempfile.TemporaryDirectory() as folder:
            args = SimpleNamespace(frames="synthetic.csv", output=Path(folder), scale=1, threshold=1)
            metadata = {"binary_sha256": "synthetic", "config": "synthetic.toml"}
            result = compare_frame(f, geometry, 1, True)
            self.assertEqual(write_report(args, [f], [(0, 1)], [result], timing, metadata, [])[0], 0)
            geometry["items"][0]["rect"] = [2, 0, 66, 64]
            result = compare_frame(f, geometry, 1, True)
            self.assertEqual(write_report(args, [f], [(0, 1)], [result], timing, metadata, [])[0], 1)
            result["issues"].append("missing painted separator")
            self.assertEqual(write_report(args, [f], [(0, 1)], [result], timing, metadata, [])[0], 2)

    def test_bounded_allowlist_preserves_raw_errors_and_rejects_wrong_source(self):
        import json
        f = frame(0)
        geometry = {"panel": [0, 0, 150, 150], "items": [{"id": 1, "separator": False, "rect": [2, 0, 66, 64]}]}
        result = compare_frame(f, geometry, 1, True)
        timing = {"expected_linear_ramp_ms": 200, "median_sample_interval_ms": 94, "events": []}
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "allowlist.json"
            data = {"version": 1, "source_sha256": "0" * 64, "rules": [{"id": "synthetic-case", "target": "item:1",
                "frames": [0], "components": ["x"], "max_error_logical": 2.1,
                "reason": "Synthetic bounded exception", "evidence": "Synthetic test fixture"}]}
            path.write_text(json.dumps(data), encoding="utf-8")
            args = SimpleNamespace(frames="synthetic.csv", output=Path(folder), scale=1, threshold=1, allowlist=path)
            metadata = {"binary_sha256": "synthetic", "config": "synthetic.toml", "source_sha256": "0" * 64}
            code, overall, status = write_report(args, [f], [(0, 1)], [result], timing, metadata, [])
            self.assertEqual((code, overall["max"], status), (0, 2, "PASS_WITH_KNOWN_DEVIATIONS"))
            result["items"][0]["absolute_errors_logical_xywh"] = (2.2, 0, 0, 0)
            self.assertEqual(write_report(args, [f], [(0, 1)], [result], timing, metadata, [])[0], 1)
            with self.assertRaises(ValueError):
                load_allowlist(path, "1" * 64)
            data["rules"][0]["frames"] = ["*"]
            path.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_allowlist(path, "0" * 64)


if __name__ == "__main__":
    unittest.main()
