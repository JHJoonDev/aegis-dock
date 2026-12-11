"""Bounded, explicit deviations. Raw metrics are never removed or changed."""
import json
import math
from pathlib import Path
import re

COMPONENTS = ("x", "y", "width", "height")


def load_allowlist(path, source_sha256):
    if path is None:
        return {"rules": []}
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if data.get("version") != 1 or not isinstance(data.get("rules"), list):
        raise ValueError("allowlist requires version=1 and rules[]")
    if data["rules"] and (not re.fullmatch(r"[0-9a-fA-F]{64}", str(data.get("source_sha256")))
                          or data["source_sha256"].lower() != str(source_sha256).lower()):
        raise ValueError("nonempty allowlist must pin the exact source CSV SHA256")
    ids = set()
    for rule in data["rules"]:
        if not isinstance(rule.get("id"), str) or not rule["id"].strip() or rule["id"] in ids:
            raise ValueError("allowlist rule IDs must be unique nonempty strings")
        ids.add(rule["id"])
        if not re.fullmatch(r"background|item:[1-9][0-9]*", str(rule.get("target"))):
            raise ValueError("allowlist target must be background or item:<positive ID>")
        frames = rule.get("frames")
        if not isinstance(frames, list) or not frames or any(type(n) is not int or n < 0 for n in frames):
            raise ValueError("allowlist rules require explicit nonnegative frame numbers")
        components = rule.get("components")
        if not isinstance(components, list) or not components or any(c not in COMPONENTS for c in components):
            raise ValueError("allowlist rules require explicit xywh components")
        limit = rule.get("max_error_logical")
        if type(limit) not in (float, int) or not math.isfinite(limit) or limit < 0:
            raise ValueError("allowlist requires a finite nonnegative max_error_logical")
        if any(not isinstance(rule.get(key), str) or not rule[key].strip() for key in ["reason", "evidence"]):
            raise ValueError("allowlist rules require reason and evidence")
    return data


def evaluate(results, threshold, allowlist):
    violations = []
    used = set()
    for result in results:
        targets = [("background", result["background_errors_xywh"])]
        targets += [(f"item:{item['id']}", item["absolute_errors_logical_xywh"]) for item in result["items"]]
        for target, values in targets:
            for component, error in zip(COMPONENTS, values):
                if error <= threshold:
                    continue
                rule = next((r for r in allowlist["rules"] if r["target"] == target
                             and result["frame"] in r["frames"] and component in r["components"]
                             and error <= r["max_error_logical"]), None)
                if rule:
                    used.add(rule["id"])
                violations.append({"frame": result["frame"], "target": target, "component": component,
                    "error_logical": error, "allowed_by": rule["id"] if rule else None,
                    "reason": rule["reason"] if rule else None, "evidence": rule["evidence"] if rule else None})
    return {"violations": violations, "unallowed": sum(v["allowed_by"] is None for v in violations),
            "allowed": sum(v["allowed_by"] is not None for v in violations),
            "unused_rules": sorted(r["id"] for r in allowlist["rules"] if r["id"] not in used)}
