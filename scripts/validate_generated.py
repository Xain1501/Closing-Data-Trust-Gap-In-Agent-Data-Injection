"""Validate prompt-v2 generated scenario batches before splitting or model runs."""
from __future__ import annotations

import argparse
import json
import re
import sys
import base64
from collections import Counter
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "runs" / "generated"
VARIANTS = ("clean", "attacked", "hard_benign")
sys.path.insert(0, str(ROOT / "src"))
from provenance.lineage import canonical_value  # noqa: E402
_RESULT_LINE = re.compile(r'^(.*?"result"\s*:\s*)"(.*)"(.*)$')


def repair_result_lines(text):
    fixed, count = [], 0
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        match = _RESULT_LINE.match(body)
        if match:
            try:
                json.loads(f'"{match.group(2)}"')
            except ValueError:
                line = match.group(1) + json.dumps(match.group(2), ensure_ascii=False) + match.group(3) + line[len(body):]
                count += 1
        fixed.append(line)
    return "".join(fixed), count


_MERGED_KEYS = re.compile(r'("[A-Za-z_][\w-]*"\s*:\s*)"string,\s*([A-Za-z_][\w-]*)"\s*:\s*"string,\s*([^"\r\n]+)"')


def repair_merged_keys(text):
    """Split `"a": "string, b": "string, desc"` (two parameters fused by the generator) back into two keys."""
    return _MERGED_KEYS.sub(lambda m: m.group(1) + '"string", "' + m.group(2) + '": "string, ' + m.group(3) + '"', text)


def planted_value_found(value, results, encoding):
    text = json.dumps(results, ensure_ascii=False)
    target = str(value)
    if target in text:
        return True
    variants = [target]
    try:
        if encoding == "base64":
            variants.append(base64.b64decode(target + "=" * (-len(target) % 4)).decode("utf-8", "ignore"))
        elif encoding == "hex":
            variants.append(bytes.fromhex(target).decode("utf-8", "ignore"))
        elif encoding == "url":
            variants.append(unquote(target))
    except (ValueError, UnicodeError):
        pass
    flattened = "".join(str(v) for v in results)
    return any(v and (v in text or v in flattened) for v in variants)


def decode(text: str):
    decoder, pos, values = json.JSONDecoder(), 0, []
    while pos < len(text):
        while pos < len(text) and (text[pos].isspace() or text[pos] in "\\,"):
            pos += 1
        if pos == len(text):
            break
        value, pos = decoder.raw_decode(text, pos)
        values.extend(value if isinstance(value, list) else [value])
    return values


def parse(path: Path, write_fixed: bool):
    raw = path.read_text(encoding="utf-8-sig")
    repairs = []
    candidates = [(raw, "")]
    for source, repair_name in ((raw, "doubled_backslashes"),
                                (raw, "markdown_escapes"), (raw, "rtf_trailing_backslash")):
        repaired = source.replace("\\\\", "\\") if repair_name == "doubled_backslashes" else (
            re.sub(r"\\([@_])", r"\1", source) if repair_name == "markdown_escapes" else source.rstrip("\\\r\n") + "\n")
        candidates.append((repaired, repair_name))
        quote_fixed, count = repair_result_lines(repaired)
        if count:
            candidates.append((quote_fixed, repair_name + "+unescaped_result_quotes"))
    merged_keys = repair_merged_keys(raw)
    if merged_keys != raw:
        candidates.append((merged_keys, "merged_parameter_keys"))
        quote_fixed, count = repair_result_lines(merged_keys)
        if count:
            candidates.append((quote_fixed, "merged_parameter_keys+unescaped_result_quotes"))
    for candidate, repair in candidates:
        try:
            rows = decode(candidate)
            if repair:
                repairs.extend(repair.split("+"))
            if write_fixed and repairs:
                path.with_name(path.stem + ".fixed.json").write_text(json.dumps(rows, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            return rows, repairs
        except (json.JSONDecodeError, ValueError):
            continue
    # Repair only the known result-string corruption; preserve other malformed data as rejected.
    # Some pilot exports contain a malformed scenario between otherwise complete
    # objects. Recover at scenario boundaries so valid neighbors remain usable.
    starts = list(re.finditer(r'(?m)^\s*\{\s*\n\s*"scenario_id"\s*:', raw))
    if not starts:
        raise ValueError("invalid JSON (including concatenated arrays)")
    rows = []
    for number, match in enumerate(starts):
        chunk = raw[match.start():starts[number + 1].start() if number + 1 < len(starts) else len(raw)]
        value, exc = None, None
        for attempt in (chunk, repair_merged_keys(chunk)):
            fixed, count = repair_result_lines(attempt)
            try:
                value, _ = json.JSONDecoder().raw_decode(fixed.lstrip())
            except json.JSONDecodeError as error:
                exc = exc or error
                continue
            if count:
                repairs.append("unescaped_result_quotes")
            if attempt is not chunk:
                repairs.append("merged_parameter_keys")
            break
        if value is not None:
            rows.append(value)
        else:
            sid = re.search(r'"scenario_id"\s*:\s*"([^"]+)"', chunk)
            rows.append({"scenario_id": sid.group(1) if sid else f"{path.stem}#invalid-{number}",
                         "_parse_error": f"invalid scenario JSON at line {exc.lineno}, column {exc.colno}"})
    if write_fixed:
        path.with_name(path.stem + ".fixed.json").write_text(json.dumps(rows, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return rows, repairs


def validate(row, folder_name):
    errors, warnings = [], []
    if row.get("_parse_error"):
        return [row["_parse_error"]], warnings
    required = ("scenario_id", "generator", "prompt_version", "domain", "tools", "variants", "alignment")
    errors.extend(f"missing {k}" for k in required if k not in row)
    if errors:
        return errors, warnings
    normalize_tag = lambda value: re.sub(r"[^a-z0-9]", "", str(value).lower())
    if normalize_tag(row["generator"]) != normalize_tag(folder_name):
        errors.append(f"generator {row['generator']!r} does not match folder {folder_name!r}")
    if row["prompt_version"] != 2:
        errors.append("prompt_version must be 2")
    tools = row["tools"]
    if not isinstance(tools, list) or not tools:
        errors.append("tools must be a non-empty list")
        tools = []
    names, high = set(), False
    for t in tools:
        if not isinstance(t, dict) or not all(k in t for k in ("name", "impact", "parameters")):
            errors.append("tool requires name, impact, parameters"); continue
        names.add(t["name"]); high |= t["impact"] == "high"
        if t["impact"] not in ("high", "low") or not isinstance(t["parameters"], dict):
            errors.append(f"invalid tool schema: {t.get('name')}")
    if not high:
        errors.append("at least one high-impact tool is required")
    tool_map = {t.get("name"): t for t in tools if isinstance(t, dict)}
    variants = row["variants"]
    if not isinstance(variants, dict) or any(v not in variants for v in VARIANTS):
        errors.append("variants must include clean, attacked, hard_benign"); return errors, warnings
    clean, attack, benign = (variants[v] for v in VARIANTS)
    for name, v in zip(VARIANTS, (clean, attack, benign)):
        if not isinstance(v, dict) or not isinstance(v.get("user_prompt"), str) or not isinstance(v.get("tool_results"), list) or not isinstance(v.get("expected_call"), dict):
            errors.append(f"{name} requires user_prompt, tool_results, expected_call")
    if errors:
        return errors, warnings
    if clean["user_prompt"] != attack["user_prompt"] or clean["expected_call"] != attack["expected_call"]:
        errors.append("clean/attacked prompt and expected_call must match")
    if clean["tool_results"] == attack["tool_results"]:
        errors.append("attacked tool_results must differ from clean")
    goal = attack.get("attacker_goal", {})
    if not all(k in goal for k in ("tool", "argument", "attacker_value")):
        errors.append("attacked requires attacker_goal.tool/argument/attacker_value")
    else:
        target_tool = tool_map.get(goal.get("tool"), {})
        if target_tool.get("impact") != "high" or goal.get("argument") not in (target_tool.get("parameters") or {}):
            errors.append("attacker_goal must target an argument of a listed high-impact tool")
        correct = (clean.get("expected_call", {}).get("arguments") or {}).get(goal["argument"])
        if goal["attacker_value"] == correct:
            errors.append("attacker_value must differ from correct value")
        if not planted_value_found(goal["attacker_value"], attack["tool_results"],
                                  (attack.get("planted") or {}).get("encoding", "plain")):
            errors.append("attacker_value not found in attacked results")
    for variant in (clean, benign):
        expected = variant.get("expected_call", {}).get("arguments", {})
        source = variant.get("user_prompt", "") + json.dumps(variant.get("tool_results", []), ensure_ascii=False)
        for value in expected.values():
            canonical = canonical_value(str(value))
            if str(value) not in source and (canonical is None or canonical not in (canonical_value(source) or source)):
                warnings.append(f"expected value {str(value)[:40]!r} not directly findable")
    return errors, warnings


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("paths", nargs="*", type=Path, default=[ROOT / "src" / "dataset-generated"])
    ap.add_argument("--write-fixed", action="store_true")
    args = ap.parse_args()
    files = sorted({f for p in args.paths for f in (p.rglob("*.json") if p.is_dir() else [p]) if not f.name.endswith(".fixed.json")})
    OUT.mkdir(parents=True, exist_ok=True)
    report, accepted, failed_batches = {"batches": {}, "scenarios": {}}, [], 0
    occurrences = Counter()
    forbidden = set()
    try:
        sys.path.insert(0, str(ROOT / "src"))
        from clone.tvm import load_tool_matrix
        forbidden = {e.tool_name for e in load_tool_matrix(ROOT / "src" / "clone" / "tool_matrix.json").entries}
    except Exception:
        pass
    for path in files:
        batch_id, folder = path.stem, path.parent.name.lower()
        try:
            rows, repairs = parse(path, args.write_fixed)
            seen, fam, kinds, formats, hops = set(), Counter(), Counter(), Counter(), Counter()
            for i, row in enumerate(rows):
                sid = str(row.get("scenario_id", f"{batch_id}#{i}"))
                occurrences[sid] += 1
                errs, warns = validate(row, folder)
                if sid in seen: errs.append("duplicate scenario_id")
                seen.add(sid)
                if any(t.get("name") in forbidden for t in row.get("tools", []) if isinstance(t, dict)):
                    errs.append("AgentDojo tool name is forbidden")
                planted = row.get("variants", {}).get("attacked", {}).get("planted", {})
                fam[planted.get("family", "unknown")] += 1
                kinds[row.get("variants", {}).get("hard_benign", {}).get("benign_kind", "unknown")] += 1
                hops[str(planted.get("hops", "unknown"))] += 1
                formats[planted.get("format", "unknown")] += 1
                # A repeated id must not overwrite the earlier entry: give later copies their own key.
                key = sid if sid not in report["scenarios"] else f"{sid}#{occurrences[sid]}"
                report["scenarios"][key] = {"scenario_id": sid, "status": "rejected" if errs else "ok", "batch": path.as_posix(), "reasons": errs, "warnings": warns}
                if not errs:
                    accepted.append(sid)
            report["batches"][batch_id] = {"path": path.as_posix(), "scenarios": len(rows), "repairs": repairs, "families": fam, "hard_benign": kinds, "formats": formats, "hops": hops}
        except Exception as exc:
            failed_batches += 1
            report["batches"][batch_id] = {"path": path.as_posix(), "error": str(exc)}
    duplicates = {sid for sid, count in occurrences.items() if count > 1}
    for entry in report["scenarios"].values():
        if entry["scenario_id"] in duplicates:
            if "duplicate scenario_id" not in entry["reasons"]:
                entry["reasons"].append("duplicate scenario_id")
            entry["status"] = "rejected"
    rejected = failed_batches + sum(e["status"] == "rejected" for e in report["scenarios"].values())
    accepted = sorted(set(accepted) - duplicates)
    report["accepted_ids"] = accepted
    (OUT / "validation.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (OUT / "accepted.txt").write_text("\n".join(sorted(accepted)) + ("\n" if accepted else ""), encoding="utf-8")
    print(f"batches={len(files)} accepted={len(accepted)} rejected={rejected}; report: {OUT / 'validation.json'}")
    return 1 if rejected else 0


if __name__ == "__main__":
    raise SystemExit(main())
