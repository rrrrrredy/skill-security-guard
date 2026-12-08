"""Rebuild the frozen 95-stratum selection and pilot subset."""
import argparse
from collections import Counter, defaultdict
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

SEED = 20261208
COLLECTOR_COMMIT = "d6f49dd06ee719c5b327df6894d7928110241232"
FROZEN_MANIFEST_SHA = "7b52d82709ae52a11289521202a1adedef186248114928732947062ea86b5978"
SCANNER_VERSION = "5.3.0"
TIERS = ("tier1_official", "tier2_registry", "tier3_wild_github")
GRADES = "ABCDF"
INPUT_FILES = ("lineage_map.jsonl", "scans.jsonl.zst", "stage2_audit_queue.jsonl")
FROZEN_GRADES = {"A": 350426, "B": 464728, "C": 34315, "D": 28920, "F": 37629}
PILOT_QUOTAS = {"F_format": 20, "F_direct": 25, "F_other": 15, "D": 20, "C": 20, "AB": 20}
VERDICTS = ("confirmed_security_risk", "hygiene_or_format_only",
            "benign_false_positive", "insufficient_evidence")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
FRAME_VERSION = "stage2-stratified-2770342-v1"


def check(condition, message):
    if not condition:
        raise ValueError(message)


def packed(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def synced():
    if hasattr(os, "sync"):
        os.sync()


def atomic_rows(path, rows):
    # 临时文件和目标在同一目录。异常时清理本次临时文件。
    temporary = None
    digest = hashlib.sha256()
    count = 0
    try:
        with tempfile.NamedTemporaryFile(mode="wb", dir=path.parent, prefix=f".{path.name}.",
                                         suffix=".tmp", delete=False) as out:
            temporary = Path(out.name)
            for row in rows:
                wire = (packed(row) + "\n").encode("utf-8")
                out.write(wire)
                digest.update(wire)
                count += len(wire)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return {"sha256": digest.hexdigest(), "size_bytes": count}


def atomic_object(path, obj):
    return atomic_rows(path, (obj,))


def load_object(path):
    return json.loads(path.read_bytes())


def file_info(path):
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as f:
        while chunk := f.read(8 * 1024**2):
            digest.update(chunk)
            size += len(chunk)
    return {"sha256": digest.hexdigest(), "size_bytes": size}


def score_signal(issues):
    penalties, advisory, direct = {}, {}, set()
    for item in issues:
        sid = item["rule_id"]
        target = advisory if item["confidence"] == "advisory" else penalties
        target[sid] = max(target.get(sid, 0), item["penalty"])
        if item["direct_fail"] is True:
            direct.add(sid)
    advisory = {r: p for r, p in advisory.items() if r not in penalties}
    signature = tuple(sorted({r for r, p in penalties.items() if p > 0} |
                             {r for r, p in advisory.items() if p > 0} | direct))
    score = 0 if direct else max(0, 100 - sum(penalties.values()) - min(10, sum(advisory.values())))
    if signature and all(r.startswith(("D6-", "F7-")) for r in signature):
        cluster = "format_only"
    else:
        cluster = "direct_fail" if direct else "other"
    return signature, cluster, score


def rating_of(score):
    if score == 100:
        return "A"
    if score >= 85:
        return "B"
    if score >= 70:
        return "C"
    return "D" if score >= 50 else "F"


def allocate(groups, target, min_each):
    # 整数最大余数。保持上轮的 (grade, tier index, cluster, signature ID) 平局顺序。
    seats = {h: n if h[1] == 0 else min(min_each, n) for h, n in groups.items()}
    left = target - sum(seats.values())
    room = sum(groups.values()) - sum(seats.values())
    check(0 <= left <= room, "分层基础配额超过目标，或总体不足")
    if not left:
        return seats
    remainders = {}
    for h, n in groups.items():
        base = seats[h]
        seats[h], remainders[h] = divmod((n - base) * left, room)
        seats[h] += base
    extra = target - sum(seats.values())
    for h in sorted(seats, key=lambda x: (-remainders[x], x))[:extra]:
        seats[h] += 1
    check(sum(seats.values()) == target and all(0 < v <= groups[h] for h, v in seats.items()),
          "分层配额越界")
    return seats


def sample_key(digest):
    return hashlib.sha256(f"{SEED}\0{digest}".encode("utf-8")).digest()


def pilot_subset(full, quotas):
    by_bucket = defaultdict(list)
    for item in full:
        grade, shape = item["rating"], item["signal_cluster"]
        if grade in ("A", "B"):
            bucket = "AB"
        elif grade == "F":
            bucket = {"format_only": "F_format", "direct_fail": "F_direct", "other": "F_other"}[shape]
        else:
            bucket = grade
        by_bucket[bucket].append(item)
    selected = []
    for bucket, quota in quotas.items():
        ranked = sorted(by_bucket[bucket], key=lambda x: (
            not x["truncated"], sha(f"{SEED}:pilot:{bucket}:{x['tree_digest']}".encode("utf-8"))
        ))
        check(len(ranked) >= quota, f"试跑分组样本不足 {bucket}")
        selected.extend(ranked[:quota])
    return selected


def make_plan(lineage_lines, scan_lines, queue_lines, *, target=2000, min_each=20,
              keep_at_least=100, pilot_quotas=PILOT_QUOTAS):
    lineage = {}
    for line in lineage_lines:
        row = json.loads(line)
        digest = row["canonical_tree_sha256"]
        check(isinstance(digest, str) and DIGEST.fullmatch(digest) and digest not in lineage,
              "谱系树摘要无效或重复")
        n = row["occurrence_count"]
        check(type(n) is int and n > 0 and row["clone_count"] == n - 1 and n == len(row["origins"]),
              f"谱系出现次数不一致 {digest}")
        tier = TIERS.index(row["source_tier"])
        check(min(TIERS.index(origin["source_tier"]) for origin in row["origins"]) == tier,
              f"谱系有效 Tier 不一致 {digest}")
        lineage[digest] = (tier, n)

    profiles, signature_ids, signatures = {}, {}, []
    grades, exact, shape_counts = Counter(), Counter(), Counter()
    for line in scan_lines:
        row = json.loads(line)
        digest = row["canonical_tree_sha256"]
        check(row["complete"] is True and row["schema_version"] == "skill-security-scan.v2-census"
              and row["scanner_version"] == SCANNER_VERSION and row["ignored_rules"] == [],
              f"扫描版本或完整性不符 {digest}")
        check(digest in lineage, f"扫描摘要无谱系或重复 {digest}")
        tier, n = lineage.pop(digest)
        sig, shape, score = score_signal(row["issues"])
        grade = row["rating"]
        check(score == row["score"] and rating_of(score) == grade, f"固定评分复算不一致 {digest}")
        if sig not in signature_ids:
            signature_ids[sig] = len(signatures)
            signatures.append(sig)
        sig_id = signature_ids[sig]
        profiles[digest] = (grade, tier, shape, sig_id, n, score)
        grades[grade] += 1
        if grade in "CDF":
            check(bool(sig), f"C/D/F 树缺计分信号 {digest}")
            exact[grade, tier, shape, sig_id] += 1
            shape_counts[f"{grade}/{shape}"] += 1
    check(not lineage, "存在没有扫描记录的谱系树")

    def cell(profile):
        grade, tier, shape, sig_id, _, _ = profile
        if grade in "AB":
            return grade, tier, "ab", -1
        h = (grade, tier, shape, sig_id)
        return h if exact[h] >= keep_at_least else (grade, tier, shape, -1)

    def cell_name(h):
        grade, tier, shape, sig_id = h
        base = f"{grade}/{TIERS[tier]}"
        if shape == "ab":
            return base
        label = "|".join(signatures[sig_id]) if sig_id >= 0 else "MERGED_LT100"
        return f"{base}/{shape}/{label}"

    populations = defaultdict(lambda: {"N_h": 0, "occurrence_total": 0, "max_occurrence": 0})
    for profile in profiles.values():
        pop = populations[cell(profile)]
        n = profile[4]
        pop["N_h"] += 1
        pop["occurrence_total"] += n
        pop["max_occurrence"] = max(pop["max_occurrence"], n)

    # 队列提供待审卷宗。层定义与总体规模来自完整扫描和完整谱系。
    queues, seen, queue_counts = defaultdict(list), set(), Counter()
    for line in queue_lines:
        check(line.endswith("\n") and len(line) <= 12000, "队列卷宗超过原版 12,000 字符契约或缺换行")
        q = json.loads(line)
        digest = q["canonical_tree_sha256"]
        check(digest in profiles and digest not in seen, f"队列摘要无扫描谱系或重复 {digest}")
        seen.add(digest)
        profile = profiles[digest]
        grade, tier, shape, sig_id, n, score = profile
        selection = "sample" if grade in "AB" else "full"
        check((q["rating"], q["tier"], q["score"], q["scanner_version"], q["selection"]) ==
              (grade, TIERS[tier], score, SCANNER_VERSION, selection) and
              q["origin"]["source_tier"] == TIERS[tier], f"队列和扫描谱系字段不匹配 {digest}")
        check(all(type(q[k]) is int and q[k] >= 0 for k in ("omitted_files", "omitted_issues")),
              f"卷宗截断计数无效 {digest}")
        queues[cell(profile)].append({
            "tree_digest": digest, "rating": grade, "tier": TIERS[tier],
            "rule_ids": list(signatures[sig_id]), "signal_cluster": shape,
            "occurrence_count": n, "truncated": bool(q["omitted_files"] or q["omitted_issues"]),
            "dossier": q,
        })
        queue_counts[grade] += 1

    included, strata = [], {}
    seats = {}
    for grade in "CDF":
        sizes = {h: p["N_h"] for h, p in populations.items() if h[0] == grade}
        check(all(len(queues[h]) == n for h, n in sizes.items()), f"{grade} 级队列不是全量")
        seats.update(allocate(sizes, target, min_each))
    for h, pop in sorted(populations.items()):
        pool = queues[h]
        take = len(pool) if h[0] in "AB" else seats[h]
        total = pop["N_h"]
        check(0 < take <= total, f"空层或采样范围错误 {cell_name(h)}")
        sid = cell_name(h)
        spec = {**pop, "n_h": take, "rating": h[0], "tier": TIERS[h[1]], "pi_h": take / total}
        strata[sid] = spec
        ranked = sorted(pool, key=lambda x: (sample_key(x["tree_digest"]), x["tree_digest"]))
        for x in ranked[:take]:
            included.append({**x, "stratum_id": sid, "N_h": total, "n_h": take,
                             "pi_h": take / total, "weight": total / take})

    pilot = pilot_subset(included, pilot_quotas)
    sampled_shapes = Counter(f"{x['rating']}/{x['signal_cluster']}" for x in included if x["rating"] in "CDF")
    design = {
        "strata": strata, "grade_population": dict(grades), "queue_counts": dict(queue_counts),
        "active_occurrences": sum(p["occurrence_total"] for p in strata.values()),
        "cdf_raw_strata": len(exact), "cdf_pooled_strata": dict(Counter(
            p["rating"] for p in strata.values() if p["rating"] in "CDF")),
        "cdf_population_by_signal": dict(shape_counts), "cdf_sample_by_signal": dict(sampled_shapes),
        "pilot_truncated": sum(x["truncated"] for x in pilot),
    }
    return included, pilot, design


def validate_design(full, pilot, design, manifest):
    check(design["grade_population"] == FROZEN_GRADES and design["active_occurrences"] == 1623629,
          "完整扫描与谱系总体不符")
    check(design["queue_counts"] == {"A":646, "B":854, "C":34315, "D":28920, "F":37629},
          "冻结队列等级数量不符")
    check(design["cdf_raw_strata"] == 1987 and design["cdf_pooled_strata"] == {"C":27, "D":23, "F":39},
          "固定设计应产生 C/D/F 27/23/39 层")
    check(design["cdf_population_by_signal"] == {
        "C/format_only":4596, "C/other":29719, "D/format_only":5273, "D/other":23647,
        "F/format_only":23968, "F/direct_fail":8916, "F/other":4745,
    }, "纯格式、直接失败或其他信号总体不符")
    check(design["cdf_sample_by_signal"] == {
        "C/format_only":254, "C/other":1746, "D/format_only":346, "D/other":1654,
        "F/format_only":984, "F/direct_fail":581, "F/other":435,
    }, "固定 7,500 样本的簇配额不符")
    ab = {sid:p["n_h"] for sid,p in design["strata"].items() if p["rating"] in "AB"}
    check(ab == manifest["stage2"]["sample_by_stratum"], "A/B 样本层配额不符")
    f = {x["tree_digest"]:x for x in full}
    p = {x["tree_digest"]:x for x in pilot}
    check(len(full) == len(f) == 7500 and len(pilot) == len(p) == 120
          and all(f.get(k) == v for k,v in p.items()), "试跑必须是 7,500 样本的同项子集")
    check(pilot_subset(full, PILOT_QUOTAS) == pilot, "120 条试跑身份或排序变化")
    counts = Counter()
    for x in full:
        sid = x["stratum_id"]
        counts[sid] += 1
        item = design["strata"][sid]
        check((x["rating"], x["tier"], x["N_h"], x["n_h"]) ==
              (item["rating"], item["tier"], item["N_h"], item["n_h"]), "样本与分层计划不一致")
    check(counts == {k:v["n_h"] for k,v in design["strata"].items()}, "样本分层数量不符")


def file_stamp(path):
    stat = path.stat()
    return stat.st_size, stat.st_mtime_ns, stat.st_ino


def frozen_manifest(frozen):
    path = frozen / "frozen_snapshot_manifest.json"
    check(path.resolve().parent == frozen, "冻结清单路径越界")
    raw = path.read_bytes()
    check(sha(raw) == FROZEN_MANIFEST_SHA, "冻结清单 SHA-256 不符合已验收版本")
    manifest = json.loads(raw)
    check((manifest["snapshot_progress"], manifest["collector_commit"], manifest["scanner_version"],
           manifest["active_unique_trees"], manifest["stage2"]["queue_size"]) ==
          (2770342, COLLECTOR_COMMIT, SCANNER_VERSION, 916018, 102364), "冻结清单基准不一致")
    return manifest


def get_zstandard():
    try:
        import zstandard
    except ImportError:
        subprocess.check_call([sys.executable, "-m", "pip", "install", "-q",
                               "--disable-pip-version-check", "zstandard"])
        import zstandard
    return zstandard


def prepare_or_load(frozen, out, manifest):
    path = out / "selection_manifest.json"
    sample_paths = (out / "sample_7500.jsonl", out / "sample_pilot_120.jsonl")
    expected_inputs = {name: manifest["artifacts"][name] for name in INPUT_FILES}
    if path.exists():
        plan = load_object(path)
        check(plan["frame_version"] == FRAME_VERSION and plan["seed"] == SEED and
              plan["frozen_manifest_sha256"] == FROZEN_MANIFEST_SHA and plan["source_files"] == expected_inputs,
              "现有样本计划与本次冻结版本或抽样设计不一致")
        samples = []
        for p in sample_paths:
            with p.open("rb") as f:
                raw = f.read()
            check({"sha256":sha(raw), "size_bytes":len(raw)} == plan["sample_files"][p.name],
                  f"样本文件校验失败 {p.name}")
            samples.append([json.loads(line) for line in raw.splitlines()])
        full, pilot = samples
        validate_design(full, pilot, plan["design"], manifest)
        return full, pilot, plan

    print("正在校验冻结的扫描、谱系和队列文件", flush=True)
    inputs = [frozen / name for name in INPUT_FILES]
    stamps = {}
    for p in inputs:
        check(p.resolve().parent == frozen, "冻结输入路径越界")
        stamps[p] = file_stamp(p)
        check(file_info(p) == expected_inputs[p.name] and file_stamp(p) == stamps[p],
              f"冻结输入 SHA-256 或大小不符 {p.name}")
        print(f"已验证 {p.name}", flush=True)
    zstd = get_zstandard()
    print("正在流式复算扫描与完成 89 层抽样", flush=True)
    with inputs[0].open(encoding="utf-8", newline="") as lineage, inputs[1].open("rb") as source, \
         zstd.ZstdDecompressor().stream_reader(source, read_across_frames=True) as raw_scan, \
         io.TextIOWrapper(raw_scan, encoding="utf-8", newline="") as scan, \
         inputs[2].open(encoding="utf-8", newline="") as queue:
        full, pilot, design = make_plan(lineage, scan, queue)
    check(all(file_stamp(p) == stamps[p] for p in inputs), "冻结输入读取期间发生变化")
    validate_design(full, pilot, design, manifest)
    files = {p.name:atomic_rows(p, rows) for p,rows in zip(sample_paths, (full, pilot))}
    synced()
    plan = {"frame_version":FRAME_VERSION, "seed":SEED, "frozen_manifest_sha256":FROZEN_MANIFEST_SHA,
            "source_files":expected_inputs, "sample_files":files, "design":design}
    atomic_object(path, plan)
    synced()
    return full, pilot, plan


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--frozen-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    frozen = args.frozen_dir.resolve(strict=True)
    out = args.output_dir.resolve()
    check(out != frozen and frozen not in out.parents, "抽样输出须在冻结目录之外")
    manifest = frozen_manifest(frozen)
    out.mkdir(parents=True, exist_ok=True)
    full, pilot, plan = prepare_or_load(frozen, out, manifest)
    print(json.dumps({"n_full":len(full), "n_pilot":len(pilot), "strata":len(plan["design"]["strata"])},
                     ensure_ascii=False))


if __name__ == "__main__":
    main()
