"""Design-based unique-tree and occurrence-weighted audit estimates."""
import argparse
from collections import Counter, defaultdict
import json
import math
from pathlib import Path

GRADES = "ABCDF"
VERDICTS = ("confirmed_security_risk", "hygiene_or_format_only",
            "benign_false_positive", "insufficient_evidence")


def check(condition, message):
    if not condition:
        raise ValueError(message)


def estimate_verdict(sample, strata, votes, verdict, occurrence=False):
    groups = defaultdict(list)
    for x in sample:
        hit = votes[x["tree_digest"]] == verdict
        groups[x["stratum_id"]].append(float(hit * (x["occurrence_count"] if occurrence else 1)))
    check(groups.keys() == strata.keys(), "HT 需要全部设计层且样本完整")
    total, known_var, singleton_bound, denominator = 0.0, 0.0, 0.0, 0
    singleton = []
    noncensus = False
    for sid, spec in strata.items():
        values = groups[sid]
        N, n = spec["N_h"], spec["n_h"]
        check(0 < n <= N and len(values) == n, "HT 样本层数量与设计不符")
        denominator += spec["occurrence_total"] if occurrence else N
        mean = sum(values) / n
        total += N * mean
        if n == N:
            continue
        noncensus = True
        factor = N**2 * (1 - n / N) / n
        if n == 1:
            # 双点极端值给有限总体方差上界。单点非全审层没有样本方差。
            span = spec["max_occurrence"] if occurrence else 1
            singleton_bound += factor * (N**2 // 4) * span**2 / (N * (N - 1))
            singleton.append(sid)
        else:
            known_var += factor * sum((v - mean)**2 for v in values) / (n - 1)
    check(denominator > 0, "HT 分母为空")
    half_width = None
    method = "singleton_variance_unidentifiable"
    if not singleton:
        if known_var > 0 or not noncensus:
            half_width = 1.96 * math.sqrt(known_var) / denominator
            method = "Wald_approximation" if noncensus else "census"
        else:
            method = "zero_sample_variance_non_census"
    return {
        "estimated_total": total, "population_denominator": denominator, "rate": total / denominator,
        "variance_total": None if singleton else known_var, "estimable_variance_total": known_var,
        "singleton_variance_upper_total": singleton_bound, "singleton_strata": sorted(singleton),
        "ci95_half_width": half_width, "interval_method": method,
        "approx_half_width_using_singleton_bound": (
            1.96 * math.sqrt(known_var + singleton_bound) / denominator if singleton else None),
    }


def estimate_outputs(full, design, done):
    votes = {k:r["verdict"] for k, r in done.items()}
    domains = {
        "ht_unique_tree_cdf":("CDF", False), "ht_occurrence_weighted_cdf":("CDF", True),
        "ht_unique_tree_ab":("AB", False),
        **{grade:(grade, False) for grade in GRADES},
    }
    complete, bounds = {"ht_by_grade":{}}, {}
    for name, (grades, occurrence) in domains.items():
        sample = [x for x in full if x["rating"] in grades]
        specs = {k:v for k,v in design["strata"].items() if v["rating"] in grades}
        missing = [x for x in sample if x["tree_digest"] not in votes]
        if not missing:
            estimates = {v:estimate_verdict(sample, specs, votes, v, occurrence) for v in VERDICTS}
            if name in GRADES:
                complete["ht_by_grade"][name] = estimates
            else:
                complete[name] = estimates
            continue
        denominator = sum(v["occurrence_total"] if occurrence else v["N_h"] for v in specs.values())
        observed = Counter()
        unknown_mass = 0.0
        for item in sample:
            spec = specs[item["stratum_id"]]
            weight = spec["N_h"] / spec["n_h"] * (item["occurrence_count"] if occurrence else 1)
            verdict = votes.get(item["tree_digest"])
            if verdict is None:
                unknown_mass += weight
            else:
                observed[verdict] += weight
        bounds[name] = {
            "missing_sample_votes":len(missing), "population_denominator":denominator,
            "method":"ht_missing_vote_sensitivity_not_confidence_interval",
            "rate_bounds_by_verdict":{v:[observed[v] / denominator, (observed[v] + unknown_mass) / denominator]
                                     for v in VERDICTS},
        }
    return {**complete, "ht_status":"partial" if bounds else "complete", "ht_missing_vote_sensitivity":bounds}


def hajek_one(rows, strata, verdicts):
    groups = defaultdict(list)
    for row in rows:
        groups[row["s"]].append(row)
    assert groups.keys() == strata.keys()
    known_total = sum(spec["occurrence_total"] for spec in strata.values())
    for sid, spec in strata.items():
        assert len(groups[sid]) == spec["n_h"] and 0 < spec["n_h"] <= spec["N_h"]
    weighted = {
        label: math.fsum(
            spec["N_h"] / spec["n_h"] * sum(r["m"] for r in groups[sid] if r["class"] == label)
            for sid, spec in strata.items()
        ) for label in verdicts
    }
    estimated_total = math.fsum(weighted.values())
    assert estimated_total > 0
    by_verdict = {}
    for label in verdicts:
        p = weighted[label] / estimated_total
        v = 0.0
        upper = 0.0
        singleton = []
        noncensus = False
        for sid, spec in strata.items():
            N, n = spec["N_h"], spec["n_h"]
            if n == N:
                continue
            noncensus = True
            factor = N**2 * (1 - n/N) / n
            if n == 1:
                # z is in [-p*m_max, (1-p)*m_max].
                span = spec["max_occurrence"]
                upper += factor * (N**2 // 4) * span**2 / (N * (N-1))
                singleton.append(sid)
                continue
            residuals = [(int(r["class"] == label)-p)*r["m"] for r in groups[sid]]
            mean = math.fsum(residuals) / n
            v += factor * math.fsum((y-mean)**2 for y in residuals) / (n-1)
        if singleton:
            method = "singleton_variance_unidentifiable"
            half = None
        elif noncensus and v == 0:
            method = "zero_sample_variance_non_census"
            half = None
        else:
            method = "Wald_Taylor_FPC" if noncensus else "census"
            half = 1.96*math.sqrt(v) / estimated_total
        by_verdict[label] = {
            "rate":p, "ht_occurrence_total":weighted[label],
            "linearized_total_variance":None if singleton else v,
            "ci95_half_width":half,
            "interval_method":method,
            "approx_half_width_using_singleton_bound":1.96*math.sqrt(v+upper)/estimated_total if singleton else None,
            "singleton_strata":singleton,
        }
    assert math.isclose(math.fsum(row["rate"] for row in by_verdict.values()), 1)
    return {"sample_count":len(rows), "known_occurrence_total":known_total,
            "estimated_occurrence_total":estimated_total, "by_verdict":by_verdict}


def hajek_domains(full, design, decisions, verdicts):
    strata = design["strata"]
    members = defaultdict(list)
    for item in full:
        members[item["stratum_id"]].append(item)
    domains = {g:(g, None, None) for g in ("A","B","C","D","F","CDF","AB")}
    for grades in ("F","CDF"):
        for cluster in ("format_only","direct_fail","other"):
            domains[f"{grades}/{cluster}"] = (grades, None, cluster)
    for grades in ("F","CDF","ABCDF"):
        for tier in ("tier1_official","tier2_registry","tier3_wild_github"):
            domains[f"{grades}/{tier}"] = (grades, tier, None)
    out = {}
    for key, (gs, tier, cluster) in domains.items():
        subset = {}
        selected = []
        for sid, items in members.items():
            sp = strata[sid]
            if sp["rating"] not in gs or (tier is not None and sp["tier"] != tier):
                continue
            if cluster is not None:
                cats = {i["signal_cluster"] for i in items}
                assert len(cats) == 1, sid
                if cluster not in cats:
                    continue
            subset[sid] = sp
            selected.extend({"s":sid, "class":decisions[row["tree_digest"]]["verdict"], "m":row["occurrence_count"]}
                            for row in items)
        out[key] = hajek_one(selected, subset, verdicts)
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sample", type=Path, required=True)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--selection-manifest", type=Path, required=True)
    args = parser.parse_args()
    full = [json.loads(line) for line in args.sample.read_bytes().splitlines()]
    rows = [json.loads(line) for line in args.results.read_bytes().splitlines()]
    done = {r["tree_digest"]:r for r in rows}
    sample_keys = {r["tree_digest"] for r in full}
    if len(done) != len(rows) or not done.keys() <= sample_keys or len(sample_keys) != len(full):
        raise ValueError("样本或判定摘要重复或不在抽样框内")
    if any(r["verdict"] not in VERDICTS for r in rows):
        raise ValueError("存在无效判定")
    design = json.loads(args.selection_manifest.read_bytes())["design"]
    summary = estimate_outputs(full, design, done)
    if len(done) == len(full):
        summary["hajek_occurrence"] = hajek_domains(full, design, done, VERDICTS)
    print(json.dumps(summary, ensure_ascii=False, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
