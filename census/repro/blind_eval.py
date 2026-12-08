"""Score cross-model independent blind adjudications with both design weights."""
import argparse
from collections import Counter
import hashlib
import json
import math
from pathlib import Path

from .blind_pack import (
    GROUP_TARGETS, KEY_NAME, PRIMARY_COUNT, PROTOCOL, REPEAT_COUNT, REPEAT_TARGETS,
    RISK_CATEGORIES, SHA, VERDICTS, atomic_bytes, check,
)

DECISION_FIELDS = ("blind_id", "verdict", "risk_categories", "evidence_refs", "rationale")


def decision(row, key):
    check(set(row) == {*DECISION_FIELDS,"pack_id","primary_sha256"},
          "判定导出字段无效")
    check(row["pack_id"]==key["pack_id"] and row["blind_id"]==key["blind_id"], "判定题包不符")
    verdict, cats, refs, rationale = (row[k] for k in ("verdict","risk_categories","evidence_refs","rationale"))
    check(verdict in VERDICTS and isinstance(cats,list) and cats == [v for v in RISK_CATEGORIES if v in cats],
          "判定或风险类别不符")
    check(isinstance(refs,list) and all(type(i) is int and 0<=i<key["evidence_count"] for i in refs)
          and refs==sorted(set(refs)), "证据索引不符")
    check(isinstance(rationale,str) and len(rationale)<=2000, "复核依据格式不符")
    check(bool(cats)==(verdict==VERDICTS[0]) and (verdict!=VERDICTS[0] or refs), "判定与证据不一致")
    return {field:row[field] for field in DECISION_FIELDS}


def primary_sha256(adjudications):
    core = [{field:row[field] for field in DECISION_FIELDS} for row in adjudications]
    wire = json.dumps(core,ensure_ascii=False,separators=(",",":"),allow_nan=False).encode("utf-8")
    return hashlib.sha256(wire).hexdigest()


def counts(pairs, occurrence=False):
    table = {model:{agent:0.0 for agent in VERDICTS} for model in VERDICTS}
    for key, adjudication in pairs:
        weight = key["weight"]*(key["occurrence_count"] if occurrence else 1)
        table[key["model_verdict"]][adjudication["verdict"]] += weight
    return table


def metrics(table):
    risk, abstain = VERDICTS[0], VERDICTS[-1]
    n = sum(sum(r.values()) for r in table.values())
    positives = sum(table[risk].values())
    tp = table[risk][risk]
    fn = sum(table[v][risk] for v in VERDICTS if v != risk)

    def rate(num, den):
        return num/den if den else None

    return {
        "model_confirmed_risk_precision":rate(tp,positives),
        "unconfirmed_group_risk_rate":rate(fn,n-positives),
        "risk_false_negative_rate":rate(fn,fn+tp),
        "model_abstention_rate":rate(sum(table[abstain].values()),n),
        "independent_agent_abstention_rate":rate(sum(table[v][abstain] for v in VERDICTS),n),
        "model_confirmed_precision_among_adjudicable":rate(tp,positives-table[risk][abstain]),
        "weighted_total":n,
    }


def evaluate(answer_key, rows):
    total = PRIMARY_COUNT+REPEAT_COUNT
    keys = {r["blind_id"]:r for r in answer_key}
    votes = {r["blind_id"]:r for r in rows}
    check(len(answer_key)==len(keys)==len(rows)==len(votes)==total and keys.keys()==votes.keys(),
          "题号重复、缺失或多出")
    ordered = sorted(answer_key,key=lambda k:k["ordinal"])
    check([r["ordinal"] for r in ordered]==list(range(1,total+1)) and
          all(r["phase"]==("primary" if i<PRIMARY_COUNT else "retest") for i,r in enumerate(ordered)),
          "答案键题号或阶段无效")
    primary, repeats = ordered[:PRIMARY_COUNT],ordered[PRIMARY_COUNT:]
    check(Counter(r["group"] for r in primary)==GROUP_TARGETS
          and Counter(r["group"] for r in repeats)==REPEAT_TARGETS,"盲审组配额变化")
    check(all(r["pack_id"]==primary[0]["pack_id"] for r in ordered),"答案键混有其他题包")
    check(len({r["tree_digest"] for r in primary})==PRIMARY_COUNT,"主审摘要重复")
    for p in primary:
        N,n,N2,n2 = (p[k] for k in ("N_h","n_h","phase2_N","phase2_n"))
        check(all(type(value) is int for value in (N,n,N2,n2)) and 0<n<=N and 0<n2<=N2 and
              type(p["occurrence_count"]) is int and p["occurrence_count"]>0 and p["model_verdict"] in VERDICTS,
              "无效抽样层或样本来源")
        check(math.isclose(p["pi_1"],n/N) and math.isclose(p["pi_2_given_1"],n2/N2) and
              math.isclose(p["weight"],(N/n)*(N2/n2)),"入样概率与综合权重不一致")
    by_cell = Counter(r["phase2_stratum"] for r in primary)
    check(all(by_cell[r["phase2_stratum"]]==r["phase2_n"] for r in primary), "二阶段层内样本数不符")
    decisions = {k:decision(votes[k],keys[k]) for k in keys}
    seal = primary_sha256(decisions[r["blind_id"]] for r in primary)
    check(all(v["primary_sha256"]==seal and SHA.fullmatch(v["primary_sha256"]) for v in rows),
          "主审 SHA-256 不符")
    id_set = {p["blind_id"] for p in primary}
    used = set()
    pairs = [(p,decisions[p["blind_id"]]) for p in primary]
    retest_pairs = []
    for p in repeats:
        parent = p["primary_blind_id"]
        check(parent in id_set and parent not in used and keys[parent]["tree_digest"]==p["tree_digest"] and
              keys[parent]["group"]==p["group"] and
              math.isclose(p["pi_repeat_given_primary"],REPEAT_TARGETS[p["group"]]/GROUP_TARGETS[p["group"]]),
              "复审配对重复、越界或记录不一致")
        used.add(parent)
        retest_pairs.append((decisions[parent]["verdict"],decisions[p["blind_id"]]["verdict"]))
    retest_matrix = Counter(retest_pairs)
    left,right = Counter(a for a,_ in retest_pairs),Counter(b for _,b in retest_pairs)
    n = len(retest_pairs)
    observed = sum(retest_matrix[v,v] for v in VERDICTS)/n
    expected = sum(left[v]*right[v] for v in VERDICTS)/(n*n)
    tree, occ = counts(pairs),counts(pairs,occurrence=True)
    cdf = counts([(p,r) for p,r in pairs if p["rating"] in "CDF"])
    return {
        "pack_id":primary[0]["pack_id"],"primary_sha256":seal,"primary_count":len(primary),
        "weighted_confusion":tree,"weighted_metrics":metrics(tree),
        "occurrence_weighted_confusion":occ,"occurrence_weighted_metrics":metrics(occ),
        "cdf_weighted_confusion":cdf,"cdf_weighted_metrics":metrics(cdf),
        "retest":{"n":n,"agreement":observed,"cohens_kappa":None if expected==1 else (observed-expected)/(1-expected),
                  "confusion":{v:{w:retest_matrix[v,w] for w in VERDICTS} for v in VERDICTS}},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--answer-key", type=Path, required=True)
    parser.add_argument("--decisions", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, help="Verify the answer key against the frozen pack manifest.")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    key_bytes = args.answer_key.read_bytes()
    manifest = json.loads(args.manifest.read_bytes()) if args.manifest else None
    if manifest is not None:
        check(manifest["format"]==PROTOCOL and manifest["artifacts"][KEY_NAME]=={
            "size_bytes":len(key_bytes),"sha256":hashlib.sha256(key_bytes).hexdigest()}, "答案键与冻结题包清单不符")
    keys = [json.loads(line) for line in key_bytes.splitlines()]
    results = [json.loads(line) for line in args.decisions.read_bytes().splitlines()]
    scored = evaluate(keys,results)
    if manifest is not None:
        check(scored["pack_id"]==manifest["pack_id"], "核分结果与冻结题包清单不符")
    text = json.dumps(scored,ensure_ascii=False,indent=2,allow_nan=False)+"\n"
    if args.output:
        atomic_bytes(args.output,text.encode("utf-8"))
    else:
        print(text,end="")


if __name__ == "__main__":
    main()
