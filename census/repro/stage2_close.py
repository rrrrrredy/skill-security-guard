"""Replay the settled audit and offline fallback adjudications with network sending locked."""
import argparse
import json
from pathlib import Path
from unittest.mock import patch
import socket
import urllib.request

from . import stage2_audit as audit
from .stage2_sampling import file_info

RESULTS = "stage2_results_full_7500.jsonl"
PENDING = "stage2_pending_review_full_7500.jsonl"
SUMMARY = "stage2_summary_full_7500.json"
MANIFEST = "stage2_frozen_manifest.json"
LEDGERS = ("ledger_waves","ledger_waves_v2","ledger_calibration_24_v3",
           "ledger_calibration_24_v4","ledger_waves_full_7500_v4")


def rows(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def close_without_requests(stage, adjudications, output):
    """Write a separate publication directory. The source remains read-only."""
    stage, adjudications, output = stage.resolve(strict=True),adjudications.resolve(strict=True),output.resolve()
    audit.check(output != stage and stage not in output.parents and not any(
        p.name.startswith("frozen_") for p in (output,*output.parents)), "闭合成果须写到独立目录")
    full, design = audit.read_sample(stage)
    requests = {x["tree_digest"]:audit.request_for(x) for x in full}
    imported, history = audit.import_calibration(stage,requests)
    journal = stage/"ledger_waves_full_7500_v4"
    audit.check(journal.is_dir() and not journal.is_symlink(),"缺少全量账本")
    waves = audit.read_waves(journal)
    contract = audit.contract_sha256()
    before = audit.ledger_view(waves,requests,contract,imported)
    fallback = audit.fallback_verdicts(adjudications,requests,before,contract)
    audit.check((before["done"].keys() | fallback.keys()) == requests.keys(), "仍有样本缺有效判定或离线兜底裁定")
    output.mkdir(parents=True,exist_ok=True)
    original_write, original_fallback = audit.atomic_rows,audit.fallback_verdicts
    fallback_name = audit.FALLBACK_ADJUDICATION_FILE
    original_write(output/fallback_name,rows(adjudications))

    def output_only(path, data):
        audit.check(path.parent==stage and path.name in (RESULTS,PENDING,SUMMARY),"闭合期间发生非成果写入")
        return original_write(output/path.name,data)

    def approved(path, reqs, state, fingerprint):
        audit.check(path == stage/fallback_name,"离线兜底裁定路径变化")
        return original_fallback(output/fallback_name,reqs,state,fingerprint)

    attempted = 0

    def blocked(*_args, **_kwargs):
        nonlocal attempted
        attempted += 1
        raise RuntimeError("Offline closure has disabled external sending.")

    with patch.object(audit,"atomic_rows",output_only), patch.object(audit,"fallback_verdicts",approved), \
         patch.object(audit,"send_once",blocked), patch.object(urllib.request,"urlopen",blocked), \
         patch.object(urllib.request,"build_opener",blocked), patch.object(socket,"create_connection",blocked):
        audit.run_full(stage,full,design,requests,imported,history,key_loader=blocked)
    summary = json.loads((output/SUMMARY).read_bytes())
    audit.check(attempted==0 and summary["new_known_tokens_this_run"]==0
                and summary["pending_manual_review_count"]==0 and summary["ht_status"]=="complete"
                and summary["completed_count"]==len(requests) and summary["completed_manually"]==len(fallback)
                and summary["unknown_reserved_tokens"]==before["unknown_reserve"],"零调用闭合校验失败")
    if (stage/RESULTS).is_file():
        decisions = {r["tree_digest"]:r for r in rows(output/RESULTS)}
        audit.check(all(decisions[r["tree_digest"]]==r for r in rows(stage/RESULTS)), "既有判定变化")
    wave_ledgers = {}
    for name in LEDGERS:
        files = [{"path":p.name,**file_info(p)} for p in sorted((stage/name).glob("wave_*.json"))]
        wire = audit.packed(files).encode()
        wave_ledgers[name] = {"files":files,"file_count":len(files),
                              "size_bytes":sum(r["size_bytes"] for r in files),
                              "entries_canonical_json":{"size_bytes":len(wire),"sha256":audit.sha(wire)}}
    outputs = {n:file_info(output/n) for n in (fallback_name,RESULTS,PENDING,SUMMARY)}
    for n in ("sample_7500.jsonl","selection_manifest.json","stage2_summary_calibration_24_v4.json",
              "stage2_results_calibration_24_v4.jsonl"):
        if (stage/n).is_file():
            outputs[n] = file_info(stage/n)
    payload = audit.execution_contract()
    canonical = audit.packed(payload).encode()
    keys = ("target_count","processed_count","completed_count","completed_manually","pending_manual_review_count",
            "retryable_or_unstarted_count","ht_status","stop_reason","known_tokens_full","known_tokens_all_attempts",
            "unknown_reserved_tokens","new_known_tokens_this_run","contract_sha256")
    original_write(output/MANIFEST,[{
        "schema_version":"stage2-frozen-manifest.v1","snapshot_progress":2770342,
        "stage1_frozen_manifest_sha256":audit.FROZEN_MANIFEST_SHA,"prepared_utc":audit.utc_now(),
        "closure":{**{k:summary[k] for k in keys},"new_request_count":attempted},
        "artifacts":outputs,"wave_ledgers":wave_ledgers,
        "execution_contract":{"serialization":"UTF-8 compact JSON with sorted keys and no final newline",
                              "payload":payload,"size_bytes":len(canonical),"sha256":audit.sha(canonical)},
    }])
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage2-dir",type=Path,required=True)
    parser.add_argument("--fallback-adjudication",type=Path,required=True)
    parser.add_argument("--output-dir",type=Path,required=True)
    args = parser.parse_args()
    close_without_requests(args.stage2_dir,args.fallback_adjudication,args.output_dir)


if __name__ == "__main__":
    main()
