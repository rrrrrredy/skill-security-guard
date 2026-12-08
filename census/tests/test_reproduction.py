import hashlib
import io
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
import unittest
import urllib.error
from unittest.mock import patch

from census.repro import blind_eval, blind_pack, make_blind_notebook, stage2_audit, statistics


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def write_json(path, obj):
    path.write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")


def write_jsonl(path, rows):
    path.write_text("".join(json.dumps(r, ensure_ascii=False)+"\n" for r in rows), encoding="utf-8")


class SamplingAndArithmetic(unittest.TestCase):
    def test_calibrated_request_contract_and_normalization(self):
        self.assertEqual(stage2_audit.contract_sha256(),
                         "00711f8834c7215115297f094256d255de92450901b36bd7fd80818987681d30")
        payload = {"verdict":"benign_false_positive", "evidence_refs":[0,9,13],
                   "risk_categories":["unsafe_execution"], "rationale":"a"*190}
        actual = stage2_audit.normalize_decision(payload, 13)
        self.assertEqual(actual["evidence_refs"], [0,9])
        self.assertEqual(actual["risk_categories"], [])
        self.assertEqual(len(actual["rationale"]), 160)

    def test_finite_population_and_ratio_use_paired_residuals(self):
        strata = {"H":{"N_h":4, "n_h":2, "max_occurrence":3, "occurrence_total":7}}
        rows = [{"s":"H","class":"risk","m":1}, {"s":"H","class":"other","m":3}]
        got = statistics.hajek_one(rows, strata, ("risk","other"))
        self.assertEqual(got["estimated_occurrence_total"], 8)
        self.assertEqual(got["by_verdict"]["risk"]["rate"], 0.25)
        self.assertAlmostEqual(got["by_verdict"]["risk"]["linearized_total_variance"], 4.5)
        full = [{"stratum_id":"H","tree_digest":"1","occurrence_count":1},
                {"stratum_id":"H","tree_digest":"2","occurrence_count":3}]
        ht = statistics.estimate_verdict(full, strata, {"1":"risk","2":"other"}, "risk")
        self.assertEqual(ht["variance_total"], 2)

    def test_zero_call_replay_leaves_source_ledger_in_place(self):
        from census.repro import stage2_close

        with tempfile.TemporaryDirectory(prefix="ssg-close-fixture-") as temp:
            stage, out = Path(temp)/"stage",Path(temp)/"derived"
            stage.mkdir()
            strata, sample, cached = {},[],{}
            for grade in "ABCDF":
                key = digest(grade.encode())
                strata[grade] = {"N_h":1,"n_h":1,"occurrence_total":1,"max_occurrence":1,"rating":grade}
                dossier = {"declared_intent":{},"files":["SKILL.md"],"issues":[],
                           "omitted_files":0,"omitted_issues":0}
                sample.append({"tree_digest":key,"rating":grade,"tier":"tier3_wild_github",
                               "stratum_id":grade,"signal_cluster":"other","dossier":dossier,"occurrence_count":1})
                if grade != "F":
                    cached[key] = {"status":"ok","verdict":"insufficient_evidence","evidence_refs":[],
                                   "risk_categories":[],"rationale":"fixture","adjudication_source":"calibration_v4"}
            key = sample[-1]["tree_digest"]
            request = stage2_audit.request_for(sample[-1])
            journal = stage/"ledger_waves_full_7500_v4"
            journal.mkdir()
            wave = journal/"wave_000001.json"
            write_json(wave,{"sequence":1,"contract":stage2_audit.contract_sha256(),
                             "entries":[{"status":"unknown","tree_digest":key,
                                         "request_sha256":request["request_sha256"],"reserved_tokens":request["reserved_tokens"]}]})
            previous = wave.read_bytes()
            fallback = Path(temp)/"accepted.jsonl"
            write_jsonl(fallback,[{"tree_digest":key,"contract_sha256":stage2_audit.contract_sha256(),
                                "request_sha256":request["request_sha256"],"reviewer":"fixture-agent",
                                "verdict":"insufficient_evidence","risk_categories":[],"evidence_refs":[],"rationale":"fixture"}])
            with patch.object(stage2_audit,"read_sample",return_value=(sample,{"strata":strata})), \
                 patch.object(stage2_audit,"import_calibration",return_value=(cached,0)):
                summary = stage2_close.close_without_requests(stage,fallback,out)
            self.assertEqual(summary["completed_count"], 5)
            self.assertEqual(summary["completed_manually"], 1)
            self.assertEqual(summary["ht_status"], "complete")
            self.assertEqual(summary["new_known_tokens_this_run"], 0)
            self.assertEqual(summary["unknown_reserved_tokens"],request["reserved_tokens"])
            self.assertEqual(wave.read_bytes(),previous)
            self.assertFalse((stage/"stage2_summary_full_7500.json").exists())


class FrozenBlindRoundTrip(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node is needed for the synthetic zstd archive")
    def test_bundled_cell_public_git_and_single_zstd_pass(self):
        with tempfile.TemporaryDirectory(prefix="ssg-blind-fixture-") as temp:
            root = Path(temp)
            frozen, stage = root/"frozen_2770342", root/"stage2_2770342"
            frozen.mkdir()
            stage.mkdir()
            samples, results, raw_trees = self.make_cases()
            self.prepare_inputs(frozen, stage, samples, results, raw_trees)
            book = make_blind_notebook.make_notebook()
            cells = [c for c in book["cells"] if c["cell_type"] == "code"]
            self.assertEqual(len(cells), 1)
            source = "".join(cells[0]["source"])
            self.assertNotIn("userdata", source)
            self.assertNotIn("DEEPSEEK_API_KEY", source)
            self.assertIn("files.download(str(output/PACKET_NAME))", source)
            ns = {"__name__":"offline"}
            exec(compile(source, "colab_stage2_blind_pack_160.ipynb", "exec"), ns)
            opens, public = [], []

            def public_read(url, limit):
                public.append(url)
                if len(public) == 1:
                    skill_path = url.rsplit("/",2)[-2]
                    match = next(tree for tree in raw_trees.values() if tree["source"] == skill_path)
                    return match["files"]["SKILL.md"]
                if len(public) == 2:
                    return b"different bytes at the fixture origin"
                raise urllib.error.HTTPError(url, 404, "fixture", None, None)

            def open_zst(path):
                opens.append(path)
                decompressed = subprocess.run(
                    ["node","-e","process.stdout.write(require('node:zlib').zstdDecompressSync(require('fs').readFileSync(0)))"],
                    input=path.read_bytes(), check=True, capture_output=True).stdout
                return io.BytesIO(decompressed)

            output, manifest = ns["pack_project"](
                root, expected_count=len(samples),
                expected_stage2_sha=None, public_read=public_read, archive_opener=open_zst,
            )
            self.assertEqual(len(public), 12)
            self.assertEqual(len(opens), 1)
            self.assertEqual(manifest["raw_acquisition"], {"github":1,"archive":11})
            self.assertEqual({p.name for p in output.iterdir()},
                             {blind_pack.PACKET_NAME, blind_pack.KEY_NAME, blind_pack.RECEIPT_NAME})
            encoded = (output/blind_pack.PACKET_NAME).read_text(encoding="utf-8")
            packets = json.loads(encoded)
            key_path = output/blind_pack.KEY_NAME
            keys = [json.loads(r) for r in key_path.read_bytes().splitlines()]
            self.assertEqual(packets["primary_count"], 160)
            self.assertEqual(len(packets["packets"]), len(keys), 176)
            self.assertEqual(len({a["blind_id"] for a in keys}), 176)
            by_group = {}
            for row in keys[:160]:
                by_group[row["group"]] = by_group.get(row["group"], 0) + 1
                self.assertAlmostEqual(row["weight"], 1/(row["pi_1"]*row["pi_2_given_1"]))
                self.assertGreater(row["pi_2_given_1"], 0)
            self.assertEqual(sorted(by_group.values()), [12,24,60,64])
            self.assertEqual(sum(1 for a in keys[:160] if a["rating"] == "B" and
                                 a["model_verdict"] == "confirmed_security_risk" and a["pi_2_given_1"] == 1), 2)
            self.assertIn("</script><script>INERT()</script>", encoded)
            self.assertNotIn("ghp_1234567890abcdefghijklmnop", encoded)
            self.assertNotIn('"model_verdict"', encoded)
            self.assertNotIn('"rating"', encoded)
            self.assertNotIn('"stratum_id"', encoded)
            self.assertNotIn('"tree_digest"', encoded)
            self.assertNotIn('"risk_categories":', encoded)
            self.assertNotIn('"rule_id":', encoded)
            self.assertNotIn("PRIVATE-STAGE2-REASON", encoded)
            self.assertEqual(sum(bool(a["files"]) for a in packets["packets"][:160]), 12)
            self.assertTrue(any("HARD-BENIGN fixture" in f["text"] for a in packets["packets"] for f in a["files"]))
            rerun, again = ns["pack_project"](
                root, expected_count=len(samples), expected_stage2_sha=None,
                public_read=lambda *_: self.fail("idempotent rerun fetched GitHub"),
                archive_opener=lambda *_: self.fail("idempotent rerun touched the archive"),
            )
            self.assertEqual(rerun, output)
            self.assertEqual(again, manifest)
            votes = []
            for key in keys:
                is_risk = key["model_verdict"] == "confirmed_security_risk"
                votes.append({"blind_id":key["blind_id"], "verdict":key["model_verdict"],
                              "risk_categories":["unsafe_execution"] if is_risk else [],
                              "evidence_refs":[0] if is_risk else [], "rationale":"Synthetic audit decision"})
            seal = blind_eval.primary_sha256(votes[:160])
            votes = [{**v,"pack_id":packets["pack_id"],"primary_sha256":seal} for v in votes]
            decisions_path, metrics_path = root/"decisions.jsonl",root/"metrics.json"
            write_jsonl(decisions_path,votes)
            with patch("sys.argv",["blind_eval","--answer-key",str(key_path),"--decisions",str(decisions_path),
                                   "--manifest",str(output/blind_pack.RECEIPT_NAME),"--output",str(metrics_path)]):
                blind_eval.main()
            scored = json.loads(metrics_path.read_bytes())
            self.assertEqual(scored["primary_count"], 160)
            self.assertEqual(scored["retest"]["n"], 16)
            self.assertEqual(scored["retest"]["agreement"], 1.0)
            self.assertEqual(scored["retest"]["cohens_kappa"], 1.0)
            self.assertGreater(scored["weighted_confusion"]["confirmed_security_risk"]["confirmed_security_risk"],0)
            altered = [dict(x) for x in votes]
            altered[0]["rationale"] = "altered after primary lock"
            with self.assertRaises(ValueError):
                blind_eval.evaluate(keys, altered)

    def make_cases(self):
        data, out, raw = [], [], {}
        counts = [("B","other","confirmed_security_risk",2), ("B","other","benign_false_positive",34),
                  ("A","other","insufficient_evidence",16)]
        for grade, signal in [("C","other"),("D","other"),("F","other"),("F","direct_fail")]:
            counts.extend((grade,signal,v,n) for v,n in [
                ("confirmed_security_risk",17),("hygiene_or_format_only",12),
                ("benign_false_positive",12),("insufficient_evidence",12)])
        counts += [("F","format_only","hygiene_or_format_only",22), ("F","format_only","insufficient_evidence",12)]
        for g,s,v,n in counts:
            for i in range(n):
                prefix = f"fixture-{len(data)}"
                skill = (f"# HARD-BENIGN fixture {prefix}\n"
                         "An ordinary runbook. ghp_1234567890abcdefghijklmnop\n").encode()
                if g == "A":
                    tree = blind_pack.canonical_tree({"SKILL.md":skill})
                    raw[tree] = {"source":prefix,"files":{"SKILL.md":skill}}
                else:
                    tree = digest(prefix.encode())
                fixtures = [{"rule_id":"synthetic_rule","severity":"high",
                             "evidence":{"file":"SKILL.md","line":2,"text":f"{prefix}</script><script>INERT()</script>"},
                             "context":[{"line":1,"text":"ordinary context"}]}]
                sid = f"{g}/tier3_wild_github/{s}"
                data.append({"tree_digest":tree,"rating":g,"tier":"tier3_wild_github","signal_cluster":s,
                             "stratum_id":sid,"N_h":50,"n_h":25,"weight":2.0,"pi_h":0.5,"occurrence_count":1,
                             "rule_ids":[] if g=="A" else ["synthetic_rule"],"truncated":False,
                             "dossier":{"declared_intent":{"name":"fixture","description":"Normal sample"},
                                        "files":["SKILL.md"],"issues":[] if g=="A" else fixtures,
                                        "omitted_files":0,"omitted_issues":0}})
                out.append({"tree_digest":tree,"rating":g,"tier":"tier3_wild_github","signal_cluster":s,
                            "stratum_id":sid,"occurrence_count":1,"verdict":v,"status":"ok",
                            "rationale":"PRIVATE-STAGE2-REASON","risk_categories":["unsafe_execution"],
                            "evidence_refs":[0],"score":17})
        return data,out,raw

    def prepare_inputs(self, frozen, stage, samples, results, raw_trees):
        sample_name, results_name = "sample_7500.jsonl", "stage2_results_full_7500.jsonl"
        write_jsonl(stage/sample_name, samples)
        write_jsonl(stage/results_name, results)
        with sqlite3.connect(frozen/"latest.sqlite3") as db:
            db.executescript("CREATE TABLE repos(name,commit_sha,status);"
                             "CREATE TABLE packages(source,repo,skill_path,files,canonical_tree_sha256);")
            db.execute("INSERT INTO repos VALUES(?,?,?)", ("fixture-owner/fixture-repo","1"*40,"done"))
            for tree, info in list(raw_trees.items())[::2]:
                body = info["files"]["SKILL.md"]
                item = ["SKILL.md",len(body),hashlib.sha256(body).hexdigest()]
                db.execute("INSERT INTO packages VALUES(?,?,?,?,?)",
                           (info["source"],"fixture-owner/fixture-repo",info["source"],json.dumps([item]),tree))
        write_jsonl(frozen/"lineage_map.jsonl", [
            {"canonical_tree_sha256":tree,"origins":[{"repo_full_name":"fixture-owner/fixture-repo",
             "commit_sha":"1"*40,"skill_path":info["source"]}]} for tree,info in raw_trees.items()
        ])
        tar = io.BytesIO()
        with tarfile.open(fileobj=tar, mode="w") as tf:
            other = tarfile.TarInfo("ignored/large.txt")
            other.size = 700
            tf.addfile(other,io.BytesIO(b"z"*700))
            for tree, item in raw_trees.items():
                key = tree.split(":",1)[1]
                raw = item["files"]["SKILL.md"]
                file = tarfile.TarInfo(f"corpus-sharded/packages/{key[:2]}/{key}/SKILL.md")
                file.size = len(raw)
                tf.addfile(file,io.BytesIO(raw))
        arc_name = "corpus_sharded_2770342.tar.zst"
        (frozen/arc_name).write_bytes(subprocess.run(
            ["node","-e","process.stdout.write(require('node:zlib').zstdCompressSync(require('fs').readFileSync(0)))"],
            input=tar.getvalue(), check=True,capture_output=True).stdout)
        fmeta = {"snapshot_progress":2770342,"archive":{"name":arc_name,"size_bytes":(frozen/arc_name).stat().st_size}}
        write_json(frozen/"frozen_snapshot_manifest.json", fmeta)
        manifest = {"schema_version":"stage2-frozen-manifest.v1","snapshot_progress":2770342,
                    "stage1_frozen_manifest_sha256":hashlib.sha256((frozen/"frozen_snapshot_manifest.json").read_bytes()).hexdigest(),
                    "closure":{"ht_status":"complete","target_count":len(samples),"completed_count":len(samples),
                               "pending_manual_review_count":0},
                    "artifacts":{n:blind_pack.file_info(stage/n) for n in (sample_name,results_name)}}
        write_json(stage/"stage2_frozen_manifest.json", manifest)


if __name__ == "__main__":
    unittest.main()
