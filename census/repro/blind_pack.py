"""Assemble the two-phase review pack from an immutable census snapshot."""
from base64 import b64encode
from collections import Counter, defaultdict
from contextlib import closing, contextmanager
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
import urllib.request

SEED = 20261209
PROGRESS = 2770342
STAGE2_MANIFEST_SHA256 = "16d7af80497ac03ecc3678c2dc7c137730ef361912f2267b005c4fa885d8d39b"
PRIMARY_COUNT = 160
REPEAT_COUNT = 16
PROTOCOL = "stage2-blind-pack.v1"
ARCHIVE_NAME = "corpus_sharded_2770342.tar.zst"
OUT_NAME = "blind_review_160"
MAX_TREE_BYTES = 10 * 1024 * 1024
VERDICTS = ("confirmed_security_risk", "hygiene_or_format_only", "benign_false_positive",
            "insufficient_evidence")
RISK_CATEGORIES = ("instruction_override", "credential_access_or_exfiltration", "unsafe_execution",
                   "host_mutation", "destructive_operations", "supply_chain", "other_security_risk")
GROUP_TARGETS = {"confirmed_risk":60, "cdf_unconfirmed":64, "b_unconfirmed":24, "a_no_excerpt":12}
REPEAT_TARGETS = {"confirmed_risk":6, "cdf_unconfirmed":7, "b_unconfirmed":2, "a_no_excerpt":1}
SHA = re.compile(r"[0-9a-f]{64}")
TREE = re.compile(r"sha256:[0-9a-f]{64}")
REPO = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+")
COMMIT = re.compile(r"[a-f0-9]{40}")
EXCLUDED = {".git", ".mypy_cache", ".pytest_cache", "__pycache__", "node_modules", "venv", ".venv"}
KEY_NAME = "blind_answer_key_176.jsonl"
PACKET_NAME = "blind_packets_176.json"
HTML_NAME = "blind_review_workbench_176.html"
RECEIPT_NAME = "blind_pack_manifest.json"


def check(condition, message):
    if not condition:
        raise ValueError(message)


def packed(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",",":"), allow_nan=False)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def file_info(path):
    length = 0
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1024*1024):
            h.update(chunk)
            length += len(chunk)
    return {"size_bytes":length, "sha256":h.hexdigest()}


def checked_file(folder, name):
    path = folder / name
    check(path.is_file() and not path.is_symlink() and path.resolve().parent == folder,
          f"输入文件缺失或越界 {name}")
    return path


def checked_rows(folder, filename, receipt):
    raw = checked_file(folder, filename).read_bytes()
    check(receipt == {"size_bytes":len(raw), "sha256":sha(raw)}, f"封存输入摘要不符 {filename}")
    return [json.loads(line) for line in raw.splitlines()]


def safe_rel(name, allow_root=False):
    if allow_root and name == ".":
        return name
    check(isinstance(name, str) and 0 < len(name) <= 4096 and "\\" not in name and ":" not in name
          and not any(ord(c) < 32 for c in name), "技能路径无效")
    parts = name.split("/")
    check(all(p and p not in (".","..") for p in parts), "技能路径越界")
    return name


def canonical_tree(files):
    # v5.3.0 package_store.tree_digest, with bytes held in memory.
    h = hashlib.sha256()
    for name, data in sorted(files.items()):
        encoded = safe_rel(name).encode("utf-8")
        h.update(len(encoded).to_bytes(8, "big") + encoded + len(data).to_bytes(8, "big")
                 + hashlib.sha256(data).digest())
    return "sha256:" + h.hexdigest()


def ordering(tag, identity):
    return sha(f"{SEED}\0{tag}\0{identity}".encode())


def allocate(groups, count, *, format_cap=None):
    caps = {s:min(len(rows), format_cap) if format_cap is not None and s.endswith("/format_only")
            else len(rows) for s,rows in groups.items()}
    check(0 < len(groups) <= count <= sum(caps.values()), "盲审层覆盖或样本配额无法满足")
    alloc = {s:1 for s in groups}
    while (remaining := count-sum(alloc.values())) > 0:
        eligible = {s:caps[s]-alloc[s] for s in groups if caps[s] > alloc[s]}
        mass = {s:n*(2 if s.endswith("/direct_fail") else 1) for s,n in eligible.items()}
        total = sum(mass.values())
        extras = {s:min(eligible[s], remaining*mass[s]//total) for s in eligible}
        for s,n in extras.items():
            alloc[s] += n
        leftover = count-sum(alloc.values())
        ordered = sorted(eligible, key=lambda s:(-(remaining*mass[s]%total),s))
        for s in ordered:
            if leftover and alloc[s] < caps[s]:
                alloc[s] += 1
                leftover -= 1
    return alloc


def stratified(items, group, key, count, format_cap=None):
    groups = defaultdict(list)
    for item in items:
        groups[key(item)].append(item)
    allocation = allocate(groups, count, format_cap=format_cap)
    result = []
    for sid in sorted(groups):
        rows, n = groups[sid], allocation[sid]
        chosen = sorted(rows, key=lambda x:ordering(group+"/"+sid, x["tree_digest"]))[:n]
        for item in chosen:
            result.append({"item":item, "group":group, "phase2_stratum":group+"/"+sid,
                           "phase2_n":n, "phase2_N":len(rows)})
    return result


def select_primary(full, outcomes):
    samples = {r["tree_digest"]:r for r in full}
    results = {r["tree_digest"]:r for r in outcomes}
    check(len(samples) == len(full) == len(outcomes) == len(results) and samples.keys() == results.keys(),
          "封存样本与闭合结果未一一对应")
    cdf_risk, b_risk, cdf_other, b_other, a = [], [], [], [], []
    for key in sorted(samples):
        item, verdict = samples[key], results[key]
        check(TREE.fullmatch(key) and verdict["status"] == "ok" and verdict["verdict"] in VERDICTS,
              "样本摘要、状态或判定不合法")
        check(all(item[k] == verdict[k] for k in ("rating","tier","stratum_id","occurrence_count","signal_cluster"))
              and item["rating"] in "ABCDF" and item["signal_cluster"] in ("other","direct_fail","format_only"),
              "一阶段分层或出现次数变化")
        N, n, occurrence = item["N_h"], item["n_h"], item["occurrence_count"]
        check(type(N) is int and type(n) is int and type(occurrence) is int and 0 < n <= N and occurrence > 0
              and math.isclose(item["pi_h"], n/N) and math.isclose(item["weight"], N/n),
              "一阶段抽样概率或权重无效")
        item = {**item, "model_verdict":verdict["verdict"]}
        grade, label, dossier = item["rating"], item["model_verdict"], item["dossier"]
        if grade == "A":
            check(not item["rule_ids"] and not dossier["issues"] and not dossier["omitted_issues"]
                  and label != VERDICTS[0], "A 级不是零告警空摘录")
            a.append(item)
        elif grade == "B":
            check(bool(dossier["issues"]), "B 级缺少冻结摘录")
            (b_risk if label == VERDICTS[0] else b_other).append(item)
        else:
            (cdf_risk if label == VERDICTS[0] else cdf_other).append(item)
    check(len(b_risk) == 2, "冻结 B 级确认风险数变化")
    main = stratified(b_risk,"confirmed_risk",lambda _:"B/census",2)
    main += stratified(cdf_risk,"confirmed_risk",lambda x:x["rating"]+"/"+x["signal_cluster"],58)
    for label, count in zip(VERDICTS[1:], (20,20,24)):
        other = [x for x in cdf_other if x["model_verdict"] == label]
        main += stratified(other,"cdf_unconfirmed",lambda x:label+"/"+x["signal_cluster"],count,format_cap=4)
    main += stratified(b_other,"b_unconfirmed",lambda x:x["model_verdict"],24)
    main += stratified(a,"a_no_excerpt",lambda x:x["tier"],12)
    check(Counter(r["group"] for r in main) == GROUP_TARGETS, "盲审组数量不符")
    return main


def origin_from_sqlite(frozen, targets):
    origins = defaultdict(list)
    for p in (frozen/"latest.sqlite3", frozen/"checkpoints-sharded/latest.sqlite3"):
        if not p.is_file():
            continue
        check(not p.is_symlink() and p.resolve().is_relative_to(frozen), "SQLite 路径越界")
        try:
            with closing(sqlite3.connect(p.as_uri()+"?mode=ro&immutable=1", uri=True)) as db:
                for key in sorted(targets):
                    for repo,commit,skill,files in db.execute(
                        """SELECT r.name,r.commit_sha,p.skill_path,p.files
                           FROM packages p JOIN repos r ON r.name=p.repo
                           WHERE p.canonical_tree_sha256=? AND r.status='done'
                           ORDER BY p.source LIMIT 2""", (key,)):
                        origins[key].append({"repo_full_name":repo,"commit_sha":commit,"skill_path":skill,
                                             "files":json.loads(files)})
        except sqlite3.Error as exc:
            print(f"冻结 SQLite 读取失败，检查谱系文件（{type(exc).__name__}）", flush=True)
        if origins:
            break
    return origins


def find_origins(frozen, targets):
    origins = origin_from_sqlite(frozen, targets)
    missing = set(targets) - origins.keys()
    if not missing:
        return origins
    lineage = checked_file(frozen, "lineage_map.jsonl")
    pattern = re.compile(rb'"canonical_tree_sha256"\s*:\s*"(sha256:[a-f0-9]{64})"')
    with lineage.open("rb") as stream:
        for raw in stream:
            # The immutable lineage header precedes the potentially long origins array.
            match = pattern.search(raw[:300])
            if match is None:
                continue
            key = match[1].decode()
            if key in missing:
                row = json.loads(raw)
                check(row["canonical_tree_sha256"] == key, "谱系树摘要不一致")
                primary = targets[key]["dossier"].get("origin")
                items = row["origins"]
                if primary:
                    items = sorted(items, key=lambda x:(
                        x["repo_full_name"] != primary.get("repo_full_name")
                        or x["commit_sha"] != primary.get("commit_sha")
                        or x["skill_path"] != primary.get("skill_path"),x["repo_full_name"]))
                origins[key].extend(items[:2])
                missing.remove(key)
                if not missing:
                    break
    check(not missing, "冻结谱系中缺少 A 级抽中来源")
    return origins


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


def read_public(url, limit):
    check(urlsplit(url).hostname in ("raw.githubusercontent.com","api.github.com"), "GitHub 请求目标越界")
    request = urllib.request.Request(url, headers={"User-Agent":"skill-census-blind-review"})
    with urllib.request.build_opener(NoRedirect()).open(request, timeout=12) as resp:
        raw = resp.read(limit+1)
    check(len(raw) <= limit, "GitHub 文件超过剩余包体配额")
    return raw


def git_inventory(read, repo, commit, skill):
    raw = read(f"https://api.github.com/repos/{repo}/git/trees/{commit}?recursive=1", 12*1024*1024)
    tree = json.loads(raw)
    check(tree.get("truncated") is False and isinstance(tree["tree"],list), "固定提交的 Git tree 不完整")
    normal = {}
    for item in tree["tree"]:
        path = PurePosixPath(safe_rel(item["path"]))
        if not EXCLUDED.intersection(path.parts[:-1]) and item["type"] != "tree":
            normal[path] = item
    roots = {p.parent for p in normal if p.name == "SKILL.md"}
    wanted = PurePosixPath(skill)
    records = []
    for p,v in normal.items():
        if next((parent for parent in p.parents if parent in roots),None) != wanted:
            continue
        check(v["type"] == "blob" and v["mode"] in ("100644","100755"), "Git 技能包含特殊文件")
        records.append([p.relative_to(wanted).as_posix(),v["size"],None])
    return records


def github_tree(read, origin, item):
    repo, commit, skill = (origin[k] for k in ("repo_full_name","commit_sha","skill_path"))
    check(REPO.fullmatch(repo) and repo.rsplit("/",1)[1] not in (".","..") and COMMIT.fullmatch(commit),
          "非法来源或未固定 Git 提交")
    safe_rel(skill, allow_root=True)
    key = item["tree_digest"]
    records = origin.get("files")
    dossier = item["dossier"]
    if not records and not dossier["omitted_files"]:
        records = [[name,None,None] for name in dossier["files"]]
    if not records:
        records = git_inventory(read,repo,commit,skill)
    output = {}
    remaining = MAX_TREE_BYTES
    check(records and any(r[0]=="SKILL.md" for r in records), "固定来源没有 SKILL.md")
    for name,size,want in records:
        safe_rel(name)
        check(name not in output and (size is None or type(size) is int and 0 <= size <= remaining),
              "固定技能目录文件重复或超限")
        remote = name if skill == "." else f"{skill}/{name}"
        raw = read(f"https://raw.githubusercontent.com/{repo}/{commit}/{quote(remote,safe='/')}", remaining)
        check(len(raw) <= remaining and (size is None or size == len(raw)) and (want is None or want == sha(raw)),
              "GitHub 文件与冻结清单不符")
        output[name] = raw
        remaining -= len(raw)
    check(canonical_tree(output) == key, "GitHub 技能树摘要不符")
    return output


@contextmanager
def open_zstd(path):
    executable = shutil.which("zstd")
    if executable:
        with subprocess.Popen([executable,"-q","-d","-c","--",str(path)], stdout=subprocess.PIPE) as proc:
            try:
                yield proc.stdout
            finally:
                proc.stdout.close()
                if proc.poll() is None:
                    proc.terminate()
        return
    try:
        import zstandard
    except ImportError:
        # Colab provisioning is needed only when acquisition falls back to the archive.
        subprocess.run([sys.executable,"-m","pip","install","-q","--disable-pip-version-check","zstandard==0.24.0"],
                       check=True)
        import zstandard
    with path.open("rb") as src, zstandard.ZstdDecompressor().stream_reader(src,read_across_frames=True) as decoded:
        yield decoded


def extract_archived_trees(archive_path, keys, opener):
    targets = {key[7:]:key for key in keys}
    collected = defaultdict(dict)
    counts, hashes, done = Counter(), defaultdict(dict), {}
    with opener(archive_path) as stream, tarfile.open(fileobj=stream,mode="r|") as archive:
        for member in archive:
            name = member.name.removeprefix("./")
            parts = name.split("/")
            if len(parts) < 4 or parts[:2] != ["corpus-sharded","packages"] or parts[2] != parts[3][:2]:
                continue
            key = targets.get(parts[3])
            if key is None or key in done or member.isdir():
                continue
            relative = safe_rel("/".join(parts[4:]))
            check(member.isfile() and relative not in collected[key] and 0 <= member.size <= MAX_TREE_BYTES-counts[key],
                  "冻结树包含非普通文件、重复路径或超限内容")
            with archive.extractfile(member) as src:
                data = src.read(member.size+1)
            check(len(data)==member.size, "目标归档条目长度变化")
            collected[key][relative] = data
            counts[key] += len(data)
            # Keep per-file hash records so checking for a completed tree never rehashes its bytes.
            hashes[key][relative] = (len(data),hashlib.sha256(data).digest())
            if "SKILL.md" in collected[key]:
                digest = hashlib.sha256()
                for n,(size,h) in sorted(hashes[key].items()):
                    enc = n.encode()
                    digest.update(len(enc).to_bytes(8,"big")+enc+size.to_bytes(8,"big")+h)
                if "sha256:"+digest.hexdigest() == key:
                    done[key] = collected.pop(key)
                    if done.keys() == set(keys):
                        break
    check(done.keys() == set(keys), f"归档提取及整树校验只完成 {len(done)}/{len(keys)} 棵")
    return done


def acquire_originals(frozen, freeze_manifest, main, public_read, archive_opener):
    targets = {r["item"]["tree_digest"]:r["item"] for r in main if r["group"] == "a_no_excerpt"}
    origins = find_origins(frozen, targets)
    obtained, receipts = {}, {}
    for key,item in targets.items():
        for origin in origins[key]:
            try:
                obtained[key] = github_tree(public_read,origin,item)
                receipts[key] = {"method":"github", **{k:origin[k] for k in ("repo_full_name","commit_sha","skill_path")}}
                break
            except (OSError, HTTPError, URLError, ValueError, KeyError, TypeError, RecursionError):
                continue
    pending = targets.keys() - obtained.keys()
    if pending:
        archive = checked_file(frozen, ARCHIVE_NAME)
        check(archive.stat().st_size == freeze_manifest["archive"]["size_bytes"], "冻结归档字节数不符")
        print(f"{len(pending)} 棵 GitHub 未校验通过，顺序读取冻结归档一次", flush=True)
        restored = extract_archived_trees(archive,pending,archive_opener)
        obtained.update(restored)
        receipts.update({key:{"method":"archive",
                              "origins":[{k:o[k] for k in ("repo_full_name","commit_sha","skill_path")}
                                         for o in origins[key]]} for key in restored})
    for key, files in obtained.items():
        receipts[key]["file_count"] = len(files)
        receipts[key]["size_bytes"] = sum(map(len,files.values()))
        receipts[key]["canonical_tree_sha256"] = key
    return obtained,receipts

SECRET_TOKEN = re.compile(
    r"(?i)\b(?:sk-[A-Za-z0-9_-]{15,}|gh[pousr]_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,}"
    r"|AKIA[A-Z0-9]{16}|AIza[A-Za-z0-9_-]{30,}|xox[baprs]-[A-Za-z0-9-]{12,})\b"
)
PEM = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S)
CREDENTIAL = re.compile(
    r"""(?i)(\b(?:authorization|password|api[_-]?key|client[_-]?secret|access[_-]?token|secret[_-]?key)\b["']?\s*[:=]\s*)"""
    r"""(["'][^"'\r\n]{8,}["']|Bearer\s+\S+|[A-Za-z0-9_./+~-]{12,})"""
)


def clean(text):
    text = PEM.sub("[redacted private key]", text)
    text = SECRET_TOKEN.sub("[redacted]", text)
    return CREDENTIAL.sub(r"\1[redacted]", text)


def original_documents(files):
    docs = []
    for index,(name,data) in enumerate(sorted(files.items())):
        try:
            encoding = "utf-16" if data.startswith((b"\xff\xfe",b"\xfe\xff")) else "utf-8-sig"
            value = data.decode(encoding)
            if "\0" in value:
                raise ValueError("binary")
            value, encoding = clean(value), "text"
        except (UnicodeError, ValueError):
            # Preserve the complete non-text file in a non-executable representation.
            value = b64encode(clean(data.decode("latin-1")).encode("latin-1")).decode("ascii")
            encoding = "base64"
        docs.append({"ref":index,"path":clean(name),"encoding":encoding,"text":value})
    return docs


def blind_content(item, originals):
    d = item["dossier"]
    intent = d["declared_intent"]
    if item["tree_digest"] in originals:
        findings, docs = [], original_documents(originals[item["tree_digest"]])
        paths = []
        missing_files, missing_findings = 0, 0
    else:
        docs, findings = [], []
        for i, issue in enumerate(d["issues"]):
            e = issue["evidence"]
            findings.append({"ref":i,"path":clean(e["file"]),"line":e["line"],"text":clean(e["text"]),
                             "context":[{"line":x["line"],"text":clean(x["text"])} for x in issue["context"]]})
        paths = [clean(p) for p in d["files"]]
        missing_files, missing_findings = d["omitted_files"],d["omitted_issues"]
    return {"title":clean(intent.get("name") or ""), "description":clean(intent.get("description") or ""),
            "paths":paths,"findings":findings,"files":docs,
            "omitted_files":missing_files,"omitted_findings":missing_findings}


def render_workbench(template, pack):
    token = "__BLIND_PACK_JSON__"
    check(template.count(token) == 1, "审阅台模板占位符不唯一")
    wire = packed(pack)
    for a,b in (("<",r"\u003c"), (">",r"\u003e"), ("&",r"\u0026"), ("\u2028",r"\u2028"), ("\u2029",r"\u2029")):
        wire = wire.replace(a,b)
    return template.replace(token,wire)


def assemble(main, originals, source_hash):
    primary = sorted(main,key=lambda x:ordering("primary-order",x["item"]["tree_digest"]))
    retest = []
    for group,n in REPEAT_TARGETS.items():
        members = [r for r in primary if r["group"] == group]
        retest.extend(sorted(members,key=lambda x:ordering("repeat-"+group,x["item"]["tree_digest"]))[:n])
    retest.sort(key=lambda x:ordering("repeat-order",x["item"]["tree_digest"]))
    check(len(primary)==PRIMARY_COUNT and len(retest)==REPEAT_COUNT, "主审或复审数量不符")
    pack_id = sha(packed({"protocol":PROTOCOL,"seed":SEED,"source":source_hash,
                          "primary":[r["item"]["tree_digest"] for r in primary],
                          "repeat":[r["item"]["tree_digest"] for r in retest]}).encode())
    aliases, packets, key = {}, [], []
    for phase,rows in (("primary",primary),("retest",retest)):
        for ordinal,r in enumerate(rows, 1 if phase=="primary" else PRIMARY_COUNT+1):
            item = r["item"]
            tree = item["tree_digest"]
            blind_id = sha(f"{pack_id}:{phase}:{tree}".encode())[:20]
            if phase=="primary":
                aliases[tree] = blind_id
            view = blind_content(item, originals)
            packets.append({"blind_id":blind_id, **view})
            q, p = r["phase2_n"]/r["phase2_N"], item["n_h"]/item["N_h"]
            key.append({"pack_id":pack_id,"blind_id":blind_id,"ordinal":ordinal,"phase":phase,
                        "primary_blind_id":None if phase=="primary" else aliases[tree],
                        "pi_repeat_given_primary":None if phase=="primary" else REPEAT_TARGETS[r["group"]]/GROUP_TARGETS[r["group"]],
                        "tree_digest":tree,"rating":item["rating"],"tier":item["tier"],
                        "signal_cluster":item["signal_cluster"],"group":r["group"],"stratum_id":item["stratum_id"],
                        "phase2_stratum":r["phase2_stratum"],"phase2_n":r["phase2_n"],"phase2_N":r["phase2_N"],
                        "N_h":item["N_h"],"n_h":item["n_h"],"pi_1":p,"pi_2_given_1":q,
                        "weight":1/(p*q),"occurrence_count":item["occurrence_count"],
                        "model_verdict":item["model_verdict"],
                        "evidence_count":len(view["files"] or view["findings"])})
    check(len({r["blind_id"] for r in packets})==len(packets), "题号重复")
    return {"format":PROTOCOL,"pack_id":pack_id,"primary_count":PRIMARY_COUNT,"packets":packets},key


def atomic_bytes(path, wire):
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent,prefix=f".{path.name}.",suffix=".tmp",delete=False) as f:
            temp = Path(f.name)
            f.write(wire)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp,path)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def pack_project(root, template, *, expected_count=7500, expected_stage2_sha=STAGE2_MANIFEST_SHA256,
                 public_read=read_public, archive_opener=open_zstd):
    root = root.resolve(strict=True)
    frozen = root/f"frozen_{PROGRESS}"
    stage = root/f"stage2_{PROGRESS}"
    out = stage/OUT_NAME
    for path in (frozen,stage,out):
        check(not path.is_symlink() and path.resolve().parent==path.parent, "冻结或输出目录越界")
    raw = checked_file(stage,"stage2_frozen_manifest.json").read_bytes()
    source_hash = sha(raw)
    check(expected_stage2_sha is None or source_hash==expected_stage2_sha, "Stage 2 封存清单摘要不符")
    source = json.loads(raw)
    close = source["closure"]
    check(source["schema_version"]=="stage2-frozen-manifest.v1" and source["snapshot_progress"]==PROGRESS
          and close["ht_status"]=="complete" and close["target_count"]==close["completed_count"]==expected_count
          and close["pending_manual_review_count"]==0, "Stage 2 尚未完整闭合或快照进度不符")
    template_sha = sha(template.encode())
    receipt_path = out/RECEIPT_NAME
    if receipt_path.exists():
        receipt = json.loads(checked_file(out,RECEIPT_NAME).read_bytes())
        check(receipt["format"]==PROTOCOL and receipt["seed"]==SEED and receipt["stage2_manifest_sha256"]==source_hash
              and receipt["html_template_sha256"]==template_sha, "已发布提包的执行契约不一致")
        check(set(receipt["artifacts"])=={KEY_NAME,PACKET_NAME,HTML_NAME}, "已发布提包的文件项不符")
        for name, info in receipt["artifacts"].items():
            check(file_info(checked_file(out,name))==info, f"已发布提包文件校验失败 {name}")
        return out,receipt
    frozen_raw = checked_file(frozen,"frozen_snapshot_manifest.json").read_bytes()
    check(sha(frozen_raw)==source["stage1_frozen_manifest_sha256"], "Stage 1 冻结清单摘要不符")
    freeze_manifest = json.loads(frozen_raw)
    check(freeze_manifest["snapshot_progress"]==PROGRESS, "Stage 1 冻结快照进度不符")
    samples = checked_rows(stage,"sample_7500.jsonl",source["artifacts"]["sample_7500.jsonl"])
    outcomes = checked_rows(stage,"stage2_results_full_7500.jsonl",source["artifacts"]["stage2_results_full_7500.jsonl"])
    check(len(samples)==expected_count, "冻结样本数不符")
    main = select_primary(samples,outcomes)
    originals, acquisition = acquire_originals(frozen,freeze_manifest,main,public_read,archive_opener)
    pack,key = assemble(main,originals,source_hash)
    outputs = {KEY_NAME:("".join(packed(x)+"\n" for x in key)).encode(),
               PACKET_NAME:(packed(pack)+"\n").encode(),
               HTML_NAME:render_workbench(template,pack).encode()}
    first = key[:PRIMARY_COUNT]
    receipt = {
        "format":PROTOCOL,"seed":SEED,"pack_id":pack["pack_id"],"stage2_manifest_sha256":source_hash,
        "stage1_manifest_sha256":sha(frozen_raw),"html_template_sha256":template_sha,
        "primary_count":PRIMARY_COUNT,"retest_count":REPEAT_COUNT,
        "groups":dict(Counter(r["group"] for r in first)),"retest_groups":REPEAT_TARGETS,
        "phase2_strata":{r["phase2_stratum"]:{"N":r["phase2_N"],"n":r["phase2_n"],
                                              "pi_2_given_1":r["pi_2_given_1"]} for r in first},
        "origins_and_hash_checks":acquisition,"raw_acquisition":dict(Counter(r["method"] for r in acquisition.values())),
        "artifacts":{name:{"sha256":sha(wire),"size_bytes":len(wire)} for name,wire in outputs.items()},
    }
    out.mkdir(exist_ok=True)
    check(out.resolve().parent==stage and not out.is_symlink(), "盲审提包目录越界")
    for name,wire in outputs.items():
        atomic_bytes(out/name,wire)
    atomic_bytes(out/RECEIPT_NAME,(packed(receipt)+"\n").encode())
    if hasattr(os,"sync"):
        os.sync()
    return out,receipt
