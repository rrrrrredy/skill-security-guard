"""Start or resume the pinned Stage 1 collector in Colab."""

from base64 import b64encode
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory, TemporaryFile
import argparse
import json, os, re, shutil, sqlite3, subprocess, sys, time

SHA = "d6f49dd06ee719c5b327df6894d7928110241232"
MANIFEST_SHA = "1d24485a95072f4b6d0544ed2a898011236e29bed12501bfc81cec5429cbec6f"
URL = "https://github.com/rrrrrredy/skill-security-guard.git"
HEARTBEAT_SECONDS = 60
RETRY_SECONDS = 30
RATE_RETRY_SECONDS = 120
MAX_RETRIES = 3
ROUND_MINUTES = 300
COLLECT_WORKERS = 4


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-dir", type=Path)
    parser.add_argument("--local-root", type=Path, default=Path("/content"))
    args = parser.parse_args()
    from google.colab import drive, userdata

    token = (userdata.get("GITHUB_TOKEN") or "").strip()
    if not token:
        raise RuntimeError("请在 Colab Secrets 中配置可读取该私有仓库的 GITHUB_TOKEN，并允许本笔记本访问")
    content = args.local_root
    if args.project_dir is None and not (content / "drive/MyDrive").is_dir():
        drive.mount(str(content / "drive"))
    if not shutil.which("zstd"):
        subprocess.run(["apt-get", "update", "-qq"], check=True)
        subprocess.run(["apt-get", "install", "-y", "-qq", "zstd"], check=True)

    root = args.project_dir or (content / "drive/MyDrive/skill_census_2026")
    latest = root / "checkpoints-sharded/latest.sqlite3"
    partial = root / "archives/corpus_sharded_partial.tar.zst"
    frozen = root / "archives/corpus_sharded_frozen.tar.zst"
    out = root / "stage1_outputs"
    base = content / "work_census"
    base.mkdir(parents=True, exist_ok=True)
    out.mkdir(parents=True, exist_ok=True)

    def put(src, dst):
        tmp = dst.with_name(dst.name + ".tmp")
        shutil.copyfile(src, tmp)
        os.replace(tmp, dst)

    def readonly(path, timeout=5):
        return closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=timeout))

    def correct_settings(meta):
        return (meta.get("manifest_sha256") == MANIFEST_SHA and meta.get("package_layout") == "sha256-256"
                and meta.get("max_skills_per_wild_repo") == "500")

    def choose_workspace():
        standard = base / "stage1"
        legacy = base / "stage1-7dba7b8"
        candidates = [p for p in [standard, *sorted(base.glob("stage1-*"))] if p.exists()]
        matches = []
        for candidate in candidates:
            if candidate.is_symlink() or not (candidate / "corpus-sharded/packages").is_dir():
                continue
            active = candidate / "state-sharded.sqlite3"
            source = active if active.exists() else candidate / "checkpoints-sharded/latest.sqlite3"
            try:
                with readonly(source) as conn:
                    compatible = correct_settings(dict(conn.execute("SELECT key,value FROM meta")))
            except sqlite3.DatabaseError:
                continue
            if compatible:
                if candidate == legacy:  # 本次明确要求续用的在线现场
                    return candidate
                matches.append(candidate)
        if len(matches) == 1:
            return matches[0]
        if candidates:
            raise RuntimeError(f"无法唯一确定匹配的本地现场，已保留原目录：{candidates}")
        return standard

    work = choose_workspace()
    db = work / "state-sharded.sqlite3"
    corpus = work / "corpus-sharded"
    packages = corpus / "packages"
    ckpt = work / "checkpoints-sharded/latest.sqlite3"
    mark = work / "collector.rc"
    reconciled = work / ".reconciled"  # 只在本机使用，不进入云盘归档

    def valid_snapshot(path, live_meta):
        try:
            with readonly(path) as saved:
                return (dict(saved.execute("SELECT key,value FROM meta")) == live_meta
                        and saved.execute("PRAGMA quick_check(1)").fetchone() == ("ok",))
        except sqlite3.DatabaseError:
            return False

    def ensure_error_checkpoint():
        with readonly(db) as live:
            live_meta = dict(live.execute("SELECT key,value FROM meta"))
            if not correct_settings(live_meta):
                raise RuntimeError("活动 DB 的 manifest、布局或隔离阈值不符，保留上一份云盘断点")
            if valid_snapshot(ckpt, live_meta):
                return
            # 进程若在最终备份前失败，从已关闭写入的活动库重建本地快照。
            ckpt.parent.mkdir(exist_ok=True)
            with TemporaryDirectory(dir=ckpt.parent) as stage:
                replacement = Path(stage) / ckpt.name
                with closing(sqlite3.connect(replacement)) as saved:
                    live.backup(saved)
                if not valid_snapshot(replacement, live_meta):
                    raise RuntimeError("本地快照未通过 SQLite 校验，保留上一份云盘断点")
                os.replace(replacement, ckpt)

    def collect_once(repo, reconcile, minutes, started, previous):
        cmd = [sys.executable, "-u", repo / "census/collect_ecosystem.py", "--output-dir", corpus,
               "--state-db", db, "--checkpoint-dir", ckpt.parent, "--checkpoint-every", "500",
               "--max-skills-per-wild-repo", "500", "--workers", str(COLLECT_WORKERS), "--max-minutes", str(minutes),
               "--heartbeat-seconds", str(HEARTBEAT_SECONDS)]
        if reconcile:
            cmd.append("--reconcile-disk")
        phases = {"initialize": "初始化与断点修复", "reconcile_disk": "全量哈希对账", "reconcile_owners": "对账来源匹配",
                  "verify_presence": "检查已登记树是否存在", "select_work": "选择待办", "pin_repository": "校验仓库和提交",
                  "wait_archive": "下载归档或读取锁定提交的技能文件", "publish_repository": "物化树并提交仓库", "search_shard": "搜索分片",
                  "checkpoint": "刷盘与快照", "stopped": "本次采集结束"}
        errors, processed = [], 0
        with TemporaryFile(mode="w+", encoding="utf-8") as output, subprocess.Popen(
                cmd, cwd=repo, env={**os.environ, "GITHUB_TOKEN": token}, stdout=output, stderr=subprocess.PIPE,
                text=True, encoding="utf-8") as proc:
            try:
                for line in proc.stderr:
                    if not line.startswith("census-heartbeat "):
                        errors.append(line)
                        continue
                    e = json.loads(line.split(" ", 1)[1])
                    processed = e["run_repos"]
                    detail = e["phase"]
                    extra = ""
                    if detail.startswith("reconcile") or detail == "verify_presence":
                        extra = f"，已检查树 {e['trees_checked']}"
                        if detail.startswith("reconcile"):
                            extra += f"，分桶 {e['buckets_checked']}/{e['buckets_total']}"
                    resource = " ".join(f"{k}={v}s" for k, v in e["resource_cooldowns"].items())
                    print(f"本轮 {(time.monotonic()-started)/60:.1f} 分钟，阶段={phases.get(detail,detail)}{extra}，"
                          f"已知仓库（已结案/已发现）{e.get('repos_finished','?')}/{e.get('repos_known','?')}，"
                          f"分片（已处理/已发现）{e.get('shards_processed','?')}/{e.get('shards_known','?')}，"
                          f"本轮已处理仓库={previous+processed}，在途={e['in_flight']}，限流等待请求={e['waiting_requests']}，"
                          f"全局冷却={e['cooldown_seconds']}s {resource}，meta.progress={e.get('progress','?')}"
                          + (f"（{e['counts_unavailable']}）" if "counts_unavailable" in e else ""), flush=True)
                rc = proc.wait()
                output.seek(0)
                return rc, output.read(), "".join(errors), processed
            finally:
                if proc.poll() is None:
                    proc.kill()

    def retry_delay(stderr):
        rate = re.search(r"^collection stopped: HTTP Error (?:403|429): rate_limited\b([^\n]*)", stderr, re.M)
        if rate:
            deadline = re.search(r"\bretry_at=(\d+)\b", rate[1].partition(" body=")[0])
            return max(RATE_RETRY_SECONDS, int(deadline[1]) - time.time()) if deadline else RATE_RETRY_SECONDS
        if re.search(r"^collection stopped: HTTP Error \d+", stderr, re.M):
            return RETRY_SECONDS if re.search(r"^collection stopped: HTTP Error 5\d\d:", stderr, re.M) else None
        if re.search(r"^collection stopped: .*(?:timed out|timeout|IncompleteRead|incomplete repository archive download|"
                     r"remote end closed connection|connection (?:reset|aborted|refused)|temporary failure in name resolution|"
                     r"network is unreachable)", stderr, re.I | re.M):
            return RETRY_SECONDS
        return None

    with TemporaryDirectory(dir=base) as scratch:
        tmp = Path(scratch)
        repo = tmp / "repo"
        clone = subprocess.run(
            ["git", "-c", "credential.helper=", f"--config-env=http.{URL}.extraHeader=SSG_CLONE_AUTH",
             "clone", "-q", "--no-checkout", URL, repo],
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_TRACE_REDACT": "1",
                 "SSG_CLONE_AUTH": "Authorization: Basic " + b64encode(f"x-access-token:{token}".encode()).decode("ascii")},
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if clone.returncode:
            raise RuntimeError(f"私有仓库克隆失败（Git {clone.returncode}），请检查网络和 GITHUB_TOKEN 的仓库读取权限")
        subprocess.run(["git", "-C", repo, "checkout", "-q", "--detach", SHA], check=True)
        print(f"采集器提交 = {SHA}", flush=True)
        subprocess.run([sys.executable, "-m", "pip", "install", "-q", "-r",
                        repo / "census/requirements.txt"], check=True)

        def cli(name, *args, **kwargs):
            return subprocess.run([sys.executable, "-u", repo / "census" / name, *args],
                                  cwd=repo, **kwargs)

        restored = not work.exists()
        if restored:
            src = partial if partial.is_file() else frozen
            if not src.is_file():
                raise FileNotFoundError(f"缺少云盘语料归档：{partial} 或 {frozen}")
            stage = tmp / "restore"
            stage.mkdir()
            print(f"正在从云盘恢复 {src.name}", flush=True)
            subprocess.run(["tar", "--zstd", "-xf", src, "-C", stage], check=True)
            if not (stage / "corpus-sharded/packages").is_dir():
                raise RuntimeError("归档缺少 corpus-sharded/packages")
            bundled = stage / "checkpoints-sharded/latest.sqlite3"
            has_mark = (stage / "collector.rc").is_file()
            if bundled.is_file() != has_mark or (src == frozen and not has_mark):
                raise RuntimeError("归档的内嵌快照与轮次记录不配套")
            shutil.copyfile(bundled if has_mark else latest, stage / db.name)
            original = root / "archives/pre_reconcile.sqlite3"
            if not has_mark and not original.exists():
                with readonly(stage / db.name) as conn:
                    history = conn.execute("""SELECT 1 FROM repos r JOIN packages p ON p.repo=r.name
                        WHERE r.status IN ('bulk_mirror','excluded_fork') LIMIT 1""").fetchone()
                if history:
                    put(stage / db.name, original)
            stage.rename(work)  # 解压和 DB 拷贝全部成功后，本地目录才可复用

        recovered_db = not db.exists() and not restored
        if recovered_db:
            if any(Path(str(db) + suffix).exists() for suffix in ("-wal", "-shm", "-journal")):
                raise RuntimeError(f"活动 DB 缺失但有遗留日志，保留本地现场 {work}")
            with readonly(ckpt) as saved, closing(sqlite3.connect(tmp / db.name)) as dest:
                if not correct_settings(dict(saved.execute("SELECT key,value FROM meta"))):
                    raise RuntimeError("本地快照与指定采集配置不匹配")
                saved.backup(dest)
                if dest.execute("PRAGMA quick_check(1)").fetchone() != ("ok",):
                    raise RuntimeError("本地 SQLite 快照未通过校验")
            os.replace(tmp / db.name, db)
            print("已从本机快照恢复活动 DB，将重新对账现有分桶", flush=True)
        if not packages.is_dir() or not db.is_file():
            raise RuntimeError(f"本地恢复目录不完整：{work}")
        rc = int(mark.read_text()) if mark.is_file() else None
        if rc not in (None, 0, 1, 2, 3):
            raise RuntimeError(f"归档内采集退出码异常：{rc}")
        with readonly(db) as conn:
            meta = dict(conn.execute("SELECT key,value FROM meta"))
            if rc in (0, 2) and correct_settings(meta):
                unfinished = conn.execute("""SELECT 1 FROM repos WHERE status='pending'
                    UNION ALL SELECT 1 FROM repo_tiers t WHERE NOT EXISTS (SELECT 1 FROM repos r WHERE r.name=t.repo)
                    UNION ALL SELECT 1 FROM repos WHERE status='done' AND (typeof(commit_sha)!='text'
                        OR length(commit_sha) NOT IN (40,64) OR commit_sha GLOB '*[^0-9A-Fa-f]*' OR trim(commit_sha,'0')='')
                    LIMIT 1""").fetchone()
                if unfinished or recovered_db:
                    mark.unlink(missing_ok=True)
                    reconciled.unlink(missing_ok=True)
                    rc = None
                    print("旧终轮标志下有待核对状态，重新进入原地采集", flush=True)
        print("断点 manifest =", meta.get("manifest_sha256"), "；固定版本默认 =", MANIFEST_SHA,
              "；断点阈值 =", meta.get("max_skills_per_wild_repo"), flush=True)
        if restored:
            print(f"云盘断点已恢复至 {work}，meta.progress = {meta.get('progress')}", flush=True)
        else:
            print(f"复用本机现场 {work}，meta.progress = {meta.get('progress')}", flush=True)

        if rc in (0, 2):
            if not correct_settings(meta):
                raise RuntimeError("终轮断点与本次 manifest 或阈值不匹配")
            put(ckpt, latest)  # 上次可能在发布成对归档后、更新独立 DB 前断机
        else:
            first = restored or recovered_db or not reconciled.is_file()
            print("本轮先做磁盘对账" if first else "本机已完成对账，直接续采", flush=True)
            while rc not in (0, 2):
                started = time.monotonic()
                processed = 0
                print(f"开始采集本轮，workers={COLLECT_WORKERS}，max-minutes={ROUND_MINUTES}", flush=True)
                for attempt in range(MAX_RETRIES + 1):
                    minutes = ROUND_MINUTES if attempt == 0 else max(1 / 60, ROUND_MINUTES - (time.monotonic() - started) / 60)
                    rc, stdout, stderr, finished = collect_once(repo, first, minutes, started, processed)
                    processed += finished
                    if stderr:
                        print(stderr.rstrip().replace(token, "[redacted]"), file=sys.stderr, flush=True)
                    if rc == 1 and not first and "existing corpus tree differs from its digest:" in stderr:
                        reconciled.unlink(missing_ok=True)
                        first = True
                        if attempt < MAX_RETRIES:
                            print("发现本地树摘要不符，原地重新对账并修复", flush=True)
                            continue
                    delay = retry_delay(stderr) if rc == 1 else None
                    if delay is not None and first:
                        reconciled.touch()
                        first = False  # HTTP 请求发生在对账完成之后
                    if delay is None or attempt == MAX_RETRIES:
                        break
                    print(f"等待 {delay:.0f} 秒后从本地 DB 重试 {attempt + 1}/{MAX_RETRIES}", flush=True)
                    time.sleep(delay)
                if rc == 1:
                    print("采集返回 1，正在校验已提交的本地快照并保存现场", flush=True)
                    ensure_error_checkpoint()
                elif rc in (0, 2, 3):
                    info = json.loads(stdout)
                    if rc == 3 and info.get("time_limit_reached") is not True:
                        raise RuntimeError("缺少安全停机确认")
                    if rc in (0, 2) and (info["partial_shards"] > 0) != (rc == 2):
                        raise RuntimeError("采集退出码与分片统计不符")
                    if first and "disk_trees" in info:
                        reconciled.touch()
                    print(info, flush=True)
                else:
                    raise RuntimeError(f"采集退出 {rc}；本地现场在 {work}，云盘保留上轮断点")
                if not ckpt.is_file():
                    raise RuntimeError(f"采集器缺少本地快照 {ckpt}，云盘保留上轮断点")
                flag = tmp / mark.name
                flag.write_text(str(rc), encoding="ascii")
                tar_tmp = partial.with_name(partial.name + ".tmp")
                print(f"正在写入云盘断点 {partial.name}（rc={rc}）", flush=True)
                subprocess.run(["tar", "--zstd", "-cf", tar_tmp, "-C", work,
                                "corpus-sharded/packages", "checkpoints-sharded/latest.sqlite3",
                                "-C", tmp, mark.name], check=True)
                os.replace(tar_tmp, partial)
                os.replace(flag, mark)
                put(ckpt, latest)
                os.sync()
                if rc == 1:
                    raise RuntimeError(f"已保存采集中断现场 {partial}；恢复后重跑本单格即可续采")
                first = False

        scan, audit = tmp / "scans.jsonl", tmp / "audit"
        workers = str(min(8, max(4, os.cpu_count() or 4)))
        scan_rc = cli("scan_sharded_corpus.py", "--packages-dir", packages,
                      "--workers", workers, "--output", scan).returncode
        if scan_rc not in (0, 1, 2) or not scan.is_file():
            raise RuntimeError(f"扫描未发布完整 JSONL，退出码 {scan_rc}")
        q = json.loads(cli("build_audit_queue.py", "--scan-jsonl", scan, "--state-db", db,
                           "--output-dir", audit, "--full-grades", "C,D,F", "--seed", "20261124",
                           "--ab-sample-size", "1500", check=True, stdout=subprocess.PIPE, text=True).stdout)

        counts = {"malformed_packages.jsonl": q["malformed"], "lineage_map.jsonl": q["unique_trees"],
                  "stage2_audit_queue.jsonl": q["full"] + q["sampled"]}
        with readonly(db) as conn:
            active, unique = conn.execute("""SELECT COUNT(*), COUNT(DISTINCT p.canonical_tree_sha256)
                FROM packages p JOIN repos r ON r.name=p.repo WHERE r.status='done'""").fetchone()
            summary = {
                "commit": SHA, "manifest_sha256": MANIFEST_SHA, "collector_exit_code": rc,
                "scanner_exit_code": scan_rc, "search_coverage_complete": rc == 0,
                "partial_shards": conn.execute("SELECT COUNT(*) FROM shards WHERE status='partial'").fetchone()[0],
                "sqlite_repo_status": dict(conn.execute("SELECT status,COUNT(*) FROM repos GROUP BY status")),
                "sqlite_total_package_occurrences": conn.execute("SELECT COUNT(*) FROM packages").fetchone()[0],
                "sqlite_active_package_occurrences": active, "sqlite_active_unique_trees": unique,
                "isolated_bulk_mirrors_count": conn.execute("SELECT COUNT(*) FROM bulk_mirrors").fetchone()[0],
                "graded_unique_trees": q["unique_trees"], "malformed_scan_records": q["malformed"],
                "rejected_only_trees": q["rejected_only_trees"],
                "unique_tree_rating_distribution": q["rating_distribution"],
                "audit_output_line_counts": counts,
            }

        summary_file = tmp / "stage1_summary.json"
        summary_file.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        (out / summary_file.name).unlink(missing_ok=True)
        for file in (scan, *(audit / name for name in counts)):
            put(file, out / file.name)
        if partial.is_file():
            os.replace(partial, frozen)  # 两个文件名位于同一 Drive 目录
        elif not frozen.is_file():
            raise FileNotFoundError("云盘缺少终轮语料归档")
        put(summary_file, out / summary_file.name)
        os.sync()
        print(summary_file.read_text(encoding="utf-8"), flush=True)


if __name__ == "__main__":
    main()
