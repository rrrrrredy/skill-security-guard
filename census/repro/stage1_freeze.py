"""Freeze, scan and reconcile the pinned Stage 1 corpus in Colab."""

from base64 import b64encode
import argparse
from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
import errno
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import time

COLLECTOR_SHA = "d6f49dd06ee719c5b327df6894d7928110241232"
MANIFEST_SHA256 = "1d24485a95072f4b6d0544ed2a898011236e29bed12501bfc81cec5429cbec6f"
SCANNER_VERSION = "5.3.0"
REPO_URL = "https://github.com/rrrrrredy/skill-security-guard.git"
SCAN_WORKERS = 8
MIN_PROGRESS = 2770342
FROZEN_PROGRESS = None  # 多份冻结归档且无 partial 时，可填写要复用的进度号
MOVE_ARCHIVE = False  # 挂载盘误报余量且已确认配额不足时设为 True
DRIVE_OUTPUT_HEADROOM_GIB = 10
PARTIAL = Path("archives/corpus_sharded_partial.tar.zst")
BUNDLED_DB = Path("checkpoints-sharded/latest.sqlite3")
PACKAGES = Path("corpus-sharded/packages")
FINAL = "frozen_snapshot_manifest.json"
QUEUE_FILES = ("lineage_map.jsonl", "stage2_audit_queue.jsonl", "malformed_packages.jsonl")
GRADES = "ABCDF"
BUFFER = 8 * 1024**2
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
SHARDED_SOURCE = re.compile(r"([0-9a-f]{2})/([0-9a-f]{64})")


def say(message):
    print(message, flush=True)


def json_dump(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def sync_drive():
    if hasattr(os, "sync"):
        os.sync()


def file_stamp(path):
    info = path.stat()
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)


def require_same_file(path, stamp):
    if file_stamp(path) != stamp:
        raise RuntimeError(f"归档在读取期间发生变化，请确认采集已停止后重跑。{path}")


def hash_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as src:
        while chunk := src.read(BUFFER):
            digest.update(chunk)
    return digest.hexdigest()


def copy_hashed(src, dest):
    digest = hashlib.sha256()
    written = 0
    with src.open("rb") as reader, dest.open("xb") as writer:
        while chunk := reader.read(BUFFER):
            writer.write(chunk)
            digest.update(chunk)
            written += len(chunk)
        writer.flush()
        os.fsync(writer.fileno())
    return {"size_bytes": written, "sha256": digest.hexdigest()}


def choose_archive(project, frozen_progress):
    if frozen_progress is not None:
        archive = project / f"frozen_{frozen_progress}/corpus_sharded_{frozen_progress}.tar.zst"
    else:
        archive = project / PARTIAL
        if not archive.is_file():
            candidates = sorted(p for p in project.glob("frozen_*/corpus_sharded_*.tar.zst") if p.is_file())
            if len(candidates) != 1:
                raise RuntimeError("找不到唯一的归档。请检查 partial 或填写 FROZEN_PROGRESS。")
            archive = candidates[0]
    if not archive.is_file() or archive.is_symlink():
        raise FileNotFoundError(archive)
    return archive


def extract_members(stream, work):
    count = 0
    with tarfile.open(fileobj=stream, mode="r|", bufsize=1024**2) as tar:
        while member := tar.next():
            # Python 3.12 会保留已读成员。归档成员为普通文件或目录，无需这份缓存。
            tar.members.clear()
            name = PurePosixPath(member.name)
            if name.is_absolute() or ".." in name.parts or "\\" in member.name or ":" in member.name:
                raise ValueError(f"归档路径无效 {member.name!r}")
            under_packages = name.parts[:2] == PACKAGES.parts
            output = work.joinpath(*name.parts)
            if member.isdir() and (under_packages or name.as_posix() in ("corpus-sharded", "checkpoints-sharded")):
                output.mkdir(parents=True, exist_ok=True)
            elif member.isfile() and not member.issparse() and (
                (under_packages and len(name.parts) > 2) or name.as_posix() in (BUNDLED_DB.as_posix(), "collector.rc")
            ):
                output.parent.mkdir(parents=True, exist_ok=True)
                with tar.extractfile(member) as source, output.open("xb") as target:
                    shutil.copyfileobj(source, target, 1024**2)
            else:
                raise ValueError(f"归档包含布局外条目、链接或特殊文件 {member.name!r}")
            count += 1
            if count % 200_000 == 0:
                say(f"已解压 {count:,} 个归档条目")


def restore_archive(archive, work):
    with subprocess.Popen(["zstd", "-qdc", "--", str(archive)], stdout=subprocess.PIPE) as process:
        try:
            extract_members(process.stdout, work)
            # 读取尾部，等待解压器确认整条压缩流。
            while process.stdout.read(BUFFER):
                pass
        except BaseException:
            if process.poll() is None:
                process.kill()
            raise
        if process.wait():
            raise RuntimeError("归档解压失败，请核查压缩流完整性。")


def read_db(path):
    return closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True))


def checkpoint_stats(db_path, mark):
    rc = int(mark.read_text(encoding="ascii").strip())
    if rc not in (0, 1, 2, 3):
        raise ValueError(f"未知 collector.rc {rc}")
    with read_db(db_path) as db:
        db.execute("PRAGMA query_only=ON")
        if db.execute("PRAGMA quick_check(1)").fetchone() != ("ok",):
            raise RuntimeError("归档内嵌 SQLite 未通过 quick_check。")
        meta = dict(db.execute("SELECT key,value FROM meta"))
        progress = int(meta["progress"])
        if progress < MIN_PROGRESS:
            raise ValueError(f"归档进度 {progress} 早于预期的 {MIN_PROGRESS}。")
        if (meta["manifest_sha256"], meta["package_layout"], meta["max_skills_per_wild_repo"]) != (
            MANIFEST_SHA256, "sha256-256", "500"
        ):
            raise ValueError("内嵌快照的 manifest、分桶布局或镜像阈值与此次研究配置不符。")
        repos = dict(db.execute("SELECT status,count(*) FROM repos GROUP BY status"))
        shards = dict(db.execute("SELECT status,count(*) FROM shards GROUP BY status"))
        expected = {row[0] for row in db.execute(
            "SELECT DISTINCT p.canonical_tree_sha256 FROM packages p JOIN repos r ON r.name=p.repo WHERE r.status='done'"
        )}
        if any(not isinstance(digest, str) or not DIGEST.fullmatch(digest) for digest in expected):
            raise ValueError("内嵌 SQLite 含格式错误的有效树摘要。")
        occurrences, origins = db.execute(
            "SELECT count(*),count(DISTINCT p.repo) FROM packages p JOIN repos r ON r.name=p.repo WHERE r.status='done'"
        ).fetchone()
        package_rows = db.execute("SELECT count(*) FROM packages").fetchone()[0]
        mirrors, mirror_skills = db.execute("SELECT count(*),coalesce(sum(skill_count),0) FROM bulk_mirrors").fetchone()
        rejected_packages = db.execute("SELECT count(*) FROM rejections WHERE repo!='' AND skill_path!=''").fetchone()[0]
    stats = {
        "snapshot_progress": progress, "collector_exit_code": rc, "manifest_sha256": meta["manifest_sha256"],
        "package_layout": meta["package_layout"], "max_skills_per_wild_repo": int(meta["max_skills_per_wild_repo"]),
        "repository_status_counts": repos, "repositories_discovered": sum(repos.values()),
        "repositories_terminal": sum(repos.values()) - repos.get("pending", 0),
        "repositories_with_valid_packages": origins, "active_package_occurrences": occurrences,
        "active_unique_trees": len(expected), "total_package_occurrences": package_rows,
        "duplicate_active_occurrences": occurrences - len(expected),
        "shard_status_counts": shards, "completed_leaf_shards": shards.get("done", 0),
        "split_shards": shards.get("split", 0), "pending_shards": shards.get("pending", 0),
        "partial_shards": shards.get("partial", 0), "bulk_mirrors": mirrors,
        "skills_in_bulk_mirrors": mirror_skills, "rejected_package_records": rejected_packages,
        "search_coverage_complete": rc == 0 and not any(
            (repos.get("pending"), shards.get("pending"), shards.get("partial"))
        ),
    }
    return stats, expected


def protect_archive(project, source, stamp, info, frozen, db_path, mark, move_archive):
    frozen.mkdir(exist_ok=True)
    progress = int(frozen.name.removeprefix("frozen_"))
    protected = frozen / f"corpus_sharded_{progress}.tar.zst"
    receipt = frozen / "archive_metadata.json"
    require_same_file(source, stamp)
    saved = None
    if receipt.exists():
        saved = json.loads(receipt.read_text(encoding="utf-8"))
        lock = saved["archive"]
        if lock["sha256"] != info["sha256"] or lock["protected_path"] != protected.relative_to(project).as_posix():
            raise RuntimeError(f"进度 {progress} 已锁定另一份归档。")
    if protected.exists():
        if protected != source and (
            protected.stat().st_size != info["size_bytes"] or hash_file(protected) != info["sha256"]
        ):
            raise RuntimeError(f"已保全的归档内容不一致。{protected}")
        mode = "already_protected"
    else:
        headroom = DRIVE_OUTPUT_HEADROOM_GIB * 1024**3
        # 在可能时给扫描产物保留余量。Drive FUSE 的空间数字为运行时估计。
        should_move = move_archive or shutil.disk_usage(frozen).free < info["size_bytes"] + headroom
        if not should_move:
            say("正在写入冻结归档副本")
            try:
                with TemporaryDirectory(dir=frozen, prefix=".archive-") as stage:
                    temporary = Path(stage) / protected.name
                    copied = copy_hashed(source, temporary)
                    require_same_file(source, stamp)
                    if copied != {"size_bytes": info["size_bytes"], "sha256": info["sha256"]}:
                        raise RuntimeError("归档复制校验失败。")
                    if protected.exists():
                        raise FileExistsError(protected)
                    os.replace(temporary, protected)
            except OSError as exc:
                if exc.errno not in {errno.ENOSPC, getattr(errno, "EDQUOT", None)} or exc.errno is None:
                    raise
                should_move = True
        if should_move:
            say("正在将原归档原子移入冻结目录")
            require_same_file(source, stamp)
            if protected.exists():
                raise FileExistsError(protected)
            os.replace(source, protected)
            mode = "moved"
        else:
            mode = "copied"
    sync_drive()
    if saved is not None:
        return saved
    saved = {
        "snapshot_progress": progress, "collector_commit": COLLECTOR_SHA,
        "archive": {**info, "original_path": PARTIAL.as_posix(),
                    "protected_path": protected.relative_to(project).as_posix(), "protection": mode},
        "embedded_sha256": {BUNDLED_DB.as_posix(): hash_file(db_path), "collector.rc": hash_file(mark)},
    }
    with TemporaryDirectory(dir=frozen, prefix=".metadata-") as stage:
        tmp = Path(stage) / receipt.name
        json_dump(tmp, saved)
        os.replace(tmp, receipt)
    sync_drive()
    return saved


def checkout_repository(work, token):
    repo = work / "pinned-repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    # 请求头仅存在于 fetch 子进程环境，不进入 git 配置或仓库 URL。
    auth = "Authorization: Basic " + b64encode(f"x-access-token:{token}".encode()).decode("ascii")
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_TRACE_REDACT": "1", "CENSUS_FETCH_AUTH": auth}
    fetch = subprocess.run(
        ["git", "-C", str(repo), "-c", "credential.helper=", f"--config-env=http.{REPO_URL}.extraHeader=CENSUS_FETCH_AUTH",
         "fetch", "--quiet", "--no-tags", "--depth", "1", REPO_URL, COLLECTOR_SHA],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    if fetch.returncode:
        raise RuntimeError("拉取固定提交失败，请核对 Colab 的 GITHUB_TOKEN 私有仓读取权限及网络。")
    subprocess.run(["git", "-C", str(repo), "checkout", "-q", "--detach", COLLECTOR_SHA], check=True)
    head = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
    if head != COLLECTOR_SHA:
        raise RuntimeError(f"仓库实际 HEAD 与固定提交不符 {head}")
    subprocess.run([sys.executable, "-m", "pip", "install", "-q", "--disable-pip-version-check",
                    "-r", str(repo / "census/requirements.txt")], check=True)
    return repo


def digest_from_source(source):
    match = SHARDED_SOURCE.fullmatch(source) if isinstance(source, str) else None
    if match and match[2].startswith(match[1]):
        return "sha256:" + match[2]
    return None


def sharded_path(digest):
    return f"{digest[7:9]}/{digest[7:]}"


def physical_trees(packages):
    digests = set()
    for bucket in packages.iterdir():
        if bucket.is_symlink() or not bucket.is_dir() or not re.fullmatch(r"[0-9a-f]{2}", bucket.name):
            raise ValueError(f"无效的物理分桶 {bucket.name!r}")
        with os.scandir(bucket) as entries:
            for entry in entries:
                source = f"{bucket.name}/{entry.name}"
                digest = digest_from_source(source)
                if digest is None or not entry.is_dir(follow_symlinks=False):
                    raise ValueError(f"无效的物理树目录 {source!r}")
                digests.add(digest)
    return digests


def reconcile_trees(packages, db_path, expected, scans, out):
    physical = physical_trees(packages)
    seen, verified, malformed = set(), set(), set()
    grades = Counter({grade: 0 for grade in GRADES})
    anomalies_path = out / "scan_anomalies.jsonl"
    anomalies = 0
    with scans.open(encoding="utf-8") as stream, anomalies_path.open("w", encoding="utf-8", newline="\n") as errors:
        for line_no, line in enumerate(stream, 1):
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                data = None
            row = data if isinstance(data, dict) else {}
            source = row.get("source")
            key = digest_from_source(source)
            reported = row.get("canonical_tree_sha256")
            rating = row.get("rating")
            if key in physical:
                seen.add(key)
            if row.get("schema_version") != "skill-security-scan.v2-census" or row.get("scanner_version") != SCANNER_VERSION:
                problem = "invalid_record_or_version"
            elif key is None or key not in physical:
                problem = "unknown_physical_source"
            elif key in verified or key in malformed:
                problem = "duplicate_source"
            elif row.get("complete") is False and isinstance(row.get("error"), str) and row["error"]:
                malformed.add(key)
                continue
            elif row.get("complete") is not True or reported != key or not isinstance(rating, str) or rating not in grades:
                problem = "digest_or_grade_mismatch"
            else:
                verified.add(key)
                grades[rating] += 1
                continue
            errors.write(json.dumps({"line": line_no, "problem": problem, "source": source,
                                     "directory_digest": key, "scan_digest": reported}) + "\n")
            anomalies += 1
        for digest in sorted(physical - seen):
            errors.write(json.dumps({"problem": "no_scan_record", "source": sharded_path(digest),
                                     "directory_digest": digest}) + "\n")
            anomalies += 1

    missing_disk = expected - physical
    missing_results = expected - verified - malformed
    unknown = known_quarantined = 0
    with read_db(db_path) as db, (out / "extra_trees.jsonl").open("w", encoding="utf-8", newline="\n") as details:
        for digest in sorted(physical - expected):
            # 与固定队列构建器一致，仅保留明确结案隔离的历史来源。
            owners, quarantined = db.execute(
                "SELECT count(*),count(j.repo) FROM packages p "
                "LEFT JOIN repos r ON r.name=p.repo AND r.status IN ('rejected','unavailable') "
                "LEFT JOIN rejections j ON j.repo=r.name AND j.skill_path='' "
                "WHERE p.canonical_tree_sha256=?", (digest,)
            ).fetchone()
            known = owners > 0 and owners == quarantined
            known_quarantined += known
            unknown += not known
            details.write(json.dumps({"canonical_tree_sha256": digest, "source": sharded_path(digest),
                                      "reason": "quarantined_only" if known else "no_eligible_provenance"}) + "\n")
    with (out / "missing_trees.jsonl").open("w", encoding="utf-8", newline="\n") as details:
        for digest in sorted(missing_disk):
            details.write(json.dumps({"canonical_tree_sha256": digest, "source": sharded_path(digest)}) + "\n")
    report = {
        "sqlite_expected_unique_trees": len(expected), "physical_unique_trees": len(physical),
        "physical_matched_trees": len(expected & physical), "missing_physical_trees": len(missing_disk),
        "missing_scan_results": len(missing_results), "extra_trees_outside_active": unknown + known_quarantined,
        "extra_orphan_trees": unknown, "known_quarantined_trees": known_quarantined,
        "scan_successes": len(verified), "active_successful_digest_matches": len(verified & expected),
        "malformed_packages": len(malformed), "active_malformed_directory_matches": len(malformed & expected),
        "scan_anomalies": anomalies, "scanner_rating_distribution": dict(grades),
    }
    json_dump(out / "tree_reconciliation.json", report)
    return report


def compress_scan(scans):
    target = scans.with_suffix(".jsonl.zst")
    subprocess.run(["zstd", "-q", "-T4", "-3", "-o", str(target), "--", str(scans)], check=True)
    return target


def publish_files(destination, files, manifest=None):
    destination.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=destination, prefix=".publish-") as scratch:
        temp = Path(scratch)
        artifacts = {file.name: copy_hashed(file, temp / file.name) for file in files}
        if manifest is not None:
            json_dump(temp / FINAL, {**manifest, "artifacts": artifacts})
            if (destination / FINAL).exists():
                raise FileExistsError(destination / FINAL)
        for name in artifacts:
            os.replace(temp / name, destination / name)
        sync_drive()
        if manifest is not None:
            os.replace(temp / FINAL, destination / FINAL)
            sync_drive()


def print_result(path, manifest):
    say(f"冻结清单 {path}")
    say("Stage 1 有效唯一树等级 " + json.dumps(manifest["rating_distribution"]))
    say("Stage 2 队列 " + json.dumps(manifest["stage2"], ensure_ascii=False))


def freeze_corpus(project, local_root, token, *, frozen_progress=None, move_archive=False):
    started = time.monotonic()
    source = choose_archive(project, frozen_progress)
    stamp = file_stamp(source)
    info = {
        "observed_path": source.relative_to(project).as_posix(), "size_bytes": stamp[2],
        "modified_utc": datetime.fromtimestamp(stamp[3] / 1e9, timezone.utc).isoformat(timespec="seconds"),
        "mtime_ns": stamp[3],
    }
    say(f"[1/5] 校验并保全归档 {json.dumps(info, ensure_ascii=False)}")
    info["sha256"] = hash_file(source)
    require_same_file(source, stamp)
    say(f"归档 SHA-256 {info['sha256']}")
    with TemporaryDirectory(dir=local_root, prefix="frozen_census_") as scratch:
        work = Path(scratch)
        restore_archive(source, work)
        require_same_file(source, stamp)
        db_path, mark, packages = work / BUNDLED_DB, work / "collector.rc", work / PACKAGES
        if not (db_path.is_file() and mark.is_file() and packages.is_dir()):
            raise RuntimeError("归档缺少内嵌 latest.sqlite3、collector.rc 或分桶目录。")
        stats, expected = checkpoint_stats(db_path, mark)
        progress = stats["snapshot_progress"]
        say("内嵌数据库 " + json.dumps(stats, ensure_ascii=False))
        frozen = project / f"frozen_{progress}"
        final = frozen / FINAL
        if final.exists():
            published = json.loads(final.read_text(encoding="utf-8"))
            if published["archive"]["sha256"] != info["sha256"]:
                raise RuntimeError(f"进度 {progress} 已发布另一份归档。")
            archive = frozen / f"corpus_sharded_{progress}.tar.zst"
            if archive.stat().st_size != info["size_bytes"] or any(
                (frozen / name).stat().st_size != item["size_bytes"]
                for name, item in published["artifacts"].items()
            ):
                raise RuntimeError(f"已发布成果大小有变动，请核对目录 {frozen}")
            print_result(final, published)
            return final
        receipt = protect_archive(project, source, stamp, info, frozen, db_path, mark, move_archive)
        out = work / "out"
        out.mkdir()
        scans = out / "scans.jsonl"
        repo = checkout_repository(work, token)

        say(f"[2/5] 扫描 256 分桶，workers={SCAN_WORKERS}，扫描器 {SCANNER_VERSION}")
        scanner = subprocess.run([sys.executable, str(repo / "census/scan_sharded_corpus.py"),
                                  "--packages-dir", str(packages), "--workers", str(SCAN_WORKERS),
                                  "--output", str(scans)], cwd=repo)
        if scanner.returncode not in (0, 1, 2) or not scans.is_file():
            raise RuntimeError(f"分桶扫描未生成完整 JSONL，退出码 {scanner.returncode}")

        say("[3/5] 核对物理分桶、SQLite 摘要与扫描记录")
        tree_report = reconcile_trees(packages, db_path, expected, scans, out)
        say(json.dumps(tree_report, ensure_ascii=False))
        reconciliation_files = [out / name for name in (
            "tree_reconciliation.json", "missing_trees.jsonl", "extra_trees.jsonl", "scan_anomalies.jsonl"
        )]
        if any(tree_report[key] for key in
               ("missing_physical_trees", "missing_scan_results", "extra_orphan_trees", "scan_anomalies")):
            diagnostics = frozen / "diagnostics"
            publish_files(diagnostics, reconciliation_files)
            raise RuntimeError(f"树对账未通过，明细已写入 {diagnostics}")

        say("[4/5] 构建克隆谱系及 Stage 2 队列")
        result = subprocess.run([sys.executable, str(repo / "census/build_audit_queue.py"),
                                 "--scan-jsonl", str(scans), "--state-db", str(db_path), "--output-dir", str(out),
                                 "--full-grades", "C,D,F", "--seed", "20261124", "--ab-sample-size", "1500"],
                                cwd=repo, check=True, stdout=subprocess.PIPE, text=True, encoding="utf-8")
        queue = json.loads(result.stdout)
        if (queue["unique_trees"], queue["malformed"]) != (
            tree_report["active_successful_digest_matches"], tree_report["malformed_packages"]
        ):
            raise RuntimeError("队列构建器统计与扫描对账结果不一致。")

        say("[5/5] 压缩扫描结果并发布冻结成果")
        scan_artifact = compress_scan(scans)
        manifest = {
            "format": "skill-census-frozen.v1", **receipt, **stats, "scanner_version": SCANNER_VERSION,
            "scanner_exit_code": scanner.returncode, "tree_reconciliation": tree_report,
            "rating_distribution": {grade: queue["rating_distribution"].get(grade, 0) for grade in GRADES},
            "stage2": {"queue_size": queue["full"] + queue["sampled"], "full_review": queue["full"],
                       "ab_sampled": queue["sampled"], "sample_by_stratum": queue["sample_by_stratum"],
                       "full_grades": queue["full_grades"], "seed": queue["seed"], "ab_sample_size": 1500},
            "queue_builder_summary": queue, "published_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        files = [scan_artifact, *(out / name for name in QUEUE_FILES), *reconciliation_files]
        if shutil.disk_usage(frozen).free < sum(p.stat().st_size for p in files):
            say("Drive 挂载报告的剩余空间低于本轮产物大小，发布将以实际写入结果为准。")
        publish_files(frozen, files, manifest)
        print_result(final, manifest)
    say(f"总耗时 {(time.monotonic() - started) / 60:.1f} 分钟")
    return final


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-dir", type=Path)
    parser.add_argument("--local-root", type=Path, default=Path("/content"))
    parser.add_argument("--progress", type=int, default=FROZEN_PROGRESS)
    parser.add_argument("--move-archive", action="store_true", default=MOVE_ARCHIVE)
    args = parser.parse_args()
    from google.colab import drive, userdata

    token = (userdata.get("GITHUB_TOKEN") or "").strip()
    if not token:
        raise RuntimeError("请在 Colab Secrets 配置 GITHUB_TOKEN，并允许本笔记本访问。")
    local = args.local_root
    mount = local / "drive"
    if args.project_dir is None and not (mount / "MyDrive").is_dir():
        drive.mount(str(mount))
    project = args.project_dir or (mount / "MyDrive/skill_census_2026")
    if not project.is_dir():
        raise FileNotFoundError(project)
    if not shutil.which("zstd"):
        subprocess.run(["apt-get", "update", "-qq"], check=True)
        subprocess.run(["apt-get", "install", "-y", "-qq", "zstd"], check=True)
    say(f"本地可用空间 {shutil.disk_usage(local).free / 1024**3:.1f} GiB")
    freeze_corpus(project, local, token, frozen_progress=args.progress, move_archive=args.move_archive)


if __name__ == "__main__":
    main()
