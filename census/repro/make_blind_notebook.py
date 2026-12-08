"""Build the standalone Colab notebook for cross-model independent blind audit."""
import argparse
import json
from pathlib import Path

NOTEBOOK = "colab_stage2_blind_pack_160.ipynb"


def make_notebook():
    here = Path(__file__).parent
    core = (here/"blind_pack.py").read_text(encoding="utf-8")
    entry = '''

def main():
    from google.colab import drive, files

    mount = Path("/content/drive")
    if not (mount/"MyDrive").is_dir():
        drive.mount(str(mount))
    output, receipt = pack_project(mount/"MyDrive/skill_census_2026")
    print("主审分布 " + json.dumps(receipt["groups"], ensure_ascii=False), flush=True)
    print("复审分布 " + json.dumps(receipt["retest_groups"], ensure_ascii=False), flush=True)
    print(f"A 级整树摘要核验 {sum(receipt['raw_acquisition'].values())}/12 "
          + json.dumps(receipt["raw_acquisition"], ensure_ascii=False), flush=True)
    print(f"答案键和封存清单已留在 {output}", flush=True)
    files.download(str(output/PACKET_NAME))


if __name__ == "__main__":
    main()
'''
    program = core.rstrip() + entry
    guide = (
        "# Stage 2 跨模型独立盲审提包\n\n"
        "上传到 Colab，使用普通 CPU，点一次运行并授权挂载 Google Drive。无需 Secret。\n\n"
        "固定抽取 160 条主审和 16 条重编号复审。A 级优先读取公开 GitHub 固定提交，"
        "需要时在 Colab 对归档做一次顺序提取。读取归档可能耗时较久，磁盘仅需容纳抽中的文件。\n\n"
        "运行后只下载脱敏题包 JSON，原卷宗及答案键留在云盘。"
        "主审锁定 SHA-256 后再向独立审计代理提供复审批次。全部判定锁定后再读取答案键核分。\n"
    )
    return {"cells":[{"cell_type":"markdown","id":"blind-pack-guide","metadata":{},"source":guide.splitlines(True)},
                     {"cell_type":"code","id":"blind-pack-160","metadata":{"id":"blind-pack-160"},
                      "source":program.splitlines(True),"outputs":[],"execution_count":None}],
            "metadata":{"colab":{"name":NOTEBOOK,"provenance":[]},
                        "kernelspec":{"display_name":"Python 3","language":"python","name":"python3"},
                        "language_info":{"name":"python"}},
            "nbformat":4,"nbformat_minor":5}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.write_text(json.dumps(make_notebook(),ensure_ascii=False,indent=1)+"\n",encoding="utf-8",newline="\n")
    print(args.output)


if __name__ == "__main__":
    main()
