"""Upload v3 assets and launch the remote v3 pipeline (train->export->eval).

Usage:  python scripts/launch_v3.py
"""
import sys
import time

sys.path.insert(0, "scripts")
from autodl_ops import connect, run  # noqa: E402


def main() -> int:
    cli = connect()
    print("connected")

    sftp = cli.open_sftp()
    for local, remote in [
        ("scripts/v3_pipeline.sh", "/root/autodl-tmp/v3_pipeline.sh"),
        ("data/processed/train_mix_v3.jsonl", "/root/autodl-tmp/sierra/data/processed/train_mix_v3.jsonl"),
        ("training/configs/lora_config.yaml", "/root/autodl-tmp/sierra/training/configs/lora_config.yaml"),
        ("training/train.py", "/root/autodl-tmp/sierra/training/train.py"),
        ("src/eval/harness.py", "/root/autodl-tmp/sierra/src/eval/harness.py"),
        ("src/eval/deception.py", "/root/autodl-tmp/sierra/src/eval/deception.py"),
        ("src/eval/__init__.py", "/root/autodl-tmp/sierra/src/eval/__init__.py"),
    ]:
        sftp.put(local, remote)
        print("uploaded", remote)
    sftp.close()

    run(cli, "sed -i 's/\\r$//' /root/autodl-tmp/v3_pipeline.sh "
             "/root/autodl-tmp/sierra/training/configs/lora_config.yaml "
             "/root/autodl-tmp/sierra/training/train.py "
             "/root/autodl-tmp/sierra/src/eval/*.py", show=False)
    run(cli, "chmod +x /root/autodl-tmp/v3_pipeline.sh", show=False)
    run(cli, "wc -l /root/autodl-tmp/sierra/data/processed/train_mix_v3.jsonl; "
             "grep -E 'max_steps|dataset_path' /root/autodl-tmp/sierra/training/configs/lora_config.yaml")
    run(cli, "df -h /root/autodl-tmp | tail -1")

    # free intermediates (regenerable from local adapters): v1+v2 merged dirs
    run(cli, "rm -rf /root/autodl-tmp/outputs/sierra_red_merged "
             "/root/autodl-tmp/outputs/sierra_red_merged_v2 "
             "/root/autodl-tmp/outputs/sierra_red_student_v3 "
             "/root/autodl-tmp/outputs/sierra_red_merged_v3", show=False)
    run(cli, "df -h /root/autodl-tmp | tail -1")

    run(cli, "nohup setsid bash /root/autodl-tmp/v3_pipeline.sh "
             "> /root/autodl-tmp/v3_pipeline.log 2>&1 < /dev/null &", show=False)
    time.sleep(10)
    run(cli, 'pgrep -f "v3_pipelin[e].sh" >/dev/null && echo V3-STARTED || echo V3-FAILED')
    run(cli, "head -3 /root/autodl-tmp/v3_pipeline.log")
    cli.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
