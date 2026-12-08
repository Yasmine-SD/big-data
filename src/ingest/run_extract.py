"""Un seul passage sur l'archive IoT-23 (.tgz) : conn.log.labeled -> Parquet + rapport JSON."""
import json
import os
import shutil
import tarfile
import traceback

from src.ingest.zeek_parser import process_member

SUFFIX = "/bro/conn.log.labeled"


def capture_name(member_name: str) -> str:
    return member_name.split("IoTScenarios/")[-1].replace(SUFFIX, "").replace("/", "__")


def run(archive, out_dir, only=None, block_lines=500_000, max_rows=None,
        tmp_dir="/content/tmp_parquet"):
    os.makedirs(os.path.join(out_dir, "reports"), exist_ok=True)
    os.makedirs(tmp_dir, exist_ok=True)
    pending = set(only) if only else None

    with tarfile.open(archive, "r|gz") as t:      # mode streaming
        for m in t:
            if not (m.isfile() and m.name.endswith(SUFFIX)):
                continue
            cap = capture_name(m.name)
            if pending is not None and cap not in pending:
                continue
            report_path = os.path.join(out_dir, "reports", f"{cap}.json")
            if os.path.exists(report_path):
                print("deja fait :", cap)
            else:
                print(f"--> {cap} ({m.size/1e6:.1f} Mo)")
                tmp_pq = os.path.join(tmp_dir, f"{cap}.parquet")
                try:
                    rep = process_member(t.extractfile(m), cap, tmp_pq,
                                         block_lines, max_rows)
                    rep.update(source_member=m.name, source_size_bytes=m.size,
                               source_archive=os.path.basename(archive))
                    if rep["wrote_parquet"]:
                        shutil.move(tmp_pq, os.path.join(out_dir, f"{cap}.parquet"))
                    with open(report_path, "w") as fh:
                        json.dump(rep, fh, indent=2)
                    print(f"    lues={rep['rows_read']:,} gardees={rep['rows_kept']:,} "
                          f"labels={rep['label_counts']} ({rep['seconds']} s)")
                except Exception:
                    print("    ERREUR sur", cap)
                    traceback.print_exc()
            if pending is not None:
                pending.discard(cap)
                if not pending:
                    break