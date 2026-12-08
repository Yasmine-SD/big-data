"""Charge les Parquet nettoyes dans MongoDB (flows, captures, quality_reports)."""
import glob
import json
import os
import sys
import time
from datetime import datetime, timezone

import pyarrow.parquet as pq
from pymongo import ASCENDING, MongoClient

from src.config import MONGO_DB, MONGO_URI, PROCESSED_DIR


def create_indexes(db):
    db.flows.create_index([("capture", ASCENDING), ("ts", ASCENDING)])
    db.flows.create_index([("id_orig_h", ASCENDING), ("ts", ASCENDING)])
    db.flows.create_index([("id_resp_h", ASCENDING)])
    db.flows.create_index([("label", ASCENDING)])
    db.flows.create_index([("id_resp_p", ASCENDING), ("proto", ASCENDING)])
    db.captures.create_index("capture", unique=True)
    db.quality_reports.create_index("capture", unique=True)


def load_capture(db, parquet_path, batch_size=20_000):
    capture = os.path.basename(parquet_path).replace(".parquet", "")
    t0 = time.time()
    db.flows.delete_many({"capture": capture})      # rechargement idempotent

    pf = pq.ParquetFile(parquet_path)
    total = 0
    for batch in pf.iter_batches(batch_size=batch_size):
        docs = batch.to_pylist()                    # les nulls deviennent None
        db.flows.insert_many(docs, ordered=False)
        total += len(docs)
    seconds = round(time.time() - t0, 1)

    rep_path = os.path.join(os.path.dirname(parquet_path), "reports", f"{capture}.json")
    rep = json.load(open(rep_path)) if os.path.exists(rep_path) else {}
    db.quality_reports.replace_one({"capture": capture}, {"capture": capture, **rep}, upsert=True)
    db.captures.replace_one(
        {"capture": capture},
        {
            "capture": capture,
            "rows_loaded": total,
            "source_archive": rep.get("source_archive"),
            "source_md5_of_lines": rep.get("md5_of_lines_read"),
            "label_counts": rep.get("label_counts"),
            "ts_min": rep.get("ts_min"),
            "ts_max": rep.get("ts_max"),
            "loaded_at": datetime.now(timezone.utc),
            "load_seconds": seconds,
            "rows_per_second": round(total / seconds) if seconds else None,
        },
        upsert=True,
    )
    print(f"{capture}: {total:,} lignes en {seconds} s")
    return total


def main(folder=PROCESSED_DIR):
    db = MongoClient(MONGO_URI)[MONGO_DB]
    files = sorted(glob.glob(os.path.join(folder, "*.parquet")))
    if not files:
        sys.exit(f"Aucun .parquet dans {folder}")
    for f in files:
        load_capture(db, f)
    create_indexes(db)
    print("flows en base :", db.flows.estimated_document_count())


if __name__ == "__main__":
    main()