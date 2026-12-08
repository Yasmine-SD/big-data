"""Parsing, nettoyage et controle qualite des conn.log.labeled (Zeek / IoT-23)."""
import csv
import hashlib
import io
import itertools
import time

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

EXPECTED_FIELDS = [
    "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto",
    "service", "duration", "orig_bytes", "resp_bytes", "conn_state",
    "local_orig", "local_resp", "missed_bytes", "history", "orig_pkts",
    "orig_ip_bytes", "resp_pkts", "resp_ip_bytes",
    "tunnel_parents", "label", "detailed-label",
]
# 20 colonnes separees par des tabs + 1 "queue" (3 colonnes collees par des espaces)
RAW_COLS = [
    "ts", "uid", "id_orig_h", "id_orig_p", "id_resp_h", "id_resp_p", "proto",
    "service", "duration", "orig_bytes", "resp_bytes", "conn_state",
    "local_orig", "local_resp", "missed_bytes", "history", "orig_pkts",
    "orig_ip_bytes", "resp_pkts", "resp_ip_bytes", "tail",
]
SCHEMA = pa.schema([
    ("ts", pa.float64()), ("uid", pa.string()),
    ("id_orig_h", pa.string()), ("id_orig_p", pa.int32()),
    ("id_resp_h", pa.string()), ("id_resp_p", pa.int32()),
    ("proto", pa.string()), ("service", pa.string()),
    ("duration", pa.float64()),
    ("orig_bytes", pa.int64()), ("resp_bytes", pa.int64()),
    ("conn_state", pa.string()),
    ("local_orig", pa.bool_()), ("local_resp", pa.bool_()),
    ("missed_bytes", pa.int64()), ("history", pa.string()),
    ("orig_pkts", pa.int64()), ("orig_ip_bytes", pa.int64()),
    ("resp_pkts", pa.int64()), ("resp_ip_bytes", pa.int64()),
    ("tunnel_parents", pa.string()), ("label", pa.string()),
    ("detailed_label", pa.string()), ("capture", pa.string()),
])
INT64_COLS = ["orig_bytes", "resp_bytes", "missed_bytes", "orig_pkts",
              "orig_ip_bytes", "resp_pkts", "resp_ip_bytes"]
LABEL_MAP = {"benign": "Benign", "malicious": "Malicious"}


def _read_header_line(line: bytes, rep: dict):
    txt = line.decode("utf-8", errors="replace").rstrip("\r\n")
    if txt.startswith("#fields"):
        fields = txt.split("\t", 1)[1].split()   # split sur tabs ET espaces
        rep["header_ok"] = fields == EXPECTED_FIELDS
    elif txt.startswith("#open"):
        rep["zeek_open"] = txt.split("\t")[-1]


def clean_block(raw: bytes, capture: str, rep: dict, n_lines: int) -> pd.DataFrame:
    df = pd.read_csv(
        io.BytesIO(raw), sep="\t", header=None, names=RAW_COLS, dtype=str,
        na_values=["-", "(empty)"], keep_default_na=False,
        quoting=csv.QUOTE_NONE, on_bad_lines="skip",
    )
    rep["bad_lines"] += n_lines - len(df)

    # 1) separer la queue : tunnel_parents / label / detailed_label
    parts = df["tail"].str.strip().str.split(r"\s+", n=2, expand=True, regex=True)
    parts = parts.reindex(columns=[0, 1, 2])
    df["tunnel_parents"] = parts[0].replace("(empty)", pd.NA)
    df["label"] = parts[1].str.lower().map(LABEL_MAP)
    df["detailed_label"] = parts[2].replace("-", pd.NA)
    df = df.drop(columns="tail")

    # 2) typage
    df["ts"] = pd.to_numeric(df["ts"], errors="coerce")
    df["duration"] = pd.to_numeric(df["duration"], errors="coerce")
    for c in ["id_orig_p", "id_resp_p"]:
        df[c] = pd.to_numeric(df[c], errors="coerce").round().astype("Int32")
    for c in INT64_COLS:
        df[c] = pd.to_numeric(df[c], errors="coerce").round().astype("Int64")
    for c in ["local_orig", "local_resp"]:
        df[c] = df[c].map({"T": True, "F": False}).astype("boolean")

    # 3) rejets
    bad_ts = df["ts"].isna() | df["uid"].isna()
    rep["rejected_bad_ts"] += int(bad_ts.sum())
    df = df[~bad_ts]
    bad_label = df["label"].isna()
    rep["rejected_bad_label"] += int(bad_label.sum())
    df = df[~bad_label]

    # 4) doublons (au sein du bloc)
    dup = df.duplicated(subset=["ts", "uid"])
    rep["duplicates"] += int(dup.sum())
    df = df[~dup]

    df = df.assign(capture=capture)
    return df[SCHEMA.names]


def process_member(f, capture: str, out_path: str,
                   block_lines: int = 500_000, max_rows: int | None = None) -> dict:
    """Lit un conn.log.labeled en flux, ecrit un Parquet, renvoie le rapport qualite."""
    t0 = time.time()
    md5 = hashlib.md5()
    rep = {
        "capture": capture, "rows_read": 0, "rows_kept": 0, "bad_lines": 0,
        "rejected_bad_ts": 0, "rejected_bad_label": 0, "duplicates": 0,
        "header_ok": None, "zeek_open": None, "truncated": False,
        "label_counts": {}, "detailed_label_counts": {}, "nulls": {},
        "ts_min": None, "ts_max": None,
    }
    writer = None
    try:
        while True:
            lines = list(itertools.islice(f, block_lines))
            if not lines:
                break
            md5.update(b"".join(lines))
            data = []
            for l in lines:
                if l.startswith(b"#"):
                    _read_header_line(l, rep)
                else:
                    data.append(l)
            if not data:
                continue
            rep["rows_read"] += len(data)
            df = clean_block(b"".join(data), capture, rep, len(data))
            if len(df):
                table = pa.Table.from_pandas(df, schema=SCHEMA, preserve_index=False)
                if writer is None:
                    writer = pq.ParquetWriter(out_path, SCHEMA, compression="zstd")
                writer.write_table(table)
                rep["rows_kept"] += len(df)
                for k, v in df["label"].value_counts().items():
                    rep["label_counts"][k] = rep["label_counts"].get(k, 0) + int(v)
                for k, v in df["detailed_label"].fillna("NA").value_counts().items():
                    rep["detailed_label_counts"][k] = rep["detailed_label_counts"].get(k, 0) + int(v)
                for k, v in df.isna().sum().items():
                    rep["nulls"][k] = rep["nulls"].get(k, 0) + int(v)
                lo, hi = float(df["ts"].min()), float(df["ts"].max())
                rep["ts_min"] = lo if rep["ts_min"] is None else min(rep["ts_min"], lo)
                rep["ts_max"] = hi if rep["ts_max"] is None else max(rep["ts_max"], hi)
            if max_rows and rep["rows_kept"] >= max_rows:
                rep["truncated"] = True
                break
    finally:
        if writer is not None:
            writer.close()
    rep["md5_of_lines_read"] = md5.hexdigest()
    rep["wrote_parquet"] = writer is not None
    rep["seconds"] = round(time.time() - t0, 1)
    return rep