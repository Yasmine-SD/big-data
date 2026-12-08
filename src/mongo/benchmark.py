"""Benchmark : memes requetes avec et sans index."""
import json
import statistics
import time

from pymongo import MongoClient

from src.config import MONGO_DB, MONGO_URI
from src.mongo.loader import create_indexes

db = MongoClient(MONGO_URI)[MONGO_DB]
HOST = "192.168.100.1"

QUERIES = {
    "filtre par hote emetteur": lambda: list(db.flows.find({"id_orig_h": HOST}).limit(1000)),
    "comptage par label": lambda: db.flows.count_documents({"label": "Benign"}),
    "filtre port+proto": lambda: db.flows.count_documents({"id_resp_p": 23, "proto": "tcp"}),
    "plage de temps": lambda: db.flows.count_documents(
        {"capture": "CTU-IoT-Malware-Capture-1-1", "ts": {"$gte": 1525900000, "$lte": 1525910000}}),
}


def run(n=5):
    out = {}
    for name, q in QUERIES.items():
        times = []
        for _ in range(n):
            t0 = time.perf_counter()
            q()
            times.append((time.perf_counter() - t0) * 1000)
        out[name] = round(statistics.median(times), 1)
    return out


if __name__ == "__main__":
    db.flows.drop_indexes()
    sans = run()
    create_indexes(db)
    avec = run()
    print(f"{'requete':30} {'sans index':>12} {'avec index':>12} {'gain':>8}")
    res = {}
    for k in QUERIES:
        gain = sans[k] / avec[k] if avec[k] else float('inf')
        print(f"{k:30} {sans[k]:>10} ms {avec[k]:>10} ms {gain:>7.1f}x")
        res[k] = {"sans_index_ms": sans[k], "avec_index_ms": avec[k]}
    json.dump(res, open("reports/benchmark_mongo.json", "w"), indent=2)