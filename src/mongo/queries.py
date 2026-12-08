"""Requetes d'analyse exploratoire sur MongoDB."""
import time

from pymongo import MongoClient

from src.config import MONGO_DB, MONGO_URI

db = MongoClient(MONGO_URI)[MONGO_DB]


def timed(name, pipeline):
    t0 = time.time()
    res = list(db.flows.aggregate(pipeline, allowDiskUse=True))
    print(f"\n=== {name} ({time.time() - t0:.2f} s) ===")
    for r in res:
        print(r)
    return res


def label_distribution():
    return timed("Repartition des labels", [
        {"$group": {"_id": {"label": "$label", "detail": "$detailed_label"},
                    "n": {"$sum": 1}}},
        {"$sort": {"n": -1}},
    ])


def top_ports(limit=10):
    return timed("Top ports destination", [
        {"$group": {"_id": {"port": "$id_resp_p", "proto": "$proto"},
                    "flows": {"$sum": 1}}},
        {"$sort": {"flows": -1}}, {"$limit": limit},
    ])


def top_talkers(limit=10):
    return timed("Top hotes emetteurs", [
        {"$group": {"_id": "$id_orig_h", "flows": {"$sum": 1},
                    "bytes": {"$sum": {"$ifNull": ["$orig_bytes", 0]}},
                    "dest_distinctes": {"$addToSet": "$id_resp_h"}}},
        {"$project": {"flows": 1, "bytes": 1,
                      "n_dest": {"$size": "$dest_distinctes"}}},
        {"$sort": {"flows": -1}}, {"$limit": limit},
    ])


def conn_states():
    return timed("Etats de connexion par label", [
        {"$group": {"_id": {"state": "$conn_state", "label": "$label"},
                    "n": {"$sum": 1}}},
        {"$sort": {"n": -1}}, {"$limit": 15},
    ])


def flows_per_hour():
    return timed("Flux par heure", [
        {"$group": {"_id": {"$dateToString": {
                        "format": "%Y-%m-%d %H:00",
                        "date": {"$toDate": {"$multiply": ["$ts", 1000]}}}},
                    "flows": {"$sum": 1}}},
        {"$sort": {"_id": 1}}, {"$limit": 24},
    ])


if __name__ == "__main__":
    label_distribution()
    top_ports()
    top_talkers()
    conn_states()
    flows_per_hour()