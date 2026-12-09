"""Construit le graphe de communication Neo4j a partir des flux MongoDB (agrege)."""
import time

from neo4j import GraphDatabase
from pymongo import MongoClient

from src.config import (GRAPH_TOP_PAIRS, MONGO_DB, MONGO_URI,
                        NEO4J_PASSWORD, NEO4J_URI, NEO4J_USER)

GROUP = {"$group": {
    "_id": {"src": "$id_orig_h", "dst": "$id_resp_h", "capture": "$capture"},
    "flows": {"$sum": 1},
    "bytes_out": {"$sum": {"$ifNull": ["$orig_bytes", 0]}},
    "bytes_in": {"$sum": {"$ifNull": ["$resp_bytes", 0]}},
    "malicious": {"$sum": {"$cond": [{"$eq": ["$label", "Malicious"]}, 1, 0]}},
    "cc": {"$sum": {"$cond": [{"$eq": ["$detailed_label", "C&C"]}, 1, 0]}},
    "ports": {"$addToSet": "$id_resp_p"},
    "protos": {"$addToSet": "$proto"},
    "first_ts": {"$min": "$ts"}, "last_ts": {"$max": "$ts"},
}}

CYPHER = """
UNWIND $rows AS r
MERGE (a:Host {ip: r.src}) SET a.internal = r.src_internal
MERGE (b:Host {ip: r.dst}) SET b.internal = r.dst_internal
MERGE (a)-[c:COMMUNICATES_WITH {capture: r.capture}]->(b)
SET c.flows = r.flows, c.bytes_out = r.bytes_out, c.bytes_in = r.bytes_in,
    c.malicious = r.malicious, c.cc = r.cc, c.ports = r.ports,
    c.protos = r.protos, c.first_ts = r.first_ts, c.last_ts = r.last_ts
"""


def is_internal(ip):
    return ip is not None and (ip.startswith("192.168.") or ip.startswith("10."))


def to_row(d):
    k = d["_id"]
    return {"src": k["src"], "dst": k["dst"], "capture": k["capture"],
            "src_internal": is_internal(k["src"]), "dst_internal": is_internal(k["dst"]),
            "flows": d["flows"], "bytes_out": d["bytes_out"], "bytes_in": d["bytes_in"],
            "malicious": d["malicious"], "cc": d["cc"],
            "ports": sorted(p for p in d["ports"] if p is not None)[:20],
            "protos": sorted(p for p in d["protos"] if p is not None),
            "first_ts": d["first_ts"], "last_ts": d["last_ts"]}


def main(top_pairs=GRAPH_TOP_PAIRS, batch=2000):
    db = MongoClient(MONGO_URI)[MONGO_DB]
    t0 = time.time()
    top = list(db.flows.aggregate(
        [GROUP, {"$sort": {"flows": -1}}, {"$limit": top_pairs}], allowDiskUse=True))
    cc = list(db.flows.aggregate(
        [{"$match": {"detailed_label": "C&C"}}, GROUP], allowDiskUse=True))
    rows = {(d["_id"]["src"], d["_id"]["dst"], d["_id"]["capture"]): to_row(d)
            for d in top + cc}
    rows = list(rows.values())
    print(f"{len(rows):,} paires a charger (aggregation: {time.time()-t0:.1f} s)")

    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
    with driver.session() as s:
        s.run("CREATE CONSTRAINT host_ip IF NOT EXISTS "
              "FOR (h:Host) REQUIRE h.ip IS UNIQUE")
        for cap in {r["capture"] for r in rows}:
            s.run("MATCH ()-[c:COMMUNICATES_WITH {capture:$cap}]->() DELETE c", cap=cap)
        t1 = time.time()
        for i in range(0, len(rows), batch):
            s.run(CYPHER, rows=rows[i:i + batch])
        print(f"charge en {time.time()-t1:.1f} s")
        print(s.run("MATCH (h:Host) RETURN count(h) AS hotes").single()["hotes"], "hotes,",
              s.run("MATCH ()-[c:COMMUNICATES_WITH]->() RETURN count(c) AS n").single()["n"],
              "relations")
    driver.close()


if __name__ == "__main__":
    main()