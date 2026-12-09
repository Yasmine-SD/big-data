"""Requetes Cypher d'analyse du graphe."""
from neo4j import GraphDatabase

from src.config import NEO4J_PASSWORD, NEO4J_URI, NEO4J_USER

QUERIES = {
    "Hotes qui contactent le plus de destinations (scanners)": """
        MATCH (a:Host)-[c:COMMUNICATES_WITH]->(b:Host)
        RETURN a.ip AS hote, count(DISTINCT b) AS destinations, sum(c.flows) AS flux
        ORDER BY destinations DESC LIMIT 5""",
    "Hotes les plus contactes": """
        MATCH (a:Host)-[c:COMMUNICATES_WITH]->(b:Host)
        RETURN b.ip AS hote, count(DISTINCT a) AS emetteurs, sum(c.flows) AS flux
        ORDER BY flux DESC LIMIT 5""",
    "Paires avec trafic C&C": """
        MATCH (a:Host)-[c:COMMUNICATES_WITH]->(b:Host) WHERE c.cc > 0
        RETURN a.ip AS src, b.ip AS dst, c.cc AS flux_cc, c.ports AS ports
        ORDER BY flux_cc DESC LIMIT 10""",
    "Paires entierement malveillantes (>= 10 flux)": """
        MATCH (a:Host)-[c:COMMUNICATES_WITH]->(b:Host)
        WHERE c.flows >= 10 AND c.malicious = c.flows
        RETURN a.ip AS src, b.ip AS dst, c.flows AS flux ORDER BY flux DESC LIMIT 10""",
    "Voisins a 2 sauts d'un hote C&C": """
        MATCH (a:Host)-[:COMMUNICATES_WITH {}]->(b:Host)<-[c:COMMUNICATES_WITH]-(x:Host)
        WHERE c.cc > 0 AND x <> a
        RETURN DISTINCT b.ip AS serveur_cc, x.ip AS autre_hote LIMIT 10""",
}

if __name__ == "__main__":
    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
    with driver.session() as s:
        for name, q in QUERIES.items():
            print(f"\n=== {name} ===")
            for r in s.run(q):
                print(dict(r))
    driver.close()