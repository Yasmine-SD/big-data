import os

MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017")
MONGO_DB = os.getenv("MONGO_DB", "iot23")
PROCESSED_DIR = os.getenv("PROCESSED_DIR", "data/processed")
NEO4J_URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD", "password123")
GRAPH_TOP_PAIRS = int(os.getenv("GRAPH_TOP_PAIRS", "50000"))