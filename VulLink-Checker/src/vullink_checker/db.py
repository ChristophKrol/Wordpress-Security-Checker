"""Read-only Neo4j access with the same interface the crawler's matcher uses (query(cypher) -> rows)."""
from __future__ import annotations

from typing import Dict, List

from neo4j import READ_ACCESS, GraphDatabase


class Neo4jClient:
    def __init__(self, uri: str, user: str, password: str):
        self.driver = GraphDatabase.driver(uri, auth=(user, password))

    def query(self, cypher: str) -> List[Dict]:
        # Read transactions only: the queries are built by the matcher, never taken from the request.
        with self.driver.session(default_access_mode=READ_ACCESS) as session:
            return session.execute_read(lambda tx: [r.data() for r in tx.run(cypher)])

    def ping(self) -> bool:
        try:
            self.driver.verify_connectivity()
            return True
        except Exception:
            return False

    def close(self) -> None:
        self.driver.close()
