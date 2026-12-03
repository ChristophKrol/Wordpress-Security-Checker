"""Settings from environment variables (and the repo-root .env for local runs)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Optional

from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parents[3]
load_dotenv(REPO_ROOT / ".env")


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except ValueError:
        return default


def parse_tokens(raw: str) -> Dict[str, str]:
    """CHECKER_TOKENS="name:sha256hex,name2:sha256hex" -> {sha256hex: name}. Only hashes are configured."""
    tokens = {}
    for entry in filter(None, (e.strip() for e in raw.split(","))):
        name, _, digest = entry.partition(":")
        digest = digest.strip().lower()
        if not name.strip() or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError(f"invalid CHECKER_TOKENS entry {entry[:20]!r}... (expected name:sha256hex)")
        tokens[digest] = name.strip()
    return tokens


@dataclass
class Settings:
    neo4j_uri: str = "bolt://localhost:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: str = ""
    tokens: Dict[str, str] = field(default_factory=dict)   # sha256(token) -> client name
    max_body_bytes: int = 5 * 1024 * 1024
    max_components: int = 5000                             # components + libraries per inventory
    rate_per_minute: int = 30                              # checks per client and minute
    max_concurrent: int = 4                                # parallel checks (protects Neo4j)
    rules_file: Optional[str] = None                       # custom ruleset instead of the built-in one
    docs: bool = False                                     # /docs and /openapi.json (off in production)

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            neo4j_uri=os.getenv("NEO4J_URI", cls.neo4j_uri),
            neo4j_user=os.getenv("NEO4J_USER", cls.neo4j_user),
            neo4j_password=os.getenv("NEO4J_PASSWORD", ""),
            tokens=parse_tokens(os.getenv("CHECKER_TOKENS", "")),
            max_body_bytes=_int("CHECKER_MAX_BODY_BYTES", cls.max_body_bytes),
            max_components=_int("CHECKER_MAX_COMPONENTS", cls.max_components),
            rate_per_minute=_int("CHECKER_RATE_PER_MINUTE", cls.rate_per_minute),
            max_concurrent=_int("CHECKER_MAX_CONCURRENT", cls.max_concurrent),
            rules_file=os.getenv("CHECKER_RULES") or None,
            docs=os.getenv("CHECKER_DOCS", "0") == "1",
        )
