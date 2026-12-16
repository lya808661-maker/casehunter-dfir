import hashlib
import os

AGENT_API_KEY = os.getenv("AGENT_API_KEY", "casehunter-demo-key-2026")


def compute_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_sha256(data: bytes, expected_hash: str) -> bool:
    return compute_sha256(data).lower() == (expected_hash or "").strip().lower()