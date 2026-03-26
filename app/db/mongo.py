from datetime import datetime
from motor.motor_asyncio import AsyncIOMotorClient, AsyncIOMotorDatabase
from app.config import settings


_client: AsyncIOMotorClient | None = None
_db: AsyncIOMotorDatabase | None = None


async def connect_db():
    global _client, _db
    _client = AsyncIOMotorClient(settings.mongodb_uri)
    _db = _client[settings.mongodb_db_name]

    # Create indexes for efficient querying
    await _db.threats.create_index("timestamp")
    await _db.threats.create_index("verdict")
    await _db.threats.create_index("agent_id")
    await _db.threats.create_index([("timestamp", -1)])  # descending for recent-first


async def close_db():
    if _client:
        _client.close()


def get_db() -> AsyncIOMotorDatabase:
    if _db is None:
        raise RuntimeError("Database not connected. Call connect_db() first.")
    return _db


async def log_threat(threat_data: dict) -> str:
    """
    Insert a threat document into MongoDB.
    Returns the inserted document ID as a string.
    """
    db = get_db()
    threat_data["timestamp"] = datetime.utcnow()

    result = await db.threats.insert_one(threat_data)
    return str(result.inserted_id)


async def get_recent_threats(limit: int = 20, verdict_filter: str | None = None) -> list[dict]:
    """Fetch recent threat log entries, newest first."""
    db = get_db()
    query = {}
    if verdict_filter:
        query["verdict"] = verdict_filter

    cursor = db.threats.find(query, {"_id": 1, "verdict": 1, "confidence": 1,
                                      "detection_method": 1, "source": 1,
                                      "matched_patterns": 1, "judge_reason": 1,
                                      "timestamp": 1, "tool_name": 1})\
                        .sort("timestamp", -1)\
                        .limit(limit)

    threats = []
    async for doc in cursor:
        doc["_id"] = str(doc["_id"])
        threats.append(doc)
    return threats


async def get_stats() -> dict:
    """Aggregate stats for the metrics endpoint."""
    db = get_db()
    pipeline = [
        {"$group": {"_id": "$verdict", "count": {"$sum": 1}}}
    ]
    cursor = db.threats.aggregate(pipeline)
    counts = {}
    async for doc in cursor:
        counts[doc["_id"]] = doc["count"]

    return {
        "total_threats_logged": sum(counts.values()),
        "blocked": counts.get("blocked", 0),
        "flagged": counts.get("flagged", 0),
    }
