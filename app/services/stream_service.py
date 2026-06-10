from collections import deque
from datetime import datetime


_STREAM_BUFFER = deque(maxlen=25)


def publish_event(event: dict):
    _STREAM_BUFFER.appendleft(
        {
            "timestamp": datetime.utcnow().isoformat(),
            "transport": "in-memory demo stream",
            "event": event,
        }
    )


def stream_status() -> dict:
    return {
        "kafka_ready": False,
        "redis_streams_ready": False,
        "demo_stream_active": True,
        "buffered_events": len(_STREAM_BUFFER),
        "transports": ["Kafka (architecture hook)", "Redis Streams (architecture hook)", "In-memory demo stream"],
    }


def recent_stream_events(limit: int = 6) -> list:
    return list(_STREAM_BUFFER)[:limit]
