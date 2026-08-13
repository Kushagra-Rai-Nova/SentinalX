"""
Celery worker foundation for background event processing.
"""

from celery import Celery

from app.config import get_settings

settings = get_settings()

celery_app = Celery(
    "sentinelx",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_BROKER_URL,
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_acks_late=True,
)


@celery_app.task(bind=True, max_retries=3, default_retry_delay=60)
def process_bulk_events(self, events: list[dict]) -> dict:
    """
    Process a batch of events in the background.
    This is a foundation task - the actual implementation
    will be expanded in later phases for correlation, enrichment, etc.
    """
    from sqlalchemy.orm import Session

    from app.database import sync_engine
    from app.models.event import SecurityEvent

    count = 0
    errors = []
    session = Session(bind=sync_engine)
    try:
        for raw in events:
            try:
                from app.engines.normalizer import normalizer

                normalized = normalizer.normalize(raw)
                event = SecurityEvent(
                    timestamp=normalized.timestamp,
                    event_type=normalized.event_type,
                    source=normalized.source,
                    hostname=normalized.hostname,
                    source_ip=normalized.source_ip,
                    destination_ip=normalized.destination_ip,
                    source_port=normalized.source_port,
                    destination_port=normalized.destination_port,
                    username=normalized.username,
                    process_name=normalized.process_name,
                    process_command_line=normalized.process_command_line,
                    parent_process=normalized.parent_process,
                    file_hash=normalized.file_hash,
                    domain=normalized.domain,
                    url=normalized.url,
                    action=normalized.action,
                    status=normalized.status,
                    severity=normalized.severity,
                    raw_event=normalized.raw_event,
                    normalized_event=normalized.metadata,
                    is_simulated=normalized.is_simulated,
                    event_metadata=raw.get("metadata", {}),
                )
                session.add(event)
                session.flush()
                count += 1
            except Exception as e:
                errors.append({"event": raw.get("event_type", "unknown"), "error": str(e)})
        session.commit()
    except Exception as e:
        session.rollback()
        raise self.retry(exc=e)
    finally:
        session.close()
    return {"processed": count, "errors": errors}
