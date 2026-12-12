"""Celery worker entrypoint. Run: celery -A celery_app.celery_app worker --loglevel=INFO"""
import os
try:
    from celery import Celery
except ImportError as exc:
    raise RuntimeError("Install Celery to run background workers: pip install celery") from exc
celery_app = Celery("a_jent", broker=os.getenv("CELERY_BROKER_URL", "redis://localhost:6379/1"), backend=os.getenv("CELERY_RESULT_BACKEND", "redis://localhost:6379/2"))
celery_app.conf.update(task_serializer="json", result_serializer="json", accept_content=["json"], timezone="UTC", task_track_started=True, task_acks_late=True, worker_prefetch_multiplier=1)
