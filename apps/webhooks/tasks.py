"""Celery tasks for webhook execution, DB-backed dispatch, and lease recovery."""

from __future__ import annotations

import logging

from celery import shared_task

from .services import dispatch_due_deliveries, execute_delivery, recover_expired_leases

logger = logging.getLogger(__name__)


@shared_task(bind=True, ignore_result=True, max_retries=0)
def execute_delivery_task(self, delivery_id: str) -> str:
    """Execute one delivery attempt. Retries are scheduled durably in PostgreSQL."""
    worker_id = getattr(self.request, "hostname", None) or "celery-worker"
    outcome = execute_delivery(delivery_id, worker_id=worker_id)
    logger.debug("execute_delivery_task delivery=%s outcome=%s", delivery_id, outcome)
    return outcome


@shared_task(ignore_result=True)
def dispatch_pending_deliveries() -> int:
    """Periodic Beat task: recover undispatched deliveries and dispatch due retries."""
    count = dispatch_due_deliveries()
    if count:
        logger.info("Beat dispatcher enqueued %d due delivery task(s).", count)
    return count


@shared_task(ignore_result=True)
def recover_stale_leases() -> int:
    """Periodic Beat task: recover deliveries whose worker lease expired."""
    count = recover_expired_leases()
    if count:
        logger.warning("Beat lease recovery reclaimed %d abandoned delivery(ies).", count)
    return count
