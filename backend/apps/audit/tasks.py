import logging

from celery import shared_task

from .service import record, verify_chain

log = logging.getLogger(__name__)


@shared_task
def verify_chain_task():
    result = verify_chain()
    if not result["valid"]:
        log.error("AUDIT CHAIN BROKEN: %s", result)
        record(None, "audit.chain_broken", details=result)
    return result
