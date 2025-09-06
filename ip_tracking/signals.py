"""
Django signals for IP tracking events.
"""

from django.db.models.signals import post_save, post_delete
from django.dispatch import receiver
from django.core.cache import cache
from django.utils import timezone
import logging

from .models import BlockedIP, SuspiciousIP, RequestLog

logger = logging.getLogger('ip_tracking')


@receiver(post_save, sender=BlockedIP)
def clear_blocked_ip_cache(sender, instance, **kwargs):
    """Clear cache when a blocked IP is saved."""
    cache_key = f"blocked_ip:{instance.ip_address}"
    cache.delete(cache_key)
    logger.info(f"Cleared cache for blocked IP: {instance.ip_address}")


@receiver(post_delete, sender=BlockedIP)
def clear_blocked_ip_cache_on_delete(sender, instance, **kwargs):
    """Clear cache when a blocked IP is deleted."""
    cache_key = f"blocked_ip:{instance.ip_address}"
    cache.delete(cache_key)
    logger.info(f"Cleared cache for unblocked IP: {instance.ip_address}")


@receiver(post_save, sender=SuspiciousIP)
def log_suspicious_activity(sender, instance, created, **kwargs):
    """Log when suspicious activity is detected."""
    if created:
        logger.warning(
            f"Suspicious activity detected: {instance.ip_address} - "
            f"{instance.get_reason_display()} ({instance.severity})"
        )


@receiver(post_save, sender=RequestLog)
def update_request_statistics(sender, instance, created, **kwargs):
    """Update request statistics when a new log is created."""
    if created:
        # You could implement real-time statistics updates here
        # For example, update Redis counters or trigger notifications
        pass
