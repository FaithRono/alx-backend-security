"""
IP Tracking Models

This module contains all the database models for IP tracking, blacklisting,
geolocation analytics, and anomaly detection.
"""

from django.db import models
from django.utils import timezone
from django.core.validators import validate_ipv46_address
from django.conf import settings
import hashlib


class RequestLog(models.Model):
    """
    Model to store request logs with IP address, timestamp, path, and geolocation data.
    """
    ip_address = models.GenericIPAddressField(
        help_text="IP address of the client making the request"
    )
    timestamp = models.DateTimeField(
        default=timezone.now,
        help_text="When the request was made",
        db_index=True
    )
    path = models.CharField(
        max_length=500,
        help_text="URL path that was requested"
    )
    user_agent = models.TextField(
        blank=True,
        null=True,
        help_text="User agent string from the request"
    )
    method = models.CharField(
        max_length=10,
        default='GET',
        help_text="HTTP method used"
    )
    status_code = models.IntegerField(
        null=True,
        blank=True,
        help_text="HTTP status code returned"
    )
    
    # Geolocation fields (Task 2)
    country = models.CharField(
        max_length=100,
        blank=True,
        null=True,
        help_text="Country based on IP geolocation"
    )
    city = models.CharField(
        max_length=100,
        blank=True,
        null=True,
        help_text="City based on IP geolocation"
    )
    latitude = models.FloatField(
        blank=True,
        null=True,
        help_text="Latitude coordinate"
    )
    longitude = models.FloatField(
        blank=True,
        null=True,
        help_text="Longitude coordinate"
    )
    
    # Privacy and compliance fields
    anonymized_ip = models.CharField(
        max_length=45,
        blank=True,
        null=True,
        help_text="Anonymized IP address for privacy compliance"
    )
    
    class Meta:
        ordering = ['-timestamp']
        indexes = [
            models.Index(fields=['ip_address', 'timestamp']),
            models.Index(fields=['path', 'timestamp']),
            models.Index(fields=['country']),
            models.Index(fields=['timestamp']),
        ]
        verbose_name = "Request Log"
        verbose_name_plural = "Request Logs"

    def __str__(self):
        return f"{self.ip_address} - {self.path} - {self.timestamp}"

    def save(self, *args, **kwargs):
        """Override save to automatically anonymize IP if enabled."""
        if getattr(settings, 'IP_TRACKING', {}).get('PRIVACY_ANONYMIZE_IPS', True):
            self.anonymized_ip = self.anonymize_ip(self.ip_address)
        super().save(*args, **kwargs)

    @staticmethod
    def anonymize_ip(ip_address):
        """
        Anonymize IP address by zeroing out the last octet for IPv4
        or the last 80 bits for IPv6.
        """
        try:
            if ':' in ip_address:  # IPv6
                # For IPv6, anonymize the last 80 bits (keep first 48 bits)
                parts = ip_address.split(':')
                if len(parts) >= 3:
                    return ':'.join(parts[:3]) + ':0000:0000:0000:0000'
            else:  # IPv4
                # For IPv4, zero out the last octet
                parts = ip_address.split('.')
                if len(parts) == 4:
                    return '.'.join(parts[:3]) + '.0'
            return ip_address
        except Exception:
            return ip_address


class BlockedIP(models.Model):
    """
    Model to store blacklisted IP addresses that should be blocked.
    """
    ip_address = models.GenericIPAddressField(
        unique=True,
        validators=[validate_ipv46_address],
        help_text="IP address to block"
    )
    reason = models.CharField(
        max_length=255,
        blank=True,
        null=True,
        help_text="Reason for blocking this IP"
    )
    blocked_at = models.DateTimeField(
        default=timezone.now,
        help_text="When this IP was blocked"
    )
    blocked_by = models.CharField(
        max_length=100,
        blank=True,
        null=True,
        help_text="Who or what system blocked this IP"
    )
    is_active = models.BooleanField(
        default=True,
        help_text="Whether this block is currently active"
    )
    expires_at = models.DateTimeField(
        blank=True,
        null=True,
        help_text="When this block expires (null for permanent)"
    )

    class Meta:
        ordering = ['-blocked_at']
        indexes = [
            models.Index(fields=['ip_address', 'is_active']),
            models.Index(fields=['blocked_at']),
        ]
        verbose_name = "Blocked IP"
        verbose_name_plural = "Blocked IPs"

    def __str__(self):
        status = "Active" if self.is_active else "Inactive"
        return f"{self.ip_address} ({status})"

    def is_expired(self):
        """Check if this block has expired."""
        if not self.expires_at:
            return False
        return timezone.now() > self.expires_at

    @classmethod
    def is_blocked(cls, ip_address):
        """Check if an IP address is currently blocked."""
        now = timezone.now()
        return cls.objects.filter(
            ip_address=ip_address,
            is_active=True
        ).filter(
            models.Q(expires_at__isnull=True) | models.Q(expires_at__gt=now)
        ).exists()


class SuspiciousIP(models.Model):
    """
    Model to store IPs flagged as suspicious by anomaly detection.
    """
    REASON_CHOICES = [
        ('HIGH_FREQUENCY', 'High request frequency'),
        ('SENSITIVE_ACCESS', 'Accessing sensitive endpoints'),
        ('UNUSUAL_PATTERN', 'Unusual access pattern'),
        ('GEOGRAPHIC_ANOMALY', 'Geographic anomaly'),
        ('USER_AGENT_ANOMALY', 'Suspicious user agent'),
        ('MANUAL_FLAG', 'Manually flagged'),
    ]

    ip_address = models.GenericIPAddressField(
        help_text="IP address flagged as suspicious"
    )
    reason = models.CharField(
        max_length=50,
        choices=REASON_CHOICES,
        help_text="Reason for flagging as suspicious"
    )
    detected_at = models.DateTimeField(
        default=timezone.now,
        help_text="When this suspicious activity was detected"
    )
    request_count = models.IntegerField(
        default=0,
        help_text="Number of requests that triggered the detection"
    )
    details = models.JSONField(
        default=dict,
        blank=True,
        help_text="Additional details about the suspicious activity"
    )
    severity = models.CharField(
        max_length=20,
        choices=[
            ('LOW', 'Low'),
            ('MEDIUM', 'Medium'),
            ('HIGH', 'High'),
            ('CRITICAL', 'Critical'),
        ],
        default='MEDIUM',
        help_text="Severity level of the suspicious activity"
    )
    is_resolved = models.BooleanField(
        default=False,
        help_text="Whether this issue has been resolved"
    )
    resolved_at = models.DateTimeField(
        blank=True,
        null=True,
        help_text="When this issue was resolved"
    )
    resolved_by = models.CharField(
        max_length=100,
        blank=True,
        null=True,
        help_text="Who resolved this issue"
    )

    class Meta:
        ordering = ['-detected_at']
        indexes = [
            models.Index(fields=['ip_address', 'detected_at']),
            models.Index(fields=['reason', 'severity']),
            models.Index(fields=['is_resolved']),
        ]
        verbose_name = "Suspicious IP"
        verbose_name_plural = "Suspicious IPs"

    def __str__(self):
        return f"{self.ip_address} - {self.get_reason_display()} ({self.severity})"

    def resolve(self, resolved_by=None):
        """Mark this suspicious activity as resolved."""
        self.is_resolved = True
        self.resolved_at = timezone.now()
        self.resolved_by = resolved_by
        self.save()


class GeolocationCache(models.Model):
    """
    Model to cache geolocation data for IP addresses to reduce API calls.
    """
    ip_address = models.GenericIPAddressField(
        unique=True,
        help_text="IP address for which geolocation is cached"
    )
    country = models.CharField(
        max_length=100,
        blank=True,
        null=True,
        help_text="Country name"
    )
    country_code = models.CharField(
        max_length=2,
        blank=True,
        null=True,
        help_text="ISO country code"
    )
    city = models.CharField(
        max_length=100,
        blank=True,
        null=True,
        help_text="City name"
    )
    latitude = models.FloatField(
        blank=True,
        null=True,
        help_text="Latitude coordinate"
    )
    longitude = models.FloatField(
        blank=True,
        null=True,
        help_text="Longitude coordinate"
    )
    time_zone = models.CharField(
        max_length=50,
        blank=True,
        null=True,
        help_text="Timezone"
    )
    isp = models.CharField(
        max_length=255,
        blank=True,
        null=True,
        help_text="Internet Service Provider"
    )
    cached_at = models.DateTimeField(
        default=timezone.now,
        help_text="When this data was cached"
    )
    expires_at = models.DateTimeField(
        help_text="When this cache entry expires"
    )

    class Meta:
        ordering = ['-cached_at']
        indexes = [
            models.Index(fields=['ip_address']),
            models.Index(fields=['expires_at']),
        ]
        verbose_name = "Geolocation Cache"
        verbose_name_plural = "Geolocation Cache"

    def __str__(self):
        return f"{self.ip_address} - {self.country}, {self.city}"

    def is_expired(self):
        """Check if this cache entry has expired."""
        return timezone.now() > self.expires_at

    @classmethod
    def get_geolocation(cls, ip_address):
        """Get cached geolocation data for an IP address."""
        try:
            cache_entry = cls.objects.get(ip_address=ip_address)
            if not cache_entry.is_expired():
                return {
                    'country': cache_entry.country,
                    'city': cache_entry.city,
                    'latitude': cache_entry.latitude,
                    'longitude': cache_entry.longitude,
                    'timezone': cache_entry.time_zone,
                    'isp': cache_entry.isp,
                }
        except cls.DoesNotExist:
            pass
        return None


class RateLimitLog(models.Model):
    """
    Model to log rate limiting events for monitoring and analytics.
    """
    ip_address = models.GenericIPAddressField(
        help_text="IP address that was rate limited"
    )
    endpoint = models.CharField(
        max_length=500,
        help_text="Endpoint that was rate limited"
    )
    limit_type = models.CharField(
        max_length=50,
        choices=[
            ('AUTHENTICATED', 'Authenticated user limit'),
            ('ANONYMOUS', 'Anonymous user limit'),
            ('API', 'API rate limit'),
            ('CUSTOM', 'Custom rate limit'),
        ],
        help_text="Type of rate limit that was triggered"
    )
    occurred_at = models.DateTimeField(
        default=timezone.now,
        help_text="When the rate limit was triggered"
    )
    user_agent = models.TextField(
        blank=True,
        null=True,
        help_text="User agent of the rate-limited request"
    )

    class Meta:
        ordering = ['-occurred_at']
        indexes = [
            models.Index(fields=['ip_address', 'occurred_at']),
            models.Index(fields=['endpoint', 'occurred_at']),
        ]
        verbose_name = "Rate Limit Log"
        verbose_name_plural = "Rate Limit Logs"

    def __str__(self):
        return f"{self.ip_address} - {self.endpoint} - {self.occurred_at}"
