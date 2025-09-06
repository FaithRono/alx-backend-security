"""
IP Tracking Django App Configuration
"""
from django.apps import AppConfig


class IpTrackingConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'ip_tracking'
    verbose_name = 'IP Tracking and Security'

    def ready(self):
        """Initialize the app when Django starts."""
        try:
            import ip_tracking.signals  # noqa
        except ImportError:
            # Signals might not be available during initial setup
            pass
