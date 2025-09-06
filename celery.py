"""
Celery configuration for IP tracking project.
"""

import os
from celery import Celery
from django.conf import settings

# Set the default Django settings module for the 'celery' program.
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'ip_security.settings')

app = Celery('ip_security')

# Using a string here means the worker doesn't have to serialize
# the configuration object to child processes.
app.config_from_object('django.conf:settings', namespace='CELERY')

# Load task modules from all registered Django apps.
app.autodiscover_tasks()

# Celery Beat Schedule for periodic tasks
app.conf.beat_schedule = {
    'detect-ip-anomalies': {
        'task': 'ip_tracking.tasks.detect_ip_anomalies',
        'schedule': 3600.0,  # Run every hour
    },
    'cleanup-old-data': {
        'task': 'ip_tracking.tasks.cleanup_old_data',
        'schedule': 86400.0,  # Run daily
    },
    'generate-security-report': {
        'task': 'ip_tracking.tasks.generate_security_report',
        'schedule': 604800.0,  # Run weekly
    },
}

app.conf.timezone = 'UTC'


@app.task(bind=True)
def debug_task(self):
    print(f'Request: {self.request!r}')
