"""
WSGI config for IP security project.
"""

import os
from django.core.wsgi import get_wsgi_application

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'ip_security.settings')

application = get_wsgi_application()
