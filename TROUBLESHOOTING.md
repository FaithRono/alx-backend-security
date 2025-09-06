# IP Tracking Setup Troubleshooting Guide

## Issue: ModuleNotFoundError: No module named 'ip_security.celery'

This error occurs during initial Django setup. Here's how to fix it:

### Quick Fix Steps:

1. **First, test basic Django functionality:**
   ```bash
   # Activate virtual environment
   venv\Scripts\activate  # Windows
   # source venv/bin/activate  # Linux/Mac
   
   # Test basic Django setup
   python manage.py test_setup
   ```

2. **Run migrations step by step:**
   ```bash
   # Create initial migrations
   python manage.py makemigrations
   
   # Create IP tracking migrations
   python manage.py makemigrations ip_tracking
   
   # Apply migrations
   python manage.py migrate
   ```

3. **Create superuser:**
   ```bash
   python manage.py createsuperuser
   ```

4. **Test the server:**
   ```bash
   python manage.py runserver
   ```

### Alternative Manual Setup:

If the automated setup script fails, follow these manual steps:

1. **Create virtual environment:**
   ```bash
   python -m venv venv
   venv\Scripts\activate  # Windows
   ```

2. **Install core dependencies first:**
   ```bash
   pip install Django>=4.2.0
   pip install django-ipware>=5.0.0
   pip install django-ratelimit>=3.0.1
   ```

3. **Test basic Django:**
   ```bash
   python manage.py check
   ```

4. **Install remaining dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

5. **Setup database:**
   ```bash
   python manage.py makemigrations
   python manage.py makemigrations ip_tracking
   python manage.py migrate
   python manage.py createsuperuser
   ```

### Common Issues and Solutions:

#### 1. Celery Import Error
- **Problem:** `ModuleNotFoundError: No module named 'ip_security.celery'`
- **Solution:** The celery.py import is now optional. The basic Django app will work without Celery.

#### 2. Redis Connection Error
- **Problem:** Can't connect to Redis
- **Solution:** The app now uses local memory cache by default. Redis is optional for advanced features.

#### 3. Import Errors in Utils
- **Problem:** Circular imports or missing dependencies
- **Solution:** All imports are now wrapped in try/except blocks for graceful fallbacks.

### Verify Installation:

1. **Check if Django works:**
   ```bash
   python manage.py test_setup
   ```

2. **Access the web interface:**
   ```bash
   python manage.py runserver
   # Visit: http://localhost:8000
   ```

3. **Check admin interface:**
   ```bash
   # Visit: http://localhost:8000/admin
   # Login with your superuser credentials
   ```

### Enable Advanced Features Later:

Once basic setup works, you can enable advanced features:

1. **Install and setup Redis:**
   ```bash
   # Windows (Chocolatey)
   choco install redis-64
   redis-server
   
   # Linux
   sudo apt-get install redis-server
   sudo systemctl start redis-server
   ```

2. **Update settings.py to use Redis cache:**
   ```python
   CACHES = {
       'default': {
           'BACKEND': 'django.core.cache.backends.redis.RedisCache',
           'LOCATION': 'redis://127.0.0.1:6379/1',
       }
   }
   ```

3. **Enable Celery configuration in settings.py**

4. **Start Celery workers:**
   ```bash
   celery -A ip_security worker --loglevel=info --pool=solo  # Windows
   celery -A ip_security worker --loglevel=info  # Linux/Mac
   celery -A ip_security beat --loglevel=info
   ```

### Contact Support:

If you continue to have issues:
1. Check the GitHub issues page
2. Make sure you're using Python 3.8+
3. Ensure virtual environment is activated
4. Check that all dependencies are installed correctly

The basic IP tracking functionality will work without Redis or Celery. Advanced features like anomaly detection and background tasks require these additional services.
