# Manual Installation Guide

## Step 1: Create and Activate Virtual Environment

```bash
# Create virtual environment
python -m venv venv

# Activate virtual environment
# Windows:
venv\Scripts\activate
# Linux/Mac:
source venv/bin/activate
```

## Step 2: Install Dependencies One by One

```bash
# Core Django
pip install Django==4.2.7

# IP detection
pip install django-ipware==5.0.2

# Rate limiting
pip install django-ratelimit==3.0.1

# HTTP requests
pip install requests==2.31.0

# Optional: For advanced features later
# pip install celery==5.3.4
# pip install redis==5.0.1
# pip install scikit-learn==1.3.2
```

## Step 3: Setup Database

```bash
# Check Django setup
python manage.py check

# Create migrations
python manage.py makemigrations
python manage.py makemigrations ip_tracking
python manage.py migrate

# Test setup
python manage.py test_setup
```

## Step 4: Create Admin User

```bash
python manage.py createsuperuser
```

## Step 5: Start Server

```bash
python manage.py runserver
```

Visit: http://localhost:8000

## Troubleshooting

If you get import errors:
1. Make sure virtual environment is activated
2. Install dependencies one by one
3. Run `python manage.py check` to verify setup
4. Check TROUBLESHOOTING.md for more help
