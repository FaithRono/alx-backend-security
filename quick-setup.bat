@echo off
REM Quick setup script for IP Tracking Security (Windows)

echo 🚀 Quick Setup for IP Tracking Security...

REM Check if virtual environment exists
if not exist "venv" (
    echo 📦 Creating virtual environment...
    python -m venv venv
)

REM Activate virtual environment
echo 🔧 Activating virtual environment...
call venv\Scripts\activate.bat

REM Check if Django is installed
python -c "import django" 2>nul
if errorlevel 1 (
    echo 📋 Installing core dependencies...
    pip install Django>=4.2.0
    pip install django-ipware>=5.0.0
    pip install django-ratelimit>=3.0.1
    pip install requests>=2.31.0
)

REM Test Django setup
echo 🧪 Testing Django configuration...
python manage.py check --deploy

REM Create migrations
echo 🗄️ Setting up database...
python manage.py makemigrations
python manage.py makemigrations ip_tracking
python manage.py migrate

REM Test basic functionality
echo ✅ Testing basic functionality...
python manage.py test_setup

echo.
echo 🎉 Basic setup complete!
echo.
echo 👤 Create a superuser account:
echo    python manage.py createsuperuser
echo.
echo 🚀 Start the server:
echo    python manage.py runserver
echo.
echo 🌐 Then visit: http://localhost:8000

pause
