@echo off
REM IP Tracking Security Setup Script for Windows

echo 🚀 Setting up IP Tracking Security System...

REM Create virtual environment
echo 📦 Creating virtual environment...
python -m venv venv

REM Activate virtual environment
echo 🔧 Activating virtual environment...
call venv\Scripts\activate.bat

REM Install dependencies
echo 📋 Installing Python dependencies...
pip install -r requirements.txt

REM Run migrations
echo 🗄️ Setting up database...
python manage.py makemigrations
python manage.py makemigrations ip_tracking
python manage.py migrate

REM Create superuser
echo 👤 Creating superuser account...
echo Please create an admin user for the system:
python manage.py createsuperuser

REM Create logs directory
echo 📁 Creating logs directory...
if not exist logs mkdir logs

echo ✅ Setup complete!
echo.
echo 🏃‍♂️ To start the system:
echo 1. Activate virtual environment: venv\Scripts\activate
echo 2. Start Redis server (if not running)
echo 3. Start Django server: python manage.py runserver
echo 4. Start Celery worker: celery -A ip_security worker --loglevel=info --pool=solo
echo 5. Start Celery beat: celery -A ip_security beat --loglevel=info
echo.
echo 🌐 Access the application at: http://localhost:8000
echo 🔧 Access Django admin at: http://localhost:8000/admin

pause
