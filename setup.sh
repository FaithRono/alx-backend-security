#!/bin/bash

# IP Tracking Security Setup Script

echo "🚀 Setting up IP Tracking Security System..."

# Create virtual environment
echo "📦 Creating virtual environment..."
python -m venv venv

# Activate virtual environment
echo "🔧 Activating virtual environment..."
if [[ "$OSTYPE" == "msys" ]] || [[ "$OSTYPE" == "win32" ]]; then
    source venv/Scripts/activate
else
    source venv/bin/activate
fi

# Install dependencies
echo "📋 Installing Python dependencies..."
pip install -r requirements.txt

# Run migrations
echo "🗄️ Setting up database..."
python manage.py makemigrations
python manage.py makemigrations ip_tracking
python manage.py migrate

# Create superuser
echo "👤 Creating superuser account..."
echo "Please create an admin user for the system:"
python manage.py createsuperuser

# Create logs directory
echo "📁 Creating logs directory..."
mkdir -p logs

echo "✅ Setup complete!"
echo ""
echo "🏃‍♂️ To start the system:"
echo "1. Activate virtual environment:"
if [[ "$OSTYPE" == "msys" ]] || [[ "$OSTYPE" == "win32" ]]; then
    echo "   venv\\Scripts\\activate"
else
    echo "   source venv/bin/activate"
fi
echo "2. Start Redis server (if not running)"
echo "3. Start Django server: python manage.py runserver"
echo "4. Start Celery worker: celery -A ip_security worker --loglevel=info"
echo "5. Start Celery beat: celery -A ip_security beat --loglevel=info"
echo ""
echo "🌐 Access the application at: http://localhost:8000"
echo "🔧 Access Django admin at: http://localhost:8000/admin"
