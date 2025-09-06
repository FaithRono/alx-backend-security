"""
Test script to validate IP tracking system functionality.
Run this after setup to ensure everything is working correctly.
"""

import os
import sys
import django
from django.test import TestCase, Client
from django.contrib.auth.models import User
from django.utils import timezone
from datetime import timedelta

# Setup Django environment
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'ip_security.settings')
django.setup()

from ip_tracking.models import RequestLog, BlockedIP, SuspiciousIP
from ip_tracking.utils import calculate_risk_score, get_geolocation_data


def test_basic_functionality():
    """Test basic system functionality."""
    print("🧪 Testing IP Tracking System...")
    
    # Test 1: Create test request log
    print("1. Testing request logging...")
    log = RequestLog.objects.create(
        ip_address='192.168.1.100',
        path='/test/',
        method='GET',
        status_code=200
    )
    assert log.id is not None
    print("   ✅ Request logging works")
    
    # Test 2: IP blocking functionality
    print("2. Testing IP blocking...")
    blocked_ip = BlockedIP.objects.create(
        ip_address='192.168.1.101',
        reason='Test block'
    )
    assert BlockedIP.is_blocked('192.168.1.101') == True
    assert BlockedIP.is_blocked('192.168.1.102') == False
    print("   ✅ IP blocking works")
    
    # Test 3: Suspicious IP detection
    print("3. Testing suspicious IP logging...")
    suspicious = SuspiciousIP.objects.create(
        ip_address='192.168.1.102',
        reason='HIGH_FREQUENCY',
        severity='HIGH'
    )
    assert suspicious.id is not None
    print("   ✅ Suspicious IP logging works")
    
    # Test 4: Risk score calculation
    print("4. Testing risk score calculation...")
    risk_score = calculate_risk_score('192.168.1.100')
    assert 0 <= risk_score <= 1
    print(f"   ✅ Risk score calculation works (score: {risk_score})")
    
    # Test 5: Web interface
    print("5. Testing web interface...")
    client = Client()
    response = client.get('/')
    assert response.status_code == 200
    print("   ✅ Web interface accessible")
    
    # Test 6: Health check endpoint
    print("6. Testing health check...")
    response = client.get('/health/')
    assert response.status_code == 200
    print("   ✅ Health check works")
    
    print("\n🎉 All tests passed! The system is working correctly.")
    
    # Cleanup test data
    RequestLog.objects.filter(ip_address__startswith='192.168.1.').delete()
    BlockedIP.objects.filter(ip_address__startswith='192.168.1.').delete()
    SuspiciousIP.objects.filter(ip_address__startswith='192.168.1.').delete()
    print("🧹 Test data cleaned up")


def test_geolocation():
    """Test geolocation functionality."""
    print("\n🌍 Testing geolocation functionality...")
    
    # Test with a known public IP (Google DNS)
    geo_data = get_geolocation_data('8.8.8.8')
    if geo_data:
        print(f"   ✅ Geolocation works: {geo_data.get('country', 'Unknown')}")
    else:
        print("   ⚠️ Geolocation not available (this is normal without API keys)")


def check_system_status():
    """Check overall system status."""
    print("\n📊 System Status Check:")
    
    # Check database
    try:
        total_logs = RequestLog.objects.count()
        print(f"   📝 Total request logs: {total_logs}")
        
        blocked_count = BlockedIP.objects.filter(is_active=True).count()
        print(f"   🛡️ Active blocked IPs: {blocked_count}")
        
        suspicious_count = SuspiciousIP.objects.filter(is_resolved=False).count()
        print(f"   🚨 Unresolved suspicious IPs: {suspicious_count}")
        
    except Exception as e:
        print(f"   ❌ Database error: {e}")
    
    # Check Redis connection
    try:
        from django.core.cache import cache
        cache.set('test_key', 'test_value', 30)
        if cache.get('test_key') == 'test_value':
            print("   ✅ Redis cache working")
        else:
            print("   ❌ Redis cache not working")
    except Exception as e:
        print(f"   ⚠️ Redis issue: {e}")


if __name__ == '__main__':
    try:
        test_basic_functionality()
        test_geolocation()
        check_system_status()
        
        print("\n🚀 System validation complete!")
        print("💡 Next steps:")
        print("   1. Start the Django server: python manage.py runserver")
        print("   2. Start Celery worker: celery -A ip_security worker --loglevel=info")
        print("   3. Start Celery beat: celery -A ip_security beat --loglevel=info")
        print("   4. Visit http://localhost:8000 to access the application")
        
    except Exception as e:
        print(f"❌ Test failed: {e}")
        sys.exit(1)
