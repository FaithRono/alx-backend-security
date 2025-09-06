"""
Simple test command to verify basic Django setup
"""
from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = 'Test basic Django setup'

    def handle(self, *args, **options):
        self.stdout.write("✅ Django is working correctly!")
        
        # Test model imports
        try:
            from ip_tracking.models import RequestLog, BlockedIP
            self.stdout.write("✅ Models imported successfully")
        except Exception as e:
            self.stdout.write(f"❌ Model import error: {e}")
            
        # Test basic functionality
        try:
            from django.contrib.auth.models import User
            user_count = User.objects.count()
            self.stdout.write(f"✅ Database connection working (users: {user_count})")
        except Exception as e:
            self.stdout.write(f"❌ Database error: {e}")
            
        self.stdout.write("🎉 Basic setup test complete!")
