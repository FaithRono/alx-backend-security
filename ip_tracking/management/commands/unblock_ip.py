"""
Django management command to unblock IP addresses.

Usage:
    python manage.py unblock_ip 192.168.1.1
    python manage.py unblock_ip --all-expired
"""

from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone
import ipaddress
from ip_tracking.models import BlockedIP


class Command(BaseCommand):
    help = 'Unblock an IP address or clean up expired blocks'

    def add_arguments(self, parser):
        parser.add_argument(
            'ip_address',
            type=str,
            nargs='?',
            help='The IP address to unblock'
        )
        
        parser.add_argument(
            '--all-expired',
            action='store_true',
            help='Remove all expired IP blocks'
        )
        
        parser.add_argument(
            '--force',
            action='store_true',
            help='Force unblock without confirmation'
        )

    def handle(self, *args, **options):
        if options['all_expired']:
            self.cleanup_expired_blocks()
            return
            
        ip_address = options['ip_address']
        if not ip_address:
            raise CommandError("You must provide an IP address or use --all-expired")
        
        # Validate IP address
        try:
            ipaddress.ip_address(ip_address)
        except ValueError:
            raise CommandError(f"'{ip_address}' is not a valid IP address")
        
        # Find the blocked IP
        try:
            blocked_ip = BlockedIP.objects.get(ip_address=ip_address, is_active=True)
        except BlockedIP.DoesNotExist:
            self.stdout.write(
                self.style.WARNING(f"IP {ip_address} is not currently blocked")
            )
            return
        
        # Confirm unblock
        if not options['force']:
            self.stdout.write(f"IP: {blocked_ip.ip_address}")
            self.stdout.write(f"Reason: {blocked_ip.reason}")
            self.stdout.write(f"Blocked at: {blocked_ip.blocked_at}")
            self.stdout.write(f"Blocked by: {blocked_ip.blocked_by}")
            
            if input(f"Are you sure you want to unblock {ip_address}? (y/N): ").lower() != 'y':
                self.stdout.write("Operation cancelled.")
                return
        
        # Unblock the IP
        blocked_ip.is_active = False
        blocked_ip.save()
        
        # Clear cache
        from django.core.cache import cache
        cache_key = f"blocked_ip:{ip_address}"
        cache.delete(cache_key)
        
        self.stdout.write(
            self.style.SUCCESS(f"Successfully unblocked IP {ip_address}")
        )

    def cleanup_expired_blocks(self):
        """Remove all expired IP blocks."""
        now = timezone.now()
        expired_blocks = BlockedIP.objects.filter(
            is_active=True,
            expires_at__lt=now
        )
        
        count = expired_blocks.count()
        if count == 0:
            self.stdout.write("No expired blocks found.")
            return
        
        self.stdout.write(f"Found {count} expired blocks.")
        
        if input(f"Remove {count} expired blocks? (y/N): ").lower() == 'y':
            expired_blocks.update(is_active=False)
            
            # Clear cache for expired IPs
            from django.core.cache import cache
            for block in expired_blocks:
                cache_key = f"blocked_ip:{block.ip_address}"
                cache.delete(cache_key)
            
            self.stdout.write(
                self.style.SUCCESS(f"Successfully removed {count} expired blocks")
            )
        else:
            self.stdout.write("Operation cancelled.")
