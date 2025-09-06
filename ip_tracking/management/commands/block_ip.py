"""
Django management command to block IP addresses.

Usage:
    python manage.py block_ip 192.168.1.1 --reason "Suspicious activity"
    python manage.py block_ip 10.0.0.1 --permanent
    python manage.py block_ip 172.16.0.1 --expires-in-hours 24
"""

from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone
from datetime import timedelta
import ipaddress
from ip_tracking.models import BlockedIP


class Command(BaseCommand):
    help = 'Block an IP address from accessing the application'

    def add_arguments(self, parser):
        parser.add_argument(
            'ip_address',
            type=str,
            help='The IP address to block'
        )
        
        parser.add_argument(
            '--reason',
            type=str,
            default='Manual block',
            help='Reason for blocking this IP address'
        )
        
        parser.add_argument(
            '--permanent',
            action='store_true',
            help='Block the IP permanently (default behavior)'
        )
        
        parser.add_argument(
            '--expires-in-hours',
            type=int,
            help='Number of hours after which the block expires'
        )
        
        parser.add_argument(
            '--expires-in-days',
            type=int,
            help='Number of days after which the block expires'
        )
        
        parser.add_argument(
            '--blocked-by',
            type=str,
            default='management_command',
            help='Who or what system is blocking this IP'
        )

    def handle(self, *args, **options):
        ip_address = options['ip_address']
        reason = options['reason']
        blocked_by = options['blocked_by']
        
        # Validate IP address
        try:
            ipaddress.ip_address(ip_address)
        except ValueError:
            raise CommandError(f"'{ip_address}' is not a valid IP address")
        
        # Calculate expiration time
        expires_at = None
        if options['expires_in_hours']:
            expires_at = timezone.now() + timedelta(hours=options['expires_in_hours'])
        elif options['expires_in_days']:
            expires_at = timezone.now() + timedelta(days=options['expires_in_days'])
        
        # Check if IP is already blocked
        try:
            existing_block = BlockedIP.objects.get(ip_address=ip_address)
            if existing_block.is_active and not existing_block.is_expired():
                self.stdout.write(
                    self.style.WARNING(
                        f"IP {ip_address} is already blocked. "
                        f"Reason: {existing_block.reason}"
                    )
                )
                
                # Ask user if they want to update the existing block
                if input("Do you want to update the existing block? (y/N): ").lower() == 'y':
                    existing_block.reason = reason
                    existing_block.blocked_by = blocked_by
                    existing_block.expires_at = expires_at
                    existing_block.blocked_at = timezone.now()
                    existing_block.is_active = True
                    existing_block.save()
                    
                    self.stdout.write(
                        self.style.SUCCESS(
                            f"Successfully updated block for IP {ip_address}"
                        )
                    )
                else:
                    self.stdout.write("Operation cancelled.")
                return
                
        except BlockedIP.DoesNotExist:
            pass
        
        # Create new block
        try:
            blocked_ip = BlockedIP.objects.create(
                ip_address=ip_address,
                reason=reason,
                blocked_by=blocked_by,
                expires_at=expires_at,
                is_active=True
            )
            
            expiry_info = ""
            if expires_at:
                expiry_info = f" (expires at {expires_at})"
            else:
                expiry_info = " (permanent)"
                
            self.stdout.write(
                self.style.SUCCESS(
                    f"Successfully blocked IP {ip_address}{expiry_info}\n"
                    f"Reason: {reason}\n"
                    f"Blocked by: {blocked_by}"
                )
            )
            
        except Exception as e:
            raise CommandError(f"Failed to block IP {ip_address}: {e}")
        
        # Clear cache for this IP to ensure immediate effect
        from django.core.cache import cache
        cache_key = f"blocked_ip:{ip_address}"
        cache.delete(cache_key)
        
        self.stdout.write(
            self.style.SUCCESS("Cache cleared. Block will take effect immediately.")
        )
