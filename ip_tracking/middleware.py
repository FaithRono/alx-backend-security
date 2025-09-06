"""
IP Tracking Middleware

This middleware handles:
1. Basic IP logging for all requests
2. IP blacklisting and blocking
3. Geolocation data collection
4. Request analytics and monitoring
"""

import logging
import time
from django.http import HttpResponseForbidden
from django.utils.deprecation import MiddlewareMixin
from django.conf import settings
from django.core.cache import cache
from django.utils import timezone
from datetime import timedelta
from ipware import get_client_ip
from .models import RequestLog, BlockedIP, GeolocationCache, RateLimitLog
from .exceptions import IPBlockedException
try:
    from .utils import get_geolocation_data
except ImportError:
    # Handle case where utils might not be available during setup
    def get_geolocation_data(ip):
        return None

logger = logging.getLogger('ip_tracking')


class IPTrackingMiddleware(MiddlewareMixin):
    """
    Middleware to track IP addresses, block malicious IPs, and collect analytics data.
    """
    
    def __init__(self, get_response):
        self.get_response = get_response
        self.ip_tracking_config = getattr(settings, 'IP_TRACKING', {})
        super().__init__(get_response)

    def process_request(self, request):
        """
        Process incoming requests before they reach the view.
        
        1. Extract client IP address
        2. Check if IP is blacklisted
        3. Log request if enabled
        """
        # Get client IP address using django-ipware
        client_ip, is_routable = get_client_ip(request)
        
        if not client_ip:
            logger.warning("Could not determine client IP address")
            return None
            
        # Store IP in request for later use
        request.client_ip = client_ip
        request.ip_is_routable = is_routable
        
        # Check if IP is blacklisted (Task 1)
        if self._is_ip_blocked(client_ip):
            logger.warning(f"Blocked request from blacklisted IP: {client_ip}")
            return self._create_blocked_response(request, client_ip)
        
        # Store request start time for performance monitoring
        request._ip_tracking_start_time = time.time()
        
        return None

    def process_response(self, request, response):
        """
        Process the response before sending it back to the client.
        
        1. Log the request details
        2. Collect geolocation data if enabled
        3. Update analytics
        """
        # Skip logging for certain paths (e.g., static files, health checks)
        if self._should_skip_logging(request):
            return response
            
        client_ip = getattr(request, 'client_ip', None)
        if not client_ip:
            return response
            
        try:
            # Log the request (Task 0)
            self._log_request(request, response, client_ip)
            
            # Collect geolocation data if enabled (Task 2)
            if self.ip_tracking_config.get('GEOLOCATION_ENABLED', True):
                self._collect_geolocation_data(client_ip)
                
        except Exception as e:
            logger.error(f"Error in IP tracking middleware: {e}")
            
        return response

    def _is_ip_blocked(self, ip_address):
        """
        Check if an IP address is in the blacklist.
        Uses caching for performance.
        """
        cache_key = f"blocked_ip:{ip_address}"
        cached_result = cache.get(cache_key)
        
        if cached_result is not None:
            return cached_result
            
        # Check database
        is_blocked = BlockedIP.is_blocked(ip_address)
        
        # Cache the result for 5 minutes
        cache.set(cache_key, is_blocked, 300)
        
        return is_blocked

    def _create_blocked_response(self, request, ip_address):
        """
        Create a 403 Forbidden response for blocked IPs.
        """
        # Log the blocked attempt
        try:
            RateLimitLog.objects.create(
                ip_address=ip_address,
                endpoint=request.path,
                limit_type='BLOCKED',
                user_agent=request.META.get('HTTP_USER_AGENT', '')
            )
        except Exception as e:
            logger.error(f"Error logging blocked IP attempt: {e}")
            
        return HttpResponseForbidden(
            "Access denied. Your IP address has been blocked due to suspicious activity."
        )

    def _should_skip_logging(self, request):
        """
        Determine if we should skip logging for this request.
        """
        skip_paths = [
            '/static/',
            '/media/',
            '/favicon.ico',
            '/health/',
            '/ping/',
        ]
        
        path = request.path.lower()
        return any(skip_path in path for skip_path in skip_paths)

    def _log_request(self, request, response, client_ip):
        """
        Log the request details to the database.
        """
        try:
            # Calculate request duration
            start_time = getattr(request, '_ip_tracking_start_time', None)
            duration = None
            if start_time:
                duration = time.time() - start_time
                
            # Get geolocation data from cache
            geo_data = self._get_cached_geolocation(client_ip)
            
            # Create request log entry
            RequestLog.objects.create(
                ip_address=client_ip,
                path=request.path,
                method=request.method,
                status_code=response.status_code,
                user_agent=request.META.get('HTTP_USER_AGENT', ''),
                country=geo_data.get('country') if geo_data else None,
                city=geo_data.get('city') if geo_data else None,
                latitude=geo_data.get('latitude') if geo_data else None,
                longitude=geo_data.get('longitude') if geo_data else None,
            )
            
            logger.info(
                f"Request logged: {client_ip} {request.method} {request.path} "
                f"-> {response.status_code}"
            )
            
        except Exception as e:
            logger.error(f"Error logging request: {e}")

    def _collect_geolocation_data(self, ip_address):
        """
        Collect and cache geolocation data for an IP address.
        """
        try:
            # Check if we already have cached data
            cached_data = GeolocationCache.get_geolocation(ip_address)
            if cached_data:
                return cached_data
                
            # Get geolocation data from external service
            geo_data = get_geolocation_data(ip_address)
            
            if geo_data:
                # Cache the geolocation data
                cache_timeout = self.ip_tracking_config.get(
                    'GEOLOCATION_CACHE_TIMEOUT', 
                    24 * 60 * 60  # 24 hours default
                )
                
                expires_at = timezone.now() + timedelta(seconds=cache_timeout)
                
                GeolocationCache.objects.update_or_create(
                    ip_address=ip_address,
                    defaults={
                        'country': geo_data.get('country'),
                        'country_code': geo_data.get('country_code'),
                        'city': geo_data.get('city'),
                        'latitude': geo_data.get('latitude'),
                        'longitude': geo_data.get('longitude'),
                        'timezone': geo_data.get('timezone'),
                        'isp': geo_data.get('isp'),
                        'expires_at': expires_at,
                    }
                )
                
                logger.info(f"Geolocation data cached for IP: {ip_address}")
                
        except Exception as e:
            logger.error(f"Error collecting geolocation data: {e}")

    def _get_cached_geolocation(self, ip_address):
        """
        Get cached geolocation data for an IP address.
        """
        try:
            return GeolocationCache.get_geolocation(ip_address)
        except Exception as e:
            logger.error(f"Error retrieving cached geolocation: {e}")
            return None


class SecurityHeadersMiddleware(MiddlewareMixin):
    """
    Additional middleware to add security headers.
    """
    
    def process_response(self, request, response):
        """Add security headers to the response."""
        # Add security headers
        response['X-Content-Type-Options'] = 'nosniff'
        response['X-Frame-Options'] = 'DENY'
        response['X-XSS-Protection'] = '1; mode=block'
        response['Referrer-Policy'] = 'strict-origin-when-cross-origin'
        
        # Add IP tracking headers for debugging (only in debug mode)
        if settings.DEBUG and hasattr(request, 'client_ip'):
            response['X-Client-IP'] = request.client_ip
            
        return response


class RateLimitMiddleware(MiddlewareMixin):
    """
    Custom rate limiting middleware for additional protection.
    """
    
    def process_request(self, request):
        """Check rate limits before processing the request."""
        client_ip = getattr(request, 'client_ip', None)
        if not client_ip:
            return None
            
        # Check if this IP is making too many requests
        if self._is_rate_limited(request, client_ip):
            logger.warning(f"Rate limit exceeded for IP: {client_ip}")
            
            # Log the rate limit event
            try:
                RateLimitLog.objects.create(
                    ip_address=client_ip,
                    endpoint=request.path,
                    limit_type='RATE_LIMIT',
                    user_agent=request.META.get('HTTP_USER_AGENT', '')
                )
            except Exception as e:
                logger.error(f"Error logging rate limit event: {e}")
                
            return HttpResponseForbidden(
                "Rate limit exceeded. Please try again later."
            )
            
        return None
        
    def _is_rate_limited(self, request, ip_address):
        """
        Check if the IP has exceeded rate limits.
        Simple implementation using cache.
        """
        try:
            # Define rate limits
            rate_limits = {
                'per_minute': 60,  # 60 requests per minute
                'per_hour': 1000,  # 1000 requests per hour
            }
            
            current_time = timezone.now()
            
            # Check per-minute limit
            minute_key = f"rate_limit_minute:{ip_address}:{current_time.strftime('%Y-%m-%d-%H-%M')}"
            minute_count = cache.get(minute_key, 0)
            
            if minute_count >= rate_limits['per_minute']:
                return True
                
            # Check per-hour limit
            hour_key = f"rate_limit_hour:{ip_address}:{current_time.strftime('%Y-%m-%d-%H')}"
            hour_count = cache.get(hour_key, 0)
            
            if hour_count >= rate_limits['per_hour']:
                return True
                
            # Increment counters
            cache.set(minute_key, minute_count + 1, 60)  # Expire after 1 minute
            cache.set(hour_key, hour_count + 1, 3600)   # Expire after 1 hour
            
            return False
            
        except Exception as e:
            logger.error(f"Error checking rate limits: {e}")
            return False
