"""
Celery Tasks for IP Tracking

This module contains asynchronous tasks for:
1. Anomaly detection
2. Data cleanup
3. Geolocation processing
4. Analytics processing
"""

from celery import shared_task
from django.utils import timezone
from django.conf import settings
from django.db.models import Count, Q
from datetime import timedelta
import logging
from collections import defaultdict, Counter

from .models import RequestLog, SuspiciousIP, BlockedIP, GeolocationCache
from .utils import get_geolocation_data, send_security_alert

logger = logging.getLogger('ip_tracking')


@shared_task(bind=True, max_retries=3)
def detect_ip_anomalies(self):
    """
    Hourly task to detect suspicious IP activity.
    
    This task identifies IPs that:
    1. Make more than 100 requests per hour
    2. Access sensitive endpoints frequently
    3. Show unusual geographic patterns
    4. Have suspicious user agent patterns
    """
    try:
        current_time = timezone.now()
        one_hour_ago = current_time - timedelta(hours=1)
        
        logger.info("Starting IP anomaly detection for the past hour")
        
        # Get IP tracking configuration
        ip_config = getattr(settings, 'IP_TRACKING', {})
        anomaly_threshold = ip_config.get('ANOMALY_REQUEST_THRESHOLD', 100)
        sensitive_paths = ip_config.get('SENSITIVE_PATHS', ['/admin/', '/login/', '/api/auth/'])
        
        # 1. Detect high-frequency IPs
        high_frequency_ips = RequestLog.objects.filter(
            timestamp__gte=one_hour_ago
        ).values('ip_address').annotate(
            request_count=Count('id')
        ).filter(
            request_count__gte=anomaly_threshold
        )
        
        for ip_data in high_frequency_ips:
            ip_address = ip_data['ip_address']
            request_count = ip_data['request_count']
            
            # Check if already flagged recently
            if not SuspiciousIP.objects.filter(
                ip_address=ip_address,
                reason='HIGH_FREQUENCY',
                detected_at__gte=current_time - timedelta(hours=24)
            ).exists():
                
                SuspiciousIP.objects.create(
                    ip_address=ip_address,
                    reason='HIGH_FREQUENCY',
                    request_count=request_count,
                    severity='HIGH' if request_count > anomaly_threshold * 2 else 'MEDIUM',
                    details={
                        'requests_per_hour': request_count,
                        'detection_time': current_time.isoformat(),
                        'threshold': anomaly_threshold
                    }
                )
                
                logger.warning(f"High frequency anomaly detected: {ip_address} ({request_count} requests)")
        
        # 2. Detect sensitive endpoint access
        for sensitive_path in sensitive_paths:
            sensitive_access_ips = RequestLog.objects.filter(
                timestamp__gte=one_hour_ago,
                path__icontains=sensitive_path
            ).values('ip_address').annotate(
                access_count=Count('id')
            ).filter(
                access_count__gte=10  # 10 or more accesses to sensitive endpoints
            )
            
            for ip_data in sensitive_access_ips:
                ip_address = ip_data['ip_address']
                access_count = ip_data['access_count']
                
                # Check if already flagged recently
                if not SuspiciousIP.objects.filter(
                    ip_address=ip_address,
                    reason='SENSITIVE_ACCESS',
                    detected_at__gte=current_time - timedelta(hours=24)
                ).exists():
                    
                    SuspiciousIP.objects.create(
                        ip_address=ip_address,
                        reason='SENSITIVE_ACCESS',
                        request_count=access_count,
                        severity='HIGH',
                        details={
                            'sensitive_path': sensitive_path,
                            'access_count': access_count,
                            'detection_time': current_time.isoformat()
                        }
                    )
                    
                    logger.warning(f"Sensitive access anomaly detected: {ip_address} accessing {sensitive_path} {access_count} times")
        
        # 3. Detect unusual geographic patterns
        _detect_geographic_anomalies.delay(one_hour_ago, current_time)
        
        # 4. Detect suspicious user agent patterns
        _detect_user_agent_anomalies.delay(one_hour_ago, current_time)
        
        # 5. Auto-block critical threats
        _auto_block_critical_threats.delay()
        
        logger.info("IP anomaly detection completed successfully")
        
        return {
            'status': 'success',
            'high_frequency_ips': len(high_frequency_ips),
            'detection_time': current_time.isoformat()
        }
        
    except Exception as exc:
        logger.error(f"Error in anomaly detection: {exc}")
        # Retry the task with exponential backoff
        raise self.retry(exc=exc, countdown=60 * (2 ** self.request.retries))


@shared_task
def _detect_geographic_anomalies(start_time, end_time):
    """
    Detect IPs with unusual geographic patterns.
    """
    try:
        # Find IPs that appear from multiple countries in a short time
        multi_country_ips = RequestLog.objects.filter(
            timestamp__gte=start_time,
            timestamp__lte=end_time,
            country__isnull=False
        ).values('ip_address').annotate(
            country_count=Count('country', distinct=True)
        ).filter(
            country_count__gt=1
        )
        
        for ip_data in multi_country_ips:
            ip_address = ip_data['ip_address']
            country_count = ip_data['country_count']
            
            # Get the countries for this IP
            countries = list(RequestLog.objects.filter(
                ip_address=ip_address,
                timestamp__gte=start_time,
                timestamp__lte=end_time,
                country__isnull=False
            ).values_list('country', flat=True).distinct())
            
            SuspiciousIP.objects.create(
                ip_address=ip_address,
                reason='GEOGRAPHIC_ANOMALY',
                severity='MEDIUM',
                details={
                    'countries': countries,
                    'country_count': country_count,
                    'detection_time': timezone.now().isoformat()
                }
            )
            
            logger.warning(f"Geographic anomaly detected: {ip_address} from {countries}")
            
    except Exception as e:
        logger.error(f"Error in geographic anomaly detection: {e}")


@shared_task
def _detect_user_agent_anomalies(start_time, end_time):
    """
    Detect suspicious user agent patterns.
    """
    try:
        # Look for IPs with suspicious user agents
        suspicious_patterns = [
            'bot', 'crawler', 'spider', 'scraper', 'curl', 'wget',
            'python', 'script', 'automated', 'test'
        ]
        
        for pattern in suspicious_patterns:
            suspicious_ips = RequestLog.objects.filter(
                timestamp__gte=start_time,
                timestamp__lte=end_time,
                user_agent__icontains=pattern
            ).values('ip_address', 'user_agent').annotate(
                request_count=Count('id')
            ).filter(
                request_count__gte=50  # 50+ requests with suspicious user agent
            )
            
            for ip_data in suspicious_ips:
                ip_address = ip_data['ip_address']
                user_agent = ip_data['user_agent']
                request_count = ip_data['request_count']
                
                # Check if already flagged recently
                if not SuspiciousIP.objects.filter(
                    ip_address=ip_address,
                    reason='USER_AGENT_ANOMALY',
                    detected_at__gte=timezone.now() - timedelta(hours=24)
                ).exists():
                    
                    SuspiciousIP.objects.create(
                        ip_address=ip_address,
                        reason='USER_AGENT_ANOMALY',
                        request_count=request_count,
                        severity='LOW',
                        details={
                            'user_agent': user_agent,
                            'pattern': pattern,
                            'request_count': request_count,
                            'detection_time': timezone.now().isoformat()
                        }
                    )
                    
                    logger.info(f"User agent anomaly detected: {ip_address} with {user_agent}")
                    
    except Exception as e:
        logger.error(f"Error in user agent anomaly detection: {e}")


@shared_task
def _auto_block_critical_threats():
    """
    Automatically block IPs with critical threat levels.
    """
    try:
        # Find unresolved critical threats from the last hour
        critical_threats = SuspiciousIP.objects.filter(
            severity='CRITICAL',
            is_resolved=False,
            detected_at__gte=timezone.now() - timedelta(hours=1)
        )
        
        for threat in critical_threats:
            # Check if IP is already blocked
            if not BlockedIP.is_blocked(threat.ip_address):
                # Auto-block for 24 hours
                expires_at = timezone.now() + timedelta(hours=24)
                
                BlockedIP.objects.create(
                    ip_address=threat.ip_address,
                    reason=f"Auto-blocked: {threat.get_reason_display()}",
                    blocked_by='anomaly_detection_system',
                    expires_at=expires_at
                )
                
                # Clear cache
                from django.core.cache import cache
                cache_key = f"blocked_ip:{threat.ip_address}"
                cache.delete(cache_key)
                
                logger.warning(f"Auto-blocked critical threat: {threat.ip_address}")
                
                # Send security alert
                send_security_alert.delay(
                    f"Critical IP {threat.ip_address} auto-blocked",
                    threat.details
                )
                
    except Exception as e:
        logger.error(f"Error in auto-blocking critical threats: {e}")


@shared_task
def cleanup_old_data():
    """
    Daily task to clean up old data for compliance and performance.
    """
    try:
        current_time = timezone.now()
        ip_config = getattr(settings, 'IP_TRACKING', {})
        retention_days = ip_config.get('DATA_RETENTION_DAYS', 30)
        
        cutoff_date = current_time - timedelta(days=retention_days)
        
        # Clean up old request logs
        old_logs_count = RequestLog.objects.filter(timestamp__lt=cutoff_date).count()
        RequestLog.objects.filter(timestamp__lt=cutoff_date).delete()
        
        # Clean up old geolocation cache entries
        old_geo_count = GeolocationCache.objects.filter(expires_at__lt=current_time).count()
        GeolocationCache.objects.filter(expires_at__lt=current_time).delete()
        
        # Clean up resolved suspicious IPs older than 7 days
        old_suspicious_count = SuspiciousIP.objects.filter(
            is_resolved=True,
            resolved_at__lt=current_time - timedelta(days=7)
        ).count()
        SuspiciousIP.objects.filter(
            is_resolved=True,
            resolved_at__lt=current_time - timedelta(days=7)
        ).delete()
        
        # Deactivate expired blocks
        expired_blocks = BlockedIP.objects.filter(
            is_active=True,
            expires_at__lt=current_time
        )
        expired_count = expired_blocks.count()
        expired_blocks.update(is_active=False)
        
        logger.info(f"Data cleanup completed: {old_logs_count} logs, {old_geo_count} geo cache, "
                   f"{old_suspicious_count} suspicious IPs, {expired_count} expired blocks")
        
        return {
            'status': 'success',
            'cleaned_logs': old_logs_count,
            'cleaned_geo_cache': old_geo_count,
            'cleaned_suspicious': old_suspicious_count,
            'expired_blocks': expired_count
        }
        
    except Exception as e:
        logger.error(f"Error in data cleanup: {e}")
        raise


@shared_task(bind=True, max_retries=3)
def process_geolocation_batch(self, ip_addresses):
    """
    Process geolocation data for a batch of IP addresses.
    """
    try:
        processed_count = 0
        
        for ip_address in ip_addresses:
            # Check if already cached and not expired
            if GeolocationCache.get_geolocation(ip_address):
                continue
                
            # Get geolocation data
            geo_data = get_geolocation_data(ip_address)
            
            if geo_data:
                # Cache the data
                ip_config = getattr(settings, 'IP_TRACKING', {})
                cache_timeout = ip_config.get('GEOLOCATION_CACHE_TIMEOUT', 24 * 60 * 60)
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
                
                processed_count += 1
                
                # Small delay to avoid hitting API rate limits
                import time
                time.sleep(0.1)
        
        logger.info(f"Processed geolocation for {processed_count} IP addresses")
        return {'status': 'success', 'processed_count': processed_count}
        
    except Exception as exc:
        logger.error(f"Error in geolocation batch processing: {exc}")
        raise self.retry(exc=exc, countdown=60 * (2 ** self.request.retries))


@shared_task
def generate_security_report():
    """
    Weekly task to generate security reports.
    """
    try:
        current_time = timezone.now()
        week_ago = current_time - timedelta(days=7)
        
        # Gather statistics
        total_requests = RequestLog.objects.filter(timestamp__gte=week_ago).count()
        unique_ips = RequestLog.objects.filter(
            timestamp__gte=week_ago
        ).values('ip_address').distinct().count()
        
        blocked_ips = BlockedIP.objects.filter(
            blocked_at__gte=week_ago,
            is_active=True
        ).count()
        
        suspicious_activities = SuspiciousIP.objects.filter(
            detected_at__gte=week_ago
        ).count()
        
        # Top countries
        top_countries = list(RequestLog.objects.filter(
            timestamp__gte=week_ago,
            country__isnull=False
        ).values('country').annotate(
            count=Count('country')
        ).order_by('-count')[:10])
        
        # Threat analysis
        threat_analysis = list(SuspiciousIP.objects.filter(
            detected_at__gte=week_ago
        ).values('reason', 'severity').annotate(
            count=Count('id')
        ).order_by('-count'))
        
        report = {
            'report_period': {
                'start': week_ago.isoformat(),
                'end': current_time.isoformat()
            },
            'summary': {
                'total_requests': total_requests,
                'unique_ips': unique_ips,
                'blocked_ips': blocked_ips,
                'suspicious_activities': suspicious_activities
            },
            'top_countries': top_countries,
            'threat_analysis': threat_analysis,
            'generated_at': current_time.isoformat()
        }
        
        # You could save this report to a file or send it via email
        logger.info(f"Security report generated: {report}")
        
        return report
        
    except Exception as e:
        logger.error(f"Error generating security report: {e}")
        raise
