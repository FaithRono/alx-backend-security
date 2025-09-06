"""
Utility functions for IP tracking, geolocation, and analytics.
"""

import requests
import logging
import json
from django.conf import settings
from django.core.cache import cache
from django.utils import timezone
from datetime import timedelta
from typing import Dict, Optional, List
import geoip2.database
import geoip2.errors
from celery import shared_task
import numpy as np
from sklearn.cluster import DBSCAN
from sklearn.preprocessing import StandardScaler

logger = logging.getLogger('ip_tracking')


def get_geolocation_data(ip_address: str) -> Optional[Dict]:
    """
    Get geolocation data for an IP address using multiple sources.
    
    Priority:
    1. MaxMind GeoIP2 database (if available)
    2. ipinfo.io API
    3. ipapi.co API (fallback)
    """
    if not ip_address or ip_address in ['127.0.0.1', 'localhost', '::1']:
        return None
    
    # Try MaxMind GeoIP2 database first
    geo_data = _get_maxmind_data(ip_address)
    if geo_data:
        return geo_data
    
    # Try ipinfo.io API
    geo_data = _get_ipinfo_data(ip_address)
    if geo_data:
        return geo_data
    
    # Fallback to ipapi.co
    geo_data = _get_ipapi_data(ip_address)
    if geo_data:
        return geo_data
    
    logger.warning(f"Could not get geolocation data for IP: {ip_address}")
    return None


def _get_maxmind_data(ip_address: str) -> Optional[Dict]:
    """
    Get geolocation data using MaxMind GeoIP2 database.
    """
    try:
        # This would require downloading MaxMind database files
        # For this example, we'll return None to use API fallbacks
        return None
    except Exception as e:
        logger.debug(f"MaxMind lookup failed for {ip_address}: {e}")
        return None


def _get_ipinfo_data(ip_address: str) -> Optional[Dict]:
    """
    Get geolocation data from ipinfo.io API.
    """
    try:
        # Check cache first
        cache_key = f"ipinfo:{ip_address}"
        cached_data = cache.get(cache_key)
        if cached_data:
            return cached_data
        
        # Make API request
        token = getattr(settings, 'IPINFO_TOKEN', None)
        url = f"https://ipinfo.io/{ip_address}/json"
        
        params = {}
        if token:
            params['token'] = token
        
        response = requests.get(url, params=params, timeout=5)
        response.raise_for_status()
        
        data = response.json()
        
        # Parse location data
        loc = data.get('loc', '').split(',')
        latitude, longitude = None, None
        if len(loc) == 2:
            try:
                latitude = float(loc[0])
                longitude = float(loc[1])
            except ValueError:
                pass
        
        geo_data = {
            'country': data.get('country'),
            'country_code': data.get('country'),
            'city': data.get('city'),
            'region': data.get('region'),
            'latitude': latitude,
            'longitude': longitude,
            'timezone': data.get('timezone'),
            'isp': data.get('org'),
            'postal': data.get('postal'),
            'source': 'ipinfo.io'
        }
        
        # Cache for 1 hour
        cache.set(cache_key, geo_data, 3600)
        
        return geo_data
        
    except Exception as e:
        logger.debug(f"ipinfo.io lookup failed for {ip_address}: {e}")
        return None


def _get_ipapi_data(ip_address: str) -> Optional[Dict]:
    """
    Get geolocation data from ipapi.co API (free tier fallback).
    """
    try:
        # Check cache first
        cache_key = f"ipapi:{ip_address}"
        cached_data = cache.get(cache_key)
        if cached_data:
            return cached_data
        
        # Make API request
        url = f"https://ipapi.co/{ip_address}/json/"
        
        response = requests.get(url, timeout=5)
        response.raise_for_status()
        
        data = response.json()
        
        if data.get('error'):
            logger.warning(f"ipapi.co error for {ip_address}: {data.get('reason')}")
            return None
        
        geo_data = {
            'country': data.get('country_name'),
            'country_code': data.get('country_code'),
            'city': data.get('city'),
            'region': data.get('region'),
            'latitude': data.get('latitude'),
            'longitude': data.get('longitude'),
            'timezone': data.get('timezone'),
            'isp': data.get('org'),
            'postal': data.get('postal'),
            'source': 'ipapi.co'
        }
        
        # Cache for 1 hour
        cache.set(cache_key, geo_data, 3600)
        
        return geo_data
        
    except Exception as e:
        logger.debug(f"ipapi.co lookup failed for {ip_address}: {e}")
        return None


def detect_anomalies(request_logs: List[Dict]) -> List[Dict]:
    """
    Detect anomalies in request patterns using basic machine learning.
    
    Uses DBSCAN clustering to identify outliers in request patterns.
    """
    try:
        if len(request_logs) < 10:  # Need minimum data for clustering
            return []
        
        # Extract features for clustering
        features = []
        for log in request_logs:
            # Features: hour of day, requests per hour, status code, path length
            timestamp = log.get('timestamp')
            if timestamp:
                hour = timestamp.hour
            else:
                hour = 0
            
            feature_vector = [
                hour,  # Time of day
                log.get('requests_per_hour', 0),  # Request frequency
                log.get('status_code', 200),  # Status code
                len(log.get('path', '')),  # Path length
                len(log.get('user_agent', '')),  # User agent length
            ]
            features.append(feature_vector)
        
        # Normalize features
        scaler = StandardScaler()
        features_scaled = scaler.fit_transform(features)
        
        # Apply DBSCAN clustering
        clustering = DBSCAN(eps=0.5, min_samples=3)
        cluster_labels = clustering.fit_predict(features_scaled)
        
        # Identify outliers (labeled as -1 by DBSCAN)
        anomalies = []
        for i, label in enumerate(cluster_labels):
            if label == -1:  # Outlier
                anomalies.append({
                    'index': i,
                    'log': request_logs[i],
                    'anomaly_type': 'statistical_outlier',
                    'confidence': 0.8  # Basic confidence score
                })
        
        logger.info(f"Detected {len(anomalies)} statistical anomalies from {len(request_logs)} logs")
        return anomalies
        
    except Exception as e:
        logger.error(f"Error in anomaly detection: {e}")
        return []


def calculate_risk_score(ip_address: str) -> float:
    """
    Calculate a risk score (0-1) for an IP address based on various factors.
    """
    try:
        from .models import RequestLog, SuspiciousIP, BlockedIP
        
        risk_score = 0.0
        current_time = timezone.now()
        
        # Factor 1: Request frequency (last 24 hours)
        day_ago = current_time - timedelta(days=1)
        request_count = RequestLog.objects.filter(
            ip_address=ip_address,
            timestamp__gte=day_ago
        ).count()
        
        if request_count > 1000:
            risk_score += 0.4
        elif request_count > 500:
            risk_score += 0.2
        elif request_count > 100:
            risk_score += 0.1
        
        # Factor 2: Suspicious activity history
        suspicious_count = SuspiciousIP.objects.filter(
            ip_address=ip_address,
            detected_at__gte=current_time - timedelta(days=7)
        ).count()
        
        risk_score += min(suspicious_count * 0.1, 0.3)
        
        # Factor 3: Previous blocks
        if BlockedIP.objects.filter(ip_address=ip_address).exists():
            risk_score += 0.2
        
        # Factor 4: Geographic consistency
        countries = RequestLog.objects.filter(
            ip_address=ip_address,
            timestamp__gte=day_ago,
            country__isnull=False
        ).values_list('country', flat=True).distinct()
        
        if len(countries) > 2:  # Multiple countries in 24h
            risk_score += 0.15
        
        # Factor 5: User agent diversity
        user_agents = RequestLog.objects.filter(
            ip_address=ip_address,
            timestamp__gte=day_ago,
            user_agent__isnull=False
        ).values_list('user_agent', flat=True).distinct()
        
        if len(user_agents) > 5:  # Many different user agents
            risk_score += 0.1
        
        # Cap at 1.0
        return min(risk_score, 1.0)
        
    except Exception as e:
        logger.error(f"Error calculating risk score for {ip_address}: {e}")
        return 0.0


def anonymize_ip_logs():
    """
    Anonymize IP addresses in old logs for privacy compliance.
    """
    try:
        from .models import RequestLog
        
        # Anonymize logs older than 30 days
        cutoff_date = timezone.now() - timedelta(days=30)
        
        logs_to_anonymize = RequestLog.objects.filter(
            timestamp__lt=cutoff_date,
            anonymized_ip__isnull=True
        )
        
        count = 0
        for log in logs_to_anonymize:
            log.anonymized_ip = RequestLog.anonymize_ip(log.ip_address)
            log.ip_address = log.anonymized_ip  # Replace with anonymized version
            log.save()
            count += 1
            
            if count % 1000 == 0:  # Log progress every 1000 records
                logger.info(f"Anonymized {count} IP addresses")
        
        logger.info(f"Anonymization complete: {count} IP addresses anonymized")
        return count
        
    except Exception as e:
        logger.error(f"Error in IP anonymization: {e}")
        raise


def generate_ip_report(ip_address: str) -> Dict:
    """
    Generate a comprehensive report for a specific IP address.
    """
    try:
        from .models import RequestLog, SuspiciousIP, BlockedIP, GeolocationCache
        
        current_time = timezone.now()
        
        # Basic info
        is_blocked = BlockedIP.is_blocked(ip_address)
        risk_score = calculate_risk_score(ip_address)
        
        # Request statistics (last 30 days)
        month_ago = current_time - timedelta(days=30)
        recent_requests = RequestLog.objects.filter(
            ip_address=ip_address,
            timestamp__gte=month_ago
        )
        
        total_requests = recent_requests.count()
        unique_paths = recent_requests.values('path').distinct().count()
        
        # Top paths
        from django.db.models import Count
        top_paths = list(recent_requests.values('path').annotate(
            count=Count('path')
        ).order_by('-count')[:10])
        
        # Status code distribution
        status_codes = list(recent_requests.values('status_code').annotate(
            count=Count('status_code')
        ).order_by('-count'))
        
        # Geolocation data
        geo_data = GeolocationCache.get_geolocation(ip_address)
        
        # Suspicious activities
        suspicious_activities = list(SuspiciousIP.objects.filter(
            ip_address=ip_address
        ).order_by('-detected_at').values(
            'reason', 'severity', 'detected_at', 'details'
        )[:20])
        
        # Block history
        block_history = list(BlockedIP.objects.filter(
            ip_address=ip_address
        ).order_by('-blocked_at').values(
            'reason', 'blocked_at', 'expires_at', 'blocked_by', 'is_active'
        ))
        
        # Recent activity timeline (last 7 days)
        week_ago = current_time - timedelta(days=7)
        daily_activity = []
        
        for i in range(7):
            day_start = week_ago + timedelta(days=i)
            day_end = day_start + timedelta(days=1)
            
            day_requests = RequestLog.objects.filter(
                ip_address=ip_address,
                timestamp__gte=day_start,
                timestamp__lt=day_end
            ).count()
            
            daily_activity.append({
                'date': day_start.date().isoformat(),
                'requests': day_requests
            })
        
        report = {
            'ip_address': ip_address,
            'generated_at': current_time.isoformat(),
            'status': {
                'is_blocked': is_blocked,
                'risk_score': risk_score,
                'risk_level': 'HIGH' if risk_score > 0.7 else 'MEDIUM' if risk_score > 0.3 else 'LOW'
            },
            'statistics': {
                'total_requests_30d': total_requests,
                'unique_paths': unique_paths,
                'top_paths': top_paths,
                'status_codes': status_codes
            },
            'geolocation': geo_data,
            'security': {
                'suspicious_activities': suspicious_activities,
                'block_history': block_history
            },
            'activity_timeline': daily_activity
        }
        
        return report
        
    except Exception as e:
        logger.error(f"Error generating IP report for {ip_address}: {e}")
        raise


@shared_task
def send_security_alert(subject: str, details: Dict):
    """
    Send security alerts via email or other notification systems.
    """
    try:
        # This is a placeholder for notification logic
        # You could integrate with email services, Slack, etc.
        
        logger.warning(f"SECURITY ALERT: {subject}")
        logger.warning(f"Details: {json.dumps(details, indent=2)}")
        
        # Example: Send email (you would implement this based on your needs)
        # send_mail(
        #     subject=f"Security Alert: {subject}",
        #     message=json.dumps(details, indent=2),
        #     from_email=settings.DEFAULT_FROM_EMAIL,
        #     recipient_list=settings.SECURITY_ALERT_EMAILS,
        # )
        
        return True
        
    except Exception as e:
        logger.error(f"Error sending security alert: {e}")
        return False


def validate_ip_address(ip_address: str) -> bool:
    """
    Validate if a string is a valid IP address.
    """
    try:
        import ipaddress
        ipaddress.ip_address(ip_address)
        return True
    except ValueError:
        return False


def get_client_country(request) -> Optional[str]:
    """
    Get the country of the client making the request.
    """
    try:
        client_ip = getattr(request, 'client_ip', None)
        if not client_ip:
            from ipware import get_client_ip
            client_ip, _ = get_client_ip(request)
        
        if client_ip:
            from .models import GeolocationCache
            geo_data = GeolocationCache.get_geolocation(client_ip)
            if geo_data:
                return geo_data.get('country')
        
        return None
        
    except Exception as e:
        logger.error(f"Error getting client country: {e}")
        return None
