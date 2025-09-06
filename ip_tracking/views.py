"""
IP Tracking Views

This module contains views for IP tracking functionality including
rate-limited login views and analytics dashboards.
"""

import json
from django.shortcuts import render, redirect
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required, user_passes_test
from django.http import JsonResponse, HttpResponse
from django.views.decorators.http import require_http_methods
from django.views.decorators.csrf import csrf_exempt
from django.utils import timezone
from django.db.models import Count, Q
from django.core.paginator import Paginator
from datetime import timedelta, datetime
from django_ratelimit.decorators import ratelimit
from django_ratelimit.exceptions import Ratelimited
from django.core.cache import cache
from ipware import get_client_ip

from .models import RequestLog, BlockedIP, SuspiciousIP, GeolocationCache, RateLimitLog
try:
    from .utils import get_geolocation_data, detect_anomalies
except ImportError:
    # Utils might not be fully available during initial setup
    pass


def rate_limit_handler(request, exception):
    """Custom handler for rate limit exceptions."""
    client_ip, _ = get_client_ip(request)
    
    # Log the rate limit event
    if client_ip:
        try:
            RateLimitLog.objects.create(
                ip_address=client_ip,
                endpoint=request.path,
                limit_type='AUTHENTICATED' if request.user.is_authenticated else 'ANONYMOUS',
                user_agent=request.META.get('HTTP_USER_AGENT', '')
            )
        except Exception:
            pass  # Don't fail if logging fails
    
    return JsonResponse({
        'error': 'Rate limit exceeded',
        'message': 'Too many requests. Please try again later.',
        'retry_after': 60  # seconds
    }, status=429)


@ratelimit(key='ip', rate='5/m', method='POST', block=True)
def login_view(request):
    """
    Rate-limited login view.
    
    Rate limits:
    - 5 requests per minute for anonymous users
    - Applied to POST requests only
    """
    if request.method == 'POST':
        username = request.POST.get('username')
        password = request.POST.get('password')
        
        if username and password:
            user = authenticate(request, username=username, password=password)
            if user is not None:
                login(request, user)
                return redirect('dashboard')
            else:
                return render(request, 'ip_tracking/login.html', {
                    'error': 'Invalid credentials'
                })
        else:
            return render(request, 'ip_tracking/login.html', {
                'error': 'Username and password required'
            })
    
    return render(request, 'ip_tracking/login.html')


@ratelimit(key='user_or_ip', rate='10/m', method='ALL', block=True)
@login_required
def dashboard(request):
    """
    Main dashboard view with rate limiting for authenticated users.
    
    Rate limits:
    - 10 requests per minute for authenticated users
    """
    # Get recent request logs
    recent_logs = RequestLog.objects.select_related().order_by('-timestamp')[:100]
    
    # Get blocked IPs
    blocked_ips = BlockedIP.objects.filter(is_active=True).order_by('-blocked_at')[:50]
    
    # Get suspicious IPs
    suspicious_ips = SuspiciousIP.objects.filter(is_resolved=False).order_by('-detected_at')[:50]
    
    # Calculate statistics
    now = timezone.now()
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    week_ago = today - timedelta(days=7)
    
    stats = {
        'total_requests_today': RequestLog.objects.filter(timestamp__gte=today).count(),
        'total_requests_week': RequestLog.objects.filter(timestamp__gte=week_ago).count(),
        'blocked_ips_count': blocked_ips.count(),
        'suspicious_ips_count': suspicious_ips.count(),
        'unique_ips_today': RequestLog.objects.filter(
            timestamp__gte=today
        ).values('ip_address').distinct().count(),
        'top_countries': RequestLog.objects.filter(
            timestamp__gte=week_ago,
            country__isnull=False
        ).values('country').annotate(
            count=Count('country')
        ).order_by('-count')[:10]
    }
    
    context = {
        'recent_logs': recent_logs,
        'blocked_ips': blocked_ips,
        'suspicious_ips': suspicious_ips,
        'stats': stats,
    }
    
    return render(request, 'ip_tracking/dashboard.html', context)


@ratelimit(key='ip', rate='20/m', method='GET', block=True)
def api_request_logs(request):
    """
    API endpoint to get request logs with pagination and filtering.
    """
    # Get query parameters
    page = int(request.GET.get('page', 1))
    per_page = min(int(request.GET.get('per_page', 50)), 100)  # Max 100 per page
    ip_filter = request.GET.get('ip')
    country_filter = request.GET.get('country')
    path_filter = request.GET.get('path')
    start_date = request.GET.get('start_date')
    end_date = request.GET.get('end_date')
    
    # Build query
    queryset = RequestLog.objects.all()
    
    if ip_filter:
        queryset = queryset.filter(ip_address__icontains=ip_filter)
    
    if country_filter:
        queryset = queryset.filter(country__icontains=country_filter)
    
    if path_filter:
        queryset = queryset.filter(path__icontains=path_filter)
    
    if start_date:
        try:
            start_dt = datetime.fromisoformat(start_date)
            queryset = queryset.filter(timestamp__gte=start_dt)
        except ValueError:
            pass
    
    if end_date:
        try:
            end_dt = datetime.fromisoformat(end_date)
            queryset = queryset.filter(timestamp__lte=end_dt)
        except ValueError:
            pass
    
    # Order by timestamp
    queryset = queryset.order_by('-timestamp')
    
    # Paginate
    paginator = Paginator(queryset, per_page)
    page_obj = paginator.get_page(page)
    
    # Serialize data
    logs = []
    for log in page_obj:
        logs.append({
            'id': log.id,
            'ip_address': log.ip_address,
            'timestamp': log.timestamp.isoformat(),
            'path': log.path,
            'method': log.method,
            'status_code': log.status_code,
            'country': log.country,
            'city': log.city,
            'user_agent': log.user_agent[:100] if log.user_agent else None,  # Truncate
        })
    
    return JsonResponse({
        'logs': logs,
        'pagination': {
            'current_page': page_obj.number,
            'total_pages': paginator.num_pages,
            'total_count': paginator.count,
            'has_next': page_obj.has_next(),
            'has_previous': page_obj.has_previous(),
        }
    })


@ratelimit(key='ip', rate='10/m', method='GET', block=True)
def api_analytics(request):
    """
    API endpoint for analytics data.
    """
    now = timezone.now()
    
    # Get time range from query params
    days = int(request.GET.get('days', 7))
    start_date = now - timedelta(days=days)
    
    # Request counts by hour
    hourly_data = []
    for i in range(24 * days):
        hour_start = start_date + timedelta(hours=i)
        hour_end = hour_start + timedelta(hours=1)
        
        count = RequestLog.objects.filter(
            timestamp__gte=hour_start,
            timestamp__lt=hour_end
        ).count()
        
        hourly_data.append({
            'timestamp': hour_start.isoformat(),
            'count': count
        })
    
    # Top countries
    top_countries = list(RequestLog.objects.filter(
        timestamp__gte=start_date,
        country__isnull=False
    ).values('country').annotate(
        count=Count('country')
    ).order_by('-count')[:10])
    
    # Top paths
    top_paths = list(RequestLog.objects.filter(
        timestamp__gte=start_date
    ).values('path').annotate(
        count=Count('path')
    ).order_by('-count')[:10])
    
    # Status code distribution
    status_codes = list(RequestLog.objects.filter(
        timestamp__gte=start_date,
        status_code__isnull=False
    ).values('status_code').annotate(
        count=Count('status_code')
    ).order_by('-count'))
    
    return JsonResponse({
        'time_range': {
            'start': start_date.isoformat(),
            'end': now.isoformat(),
            'days': days
        },
        'hourly_requests': hourly_data,
        'top_countries': top_countries,
        'top_paths': top_paths,
        'status_codes': status_codes,
    })


@csrf_exempt
@ratelimit(key='ip', rate='30/m', method='POST', block=True)
def api_block_ip(request):
    """
    API endpoint to block an IP address.
    """
    if not request.user.is_authenticated or not request.user.is_staff:
        return JsonResponse({'error': 'Unauthorized'}, status=401)
    
    try:
        data = json.loads(request.body)
        ip_address = data.get('ip_address')
        reason = data.get('reason', 'Blocked via API')
        expires_in_hours = data.get('expires_in_hours')
        
        if not ip_address:
            return JsonResponse({'error': 'IP address required'}, status=400)
        
        # Calculate expiration
        expires_at = None
        if expires_in_hours:
            expires_at = timezone.now() + timedelta(hours=expires_in_hours)
        
        # Create or update block
        blocked_ip, created = BlockedIP.objects.update_or_create(
            ip_address=ip_address,
            defaults={
                'reason': reason,
                'blocked_by': f'api_user_{request.user.username}',
                'expires_at': expires_at,
                'is_active': True,
                'blocked_at': timezone.now(),
            }
        )
        
        # Clear cache
        cache_key = f"blocked_ip:{ip_address}"
        cache.delete(cache_key)
        
        return JsonResponse({
            'success': True,
            'message': f'IP {ip_address} has been blocked',
            'created': created
        })
        
    except json.JSONDecodeError:
        return JsonResponse({'error': 'Invalid JSON'}, status=400)
    except Exception as e:
        return JsonResponse({'error': str(e)}, status=500)


@require_http_methods(["GET"])
def health_check(request):
    """
    Simple health check endpoint (not rate limited).
    """
    return JsonResponse({
        'status': 'healthy',
        'timestamp': timezone.now().isoformat()
    })


def index(request):
    """Home page view."""
    return render(request, 'ip_tracking/index.html')


def logout_view(request):
    """Logout view."""
    logout(request)
    return redirect('index')


@user_passes_test(lambda u: u.is_staff)
@login_required
def admin_analytics(request):
    """Advanced analytics view for staff users."""
    now = timezone.now()
    
    # Get recent anomalies
    recent_anomalies = SuspiciousIP.objects.filter(
        detected_at__gte=now - timedelta(days=7)
    ).order_by('-detected_at')
    
    # Get rate limit events
    recent_rate_limits = RateLimitLog.objects.filter(
        occurred_at__gte=now - timedelta(days=1)
    ).order_by('-occurred_at')
    
    # Get geographic distribution
    geo_data = RequestLog.objects.filter(
        timestamp__gte=now - timedelta(days=7),
        country__isnull=False,
        city__isnull=False
    ).values('country', 'city', 'latitude', 'longitude').annotate(
        count=Count('id')
    ).order_by('-count')[:100]
    
    context = {
        'recent_anomalies': recent_anomalies,
        'recent_rate_limits': recent_rate_limits,
        'geo_data': list(geo_data),
    }
    
    return render(request, 'ip_tracking/admin_analytics.html', context)
