"""
Django admin configuration for IP tracking models.
"""

from django.contrib import admin
from django.utils.html import format_html
from django.urls import reverse
from django.utils import timezone
from django.db.models import Count
from datetime import timedelta

from .models import RequestLog, BlockedIP, SuspiciousIP, GeolocationCache, RateLimitLog


@admin.register(RequestLog)
class RequestLogAdmin(admin.ModelAdmin):
    list_display = ['ip_address', 'path', 'method', 'status_code', 'country', 'city', 'timestamp']
    list_filter = ['method', 'status_code', 'country', 'timestamp']
    search_fields = ['ip_address', 'path', 'user_agent']
    readonly_fields = ['timestamp', 'anonymized_ip']
    ordering = ['-timestamp']
    list_per_page = 50
    
    fieldsets = (
        ('Request Info', {
            'fields': ('ip_address', 'path', 'method', 'status_code', 'timestamp')
        }),
        ('Geolocation', {
            'fields': ('country', 'city', 'latitude', 'longitude'),
            'classes': ('collapse',)
        }),
        ('Additional Data', {
            'fields': ('user_agent', 'anonymized_ip'),
            'classes': ('collapse',)
        })
    )
    
    def get_queryset(self, request):
        # Optimize queries
        return super().get_queryset(request).select_related()


@admin.register(BlockedIP)
class BlockedIPAdmin(admin.ModelAdmin):
    list_display = ['ip_address', 'reason', 'blocked_at', 'blocked_by', 'expires_at', 'is_active_display']
    list_filter = ['is_active', 'blocked_at', 'expires_at']
    search_fields = ['ip_address', 'reason', 'blocked_by']
    readonly_fields = ['blocked_at']
    ordering = ['-blocked_at']
    
    fieldsets = (
        ('IP Block Info', {
            'fields': ('ip_address', 'reason', 'is_active')
        }),
        ('Block Details', {
            'fields': ('blocked_at', 'blocked_by', 'expires_at')
        })
    )
    
    def is_active_display(self, obj):
        if obj.is_active:
            if obj.expires_at and obj.expires_at < timezone.now():
                return format_html('<span style="color: orange;">Expired</span>')
            return format_html('<span style="color: green;">Active</span>')
        return format_html('<span style="color: red;">Inactive</span>')
    is_active_display.short_description = 'Status'
    
    actions = ['activate_blocks', 'deactivate_blocks']
    
    def activate_blocks(self, request, queryset):
        queryset.update(is_active=True)
        self.message_user(request, f'Activated {queryset.count()} IP blocks.')
    activate_blocks.short_description = 'Activate selected IP blocks'
    
    def deactivate_blocks(self, request, queryset):
        queryset.update(is_active=False)
        self.message_user(request, f'Deactivated {queryset.count()} IP blocks.')
    deactivate_blocks.short_description = 'Deactivate selected IP blocks'


@admin.register(SuspiciousIP)
class SuspiciousIPAdmin(admin.ModelAdmin):
    list_display = ['ip_address', 'reason', 'severity', 'request_count', 'detected_at', 'is_resolved']
    list_filter = ['reason', 'severity', 'is_resolved', 'detected_at']
    search_fields = ['ip_address', 'details']
    readonly_fields = ['detected_at', 'resolved_at']
    ordering = ['-detected_at']
    
    fieldsets = (
        ('Suspicious Activity', {
            'fields': ('ip_address', 'reason', 'severity', 'request_count')
        }),
        ('Detection Info', {
            'fields': ('detected_at', 'details')
        }),
        ('Resolution', {
            'fields': ('is_resolved', 'resolved_at', 'resolved_by'),
            'classes': ('collapse',)
        })
    )
    
    actions = ['mark_resolved', 'mark_unresolved', 'block_suspicious_ips']
    
    def mark_resolved(self, request, queryset):
        count = 0
        for obj in queryset:
            if not obj.is_resolved:
                obj.resolve(resolved_by=request.user.username)
                count += 1
        self.message_user(request, f'Marked {count} activities as resolved.')
    mark_resolved.short_description = 'Mark selected as resolved'
    
    def mark_unresolved(self, request, queryset):
        queryset.update(is_resolved=False, resolved_at=None, resolved_by=None)
        self.message_user(request, f'Marked {queryset.count()} activities as unresolved.')
    mark_unresolved.short_description = 'Mark selected as unresolved'
    
    def block_suspicious_ips(self, request, queryset):
        count = 0
        for obj in queryset:
            if not BlockedIP.is_blocked(obj.ip_address):
                BlockedIP.objects.create(
                    ip_address=obj.ip_address,
                    reason=f'Blocked due to: {obj.get_reason_display()}',
                    blocked_by=f'admin_{request.user.username}',
                    expires_at=timezone.now() + timedelta(hours=24)
                )
                count += 1
        self.message_user(request, f'Blocked {count} suspicious IPs.')
    block_suspicious_ips.short_description = 'Block selected suspicious IPs'


@admin.register(GeolocationCache)
class GeolocationCacheAdmin(admin.ModelAdmin):
    list_display = ['ip_address', 'country', 'city', 'isp', 'cached_at', 'expires_at']
    list_filter = ['country', 'cached_at', 'expires_at']
    search_fields = ['ip_address', 'country', 'city', 'isp']
    readonly_fields = ['cached_at']
    ordering = ['-cached_at']
    
    actions = ['refresh_geolocation']
    
    def refresh_geolocation(self, request, queryset):
        from .utils import get_geolocation_data
        count = 0
        for obj in queryset:
            geo_data = get_geolocation_data(obj.ip_address)
            if geo_data:
                for field, value in geo_data.items():
                    if hasattr(obj, field):
                        setattr(obj, field, value)
                obj.cached_at = timezone.now()
                obj.expires_at = timezone.now() + timedelta(hours=24)
                obj.save()
                count += 1
        self.message_user(request, f'Refreshed geolocation for {count} IPs.')
    refresh_geolocation.short_description = 'Refresh geolocation data'


@admin.register(RateLimitLog)
class RateLimitLogAdmin(admin.ModelAdmin):
    list_display = ['ip_address', 'endpoint', 'limit_type', 'occurred_at']
    list_filter = ['limit_type', 'occurred_at']
    search_fields = ['ip_address', 'endpoint']
    readonly_fields = ['occurred_at']
    ordering = ['-occurred_at']
    
    def get_queryset(self, request):
        # Only show recent logs to avoid performance issues
        week_ago = timezone.now() - timedelta(days=7)
        return super().get_queryset(request).filter(occurred_at__gte=week_ago)


# Custom admin site configuration
admin.site.site_header = 'IP Tracking Security Administration'
admin.site.site_title = 'IP Tracking Admin'
admin.site.index_title = 'Security Dashboard'
