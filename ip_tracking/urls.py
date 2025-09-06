"""
URL patterns for IP tracking application.
"""

from django.urls import path
from django.views.decorators.cache import cache_page
from . import views

# Set cache timeout for API endpoints
API_CACHE_TIMEOUT = 300  # 5 minutes

urlpatterns = [
    # Main pages
    path('', views.index, name='index'),
    path('login/', views.login_view, name='login'),
    path('logout/', views.logout_view, name='logout'),
    path('dashboard/', views.dashboard, name='dashboard'),
    path('admin-analytics/', views.admin_analytics, name='admin_analytics'),
    
    # API endpoints
    path('api/request-logs/', 
         cache_page(API_CACHE_TIMEOUT)(views.api_request_logs), 
         name='api_request_logs'),
    path('api/analytics/', 
         cache_page(API_CACHE_TIMEOUT)(views.api_analytics), 
         name='api_analytics'),
    path('api/block-ip/', views.api_block_ip, name='api_block_ip'),
    
    # Health check
    path('health/', views.health_check, name='health_check'),
]
