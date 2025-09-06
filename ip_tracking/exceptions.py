"""
Custom exceptions for IP tracking.
"""


class IPTrackingException(Exception):
    """Base exception for IP tracking related errors."""
    pass


class IPBlockedException(IPTrackingException):
    """Exception raised when an IP address is blocked."""
    pass


class GeolocationException(IPTrackingException):
    """Exception raised when geolocation lookup fails."""
    pass


class RateLimitException(IPTrackingException):
    """Exception raised when rate limit is exceeded."""
    pass


class AnomalyDetectionException(IPTrackingException):
    """Exception raised during anomaly detection process."""
    pass
