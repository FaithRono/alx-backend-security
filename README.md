# IP Tracking: Security and Analytics

A comprehensive Django-based IP tracking system for web security and analytics. This project implements advanced IP monitoring, blacklisting, geolocation analytics, rate limiting, and anomaly detection to enhance web application security.

## 🚀 Features

### Core Functionality
- **IP Logging Middleware**: Logs all incoming requests with IP addresses, timestamps, and metadata
- **IP Blacklisting**: Block malicious IPs with automatic and manual blocking capabilities
- **Geolocation Analytics**: Track user locations and analyze geographic patterns
- **Rate Limiting**: Intelligent rate limiting for authenticated and anonymous users
- **Anomaly Detection**: Machine learning-based detection of suspicious activities

### Security Features
- **Real-time Threat Detection**: Automatic identification of high-frequency attacks
- **Sensitive Endpoint Protection**: Special monitoring for critical paths like `/admin/`, `/login/`
- **Auto-blocking**: Automatic blocking of critical threats
- **Privacy Compliance**: GDPR/CCPA compliant with IP anonymization

### Analytics & Monitoring
- **Real-time Dashboards**: Comprehensive analytics with visual insights
- **Geographic Distribution**: World map of user locations
- **Request Pattern Analysis**: Detailed analysis of traffic patterns
- **Security Reports**: Automated weekly security reports

## 📋 Requirements

### System Requirements
- Python 3.8+
- Redis (for caching and Celery)
- Django 4.2+

### Python Dependencies
```
Django>=4.2.0
django-ipware>=5.0.0
django-ratelimit>=3.0.1
celery>=5.3.0
redis>=4.5.0
geoip2>=4.7.0
maxminddb>=2.2.0
requests>=2.31.0
scikit-learn>=1.3.0
numpy>=1.24.0
pandas>=2.0.0
```

## 🛠️ Installation

### 1. Clone the Repository
```bash
git clone https://github.com/your-username/alx-backend-security.git
cd alx-backend-security
```

### 2. Create Virtual Environment
```bash
python -m venv venv
# Windows
venv\Scripts\activate
# Linux/Mac
source venv/bin/activate
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Install and Start Redis
#### Windows (using Chocolatey):
```powershell
choco install redis-64
redis-server
```

#### Linux (Ubuntu/Debian):
```bash
sudo apt-get install redis-server
sudo systemctl start redis-server
```

#### Mac (using Homebrew):
```bash
brew install redis
brew services start redis
```

### 5. Configure Django Settings
```bash
# Copy environment template (create if needed)
cp .env.example .env

# Edit .env file with your configuration
# REDIS_HOST=localhost
# REDIS_PORT=6379
# IPINFO_TOKEN=your_ipinfo_token_here (optional)
```

### 6. Run Database Migrations
```bash
python manage.py makemigrations
python manage.py migrate
```

### 7. Create Superuser
```bash
python manage.py createsuperuser
```

### 8. Start the Development Server
```bash
python manage.py runserver
```

### 9. Start Celery Worker (in a new terminal)
```bash
# Windows
celery -A ip_security worker --loglevel=info --pool=solo

# Linux/Mac
celery -A ip_security worker --loglevel=info
```

### 10. Start Celery Beat (in another terminal)
```bash
celery -A ip_security beat --loglevel=info
```

## 🔧 Configuration

### Django Settings
Key configuration options in `ip_security/settings.py`:

```python
# IP Tracking Configuration
IP_TRACKING = {
    'GEOLOCATION_ENABLED': True,
    'GEOLOCATION_CACHE_TIMEOUT': 24 * 60 * 60,  # 24 hours
    'ANOMALY_DETECTION_ENABLED': True,
    'ANOMALY_REQUEST_THRESHOLD': 100,  # requests per hour
    'DATA_RETENTION_DAYS': 30,  # Keep logs for 30 days
    'PRIVACY_ANONYMIZE_IPS': True,  # Anonymize last octet for privacy
    'SENSITIVE_PATHS': ['/admin/', '/login/', '/api/auth/'],
}

# Rate Limiting Configuration
RATELIMIT_USE_CACHE = 'default'
RATELIMIT_ENABLE = True
```

### Environment Variables
Create a `.env` file in the project root:

```env
# Redis Configuration
REDIS_HOST=localhost
REDIS_PORT=6379
REDIS_DB=0

# Geolocation API Keys (optional)
IPINFO_TOKEN=your_ipinfo_token_here

# Security
SECRET_KEY=your-secret-key-here
DEBUG=True

# Email Configuration (for alerts)
EMAIL_HOST=smtp.gmail.com
EMAIL_PORT=587
EMAIL_USE_TLS=True
EMAIL_HOST_USER=your-email@gmail.com
EMAIL_HOST_PASSWORD=your-app-password
```

## 📚 Usage

### 1. Basic IP Logging
The middleware automatically logs all requests:
- IP address
- Timestamp
- Request path
- HTTP method
- Status code
- User agent
- Geolocation data (if enabled)

### 2. IP Blacklisting

#### Command Line
```bash
# Block an IP permanently
python manage.py block_ip 192.168.1.100 --reason "Suspicious activity"

# Block an IP for 24 hours
python manage.py block_ip 192.168.1.100 --expires-in-hours 24

# Unblock an IP
python manage.py unblock_ip 192.168.1.100

# Clean up expired blocks
python manage.py unblock_ip --all-expired
```

#### Django Admin
1. Go to `/admin/ip_tracking/blockedip/`
2. Add new blocked IPs
3. Set expiration times and reasons

#### API
```python
# POST /api/block-ip/
{
    "ip_address": "192.168.1.100",
    "reason": "Suspicious activity",
    "expires_in_hours": 24
}
```

### 3. Rate Limiting
Rate limits are automatically applied:
- **Anonymous users**: 5 requests/minute on sensitive endpoints
- **Authenticated users**: 10 requests/minute
- **API endpoints**: 20-30 requests/minute

#### Custom Rate Limiting
```python
from django_ratelimit.decorators import ratelimit

@ratelimit(key='ip', rate='10/m', method='POST', block=True)
def my_view(request):
    # Your view logic here
    pass
```

### 4. Anomaly Detection
Automated detection runs hourly and flags:
- **High Frequency**: >100 requests/hour
- **Sensitive Access**: Multiple attempts on `/admin/`, `/login/`
- **Geographic Anomalies**: Same IP from multiple countries
- **User Agent Anomalies**: Suspicious bot-like patterns

### 5. Analytics Dashboard
Access the dashboard at `/dashboard/` to view:
- Real-time request statistics
- Geographic distribution of users
- Top countries and paths
- Recent blocked IPs
- Suspicious activity alerts

### 6. API Endpoints

#### Request Logs
```bash
GET /api/request-logs/?page=1&per_page=50&ip=192.168.1.1
```

#### Analytics Data
```bash
GET /api/analytics/?days=7
```

#### Block IP
```bash
POST /api/block-ip/
Content-Type: application/json

{
    "ip_address": "192.168.1.100",
    "reason": "Manual block",
    "expires_in_hours": 24
}
```

## 🔍 Monitoring and Maintenance

### Automated Tasks
Celery handles these background tasks:
- **Hourly**: Anomaly detection
- **Daily**: Data cleanup and maintenance
- **Weekly**: Security report generation

### Manual Maintenance
```bash
# Clean up old data manually
python manage.py cleanup_old_data

# Generate security report
python manage.py generate_security_report

# Check system health
curl http://localhost:8000/health/
```

### Logs
Application logs are stored in:
- `logs/ip_tracking.log` - Main application logs
- Celery logs - Console output from worker processes

## 🛡️ Security Considerations

### Privacy Compliance
- IP addresses are anonymized after 30 days
- Geolocation data is cached efficiently
- User data retention policies are enforced
- GDPR/CCPA compliance features included

### Performance Optimization
- Redis caching for blocked IP lookups
- Database indexes on frequently queried fields
- Efficient batch processing for geolocation
- Rate limiting to prevent abuse

### Best Practices
1. **Regular Monitoring**: Check the dashboard daily
2. **Review Alerts**: Investigate suspicious activities promptly
3. **Update Blacklists**: Regularly review and update blocked IPs
4. **Data Retention**: Configure appropriate retention periods
5. **Backup**: Regular database backups recommended

## 🔧 Troubleshooting

### Common Issues

#### Redis Connection Error
```bash
# Check if Redis is running
redis-cli ping
# Should return PONG

# Start Redis if needed
redis-server
```

#### Celery Not Starting
```bash
# Check Redis connection
python -c "import redis; r = redis.Redis(); print(r.ping())"

# Start worker with debugging
celery -A ip_security worker --loglevel=debug
```

#### Geolocation Not Working
1. Check internet connectivity
2. Verify API keys in settings
3. Check rate limits on geolocation services

#### High Memory Usage
1. Adjust data retention settings
2. Clean up old logs more frequently
3. Optimize database queries

### Performance Tuning

#### Database Optimization
```sql
-- Add indexes for better performance
CREATE INDEX CONCURRENTLY idx_requestlog_ip_timestamp 
ON ip_tracking_requestlog(ip_address, timestamp);

CREATE INDEX CONCURRENTLY idx_requestlog_country 
ON ip_tracking_requestlog(country);
```

#### Caching Configuration
```python
# Increase cache timeout for frequently accessed data
CACHES = {
    'default': {
        'BACKEND': 'django.core.cache.backends.redis.RedisCache',
        'LOCATION': 'redis://127.0.0.1:6379/1',
        'OPTIONS': {
            'CLIENT_CLASS': 'django_redis.client.DefaultClient',
        },
        'KEY_PREFIX': 'ip_tracking',
        'TIMEOUT': 300,
    }
}
```

## 📊 Analytics Features

### Dashboard Metrics
- Total requests (today/week)
- Unique IP addresses
- Geographic distribution
- Top countries and paths
- Status code distribution
- Recent suspicious activities

### Reports
- **Security Report**: Weekly automated reports
- **IP Analysis**: Detailed analysis per IP
- **Geographic Insights**: Country-based statistics
- **Threat Assessment**: Risk scoring and analysis

### Visualization
- Request heatmaps by time
- Geographic distribution maps
- Traffic pattern charts
- Anomaly detection graphs

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable
5. Submit a pull request

### Development Setup
```bash
# Install development dependencies
pip install -r requirements-dev.txt

# Run tests
python manage.py test

# Check code style
flake8 .
black .
```

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- Django community for the excellent framework
- ipware library for reliable IP detection
- Celery for background task processing
- Redis for high-performance caching
- MaxMind for geolocation data
- scikit-learn for machine learning capabilities

## 📞 Support

For issues and questions:
1. Check the troubleshooting section
2. Review existing GitHub issues
3. Create a new issue with detailed information
4. Include logs and configuration details

## 🔄 Updates and Maintenance

### Regular Updates
- Update dependencies monthly
- Review security patches
- Monitor performance metrics
- Clean up old data regularly

### Version History
- **v1.0.0**: Initial release with core features
- **v1.1.0**: Added anomaly detection
- **v1.2.0**: Enhanced analytics dashboard
- **v1.3.0**: Privacy compliance features

---

**Built with ❤️ for web security and analytics**