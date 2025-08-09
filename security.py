import re
import hashlib
import secrets
from datetime import datetime, timedelta
from flask import request, session
from app import app

class SecurityManager:
    """Comprehensive security management class"""
    
    def __init__(self):
        self.failed_attempts = {}  # Track failed login attempts
        self.rate_limits = {}      # Track API rate limiting
    
    def check_rate_limit(self, ip_address, limit=10, window=60):
        """Rate limiting implementation"""
        now = datetime.utcnow()
        
        if ip_address not in self.rate_limits:
            self.rate_limits[ip_address] = []
        
        # Clean old entries
        self.rate_limits[ip_address] = [
            timestamp for timestamp in self.rate_limits[ip_address]
            if now - timestamp < timedelta(seconds=window)
        ]
        
        if len(self.rate_limits[ip_address]) >= limit:
            return False
        
        self.rate_limits[ip_address].append(now)
        return True
    
    def check_failed_attempts(self, ip_address, max_attempts=5, lockout_time=300):
        """Check if IP is locked out due to failed attempts"""
        if ip_address not in self.failed_attempts:
            return True
        
        attempts, last_attempt = self.failed_attempts[ip_address]
        
        # Check if lockout period has expired
        if datetime.utcnow() - last_attempt > timedelta(seconds=lockout_time):
            del self.failed_attempts[ip_address]
            return True
        
        return attempts < max_attempts
    
    def record_failed_attempt(self, ip_address):
        """Record a failed login attempt"""
        if ip_address not in self.failed_attempts:
            self.failed_attempts[ip_address] = [0, datetime.utcnow()]
        
        self.failed_attempts[ip_address][0] += 1
        self.failed_attempts[ip_address][1] = datetime.utcnow()
    
    def generate_csrf_token(self):
        """Generate CSRF token for forms"""
        if 'csrf_token' not in session:
            session['csrf_token'] = secrets.token_hex(16)
        return session['csrf_token']
    
    def validate_csrf_token(self, token):
        """Validate CSRF token"""
        return token and session.get('csrf_token') == token

def sanitize_input(input_string):
    """Sanitize user input to prevent XSS and injection attacks"""
    if not input_string:
        return ""
    
    # Remove potentially dangerous characters
    sanitized = re.sub(r'[<>"\']', '', input_string)
    
    # Remove SQL injection patterns
    sql_patterns = [
        r'(\s*(UNION|SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER)\s+)',
        r'(\s*(OR|AND)\s+\d+\s*=\s*\d+)',
        r'(\s*;\s*)',
        r'(--\s*)',
        r'(/\*.*?\*/)'
    ]
    
    for pattern in sql_patterns:
        sanitized = re.sub(pattern, '', sanitized, flags=re.IGNORECASE)
    
    return sanitized.strip()

def validate_passport(passport_number):
    """Validate passport number format"""
    if not passport_number:
        return False
    
    # Basic passport validation (alphanumeric, 6-12 characters)
    pattern = r'^[A-Z0-9]{6,12}$'
    return bool(re.match(pattern, passport_number))

def validate_flight(flight_number):
    """Validate flight number format"""
    if not flight_number:
        return False
    
    # Flight number format: 2-3 letters followed by 1-4 digits
    pattern = r'^[A-Z]{2,3}\d{1,4}$'
    return bool(re.match(pattern, flight_number))

def validate_email(email):
    """Validate email format"""
    if not email:
        return False
    
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return bool(re.match(pattern, email))

def hash_sensitive_data(data):
    """Hash sensitive data for logging purposes"""
    return hashlib.sha256(data.encode()).hexdigest()[:16]

def check_suspicious_patterns(user_input):
    """Check for suspicious input patterns"""
    suspicious_patterns = [
        r'script\s*>',
        r'javascript:',
        r'vbscript:',
        r'onload\s*=',
        r'onerror\s*=',
        r'eval\s*\(',
        r'document\.',
        r'window\.',
        r'alert\s*\(',
        r'<\s*iframe',
        r'<\s*object',
        r'<\s*embed'
    ]
    
    for pattern in suspicious_patterns:
        if re.search(pattern, user_input, re.IGNORECASE):
            return True
    
    return False

class InputValidator:
    """Comprehensive input validation class"""
    
    @staticmethod
    def validate_name(name):
        """Validate person name"""
        if not name or len(name) < 2 or len(name) > 50:
            return False
        
        # Allow letters, spaces, hyphens, and apostrophes
        pattern = r"^[a-zA-Z\s\-']+$"
        return bool(re.match(pattern, name))
    
    @staticmethod
    def validate_date(date_string):
        """Validate date format"""
        try:
            datetime.strptime(date_string, '%Y-%m-%d')
            return True
        except ValueError:
            return False
    
    @staticmethod
    def validate_ip_address(ip):
        """Validate IP address format"""
        pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        if not re.match(pattern, ip):
            return False
        
        parts = ip.split('.')
        return all(0 <= int(part) <= 255 for part in parts)

# Security middleware functions
@app.before_request
def security_headers():
    """Add security headers to all responses"""
    pass

@app.after_request
def apply_security_headers(response):
    """Apply security headers to responses"""
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    response.headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data:; font-src 'self' https://cdn.jsdelivr.net;"
    return response
