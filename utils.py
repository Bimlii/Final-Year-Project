import secrets
import string
from datetime import datetime, timedelta
from app import db
from models import SecurityLog

def generate_boarding_pass_code():
    """Generate a unique boarding pass code"""
    # Format: 2 letters + 4 digits + 2 letters
    letters = string.ascii_uppercase
    digits = string.digits
    
    code = (
        ''.join(secrets.choice(letters) for _ in range(2)) +
        ''.join(secrets.choice(digits) for _ in range(4)) +
        ''.join(secrets.choice(letters) for _ in range(2))
    )
    
    return code

def log_security_event(event_type, severity, details, ip_address, admin_id=None, passenger_id=None):
    """Log security events to the database"""
    try:
        log_entry = SecurityLog()
        log_entry.event_type = event_type
        log_entry.severity = severity
        log_entry.details = details
        log_entry.ip_address = ip_address
        log_entry.admin_id = admin_id
        log_entry.passenger_id = passenger_id
        
        db.session.add(log_entry)
        db.session.commit()
        
    except Exception as e:
        print(f"Error logging security event: {e}")
        db.session.rollback()

def format_timestamp(timestamp):
    """Format timestamp for display"""
    return timestamp.strftime('%Y-%m-%d %H:%M:%S UTC')

def get_severity_badge_class(severity):
    """Get Bootstrap badge class for severity level"""
    severity_classes = {
        'info': 'bg-primary',
        'warning': 'bg-warning text-dark',
        'critical': 'bg-danger'
    }
    return severity_classes.get(severity, 'bg-secondary')

def truncate_text(text, max_length=100):
    """Truncate text to specified length"""
    if len(text) <= max_length:
        return text
    return text[:max_length-3] + '...'

def validate_date_range(start_date, end_date):
    """Validate that date range is logical"""
    if not start_date or not end_date:
        return False
    return start_date <= end_date

def clean_old_logs(days=30):
    """Clean security logs older than specified days"""
    try:
        cutoff_date = datetime.utcnow() - timedelta(days=days)
        old_logs = SecurityLog.query.filter(SecurityLog.timestamp < cutoff_date).all()
        
        for log in old_logs:
            db.session.delete(log)
        
        db.session.commit()
        return len(old_logs)
        
    except Exception as e:
        print(f"Error cleaning old logs: {e}")
        db.session.rollback()
        return 0

def get_client_ip(request):
    """Get client IP address, handling proxies"""
    if request.environ.get('HTTP_X_FORWARDED_FOR'):
        return request.environ['HTTP_X_FORWARDED_FOR'].split(',')[0].strip()
    elif request.environ.get('HTTP_X_REAL_IP'):
        return request.environ['HTTP_X_REAL_IP']
    else:
        return request.environ.get('REMOTE_ADDR', '127.0.0.1')

def mask_sensitive_data(data, mask_char='*', visible_chars=4):
    """Mask sensitive data for logging/display"""
    if not data or len(data) <= visible_chars:
        return data
    
    return data[:visible_chars] + mask_char * (len(data) - visible_chars)

def generate_session_token():
    """Generate secure session token"""
    return secrets.token_urlsafe(32)

def validate_file_upload(file, allowed_extensions=None, max_size=5*1024*1024):
    """Validate file upload security"""
    if not allowed_extensions:
        allowed_extensions = {'txt', 'pdf', 'png', 'jpg', 'jpeg'}
    
    if not file or not file.filename:
        return False, "No file selected"
    
    # Check file extension
    if '.' not in file.filename:
        return False, "File must have an extension"
    
    ext = file.filename.rsplit('.', 1)[1].lower()
    if ext not in allowed_extensions:
        return False, f"File type not allowed. Allowed: {', '.join(allowed_extensions)}"
    
    # Check file size (if possible)
    try:
        file.seek(0, 2)  # Seek to end
        size = file.tell()
        file.seek(0)    # Reset to beginning
        
        if size > max_size:
            return False, f"File too large. Maximum size: {max_size // (1024*1024)}MB"
    except:
        pass  # Skip size check if not possible
    
    return True, "File validation passed"
