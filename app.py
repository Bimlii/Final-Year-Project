import os
import logging
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager
from sqlalchemy.orm import DeclarativeBase
from werkzeug.middleware.proxy_fix import ProxyFix
import json
from datetime import datetime, timedelta

# Configure logging for debugging
logging.basicConfig(level=logging.DEBUG)

class Base(DeclarativeBase):
    pass

db = SQLAlchemy(model_class=Base)
login_manager = LoginManager()

# Create the app
app = Flask(__name__)
app.secret_key = os.environ.get("SESSION_SECRET", "cybersec-airport-checkin-2024")
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)

# Configure the database
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///secureair_cybersec.db"
app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {
    "pool_recycle": 300,
    "pool_pre_ping": True,
}

# Security configurations
app.config['WTF_CSRF_ENABLED'] = True
app.config['WTF_CSRF_TIME_LIMIT'] = None
app.config['CHECKIN_ACCESS_CODE'] = os.environ.get('CHECKIN_ACCESS_CODE')
app.config['CHECKIN_AUTH_REQUIRED'] = os.environ.get('CHECKIN_AUTH_REQUIRED', 'false').lower() == 'true'

# Initialize extensions
db.init_app(app)
login_manager.init_app(app)
login_manager.login_view = 'staff_login'
login_manager.login_message = 'Please log in as staff or admin to access this page.'
login_manager.login_message_category = 'info'

@login_manager.user_loader
def load_user(user_id):
    from models import Admin, Staff
    try:
        role_prefix, raw_id = user_id.split(':', 1)
        if role_prefix == 'admin':
            return Admin.query.get(int(raw_id))
        if role_prefix == 'staff':
            return Staff.query.get(int(raw_id))
    except Exception:
        # Backward compatibility for legacy numeric IDs stored
        try:
            return Admin.query.get(int(user_id))
        except Exception:
            return None
    return None

# Add custom Jinja filters
@app.template_filter('from_json')
def from_json(value):
    """Parse JSON string in templates"""
    try:
        if isinstance(value, str):
            return json.loads(value)
        return value
    except (ValueError, TypeError):
        return {}

# Import routes after app initialization
from enhanced_routes import *

with app.app_context():
    # Import models to ensure tables are created
    import models
    import enhanced_models
    
    # Create all database tables
    db.create_all()
    
    # Create default admin and staff users if they don't exist
    from models import Admin, Staff
    from werkzeug.security import generate_password_hash
    
    try:
        admin = Admin.query.filter_by(username='admin').first()
        if not admin:
            default_admin = Admin()
            default_admin.username = 'admin'
            default_admin.email = 'admin@airport.security'
            default_admin.password_hash = generate_password_hash('SecureAdmin2024!')
            db.session.add(default_admin)
            db.session.commit()
            app.logger.info("Default admin user created: admin / SecureAdmin2024!")

        staff = Staff.query.filter_by(username='staff').first()
        if not staff:
            default_staff = Staff()
            default_staff.username = 'staff'
            default_staff.email = 'staff@airport.security'
            default_staff.password_hash = generate_password_hash('SecureStaff2024!')
            db.session.add(default_staff)
            db.session.commit()
            app.logger.info("Default staff user created: staff / SecureStaff2024!")
    except Exception as e:
        app.logger.info(f"Database initialization: {e}")
        db.session.rollback()

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
