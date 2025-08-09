from datetime import datetime, timedelta
from app import db
from flask_login import UserMixin
import json

class Admin(UserMixin, db.Model):
    """Admin user model for dashboard access"""
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_login = db.Column(db.DateTime)
    
    def __repr__(self):
        return f'<Admin {self.username}>'

    @property
    def role(self):
        return 'admin'

    def get_id(self):  # type: ignore[override]
        return f'admin:{self.id}'


class Staff(UserMixin, db.Model):
    """Staff user model with limited privileges (check-in only)"""
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_login = db.Column(db.DateTime)

    def __repr__(self):
        return f'<Staff {self.username}>'

    @property
    def role(self):
        return 'staff'

    def get_id(self):  # type: ignore[override]
        return f'staff:{self.id}'

class Passenger(db.Model):
    """Passenger check-in model"""
    id = db.Column(db.Integer, primary_key=True)
    first_name = db.Column(db.String(100), nullable=False)
    last_name = db.Column(db.String(100), nullable=False)
    passport_number = db.Column(db.String(20), nullable=False)
    flight_number = db.Column(db.String(10), nullable=False)
    departure_date = db.Column(db.Date, nullable=False)
    seat_number = db.Column(db.String(10))
    boarding_pass_code = db.Column(db.String(100), unique=True)
    check_in_time = db.Column(db.DateTime, default=datetime.utcnow)
    status = db.Column(db.String(20), default='checked_in')
    ip_address = db.Column(db.String(45))  # For tracking and anomaly detection
    
    def __repr__(self):
        return f'<Passenger {self.first_name} {self.last_name} - {self.flight_number}>'

class Flight(db.Model):
    """Flight information model"""
    id = db.Column(db.Integer, primary_key=True)
    flight_number = db.Column(db.String(10), unique=True, nullable=False)
    destination = db.Column(db.String(100), nullable=False)
    departure_date = db.Column(db.Date, nullable=False)
    departure_time = db.Column(db.Time, nullable=False)
    gate = db.Column(db.String(10))
    status = db.Column(db.String(20), default='scheduled')
    aircraft_type = db.Column(db.String(50))
    
    def __repr__(self):
        return f'<Flight {self.flight_number} to {self.destination}>'

class SecurityLog(db.Model):
    """Security event logging model"""
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    event_type = db.Column(db.String(50), nullable=False)  # login_attempt, anomaly_detected, etc.
    severity = db.Column(db.String(20), default='info')  # info, warning, critical
    ip_address = db.Column(db.String(45))
    user_agent = db.Column(db.Text)
    details = db.Column(db.Text)
    admin_id = db.Column(db.Integer, db.ForeignKey('admin.id'), nullable=True)
    passenger_id = db.Column(db.Integer, db.ForeignKey('passenger.id'), nullable=True)
    
    def __repr__(self):
        return f'<SecurityLog {self.event_type} - {self.severity} at {self.timestamp}>'

class AnomalyDetection(db.Model):
    """AI anomaly detection results"""
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    anomaly_type = db.Column(db.String(50), nullable=False)
    confidence_score = db.Column(db.Float, nullable=False)
    details = db.Column(db.Text)
    ip_address = db.Column(db.String(45))
    resolved = db.Column(db.Boolean, default=False)
    false_positive = db.Column(db.Boolean, default=False)
    
    def __repr__(self):
        return f'<Anomaly {self.anomaly_type} - Score: {self.confidence_score}>'
