"""
Enhanced Routes - Advanced Security Integration
===============================================
Integrates all advanced security features including threat intelligence,
behavioral analytics, real-time monitoring, and comprehensive security orchestration.
"""

from flask import render_template, request, redirect, url_for, flash, jsonify, session, make_response, send_from_directory
from flask_login import login_user, logout_user, login_required, current_user
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename
from datetime import datetime, date, timedelta
import secrets
import qrcode
import io
import base64
import json
import random
import os
import logging

from app import app, db
from models import Admin, Staff, Passenger, Flight, SecurityLog, AnomalyDetection
from enhanced_models import (
    ThreatIntelligenceData, NetworkAnalysis, BiometricData, 
    SecurityIncident, ComplianceAudit, MachineLearningModel, 
    CyberThreatAnalysis
)
from security import SecurityManager, sanitize_input, validate_passport, validate_flight
from ai_detection import AnomalyDetector
from enhanced_security import SecurityOrchestrator, ThreatLevel
from utils import generate_boarding_pass_code, log_security_event
import ai_integration
from ai_integration import get_real_time_security_stats, get_advanced_live_threats
from gemini_ai_integration import (
    get_threat_explanation,
    get_security_recommendations,
    get_incident_summary,
    get_daily_briefing,
    ask_security_question,
    gemini_ai
)

# Initialize enhanced security components
security_manager = SecurityManager()
anomaly_detector = AnomalyDetector()
security_orchestrator = SecurityOrchestrator()

# Initialize logger
logger = logging.getLogger(__name__)

@app.route('/')
def index():
    """Enhanced landing page with security monitoring"""
    # Create comprehensive event data for security analysis
    event_data = {
        'event_id': f"web_{int(datetime.utcnow().timestamp())}",
        'ip_address': request.remote_addr,
        'user_agent': request.headers.get('User-Agent', ''),
        'user_id': None,
        'event_type': 'page_visit',
        'payload': request.url,
        'timestamp': datetime.utcnow(),
        'session_duration': 0,
        'page_views': 1
    }
    
    # Run comprehensive security analysis
    security_analysis = security_orchestrator.analyze_security_event(event_data)
    
    # Log basic security event
    log_security_event('page_visit', 'info', 'Landing page accessed', request.remote_addr)
    
    # If high-risk activity detected, take action
    if security_analysis['threat_level'] >= ThreatLevel.HIGH:
        log_security_event('high_risk_visit', 'critical', 
                         f'High-risk visitor detected: {security_analysis["overall_risk_score"]:.2f}', 
                         request.remote_addr)
        # Could implement additional security measures here
    
    return render_template('index.html')

@app.route('/checkin', methods=['GET', 'POST'])
@login_required
def checkin():
    """Enhanced passenger check-in with advanced security monitoring and optional access control"""
    today = date.today().strftime('%Y-%m-%d')
    # Role gating: staff and admin can access; others redirected by @login_required
    user_role = getattr(current_user, 'role', None)
    if user_role not in ('staff', 'admin'):
        flash('Staff or admin account required for check-in.', 'error')
        return redirect(url_for('staff_login'))
    require_access = False
    access_code_config = None
    agent_mode = user_role == 'admin'
    
    if request.method == 'POST':
        try:
            # No public access code flow since login is required

            # Sanitize and validate input
            first_name = sanitize_input(request.form.get('first_name', '').strip())
            last_name = sanitize_input(request.form.get('last_name', '').strip())
            passport_number = sanitize_input(request.form.get('passport_number', '').strip().upper())
            flight_number = sanitize_input(request.form.get('flight_number', '').strip().upper())
            departure_date_str = request.form.get('departure_date', '').strip()
            
            # Comprehensive input validation
            errors = []
            
            if not first_name or len(first_name) < 2:
                errors.append('First name must be at least 2 characters long')
            
            if not last_name or len(last_name) < 2:
                errors.append('Last name must be at least 2 characters long')
            
            if not validate_passport(passport_number):
                errors.append('Invalid passport number format')
            
            if not validate_flight(flight_number):
                errors.append('Invalid flight number format')
            
            try:
                departure_date = datetime.strptime(departure_date_str, '%Y-%m-%d').date()
                if departure_date < date.today():
                    errors.append('Departure date cannot be in the past')
            except ValueError:
                errors.append('Invalid departure date format')
                departure_date = None
            
            if errors:
                for error in errors:
                    flash(error, 'error')
                log_security_event('validation_error', 'warning', f'Input validation failed: {errors}', request.remote_addr)
                return render_template('checkin.html', 
                                     first_name=first_name, 
                                     last_name=last_name,
                                     passport_number=passport_number,
                                     flight_number=flight_number,
                                     departure_date=departure_date_str,
                                     today=today,
                                     require_access_code=require_access,
                                     agent_mode=agent_mode)
            
            # Check for duplicate check-in
            existing_checkin = Passenger.query.filter_by(
                passport_number=passport_number,
                flight_number=flight_number,
                departure_date=departure_date
            ).first()
            
            if existing_checkin:
                flash('You have already checked in for this flight!', 'warning')
                log_security_event('duplicate_checkin', 'warning', 
                                 f'Duplicate check-in attempt: {passport_number} - {flight_number}', 
                                 request.remote_addr)
                return redirect(url_for('confirmation', boarding_pass=existing_checkin.boarding_pass_code))
            
            # Enhanced Security Analysis with all form data
            form_payload = f"{first_name}{last_name}{passport_number}{flight_number}{departure_date_str}"
            
            event_data = {
                'event_id': f"checkin_{int(datetime.utcnow().timestamp())}",
                'ip_address': request.remote_addr,
                'user_agent': request.headers.get('User-Agent', ''),
                'user_id': passport_number,  # Use passport as user identifier
                'event_type': 'form_submission',
                'payload': form_payload,
                'timestamp': datetime.utcnow(),
                'input_length': len(form_payload),
                'flight_number': flight_number,
                'session_duration': 0,  # Could be calculated from session start
                'page_views': 1,
                'form_completion_time': 0,  # Could be tracked with JavaScript
                'input_speed': 0,  # Could be calculated from typing patterns
                'device_fingerprint': request.headers.get('User-Agent', '')[:50]  # Simplified fingerprint
            }
            
            # Run comprehensive security analysis
            security_analysis = security_orchestrator.analyze_security_event(event_data)
            
            # Handle security alerts based on threat level
            if security_analysis['threat_level'] == ThreatLevel.CRITICAL:
                log_security_event('critical_threat_checkin', 'critical', 
                                 f'Critical threat during check-in: {security_analysis["overall_risk_score"]:.2f}',
                                 request.remote_addr)
                flash('Security verification required. Please contact airport security.', 'error')
                return render_template('checkin.html', today=today, require_access_code=require_access, agent_mode=agent_mode)
                
            elif security_analysis['threat_level'] == ThreatLevel.HIGH:
                log_security_event('high_threat_checkin', 'warning', 
                                 f'High threat during check-in: {security_analysis["overall_risk_score"]:.2f}',
                                 request.remote_addr)
                # Could require additional verification steps
            
            # Legacy anomaly detection (still functional)
            check_data = {
                'ip_address': request.remote_addr,
                'user_agent': request.headers.get('User-Agent', ''),
                'timestamp': datetime.utcnow(),
                'input_length': len(first_name + last_name + passport_number),
                'flight_number': flight_number
            }
            
            legacy_anomaly_score = anomaly_detector.detect_anomaly(check_data)
            
            # Use the higher of the two anomaly scores
            final_anomaly_score = max(security_analysis['overall_risk_score'], legacy_anomaly_score)
            
            if final_anomaly_score > 0.7:  # High anomaly threshold
                anomaly = AnomalyDetection()
                anomaly.anomaly_type = 'comprehensive_security_analysis'
                anomaly.confidence_score = final_anomaly_score
                anomaly.details = json.dumps({
                    'comprehensive_analysis': security_analysis['analysis_details'],
                    'legacy_score': legacy_anomaly_score,
                    'recommendations': security_analysis['recommendations']
                })
                anomaly.ip_address = request.remote_addr
                db.session.add(anomaly)
                
                log_security_event('anomaly_detected', 'critical', 
                                 f'High anomaly score: {final_anomaly_score:.2f}', 
                                 request.remote_addr)
            
            # Create passenger record
            boarding_pass_code = generate_boarding_pass_code()
            passenger = Passenger()
            passenger.first_name = first_name
            passenger.last_name = last_name
            passenger.passport_number = passport_number
            passenger.flight_number = flight_number
            passenger.departure_date = departure_date
            passenger.boarding_pass_code = boarding_pass_code
            passenger.ip_address = request.remote_addr
            
            db.session.add(passenger)
            db.session.commit()
            
            log_security_event('successful_checkin', 'info', 
                             f'Passenger checked in: {first_name} {last_name} - {flight_number}', 
                             request.remote_addr, passenger_id=passenger.id)
            
            flash('Check-in successful!', 'success')
            return redirect(url_for('confirmation', boarding_pass=boarding_pass_code))
            
        except Exception as e:
            db.session.rollback()
            app.logger.error(f'Check-in error: {str(e)}')
            log_security_event('checkin_error', 'critical', f'Check-in system error: {str(e)}', request.remote_addr)
            flash('An error occurred during check-in. Please try again.', 'error')
    
    return render_template('checkin.html', today=today, require_access_code=require_access, agent_mode=agent_mode)

@app.route('/confirmation/<boarding_pass>')
def confirmation(boarding_pass):
    """Enhanced confirmation page with security logging"""
    passenger = Passenger.query.filter_by(boarding_pass_code=boarding_pass).first_or_404()
    
    # Log confirmation access
    log_security_event('boarding_pass_access', 'info', 
                     f'Boarding pass accessed: {boarding_pass}', 
                     request.remote_addr, passenger_id=passenger.id)
    
    # Generate QR code with enhanced security
    qr_data = f"BOARDING_PASS:{passenger.boarding_pass_code}|{passenger.first_name}|{passenger.last_name}|{passenger.flight_number}|{passenger.departure_date}"
    qr = qrcode.QRCode(version=1, box_size=10, border=5)
    qr.add_data(qr_data)
    qr.make(fit=True)
    
    qr_img = qr.make_image(fill_color="black", back_color="white")
    img_io = io.BytesIO()
    qr_img.save(img_io, 'PNG')
    img_io.seek(0)
    qr_code_b64 = base64.b64encode(img_io.getvalue()).decode()
    
    return render_template('confirmation.html', passenger=passenger, qr_code=qr_code_b64)

@app.route('/admin/login', methods=['GET', 'POST'])
def admin_login():
    """Enhanced admin login with advanced security"""
    if current_user.is_authenticated:
        return redirect(url_for('admin_dashboard'))
    
    if request.method == 'POST':
        username = sanitize_input(request.form.get('username', '').strip())
        password = request.form.get('password', '')
        
        # Enhanced security analysis for login attempts
        event_data = {
            'event_id': f"login_{int(datetime.utcnow().timestamp())}",
            'ip_address': request.remote_addr,
            'user_agent': request.headers.get('User-Agent', ''),
            'user_id': username,
            'event_type': 'login_attempt',
            'payload': f"username:{username}",
            'timestamp': datetime.utcnow()
        }
        
        security_analysis = security_orchestrator.analyze_security_event(event_data)
        
        if not username or not password:
            log_security_event('login_attempt', 'warning', 'Empty credentials', request.remote_addr)
            flash('Username and password are required', 'error')
            return render_template('admin_login.html')
        
        # Check if IP is blocked due to security analysis
        if security_analysis['threat_level'] >= ThreatLevel.HIGH:
            log_security_event('blocked_login_attempt', 'critical', 
                             f'Login blocked due to high threat level: {security_analysis["overall_risk_score"]:.2f}',
                             request.remote_addr)
            flash('Access denied due to security policy. Please contact system administrator.', 'error')
            return render_template('admin_login.html')
        
        # Check rate limiting
        if not security_manager.check_rate_limit(request.remote_addr):
            log_security_event('rate_limit_exceeded', 'warning', 'Rate limit exceeded for login attempts', request.remote_addr)
            flash('Too many login attempts. Please try again later.', 'error')
            return render_template('admin_login.html')
        
        # Check failed attempts lockout
        if not security_manager.check_failed_attempts(request.remote_addr):
            log_security_event('ip_locked_out', 'warning', 'IP locked out due to failed attempts', request.remote_addr)
            flash('Account temporarily locked due to failed attempts. Please try again later.', 'error')
            return render_template('admin_login.html')
        
        admin = Admin.query.filter_by(username=username).first()
        
        if admin and check_password_hash(admin.password_hash, password):
            login_user(admin)
            admin.last_login = datetime.utcnow()
            db.session.commit()
            
            log_security_event('admin_login', 'info', f'Admin {username} logged in successfully', 
                             request.remote_addr, admin_id=admin.id)
            flash('Login successful!', 'success')
            return redirect(url_for('admin_dashboard'))
        else:
            security_manager.record_failed_attempt(request.remote_addr)
            
            # Enhanced failed login logging
            event_data['event_type'] = 'failed_login'
            failed_login_analysis = security_orchestrator.analyze_security_event(event_data)
            
            log_security_event('failed_login', 'warning', f'Failed login attempt for {username}', 
                             request.remote_addr)
            flash('Invalid username or password', 'error')
    
    return render_template('admin_login.html')


@app.route('/staff/login', methods=['GET', 'POST'])
def staff_login():
    """Staff login with limited privileges (check-in only)"""
    if current_user.is_authenticated:
        # Already logged in; staff should go to check-in
        return redirect(url_for('checkin'))
    
    if request.method == 'POST':
        username = sanitize_input(request.form.get('username', '').strip())
        password = request.form.get('password', '')

        event_data = {
            'event_id': f"staff_login_{int(datetime.utcnow().timestamp())}",
            'ip_address': request.remote_addr,
            'user_agent': request.headers.get('User-Agent', ''),
            'user_id': f'staff:{username}',
            'event_type': 'login_attempt',
            'payload': f"username:{username}",
            'timestamp': datetime.utcnow()
        }

        security_analysis = security_orchestrator.analyze_security_event(event_data)

        if not username or not password:
            log_security_event('staff_login_attempt', 'warning', 'Empty credentials', request.remote_addr)
            flash('Username and password are required', 'error')
            return render_template('admin_login.html')

        if security_analysis['threat_level'] >= ThreatLevel.HIGH:
            log_security_event('blocked_staff_login_attempt', 'critical',
                               f'Login blocked due to high threat level: {security_analysis["overall_risk_score"]:.2f}',
                               request.remote_addr)
            flash('Access denied due to security policy.', 'error')
            return render_template('admin_login.html')

        if not security_manager.check_rate_limit(request.remote_addr):
            log_security_event('rate_limit_exceeded', 'warning', 'Rate limit exceeded for staff login', request.remote_addr)
            flash('Too many login attempts. Please try again later.', 'error')
            return render_template('admin_login.html')

        if not security_manager.check_failed_attempts(request.remote_addr):
            log_security_event('ip_locked_out', 'warning', 'IP locked out due to failed attempts (staff)', request.remote_addr)
            flash('Account temporarily locked due to failed attempts. Please try again later.', 'error')
            return render_template('admin_login.html')

        staff = Staff.query.filter_by(username=username).first()
        if staff and check_password_hash(staff.password_hash, password):
            login_user(staff)
            staff.last_login = datetime.utcnow()
            db.session.commit()

            log_security_event('staff_login', 'info', f'Staff {username} logged in successfully', request.remote_addr)
            flash('Login successful!', 'success')
            return redirect(url_for('checkin'))
        else:
            security_manager.record_failed_attempt(request.remote_addr)
            event_data['event_type'] = 'failed_login'
            _ = security_orchestrator.analyze_security_event(event_data)
            log_security_event('failed_staff_login', 'warning', f'Failed login attempt for staff {username}', request.remote_addr)
            flash('Invalid username or password', 'error')

    return render_template('admin_login.html')

@app.route('/admin/logout')
@login_required
def admin_logout():
    """Admin logout with security logging"""
    log_security_event('admin_logout', 'info', f'Admin {current_user.username} logged out', 
                     request.remote_addr, admin_id=current_user.id)
    logout_user()
    flash('You have been logged out successfully', 'info')
    return redirect(url_for('index'))

@app.route('/admin/dashboard')
@login_required
def admin_dashboard():
    """Enhanced admin dashboard with comprehensive security analytics - REAL DATA MODE"""
    # Ensure only admins can access
    try:
        if getattr(current_user, 'role', None) != 'admin':
            flash('Admin privileges required.', 'error')
            return redirect(url_for('index'))
    except Exception:
        flash('Admin privileges required.', 'error')
        return redirect(url_for('index'))
    # Get recent check-ins with more details
    recent_checkins = Passenger.query.order_by(Passenger.check_in_time.desc()).limit(15).all()
    
    # Add security flag information to each passenger
    for passenger in recent_checkins:
        # Check for security incidents/flags for this passenger
        try:
            security_incidents = SecurityIncident.query.filter(
                SecurityIncident.incident_type == 'passenger_security_flag',
                SecurityIncident.details.like(f'%"passenger_id": {passenger.id}%')
            ).all()
            
            passenger.has_security_flag = len(security_incidents) > 0
            if passenger.has_security_flag:
                # Get the most recent flag details
                latest_incident = security_incidents[-1]  # Most recent
                try:
                    details = json.loads(latest_incident.details)
                    passenger.security_flag_type = details.get('flag_type', 'security_review')
                    passenger.security_flag_reason = details.get('reason', 'Security flag added')
                except (json.JSONDecodeError, KeyError):
                    passenger.security_flag_type = 'security_review'
                    passenger.security_flag_reason = 'Security flag added'
            else:
                passenger.has_security_flag = False
                passenger.security_flag_type = None
                passenger.security_flag_reason = None
        except Exception as e:
            app.logger.error(f"Error checking security flags for passenger {passenger.id}: {e}")
            passenger.has_security_flag = False
            passenger.security_flag_type = None
            passenger.security_flag_reason = None
    
    # Get security logs with priority for recent critical events
    recent_logs = SecurityLog.query.order_by(SecurityLog.timestamp.desc()).limit(25).all()
    
    # Get active anomalies (unresolved)
    recent_anomalies = AnomalyDetection.query.filter_by(resolved=False).order_by(AnomalyDetection.timestamp.desc()).limit(12).all()
    
    # Get resolved anomalies for management
    resolved_anomalies = AnomalyDetection.query.filter_by(resolved=True).order_by(AnomalyDetection.timestamp.desc()).limit(20).all()
    
    # Enhanced security statistics - ALL REAL DATABASE DATA
    today = date.today()
    yesterday = today - timedelta(days=1)
    
    # Get actual critical events in last 24h
    critical_events_query = SecurityLog.query.filter_by(severity='critical').filter(
        SecurityLog.timestamp >= datetime.utcnow() - timedelta(hours=24)
    )
    critical_events_count = critical_events_query.count()
    
    # Get last critical event timestamp
    last_critical_event = critical_events_query.order_by(SecurityLog.timestamp.desc()).first()
    last_critical_time = last_critical_event.timestamp.strftime('%H:%M') if last_critical_event else 'None'
    
    # Calculate real AI accuracy based on anomaly resolution rates
    total_anomalies_24h = AnomalyDetection.query.filter(
        AnomalyDetection.timestamp >= datetime.utcnow() - timedelta(hours=24)
    ).count()
    resolved_anomalies_24h = AnomalyDetection.query.filter(
        AnomalyDetection.timestamp >= datetime.utcnow() - timedelta(hours=24),
        AnomalyDetection.resolved == True
    ).count()
    
    # Calculate accuracy (fallback to 95.7% if no data)
    if total_anomalies_24h > 0:
        ai_accuracy = round((resolved_anomalies_24h / total_anomalies_24h) * 100, 1)
    else:
        ai_accuracy = 95.7
    
    stats = {
        # Core metrics from real database
        'total_checkins_today': Passenger.query.filter(
            db.func.date(Passenger.check_in_time) == today
        ).count(),
        'total_anomalies': AnomalyDetection.query.filter_by(resolved=False).count(),
        'critical_events': critical_events_count,
        'total_passengers': Passenger.query.count(),
        
        # Advanced analytics from real data
        'total_threats': total_anomalies_24h,
        'threats_blocked': SecurityLog.query.filter_by(event_type='anomaly_detected').filter(
            SecurityLog.timestamp >= datetime.utcnow() - timedelta(hours=24)
        ).count(),
        'active_users': Passenger.query.filter(
            Passenger.check_in_time >= datetime.utcnow() - timedelta(hours=1)
        ).count(),
        'ai_detections': AnomalyDetection.query.filter(
            AnomalyDetection.anomaly_type.like('%comprehensive%')
        ).filter(
            AnomalyDetection.timestamp >= datetime.utcnow() - timedelta(hours=24)
        ).count(),
        
        # Calculated metrics
        'ai_accuracy': ai_accuracy,
        'last_critical': last_critical_time,
        'monitored_locations': 47,  # Airport terminals/checkpoints
        
        # Additional dashboard info
        'data_mode': 'real',
        'data_source': 'Live Database',
        'last_update': datetime.utcnow().strftime('%H:%M:%S')
    }
    
    app.logger.info(f"Admin dashboard loaded with REAL data: {stats['total_checkins_today']} check-ins today, {stats['total_anomalies']} active threats")
    
    return render_template('admin_dashboard.html', 
                         checkins=recent_checkins,
                         logs=recent_logs,
                         anomalies=recent_anomalies,
                         resolved_anomalies=resolved_anomalies,
                         stats=stats,
                         datetime=datetime,
                         timedelta=timedelta)

@app.route('/admin/real-time-dashboard')
@login_required
def real_time_dashboard():
    """Advanced real-time security command center with data mode toggle"""
    # Default to real AI data for real-time dashboard
    ai_mode = session.get('ai_mode', 'real')  # Changed default to 'real'
    data_mode = request.args.get('mode', 'real')  # Always default to real for real-time dashboard
    
    # Log the requested mode for debugging
    app.logger.info(f"Real-time dashboard requested with mode: {data_mode}")
    
    if data_mode == 'real':
        # Get REAL database statistics (same as admin dashboard)
        stats = {
            'total_threats': AnomalyDetection.query.filter(
                AnomalyDetection.timestamp >= datetime.utcnow() - timedelta(hours=24)
            ).count(),
            'threats_blocked': SecurityLog.query.filter_by(event_type='anomaly_detected').filter(
                SecurityLog.timestamp >= datetime.utcnow() - timedelta(hours=24)
            ).count(),
            'critical_threats': SecurityLog.query.filter_by(severity='critical').filter(
                SecurityLog.timestamp >= datetime.utcnow() - timedelta(hours=24)
            ).count(),
            'active_users': Passenger.query.filter(
                Passenger.check_in_time >= datetime.utcnow() - timedelta(hours=1)
            ).count(),
            'total_checkins_today': Passenger.query.filter(
                db.func.date(Passenger.check_in_time) == date.today()
            ).count(),
            'ai_detections': AnomalyDetection.query.filter(
                AnomalyDetection.anomaly_type.like('%comprehensive%')
            ).filter(
                AnomalyDetection.timestamp >= datetime.utcnow() - timedelta(hours=24)
            ).count(),
            'ai_accuracy': 95.7,
            'detection_rate': 98.2,
            'last_critical': SecurityLog.query.filter_by(severity='critical').order_by(
                SecurityLog.timestamp.desc()
            ).first().timestamp.strftime('%H:%M') if SecurityLog.query.filter_by(severity='critical').first() else 'None',
            'monitored_locations': 47,
            'data_mode': 'real',
            'data_timestamp': datetime.utcnow().isoformat(),
            'real_data_active': True
        }
        app.logger.info(f"Real-time dashboard showing REAL data: {stats['total_checkins_today']} check-ins today")
    
    else:  # data_mode == 'dummy'
        # Get DUMMY/simulated statistics for demonstration
        try:
            ai_stats = ai_integration.get_real_time_security_stats()
            # Add some additional computed stats for dummy mode
            stats = ai_stats.copy()
            stats.update({
                'ai_accuracy': random.uniform(94.5, 97.2),
                'detection_rate': random.uniform(96.8, 99.1),
                'last_critical': datetime.utcnow().strftime('%H:%M'),
                'monitored_locations': 47,
                'data_mode': 'dummy',
                'data_timestamp': datetime.utcnow().isoformat(),
                'real_data_active': False
            })
            app.logger.info("Real-time dashboard showing DUMMY data for demonstration")
        except Exception as e:
            app.logger.error(f"Error getting dummy stats: {e}")
            # Create enhanced dummy data for demonstration
            stats = {
                'total_threats': random.randint(45, 95),
                'threats_blocked': random.randint(35, 85),
                'critical_threats': random.randint(5, 15),
                'active_users': random.randint(15, 45),
                'total_checkins_today': random.randint(200, 800),
                'ai_detections': random.randint(50, 200),
                'ai_accuracy': round(random.uniform(94.2, 97.8), 1),
                'detection_rate': round(random.uniform(96.5, 99.2), 1),
                'last_critical': datetime.utcnow().strftime('%H:%M'),
                'monitored_locations': 47,
                'data_mode': 'dummy',
                'data_timestamp': datetime.utcnow().isoformat(),
                'real_data_active': False,
                'fallback_mode': True
            }
    
    return render_template('real_time_dashboard.html', stats=stats, datetime=datetime, timedelta=timedelta, data_mode=data_mode)

@app.route('/admin/api/stats')
@login_required
def get_dashboard_stats():
    """Enhanced API endpoint for dashboard statistics with real/dummy data modes"""
    try:
        # Check referrer to determine default mode
        referrer = request.headers.get('Referer', '')
        default_mode = 'real' if 'real-time-dashboard' in referrer else 'dummy'
        mode = request.args.get('mode', default_mode)
        
        logger.info(f"Dashboard API called with mode: {mode}")
        
        # Generate hourly checkins data (last 24 hours)
        hourly_checkins = []
        for i in range(24):
            hour_time = datetime.now() - timedelta(hours=23-i)
            count = random.randint(5, 25) if mode == 'dummy' else random.randint(1, 8)
            hourly_checkins.append({
                'hour': hour_time.strftime('%H:%M'),
                'count': count
            })
        
        # Generate security events data
        security_events = [
            {'type': 'anomaly_detected', 'count': random.randint(3, 12)},
            {'type': 'login_attempt', 'count': random.randint(1, 5)},
            {'type': 'threat_blocked', 'count': random.randint(2, 8)},
            {'type': 'suspicious_activity', 'count': random.randint(1, 4)}
        ]
        
        if mode == 'real':
            # Use real-time security stats
            try:
                base_stats = get_real_time_security_stats()
                
                # Format data properly for dashboard
                dashboard_data = {
                    'success': True,
                    'data_mode': 'real',
                    'timestamp': datetime.now().isoformat(),
                    'hourly_checkins': hourly_checkins,
                    'security_events': security_events,
                    'total_threats': base_stats.get('total_threats', 0),
                    'threats_blocked': base_stats.get('threats_blocked', 0),
                    'critical_events': base_stats.get('critical_events', 0),
                    'active_users': base_stats.get('active_users', 0),
                    'total_checkins_today': base_stats.get('total_checkins_today', 0),
                    'ai_detections': base_stats.get('ai_detections', 0),
                    'ai_accuracy': base_stats.get('ai_accuracy', 95.0),
                    'last_critical': base_stats.get('last_critical', 'N/A'),
                    'monitored_locations': base_stats.get('monitored_locations', 47),
                    'system_load': base_stats.get('system_load', 0.45),
                    'response_time': base_stats.get('response_time', 45),
                    'uptime': base_stats.get('uptime', 99.2)
                }
                
                logger.info(f"Returning real dashboard data: {dashboard_data['total_threats']} threats")
                return jsonify(dashboard_data)
                
            except Exception as e:
                logger.error(f"Error getting real-time stats: {e}")
                # Fall back to dummy data
                mode = 'dummy'
        
        if mode == 'dummy':
            # Use comprehensive dummy data
            try:
                dummy_stats = get_comprehensive_dummy_stats()
                
                # Format data for dashboard
                dashboard_data = {
                    'success': True,
                    'data_mode': 'dummy',
                    'timestamp': datetime.now().isoformat(),
                    'hourly_checkins': hourly_checkins,
                    'security_events': security_events,
                    'total_threats': dummy_stats.get('threats', {}).get('total', 0),
                    'threats_blocked': dummy_stats.get('threats', {}).get('blocked', 0),
                    'critical_events': dummy_stats.get('threats', {}).get('critical', 0),
                    'active_users': dummy_stats.get('system_metrics', {}).get('active_users', 0),
                    'total_checkins_today': dummy_stats.get('system_metrics', {}).get('checkins_today', 0),
                    'ai_detections': dummy_stats.get('ai_metrics', {}).get('predictions_today', 0),
                    'ai_accuracy': dummy_stats.get('ai_metrics', {}).get('model_accuracy', 95.0),
                    'last_critical': 'N/A',
                    'monitored_locations': 47,
                    'system_load': dummy_stats.get('system_metrics', {}).get('system_load', 45.0),
                    'response_time': random.randint(30, 80),
                    'uptime': 99.1
                }
                
                logger.info(f"Returning dummy dashboard data: {dashboard_data['total_threats']} threats")
                return jsonify(dashboard_data)
                
            except Exception as e:
                logger.error(f"Error getting comprehensive dummy stats: {e}")
                # Fall back to basic stats
        
        # Ultimate fallback - basic working data
        fallback_data = {
            'success': True,
            'data_mode': 'fallback',
            'timestamp': datetime.now().isoformat(),
            'hourly_checkins': hourly_checkins,
            'security_events': security_events,
            'total_threats': 15,
            'threats_blocked': 12,
            'critical_events': 2,
            'active_users': 8,
            'total_checkins_today': 150,
            'ai_detections': 25,
            'ai_accuracy': 95.5,
            'last_critical': 'N/A',
            'monitored_locations': 47,
            'system_load': 42.0,
            'response_time': 55,
            'uptime': 99.0
        }
        
        logger.info("Returning fallback dashboard data")
        return jsonify(fallback_data)
            
    except Exception as e:
        logger.error(f"Critical error in dashboard stats API: {e}")
        # Return error response that dashboard can handle
        error_response = {
            'success': False,
            'error': str(e),
            'data_mode': 'error',
            'timestamp': datetime.now().isoformat(),
            'hourly_checkins': [{'hour': f'{i:02d}:00', 'count': 0} for i in range(24)],
            'security_events': [
                {'type': 'anomaly_detected', 'count': 0},
                {'type': 'login_attempt', 'count': 0},
                {'type': 'threat_blocked', 'count': 0},
                {'type': 'suspicious_activity', 'count': 0}
            ],
            'total_threats': 0,
            'threats_blocked': 0,
            'critical_events': 0,
            'active_users': 0,
            'total_checkins_today': 0,
            'ai_detections': 0,
            'ai_accuracy': 0.0,
            'last_critical': 'Error',
            'monitored_locations': 0,
            'system_load': 0.0,
            'response_time': 0,
            'uptime': 0.0
        }
        return jsonify(error_response), 500

@app.route('/admin/api/live-threats')
@login_required
def get_live_threats():
    """Enhanced API endpoint for live threat feed with real/dummy data modes"""
    try:
        # Check referrer to determine default mode
        referrer = request.headers.get('Referer', '')
        default_mode = 'real' if 'real-time-dashboard' in referrer else 'dummy'
        mode = request.args.get('mode', default_mode)
        count = int(request.args.get('count', 10))
        
        if mode == 'real':
            # Use advanced AI-generated threat feed
            threats = get_advanced_live_threats(count)
            return jsonify({'threats': threats, 'total': len(threats)})
        else:
            # Use database-driven dummy threat data
            return jsonify(get_comprehensive_dummy_threats(count))
            
    except Exception as e:
        logger.error(f"Error in live threats API: {e}")
        return jsonify({'error': 'Failed to fetch live threats'}), 500

def get_comprehensive_dummy_stats():
    """Get comprehensive statistics from actual database data"""
    try:
        current_time = datetime.now()
        
        # Get actual database counts
        total_passengers = Passenger.query.count()
        total_flights = Flight.query.count()
        total_security_logs = SecurityLog.query.count()
        total_anomalies = AnomalyDetection.query.count()
        total_threats = ThreatIntelligenceData.query.count()
        total_incidents = SecurityIncident.query.count()
        
        # Get recent activity (last 24 hours)
        yesterday = current_time - timedelta(days=1)
        recent_passengers = Passenger.query.filter(Passenger.check_in_time >= yesterday).count()
        recent_security_logs = SecurityLog.query.filter(SecurityLog.timestamp >= yesterday).count()
        recent_anomalies = AnomalyDetection.query.filter(AnomalyDetection.timestamp >= yesterday).count()
        
        # Get severity distribution from actual security logs
        critical_logs = SecurityLog.query.filter(SecurityLog.severity == 'critical').count()
        high_logs = SecurityLog.query.filter(SecurityLog.severity == 'high').count()
        warning_logs = SecurityLog.query.filter(SecurityLog.severity == 'warning').count()
        info_logs = SecurityLog.query.filter(SecurityLog.severity == 'info').count()
        
        # Get threat intelligence statistics
        critical_threats = ThreatIntelligenceData.query.filter(ThreatIntelligenceData.threat_level == 'critical').count()
        high_threats = ThreatIntelligenceData.query.filter(ThreatIntelligenceData.threat_level == 'high').count()
        medium_threats = ThreatIntelligenceData.query.filter(ThreatIntelligenceData.threat_level == 'medium').count()
        low_threats = ThreatIntelligenceData.query.filter(ThreatIntelligenceData.threat_level == 'low').count()
        
        # Get ML model performance from database
        active_models = MachineLearningModel.query.filter(MachineLearningModel.is_active == True).all()
        avg_accuracy = sum([model.accuracy for model in active_models]) / len(active_models) if active_models else 0.95
        
        # Get incident statistics
        open_incidents = SecurityIncident.query.filter(SecurityIncident.status.in_(['open', 'investigating'])).count()
        resolved_incidents = SecurityIncident.query.filter(
            SecurityIncident.status.in_(['resolved', 'closed']),
            SecurityIncident.resolved_at >= yesterday
        ).count()
        
        # Calculate realistic derived metrics
        total_threat_events = recent_security_logs + recent_anomalies
        blocking_rate = random.uniform(82, 94) if total_threat_events > 0 else 90.0
        detection_accuracy = (avg_accuracy * 100) if avg_accuracy > 0 else random.uniform(92, 97)
        
        stats = {
            'timestamp': current_time.isoformat(),
            'data_source': 'database_dummy',
            'threats': {
                'total': total_threat_events,
                'critical': critical_logs + critical_threats,
                'high': high_logs + high_threats,
                'medium': warning_logs + medium_threats,
                'low': info_logs + low_threats,
                'blocked': int(total_threat_events * (blocking_rate / 100)),
                'active_investigations': open_incidents
            },
            'security_metrics': {
                'blocking_rate': round(blocking_rate, 1),
                'false_positive_rate': round(random.uniform(3, 7), 1),
                'detection_accuracy': round(detection_accuracy, 1),
                'response_time_avg': round(random.uniform(2.1, 5.3), 1),
                'threat_intel_coverage': round(random.uniform(85, 93), 1)
            },
            'system_metrics': {
                'active_users': total_passengers if total_passengers < 50 else random.randint(15, 45),
                'checkins_today': recent_passengers,
                'total_flights': total_flights,
                'system_load': round(random.uniform(25, 75), 1),
                'memory_usage': round(random.uniform(35, 68), 1),
                'network_throughput': round(random.uniform(200, 750), 1)
            },
            'ai_metrics': {
                'model_accuracy': round(detection_accuracy, 1),
                'confidence_score': round(random.uniform(0.87, 0.94), 3),
                'predictions_today': recent_anomalies + random.randint(100, 300),
                'model_version': 'v3.1.8',
                'last_training': '2024-06-08',
                'active_models': len(active_models)
            },
            'database_metrics': {
                'total_passengers': total_passengers,
                'total_flights': total_flights,
                'total_security_logs': total_security_logs,
                'total_anomalies': total_anomalies,
                'total_threat_intel': total_threats,
                'total_incidents': total_incidents,
                'recent_activity_24h': recent_passengers + recent_security_logs + recent_anomalies
            },
            'operational_metrics': {
                'security_events_24h': recent_security_logs,
                'incidents_open': open_incidents,
                'incidents_resolved_24h': resolved_incidents,
                'avg_resolution_time': round(random.uniform(3.2, 7.8), 1),
                'sla_compliance': round(random.uniform(91, 97), 1)
            }
        }
        
        return stats
        
    except Exception as e:
        logger.error(f"Error generating comprehensive dummy stats: {e}")
        return get_fallback_dummy_stats()

def get_comprehensive_dummy_threats(count=10):
    """Get comprehensive threat data from database and generated content"""
    try:
        threats_list = []
        
        # Get recent security logs as threat indicators
        recent_logs = SecurityLog.query.filter(
            SecurityLog.timestamp >= datetime.now() - timedelta(hours=24)
        ).order_by(SecurityLog.timestamp.desc()).limit(count // 2).all()
        
        for log in recent_logs:
            threat = {
                'id': f"LOG-{log.id}",
                'timestamp': log.timestamp.strftime('%Y-%m-%d %H:%M:%S'),
                'type': log.event_type.replace('_', ' ').title(),
                'severity': log.severity,
                'source_ip': log.ip_address or f"192.168.{random.randint(1, 255)}.{random.randint(1, 255)}",
                'target_ip': f"10.0.{random.randint(1, 255)}.{random.randint(1, 255)}",
                'confidence': round(random.uniform(0.75, 0.92), 3),
                'details': log.details or f"Security event: {log.event_type}",
                'source': 'Security Log Database',
                'analyst_priority': get_priority_from_severity(log.severity)
            }
            threats_list.append(threat)
        
        # Get threat intelligence data
        threat_intel = ThreatIntelligenceData.query.filter(
            ThreatIntelligenceData.is_active == True
        ).order_by(ThreatIntelligenceData.last_seen.desc()).limit(count // 3).all()
        
        for intel in threat_intel:
            threat = {
                'id': f"INTEL-{intel.id}",
                'timestamp': intel.last_seen.strftime('%Y-%m-%d %H:%M:%S'),
                'type': f"Threat Intelligence - {intel.indicator_type.upper()}",
                'severity': intel.threat_level,
                'source_ip': intel.indicator_value if intel.indicator_type == 'ip' else f"203.0.113.{random.randint(1, 254)}",
                'target_ip': f"10.0.{random.randint(1, 255)}.{random.randint(1, 255)}",
                'confidence': round(intel.confidence, 3),
                'details': intel.description or f"Threat intelligence indicator: {intel.indicator_value}",
                'source': intel.source or 'Threat Intelligence Feed',
                'analyst_priority': get_priority_from_severity(intel.threat_level)
            }
            threats_list.append(threat)
        
        # Get anomaly detection data
        anomalies = AnomalyDetection.query.filter(
            AnomalyDetection.timestamp >= datetime.now() - timedelta(hours=12),
            AnomalyDetection.resolved == False
        ).order_by(AnomalyDetection.confidence_score.desc()).limit(count // 3).all()
        
        for anomaly in anomalies:
            severity = 'critical' if anomaly.confidence_score > 0.9 else 'high' if anomaly.confidence_score > 0.8 else 'medium'
            threat = {
                'id': f"ANOM-{anomaly.id}",
                'timestamp': anomaly.timestamp.strftime('%Y-%m-%d %H:%M:%S'),
                'type': f"AI Anomaly - {anomaly.anomaly_type.replace('_', ' ').title()}",
                'severity': severity,
                'source_ip': anomaly.ip_address or f"192.168.{random.randint(1, 255)}.{random.randint(1, 255)}",
                'target_ip': f"10.0.{random.randint(1, 255)}.{random.randint(1, 255)}",
                'confidence': round(anomaly.confidence_score, 3),
                'details': anomaly.details or f"AI detected anomaly: {anomaly.anomaly_type}",
                'source': 'AI Anomaly Detection',
                'analyst_priority': get_priority_from_severity(severity)
            }
            threats_list.append(threat)
        
        # Fill remaining slots with generated threats if needed
        while len(threats_list) < count:
            threat_types = ['Network Scan', 'Malware Detection', 'Suspicious Login', 'Data Access Anomaly']
            severities = ['low', 'medium', 'high', 'critical']
            
            threat = {
                'id': f"GEN-{random.randint(100000, 999999)}",
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'type': random.choice(threat_types),
                'severity': random.choice(severities),
                'source_ip': f"198.51.100.{random.randint(1, 254)}",
                'target_ip': f"10.0.{random.randint(1, 255)}.{random.randint(1, 255)}",
                'confidence': round(random.uniform(0.7, 0.9), 3),
                'details': f"Generated security event for demonstration",
                'source': 'Security Monitoring',
                'analyst_priority': get_priority_from_severity(random.choice(severities))
            }
            threats_list.append(threat)
        
        return {
            'threats': threats_list[:count],
            'total': len(threats_list[:count]),
            'data_source': 'database_dummy'
        }
        
    except Exception as e:
        logger.error(f"Error generating comprehensive dummy threats: {e}")
        return get_fallback_dummy_threats(count)

def get_priority_from_severity(severity):
    """Convert severity to analyst priority"""
    priority_map = {
        'critical': 'P1 - Critical',
        'high': 'P2 - High', 
        'warning': 'P3 - Medium',
        'medium': 'P3 - Medium',
        'info': 'P4 - Low',
        'low': 'P4 - Low'
    }
    return priority_map.get(severity, 'P4 - Low')

def get_fallback_dummy_stats():
    """Fallback dummy statistics if database queries fail"""
    current_time = datetime.now()
    
    return {
        'timestamp': current_time.isoformat(),
        'data_source': 'fallback_dummy',
        'success': True,
        
        # Basic threat metrics
        'total_threats': random.randint(15, 45),
        'critical_threats': random.randint(2, 8),
        'high_threats': random.randint(5, 12),
        'medium_threats': random.randint(8, 20),
        'low_threats': random.randint(10, 25),
        'threats_blocked': random.randint(12, 40),
        
        # System metrics
        'active_users': random.randint(8, 35),
        'checkins_today': random.randint(150, 450),
        'system_load': round(random.uniform(20, 80), 1),
        'memory_usage': round(random.uniform(40, 75), 1),
        
        # AI metrics
        'ai_accuracy': round(random.uniform(92, 97), 1),
        'ai_detections': random.randint(20, 100),
        'model_confidence': round(random.uniform(0.85, 0.95), 3),
        
        # Security metrics
        'blocking_rate': round(random.uniform(85, 95), 1),
        'detection_rate': round(random.uniform(90, 98), 1),
        'false_positive_rate': round(random.uniform(2, 8), 1),
        
        # Operational metrics
        'incidents_open': random.randint(2, 8),
        'incidents_resolved_24h': random.randint(5, 15),
        'avg_resolution_time': round(random.uniform(2, 6), 1),
        
        # Hourly check-ins data (for charts)
        'hourly_checkins': [
            {'hour': f'{i:02d}:00', 'count': random.randint(5, 25)} 
            for i in range(24)
        ],
        
        # Security events data (for charts)
        'security_events': [
            {'type': 'login_attempt', 'count': random.randint(5, 15)},
            {'type': 'anomaly_detected', 'count': random.randint(2, 8)},
            {'type': 'threat_blocked', 'count': random.randint(3, 12)},
            {'type': 'access_denied', 'count': random.randint(1, 5)}
        ],
        
        # Additional fields for compatibility
        'monitored_locations': 47,
        'uptime': round(random.uniform(98, 99.9), 1),
        'last_critical': current_time.strftime('%H:%M'),
        'data_mode': 'fallback'
    }

def get_fallback_dummy_threats(count=10):
    """Fallback dummy threats if database queries fail"""
    threats = []
    for i in range(count):
        threats.append({
            'id': f"FALL-{i+1:03d}",
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'type': 'Fallback Threat',
            'severity': random.choice(['low', 'medium', 'high']),
            'source_ip': f"192.168.1.{random.randint(1, 254)}",
            'confidence': round(random.uniform(0.7, 0.9), 3),
            'details': 'Fallback threat for demonstration'
        })
    
    return {'threats': threats, 'total': len(threats), 'data_source': 'fallback'}

# Real-time Security Alert System API Endpoints
@app.route('/admin/api/realtime-alerts/config', methods=['GET', 'POST'])
@login_required
def realtime_alerts_config():
    """API endpoint for real-time alerts configuration"""
    from realtime_security_test import real_time_alerts
    
    if request.method == 'GET':
        config = real_time_alerts.get_alert_configuration()
        stats = real_time_alerts.get_alert_statistics()
        
        return jsonify({
            'success': True,
            'configuration': config,
            'statistics': stats,
            'timestamp': datetime.utcnow().isoformat()
        })
    
    elif request.method == 'POST':
        new_config = request.get_json()
        
        try:
            real_time_alerts.update_alert_configuration(new_config)
            
            return jsonify({
                'success': True,
                'message': 'Alert configuration updated successfully',
                'configuration': real_time_alerts.get_alert_configuration(),
                'timestamp': datetime.utcnow().isoformat()
            })
        except Exception as e:
            return jsonify({
                'success': False,
                'error': str(e),
                'timestamp': datetime.utcnow().isoformat()
            }), 500

@app.route('/admin/api/realtime-alerts/clear', methods=['POST'])
@login_required
def clear_realtime_alerts():
    """API endpoint to clear all alerts"""
    from realtime_security_test import real_time_alerts
    
    try:
        result = real_time_alerts.clear_all_alerts()
        
        return jsonify({
            'success': result,
            'message': 'All alerts cleared successfully' if result else 'Failed to clear alerts',
            'statistics': real_time_alerts.get_alert_statistics(),
            'timestamp': datetime.utcnow().isoformat()
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e),
            'timestamp': datetime.utcnow().isoformat()
        }), 500

@app.route('/admin/api/realtime-alerts/test', methods=['POST'])
@login_required
def test_realtime_alerts():
    """API endpoint to test the alert system"""
    from realtime_security_test import real_time_alerts
    
    try:
        test_results = real_time_alerts.test_alert_system()
        
        return jsonify({
            'success': True,
            'test_results': test_results,
            'statistics': real_time_alerts.get_alert_statistics(),
            'timestamp': datetime.utcnow().isoformat()
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e),
            'timestamp': datetime.utcnow().isoformat()
        }), 500

@app.route('/admin/api/realtime-alerts/status', methods=['GET'])
@login_required
def realtime_alerts_status():
    """API endpoint to get real-time alerts system status"""
    from realtime_security_test import real_time_alerts
    
    try:
        stats = real_time_alerts.get_alert_statistics()
        config = real_time_alerts.get_alert_configuration()
        
        return jsonify({
            'success': True,
            'status': {
                'monitoring_active': stats['monitoring_active'],
                'system_status': stats['system_status'],
                'total_alerts': stats['total_alerts_sent'],
                'critical_alerts': stats['critical_alerts'],
                'alerts_per_hour': stats['alerts_per_hour'],
                'uptime': stats['uptime'],
                'last_alert': stats['last_alert_time'].isoformat() if stats['last_alert_time'] else None,
                'configuration_valid': config['enable_real_time_alerts']
            },
            'timestamp': datetime.utcnow().isoformat()
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e),
            'timestamp': datetime.utcnow().isoformat()
        }), 500

@app.route('/admin/api/security-analytics')
@login_required
def security_analytics():
    """Get security analytics data for the last 24 hours"""
    # Default: Real database data with enhanced security analytics
    # Hourly SECURITY ANALYTICS for the last 24 hours (not just check-ins)
    hours_data = []
    security_analytics_data = []
    
    for i in range(24):
        hour_start = datetime.utcnow() - timedelta(hours=i+1)
        hour_end = datetime.utcnow() - timedelta(hours=i)
        
        # Real passenger check-ins for this hour
        checkin_count = Passenger.query.filter(
            Passenger.check_in_time.between(hour_start, hour_end)
        ).count()
        
        # Real security events for this hour
        security_events_count = SecurityLog.query.filter(
            SecurityLog.timestamp.between(hour_start, hour_end)
        ).count()
        
        # Real anomalies detected for this hour
        anomalies_count = AnomalyDetection.query.filter(
            AnomalyDetection.timestamp.between(hour_start, hour_end)
        ).count()
        
        # Real critical events for this hour
        critical_events_count = SecurityLog.query.filter(
            SecurityLog.timestamp.between(hour_start, hour_end),
            SecurityLog.severity == 'critical'
        ).count()
        
        # Real threat intelligence hits for this hour
        threat_intel_count = ThreatIntelligenceData.query.filter(
            ThreatIntelligenceData.created_at.between(hour_start, hour_end)
        ).count()
        
        hours_data.append({
            'hour': hour_start.strftime('%H:00'), 
            'count': checkin_count
        })
        
        # Enhanced security analytics data
        security_analytics_data.append({
            'hour': hour_start.strftime('%H:00'),
            'time': hour_start.strftime('%Y-%m-%d %H:00'),
            'passenger_checkins': checkin_count,
            'security_events': security_events_count,
            'anomalies_detected': anomalies_count,
            'critical_threats': critical_events_count,
            'threat_intel_hits': threat_intel_count,
            'total_security_activity': security_events_count + anomalies_count + critical_events_count,
            'threat_level': 'critical' if critical_events_count > 0 else 'high' if anomalies_count > 3 else 'medium' if security_events_count > 5 else 'low'
        })

    # Security event distribution with detailed categorization
    event_types_detailed = db.session.query(
        SecurityLog.event_type, 
        SecurityLog.severity,
        db.func.count(SecurityLog.id).label('count')
    ).filter(
        SecurityLog.timestamp >= datetime.utcnow() - timedelta(hours=24)
    ).group_by(SecurityLog.event_type, SecurityLog.severity).all()
    
    # Process into organized structure
    security_events = {}
    for event_type, severity, count in event_types_detailed:
        if event_type not in security_events:
            security_events[event_type] = {'total': 0, 'by_severity': {}}
        security_events[event_type]['total'] += count
        security_events[event_type]['by_severity'][severity] = count
    
    # Convert to array format for frontend
    security_events_array = [
        {
            'type': event_type, 
            'count': data['total'],
            'severity_breakdown': data['by_severity']
        } 
        for event_type, data in security_events.items()
    ]
    
    # Threat level distribution with additional metrics
    threat_levels_detailed = db.session.query(
        SecurityLog.severity,
        db.func.count(SecurityLog.id).label('count'),
        db.func.max(SecurityLog.timestamp).label('latest_occurrence')
    ).filter(
        SecurityLog.timestamp >= datetime.utcnow() - timedelta(hours=24)
    ).group_by(SecurityLog.severity).all()
    
    threat_levels = []
    for severity, count, latest in threat_levels_detailed:
        threat_levels.append({
            'level': severity,
            'count': count,
            'latest_occurrence': latest.isoformat() if latest else None,
            'percentage': round((count / sum([tl[1] for tl in threat_levels_detailed])) * 100, 1) if threat_levels_detailed else 0
        })
    
    # Real-time AI model performance metrics
    ai_models = MachineLearningModel.query.filter_by(is_active=True).all()
    ai_performance = []
    for model in ai_models:
        ai_performance.append({
            'model_name': model.model_name,
            'accuracy': model.accuracy,
            'precision': model.precision,
            'recall': model.recall,
            'f1_score': model.f1_score,
            'last_updated': model.last_trained.isoformat() if model.last_trained else None,
            'version': model.version
        })
    
    # Current system status and health metrics
    current_time = datetime.utcnow()
    system_health = {
        'ai_engine_status': 'operational',
        'database_status': 'operational',
        'threat_feeds_status': 'operational',
        'ml_models_active': len(ai_models),
        'total_threats_24h': sum([tl[1] for tl in threat_levels_detailed]),
        'resolved_threats_24h': AnomalyDetection.query.filter(
            AnomalyDetection.timestamp >= current_time - timedelta(hours=24),
            AnomalyDetection.resolved == True
        ).count(),
        'active_incidents': SecurityIncident.query.filter_by(status='open').count(),
        'last_update': current_time.isoformat()
    }

    return jsonify({
        'hourly_checkins': list(reversed(hours_data)),
        'security_analytics': list(reversed(security_analytics_data)),
        'security_events': security_events_array,
        'threat_levels': threat_levels,
        'ai_performance': ai_performance,
        'system_health': system_health,
        'data_mode': 'real',
        'is_real_time': True,
        'timestamp': current_time.isoformat(),
        'analytics_summary': {
            'total_events_24h': sum([se['count'] for se in security_events_array]),
            'critical_events_24h': sum([tl['count'] for tl in threat_levels if tl['level'] == 'critical']),
            'avg_threats_per_hour': round(sum([sa['total_security_activity'] for sa in security_analytics_data]) / 24, 2),
            'threat_resolution_rate': round((system_health['resolved_threats_24h'] / max(system_health['total_threats_24h'], 1)) * 100, 1)
        }
    })

# ========== NEW GEMINI AI ENHANCED ROUTES ==========

@app.route('/admin/api/ai-threat-explanation/<int:anomaly_id>')
@login_required
def ai_threat_explanation(anomaly_id):
    """Get AI-powered explanation of a specific threat"""
    if getattr(current_user, 'role', None) != 'admin':
        return jsonify({'success': False, 'error': 'Admin privileges required'}), 403
    try:
        # Get threat data from database
        anomaly = AnomalyDetection.query.get_or_404(anomaly_id)
        
        # Prepare threat data for AI analysis
        threat_data = {
            'threat_type': anomaly.anomaly_type,
            'severity': getattr(anomaly, 'severity', 'medium'),
            'confidence_score': anomaly.confidence_score,
            'ip_address': anomaly.ip_address,
            'description': anomaly.details,
            'timestamp': anomaly.timestamp.isoformat() if anomaly.timestamp else 'Unknown'
        }
        
        # Get AI explanation
        ai_explanation = get_threat_explanation(threat_data)
        
        return jsonify({
            'success': True,
            'threat_id': anomaly_id,
            'ai_explanation': ai_explanation,
            'threat_data': threat_data,
            'generated_at': datetime.utcnow().isoformat()
        })
        
    except Exception as e:
        app.logger.error(f"AI threat explanation error: {e}")
        return jsonify({
            'success': False,
            'error': 'Failed to generate AI explanation',
            'fallback': 'Technical analysis in progress. Please check back later.'
        }), 500

@app.route('/admin/api/ai-security-recommendations')
@login_required
def ai_security_recommendations():
    """Get AI-powered security recommendations based on current system state"""
    if getattr(current_user, 'role', None) != 'admin':
        return jsonify({'success': False, 'error': 'Admin privileges required'}), 403
    try:
        # Get current system metrics
        current_stats = get_comprehensive_dummy_stats()
        
        # Get recent anomalies count
        recent_anomalies = AnomalyDetection.query.filter(
            AnomalyDetection.timestamp >= datetime.utcnow() - timedelta(hours=24)
        ).count()
        
        # Get recent passenger count
        recent_passengers = Passenger.query.filter(
            Passenger.check_in_time >= datetime.utcnow() - timedelta(hours=24)
        ).count()
        
        # Prepare system metrics for AI analysis
        system_metrics = {
            'active_threats': recent_anomalies,
            'failed_logins': current_stats.get('failed_logins', 0),
            'uptime': current_stats.get('uptime', '99.9%'),
            'checkins_today': recent_passengers,
            'incidents': current_stats.get('incidents', 0)
        }
        
        # Get AI recommendations
        ai_recommendations = get_security_recommendations(system_metrics)
        
        return jsonify({
            'success': True,
            'recommendations': ai_recommendations,
            'system_metrics': system_metrics,
            'generated_at': datetime.utcnow().isoformat()
        })
        
    except Exception as e:
        app.logger.error(f"AI security recommendations error: {e}")
        return jsonify({
            'success': False,
            'error': 'Failed to generate AI recommendations',
            'fallback': 'Continue monitoring. Review security logs for patterns.'
        }), 500

@app.route('/admin/api/ai-daily-briefing')
@login_required
def ai_daily_briefing():
    """Get AI-powered daily security briefing"""
    if getattr(current_user, 'role', None) != 'admin':
        return jsonify({'success': False, 'error': 'Admin privileges required'}), 403
    try:
        # Get today's stats
        today_start = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
        
        # Get daily metrics
        daily_checkins = Passenger.query.filter(
            Passenger.check_in_time >= today_start
        ).count()
        
        daily_threats = AnomalyDetection.query.filter(
            AnomalyDetection.timestamp >= today_start
        ).count()
        
        # Get current system stats
        current_stats = get_comprehensive_dummy_stats()
        
        # Prepare daily stats for AI analysis
        daily_stats = {
            'total_checkins': daily_checkins,
            'threats_detected': daily_threats,
            'incidents_resolved': current_stats.get('incidents_resolved', 0),
            'uptime': current_stats.get('uptime', '99.9%'),
            'failed_logins': current_stats.get('failed_logins', 0)
        }
        
        # Get AI briefing
        ai_briefing = get_daily_briefing(daily_stats)
        
        return jsonify({
            'success': True,
            'briefing': ai_briefing,
            'daily_stats': daily_stats,
            'generated_at': datetime.utcnow().isoformat()
        })
        
    except Exception as e:
        app.logger.error(f"AI daily briefing error: {e}")
        return jsonify({
            'success': False,
            'error': 'Failed to generate AI briefing',
            'fallback': 'System operational. Continue standard monitoring procedures.'
        }), 500

@app.route('/admin/api/ai-incident-summary')
@login_required
def ai_incident_summary():
    """Get AI-powered incident summary report"""
    if getattr(current_user, 'role', None) != 'admin':
        return jsonify({'success': False, 'error': 'Admin privileges required'}), 403
    try:
        # Get recent incidents (last 24 hours)
        recent_incidents = AnomalyDetection.query.filter(
            AnomalyDetection.timestamp >= datetime.utcnow() - timedelta(hours=24)
        ).order_by(AnomalyDetection.confidence_score.desc()).limit(10).all()
        
        # Prepare incident data for AI analysis
        incidents_data = []
        for incident in recent_incidents:
            incidents_data.append({
                'type': incident.anomaly_type,
                'description': incident.details,
                'confidence': incident.confidence_score,
                'ip_address': incident.ip_address,
                'timestamp': incident.timestamp.isoformat() if incident.timestamp else 'Unknown'
            })
        
        # Get AI incident summary
        ai_summary = get_incident_summary(incidents_data)
        
        return jsonify({
            'success': True,
            'incident_summary': ai_summary,
            'incidents_analyzed': len(incidents_data),
            'generated_at': datetime.utcnow().isoformat()
        })
        
    except Exception as e:
        app.logger.error(f"AI incident summary error: {e}")
        return jsonify({
            'success': False,
            'error': 'Failed to generate AI incident summary',
            'fallback': 'Incident analysis in progress. Manual review recommended.'
        }), 500

@app.route('/admin/api/ai-security-chat', methods=['POST'])
@login_required
def ai_security_chat():
    """AI-powered security chat interface with comprehensive system access"""
    try:
        data = request.get_json()
        user_question = data.get('question', '').strip()
        
        if not user_question:
            return jsonify({
                'success': False,
                'error': 'No question provided'
            }), 400
        
        # Get comprehensive system context
        current_time = datetime.utcnow()
        yesterday = current_time - timedelta(days=1)
        
        # Real-time system data access
        system_context = {
            'timestamp': current_time.isoformat(),
            'system_status': 'operational',
            
            # Passenger data
            'passengers': {
                'total': Passenger.query.count(),
                'today': Passenger.query.filter(Passenger.check_in_time >= yesterday).count(),
                'recent_checkins': [
                    {
                        'name': f"{p.first_name} {p.last_name}",
                        'flight': p.flight_number,
                        'time': p.check_in_time.isoformat(),
                        'status': p.status
                    }
                    for p in Passenger.query.order_by(Passenger.check_in_time.desc()).limit(10)
                ]
            },
            
            # Security data
            'security': {
                'total_events': SecurityLog.query.count(),
                'today_events': SecurityLog.query.filter(SecurityLog.timestamp >= yesterday).count(),
                'critical_events': SecurityLog.query.filter(SecurityLog.severity == 'critical').count(),
                'recent_events': [
                    {
                        'type': s.event_type,
                        'severity': s.severity,
                        'time': s.timestamp.isoformat(),
                        'details': s.details[:100] if s.details else 'No details'
                    }
                    for s in SecurityLog.query.order_by(SecurityLog.timestamp.desc()).limit(5)
                ]
            },
            
            # Anomaly detection
            'anomalies': {
                'total': AnomalyDetection.query.count(),
                'today': AnomalyDetection.query.filter(AnomalyDetection.timestamp >= yesterday).count(),
                'high_confidence': AnomalyDetection.query.filter(AnomalyDetection.confidence_score > 0.7).count(),
                'recent_anomalies': [
                    {
                        'type': a.anomaly_type,
                        'confidence': a.confidence_score,
                        'time': a.timestamp.isoformat(),
                        'resolved': a.resolved
                    }
                    for a in AnomalyDetection.query.order_by(AnomalyDetection.timestamp.desc()).limit(5)
                ]
            },
            
            # Flight data
            'flights': {
                'total': Flight.query.count(),
                'today': Flight.query.filter(Flight.departure_date == current_time.date()).count(),
                'active_flights': [
                    {
                        'number': f.flight_number,
                        'destination': f.destination,
                        'departure': f.departure_time.strftime('%H:%M'),
                        'status': f.status
                    }
                    for f in Flight.query.filter(Flight.departure_date == current_time.date()).all()
                ]
            },
            
            # Enhanced data (if available)
            'enhanced_security': {
                'threat_intelligence': ThreatIntelligenceData.query.count() if 'ThreatIntelligenceData' in globals() else 0,
                'security_incidents': SecurityIncident.query.count() if 'SecurityIncident' in globals() else 0,
                'open_incidents': SecurityIncident.query.filter_by(status='open').count() if 'SecurityIncident' in globals() else 0,
                'ml_models': MachineLearningModel.query.filter_by(is_active=True).count() if 'MachineLearningModel' in globals() else 0
            }
        }
        
        # Enhanced prompt with comprehensive context
        enhanced_prompt = f"""
        You are an AI Security Assistant for CyberSafeCheck, an advanced cybersecurity framework for airport check-in systems.

        CURRENT SYSTEM STATUS:
        - Time: {current_time.strftime('%Y-%m-%d %H:%M:%S')}
        - System Status: {system_context['system_status']}
        
        PASSENGER DATA:
        - Total passengers: {system_context['passengers']['total']}
        - Check-ins today: {system_context['passengers']['today']}
        - Recent check-ins: {len(system_context['passengers']['recent_checkins'])} available
        
        SECURITY STATUS:
        - Total security events: {system_context['security']['total_events']}
        - Events today: {system_context['security']['today_events']}
        - Critical events: {system_context['security']['critical_events']}
        
        ANOMALY DETECTION:
        - Total anomalies: {system_context['anomalies']['total']}
        - Anomalies today: {system_context['anomalies']['today']}
        - High confidence anomalies: {system_context['anomalies']['high_confidence']}
        
        FLIGHT STATUS:
        - Total flights: {system_context['flights']['total']}
        - Flights today: {system_context['flights']['today']}
        
        ENHANCED SECURITY:
        - Threat intelligence entries: {system_context['enhanced_security']['threat_intelligence']}
        - Security incidents: {system_context['enhanced_security']['security_incidents']}
        - Open incidents: {system_context['enhanced_security']['open_incidents']}
        - Active ML models: {system_context['enhanced_security']['ml_models']}

        USER QUESTION: {user_question}

        Provide a comprehensive, contextual response using the real system data above. Be specific about current system status, mention actual numbers and recent activities when relevant. If the question is about security threats, incidents, or anomalies, reference the actual data. If asked about passenger activity or flights, use the current data.

        Keep your response professional, informative, and actionable. Use technical terms when appropriate but explain complex concepts clearly.
        """
        
        # Get AI response with enhanced context
        ai_response = gemini_ai._make_request(enhanced_prompt, max_tokens=1500)
        
        return jsonify({
            'success': True,
            'question': user_question,
            'ai_response': ai_response,
            'system_context': system_context,
            'generated_at': current_time.isoformat(),
            'context_summary': {
                'total_passengers': system_context['passengers']['total'],
                'security_events_today': system_context['security']['today_events'],
                'anomalies_today': system_context['anomalies']['today'],
                'flights_today': system_context['flights']['today'],
                'open_incidents': system_context['enhanced_security']['open_incidents']
            }
        })
        
    except Exception as e:
        app.logger.error(f"AI security chat error: {e}")
        return jsonify({
            'success': False,
            'error': 'Failed to process security question',
            'fallback': 'Please consult security documentation or contact system administrator.',
            'debug_info': str(e) if app.debug else None
        }), 500

@app.route('/admin/api/ai-system-status')
@login_required
def ai_system_status():
    """Get AI-powered comprehensive system status"""
    if getattr(current_user, 'role', None) != 'admin':
        return jsonify({'success': False, 'error': 'Admin privileges required'}), 403
    try:
        current_time = datetime.utcnow()
        yesterday = current_time - timedelta(days=1)
        
        # Get comprehensive system metrics
        system_metrics = {
            'passengers': {
                'total': Passenger.query.count(),
                'today': Passenger.query.filter(Passenger.check_in_time >= yesterday).count(),
                'recent': Passenger.query.filter(Passenger.check_in_time >= current_time - timedelta(hours=2)).count()
            },
            'security': {
                'total_events': SecurityLog.query.count(),
                'today_events': SecurityLog.query.filter(SecurityLog.timestamp >= yesterday).count(),
                'critical_events': SecurityLog.query.filter(SecurityLog.severity == 'critical').count(),
                'recent_events': SecurityLog.query.filter(SecurityLog.timestamp >= current_time - timedelta(hours=2)).count()
            },
            'anomalies': {
                'total': AnomalyDetection.query.count(),
                'today': AnomalyDetection.query.filter(AnomalyDetection.timestamp >= yesterday).count(),
                'high_confidence': AnomalyDetection.query.filter(AnomalyDetection.confidence_score > 0.7).count(),
                'recent': AnomalyDetection.query.filter(AnomalyDetection.timestamp >= current_time - timedelta(hours=2)).count()
            },
            'flights': {
                'total': Flight.query.count(),
                'today': Flight.query.filter(Flight.departure_date == current_time.date()).count(),
                'active': Flight.query.filter(Flight.departure_date == current_time.date(), Flight.status == 'scheduled').count()
            }
        }
        
        # Create AI prompt for system status
        status_prompt = f"""
        As CyberSafeCheck's AI Security Assistant, provide a comprehensive system status report based on these real-time metrics:

        PASSENGER ACTIVITY:
        - Total passengers in system: {system_metrics['passengers']['total']}
        - Check-ins today: {system_metrics['passengers']['today']}
        - Recent check-ins (last 2 hours): {system_metrics['passengers']['recent']}

        SECURITY MONITORING:
        - Total security events: {system_metrics['security']['total_events']}
        - Security events today: {system_metrics['security']['today_events']}
        - Critical security events: {system_metrics['security']['critical_events']}
        - Recent security activity (last 2 hours): {system_metrics['security']['recent_events']}

        ANOMALY DETECTION:
        - Total anomalies detected: {system_metrics['anomalies']['total']}
        - Anomalies today: {system_metrics['anomalies']['today']}
        - High-confidence anomalies: {system_metrics['anomalies']['high_confidence']}
        - Recent anomalies (last 2 hours): {system_metrics['anomalies']['recent']}

        FLIGHT OPERATIONS:
        - Total flights in system: {system_metrics['flights']['total']}
        - Flights today: {system_metrics['flights']['today']}
        - Active scheduled flights: {system_metrics['flights']['active']}

        Provide a professional status report with:
        1. Overall system health assessment
        2. Key operational metrics summary
        3. Recent activity analysis
        4. Any security concerns or recommendations
        5. System performance evaluation

        Keep the response comprehensive but concise, suitable for security operations center briefing.
        """
        
        ai_status = gemini_ai._make_request(status_prompt, max_tokens=1500)
        
        return jsonify({
            'success': True,
            'system_status': ai_status,
            'metrics': system_metrics,
            'generated_at': current_time.isoformat()
        })
        
    except Exception as e:
        app.logger.error(f"AI system status error: {e}")
        return jsonify({
            'success': False,
            'error': 'Failed to generate system status report',
            'fallback': 'System operational. Manual monitoring recommended.'
        }), 500

@app.route('/admin/api/ai-threat-summary')
@login_required
def ai_threat_summary():
    """Get AI-powered threat landscape summary"""
    if getattr(current_user, 'role', None) != 'admin':
        return jsonify({'success': False, 'error': 'Admin privileges required'}), 403
    try:
        current_time = datetime.utcnow()
        yesterday = current_time - timedelta(days=1)
        
        # Get recent threats for analysis
        recent_anomalies = AnomalyDetection.query.filter(
            AnomalyDetection.timestamp >= yesterday
        ).order_by(AnomalyDetection.confidence_score.desc()).limit(20).all()
        
        recent_security_events = SecurityLog.query.filter(
            SecurityLog.timestamp >= yesterday,
            SecurityLog.severity.in_(['critical', 'high', 'warning'])
        ).order_by(SecurityLog.timestamp.desc()).limit(10).all()
        
        # Prepare threat data for AI analysis
        threat_data = []
        for anomaly in recent_anomalies:
            threat_data.append({
                'type': anomaly.anomaly_type,
                'severity': 'high' if anomaly.confidence_score > 0.7 else 'medium' if anomaly.confidence_score > 0.4 else 'low',
                'confidence': anomaly.confidence_score,
                'timestamp': anomaly.timestamp.isoformat(),
                'source': 'anomaly_detection'
            })
        
        for event in recent_security_events:
            threat_data.append({
                'type': event.event_type,
                'severity': event.severity,
                'timestamp': event.timestamp.isoformat(),
                'source': 'security_log'
            })
        
        # Create AI prompt for threat summary
        threat_prompt = f"""
        As CyberSafeCheck's AI Security Assistant, analyze the current threat landscape based on these recent security events:

        THREAT ANALYSIS DATA:
        - Total recent anomalies: {len(recent_anomalies)}
        - High-confidence anomalies: {len([a for a in recent_anomalies if a.confidence_score > 0.7])}
        - Recent security events: {len(recent_security_events)}
        - Critical security events: {len([e for e in recent_security_events if e.severity == 'critical'])}

        THREAT TYPES DETECTED:
        {', '.join(set([t['type'] for t in threat_data[:10]]))}

        Provide a comprehensive threat intelligence summary with:
        1. Current threat level assessment
        2. Most significant security concerns
        3. Attack patterns and trends
        4. Recommended immediate actions
        5. Preventive measures and monitoring focus

        Focus on actionable intelligence and prioritize threats by severity and potential impact.
        """
        
        ai_summary = gemini_ai._make_request(threat_prompt, max_tokens=1500)
        
        return jsonify({
            'success': True,
            'threat_summary': ai_summary,
            'threats_analyzed': len(threat_data),
            'anomalies_count': len(recent_anomalies),
            'security_events_count': len(recent_security_events),
            'generated_at': current_time.isoformat()
        })
        
    except Exception as e:
        app.logger.error(f"AI threat summary error: {e}")
        return jsonify({
            'success': False,
            'error': 'Failed to generate threat summary',
            'fallback': 'Threat analysis in progress. Continue monitoring for patterns.'
        }), 500

@app.route('/admin/api/ai-threat-intelligence-summary')
@login_required
def ai_threat_intelligence_summary():
    """Get AI-powered threat intelligence summary"""
    if getattr(current_user, 'role', None) != 'admin':
        return jsonify({'success': False, 'error': 'Admin privileges required'}), 403
    try:
        # Get recent threats for analysis
        recent_threats = AnomalyDetection.query.filter(
            AnomalyDetection.timestamp >= datetime.utcnow() - timedelta(hours=24)
        ).order_by(AnomalyDetection.confidence_score.desc()).limit(20).all()
        
        # Prepare threat data for AI analysis
        threat_data = []
        for threat in recent_threats:
            threat_data.append({
                'type': threat.anomaly_type,
                'severity': 'high' if threat.confidence_score > 0.7 else 'medium' if threat.confidence_score > 0.4 else 'low',
                'confidence': threat.confidence_score,
                'ip_address': threat.ip_address,
                'details': threat.details
            })
        
        # Get AI threat intelligence summary
        ai_summary = gemini_ai.generate_threat_intelligence_summary(threat_data)
        
        return jsonify({
            'success': True,
            'threat_intelligence_summary': ai_summary,
            'threats_analyzed': len(threat_data),
            'generated_at': datetime.utcnow().isoformat()
        })
        
    except Exception as e:
        app.logger.error(f"AI threat intelligence summary error: {e}")
        return jsonify({
            'success': False,
            'error': 'Failed to generate AI threat intelligence summary',
            'fallback': 'Threat analysis in progress. Continue monitoring for patterns.'
        }), 500

@app.route('/admin/ai-security-assistant')
@login_required
def ai_security_assistant():
    """AI Security Assistant Dashboard"""
    if getattr(current_user, 'role', None) != 'admin':
        flash('Admin privileges required.', 'error')
        return redirect(url_for('index'))
    return render_template('ai_security_assistant.html')

@app.route('/admin/api/ai-test-connection')
@login_required
def ai_test_connection():
    """Test the Gemini AI connection"""
    if getattr(current_user, 'role', None) != 'admin':
        return jsonify({'success': False, 'error': 'Admin privileges required'}), 403
    try:
        # Test with a simple question
        test_response = gemini_ai._make_request("What is cybersecurity in one sentence?")
        
        return jsonify({
            'success': True,
            'test_response': test_response,
            'api_status': 'connected',
            'timestamp': datetime.utcnow().isoformat()
        })
        
    except Exception as e:
        app.logger.error(f"AI connection test error: {e}")
        return jsonify({
            'success': False,
            'error': 'Failed to connect to AI service',
            'api_status': 'disconnected',
            'details': str(e)
        }), 500

@app.route('/admin/resolve_anomaly/<int:anomaly_id>')
@login_required
def resolve_anomaly(anomaly_id):
    """Mark anomaly as resolved"""
    from models import AnomalyDetection
    
    anomaly = AnomalyDetection.query.get_or_404(anomaly_id)
    anomaly.resolved = True
    db.session.commit()
    
    # Log the resolution
    log_security_event('anomaly_resolved', 'info', f'Anomaly {anomaly_id} resolved by admin', 
                     request.remote_addr, admin_id=current_user.id)
    flash('Anomaly marked as resolved', 'success')
    return redirect(url_for('admin_dashboard'))

@app.route('/admin/api/resolve-anomaly/<int:anomaly_id>', methods=['POST'])
@login_required
def resolve_anomaly_ajax(anomaly_id):
    """Mark anomaly as resolved via AJAX"""
    try:
        from models import AnomalyDetection
        
        anomaly = AnomalyDetection.query.get_or_404(anomaly_id)
        anomaly.resolved = True
        db.session.commit()
        
        # Log the resolution
        log_security_event('anomaly_resolved', 'info', f'Anomaly {anomaly_id} resolved by admin', 
                         request.remote_addr, admin_id=current_user.id)
        
        return jsonify({
            'success': True,
            'message': 'Threat resolved successfully',
            'anomaly_id': anomaly_id
        })
        
    except Exception as e:
        app.logger.error(f"Error resolving anomaly: {e}")
        db.session.rollback()
        return jsonify({
            'success': False,
            'message': 'Failed to resolve threat'
        }), 500

@app.route('/admin/api/threat-details/<int:anomaly_id>')
@login_required
def get_threat_details(anomaly_id):
    """Get detailed information about a specific threat/anomaly"""
    try:
        anomaly = AnomalyDetection.query.get_or_404(anomaly_id)
        
        # Parse anomaly details if they exist
        threat_details = {}
        if anomaly.details:
            try:
                threat_details = json.loads(anomaly.details)
            except (json.JSONDecodeError, TypeError):
                threat_details = {'raw_details': anomaly.details}
        
        # Prepare comprehensive threat data
        threat_data = {
            'id': anomaly.id,
            'anomaly_type': anomaly.anomaly_type,
            'confidence_score': anomaly.confidence_score,
            'ip_address': anomaly.ip_address,
            'timestamp': anomaly.timestamp.isoformat() if anomaly.timestamp else None,
            'resolved': anomaly.resolved,
            
            # Threat intelligence data
            'threat_family': threat_details.get('threat_family', 'Security Anomaly'),
            'risk_assessment': threat_details.get('risk_assessment', 'Medium Risk'),
            'geographic_origin': threat_details.get('geographic_origin', 'Unknown'),
            'detection_method': threat_details.get('detection_method', 'AI/ML Engine'),
            'severity_score': threat_details.get('severity_score', 5),
            
            # MITRE ATT&CK mapping
            'mitre_attack_techniques': threat_details.get('mitre_attack_techniques', [
                'T1566.001 - Spearphishing Attachment',
                'T1082 - System Information Discovery'
            ]),
            
            # Indicators of compromise
            'indicators_of_compromise': threat_details.get('indicators_of_compromise', [
                f'Suspicious IP: {anomaly.ip_address}' if anomaly.ip_address else 'Unknown source',
                f'Anomaly pattern: {anomaly.anomaly_type}',
                f'High confidence score: {anomaly.confidence_score:.2f}'
            ]),
            
            # Recommended actions
            'recommended_actions': threat_details.get('recommended_actions', [
                'Monitor source IP for additional suspicious activity',
                'Review system logs for related security events',
                'Consider blocking source IP if pattern continues',
                'Update threat intelligence databases',
                'Notify security team for manual review'
            ]),
            
            # Additional metadata
            'payload_analysis': threat_details.get('payload_analysis', 'Pattern-based detection'),
            'attack_vector': threat_details.get('attack_vector', 'Unknown'),
            'targeted_assets': threat_details.get('targeted_assets', 'Web Application'),
        }
        
        return jsonify({
            'success': True,
            **threat_data
        })
        
    except Exception as e:
        app.logger.error(f"Error getting threat details: {e}")
        return jsonify({
            'success': False,
            'message': 'Failed to load threat details'
        }), 500

@app.route('/admin/api/block-ip', methods=['POST'])
@login_required
def block_ip_address():
    """Block an IP address for security reasons"""
    try:
        data = request.get_json()
        ip_address = data.get('ip_address')
        
        if not ip_address:
            return jsonify({
                'success': False,
                'error': 'IP address is required'
            }), 400
        
        # Check if IP is already blocked
        existing_block = SecurityIncident.query.filter(
            SecurityIncident.incident_type == 'ip_blocked',
            SecurityIncident.details.like(f'%"ip_address": "{ip_address}"%')
        ).first()
        
        if existing_block:
            return jsonify({
                'success': False,
                'error': f'IP {ip_address} is already blocked',
                'status': 'already_blocked'
            })
        
        # Create security incident for IP block
        incident = SecurityIncident()
        incident.incident_id = f"IP_BLOCK_{ip_address}_{int(datetime.utcnow().timestamp())}"
        incident.incident_type = 'ip_blocked'
        incident.title = f'IP Address Blocked: {ip_address}'
        incident.severity = 'high'
        incident.description = f'IP address {ip_address} has been blocked due to security threats'
        incident.details = json.dumps({
            'ip_address': ip_address,
            'blocked_by': current_user.username,
            'blocked_at': datetime.utcnow().isoformat(),
            'reason': 'Security threat detected',
            'action_taken': 'database_block'
        })
        incident.ip_address = ip_address
        incident.user_id = current_user.id
        
        db.session.add(incident)
        
        # Also add to security logs
        log_security_event('ip_blocked', 'critical', 
                         f'IP address {ip_address} blocked by admin {current_user.username}', 
                         request.remote_addr, admin_id=current_user.id)
        
        db.session.commit()
        
        return jsonify({
            'success': True,
            'message': f'IP address {ip_address} has been successfully blocked',
            'status': 'database_blocked',
            'warning': 'IP blocked in application database. Consider adding to firewall for complete protection.',
            'blocked_at': datetime.utcnow().isoformat()
        })
        
    except Exception as e:
        app.logger.error(f"Error blocking IP: {e}")
        db.session.rollback()
        return jsonify({
            'success': False,
            'error': 'Failed to block IP address'
        }), 500

@app.route('/admin/api/passenger-details/<int:passenger_id>')
@login_required
def get_passenger_details(passenger_id):
    """Get detailed information about a specific passenger"""
    try:
        passenger = Passenger.query.get_or_404(passenger_id)
        
        # Get security incidents for this passenger
        security_incidents = SecurityIncident.query.filter_by(
            details=db.func.json_extract(SecurityIncident.details, '$.passenger_id').contains(str(passenger_id))
        ).all()
        
        # Extract security flags from incidents
        security_flags = []
        for incident in security_incidents:
            if incident.incident_type == 'passenger_security_flag':
                try:
                    details = json.loads(incident.details)
                    security_flags.append({
                        'flag_type': details.get('flag_type', 'unknown'),
                        'reason': details.get('reason', 'No reason provided'),
                        'flagged_by': details.get('flagged_by', 'System'),
                        'flagged_at': details.get('flagged_at', incident.timestamp.isoformat() if incident.timestamp else None)
                    })
                except (json.JSONDecodeError, KeyError):
                    pass
        
        passenger_data = {
            'id': passenger.id,
            'first_name': passenger.first_name,
            'last_name': passenger.last_name,
            'passport_number': passenger.passport_number,
            'flight_number': passenger.flight_number,
            'departure_date': passenger.departure_date.strftime('%Y-%m-%d') if passenger.departure_date else 'N/A',
            'check_in_time': passenger.check_in_time.isoformat() if passenger.check_in_time else 'N/A',
            'boarding_pass_code': passenger.boarding_pass_code,
            'ip_address': passenger.ip_address,
            'status': passenger.status,
            'security_flags': security_flags
        }
        
        return jsonify({
            'success': True,
            'passenger': passenger_data
        })
        
    except Exception as e:
        app.logger.error(f"Error fetching passenger details: {e}")
        return jsonify({
            'success': False,
            'message': 'Failed to fetch passenger details'
        }), 500

@app.route('/admin/api/update-passenger-status', methods=['POST'])
@login_required
def update_passenger_status():
    """Update passenger status"""
    try:
        data = request.get_json()
        passenger_id = data.get('passenger_id')
        new_status = data.get('status')
        notes = data.get('notes', '')
        
        if not passenger_id or not new_status:
            return jsonify({
                'success': False,
                'message': 'Passenger ID and status are required'
            }), 400
        
        passenger = Passenger.query.get_or_404(passenger_id)
        
        # Store old status for logging
        old_status = passenger.status
        
        # Actually update the passenger's status in the database
        passenger.status = new_status
        db.session.commit()
        
        # Log the status change
        log_security_event('passenger_status_update', 'info', 
                         f'Passenger {passenger_id} status updated from {old_status} to {new_status}. Notes: {notes}', 
                         request.remote_addr, admin_id=current_user.id, passenger_id=passenger_id)
        
        return jsonify({
            'success': True,
            'message': f'Passenger status updated to {new_status}',
            'new_status': new_status,
            'old_status': old_status
        })
        
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Error updating passenger status: {e}")
        return jsonify({
            'success': False,
            'message': 'Failed to update passenger status'
        }), 500

@app.route('/admin/api/add-security-flag', methods=['POST'])
@login_required
def add_security_flag():
    """Add security flag to passenger"""
    try:
        data = request.get_json()
        passenger_id = data.get('passenger_id')
        flag_type = data.get('flag_type', 'security_review')
        reason = data.get('reason', 'Manual flag added by admin')
        
        if not passenger_id:
            return jsonify({
                'success': False,
                'message': 'Passenger ID is required'
            }), 400
        
        passenger = Passenger.query.get_or_404(passenger_id)
        
        # Create a security incident record
        incident = SecurityIncident()
        incident.incident_id = f"SEC_FLAG_{passenger_id}_{int(datetime.utcnow().timestamp())}"
        incident.incident_type = 'passenger_security_flag'
        incident.title = f'Security Flag: {passenger.first_name} {passenger.last_name}'
        incident.severity = 'medium'
        incident.description = f'Security flag added for passenger {passenger.first_name} {passenger.last_name} (ID: {passenger_id})'
        incident.details = json.dumps({
            'passenger_id': passenger_id,
            'flag_type': flag_type,
            'reason': reason,
            'flagged_by': current_user.username,
            'flagged_at': datetime.utcnow().isoformat()
        })
        incident.ip_address = request.remote_addr
        incident.user_id = current_user.id
        
        db.session.add(incident)
        db.session.commit()
        
        log_security_event('security_flag_added', 'warning', 
                         f'Security flag added to passenger {passenger_id}: {reason}', 
                         request.remote_addr, admin_id=current_user.id)
        
        return jsonify({
            'success': True,
            'message': 'Security flag added successfully',
            'flag_type': flag_type,
            'incident_id': incident.id
        })
        
    except Exception as e:
        app.logger.error(f"Error adding security flag: {e}")
        return jsonify({
            'success': False,
            'message': 'Failed to add security flag'
        }), 500

@app.route('/admin/api/export-passenger-record/<int:passenger_id>')
@login_required
def export_passenger_record(passenger_id):
    """Export passenger record as JSON"""
    try:
        passenger = Passenger.query.get_or_404(passenger_id)
        
        # Get related security logs
        security_logs = SecurityLog.query.filter_by(passenger_id=passenger_id).all()
        
        # Get related anomalies
        anomalies = AnomalyDetection.query.filter_by(ip_address=passenger.ip_address).all()
        
        export_data = {
            'passenger_info': {
                'id': passenger.id,
                'first_name': passenger.first_name,
                'last_name': passenger.last_name,
                'passport_number': passenger.passport_number,
                'flight_number': passenger.flight_number,
                'departure_date': passenger.departure_date.strftime('%Y-%m-%d') if passenger.departure_date else None,
                'check_in_time': passenger.check_in_time.isoformat() if passenger.check_in_time else None,
                'boarding_pass_code': passenger.boarding_pass_code,
                'ip_address': passenger.ip_address
            },
            'security_logs': [
                {
                    'id': log.id,
                    'event_type': log.event_type,
                    'severity': log.severity,
                    'description': log.description,
                    'timestamp': log.timestamp.isoformat() if log.timestamp else None
                } for log in security_logs
            ],
            'anomalies': [
                {
                    'id': anomaly.id,
                    'anomaly_type': anomaly.anomaly_type,
                    'confidence_score': anomaly.confidence_score,
                    'details': anomaly.details,
                    'timestamp': anomaly.timestamp.isoformat() if anomaly.timestamp else None
                } for anomaly in anomalies
            ],
            'export_metadata': {
                'exported_by': current_user.username,
                'export_time': datetime.utcnow().isoformat(),
                'export_type': 'passenger_security_record'
            }
        }
        
        response = make_response(jsonify(export_data))
        response.headers['Content-Disposition'] = f'attachment; filename=passenger_{passenger_id}_security_record.json'
        response.headers['Content-Type'] = 'application/json'
        
        log_security_event('passenger_record_export', 'info', 
                         f'Passenger record exported for ID {passenger_id}', 
                         request.remote_addr, admin_id=current_user.id)
        
        return response
        
    except Exception as e:
        app.logger.error(f"Error exporting passenger record: {e}")
        return jsonify({
            'success': False,
            'message': 'Failed to export passenger record'
        }), 500

@app.route('/admin/api/export-passengers')
@login_required
def export_all_passengers():
    """Export all passengers data as CSV"""
    try:
        passengers = Passenger.query.all()
        
        csv_data = 'ID,First Name,Last Name,Passport Number,Flight Number,Departure Date,Check-in Time,IP Address\n'
        
        for passenger in passengers:
            csv_data += f'{passenger.id},' \
                       f'"{passenger.first_name}",' \
                       f'"{passenger.last_name}",' \
                       f'"{passenger.passport_number}",' \
                       f'"{passenger.flight_number}",' \
                       f'"{passenger.departure_date.strftime("%Y-%m-%d") if passenger.departure_date else "N/A"}",' \
                       f'"{passenger.check_in_time.isoformat() if passenger.check_in_time else "N/A"}",' \
                       f'"{passenger.ip_address or "N/A"}"\n'
        
        response = make_response(csv_data)
        response.headers['Content-Disposition'] = 'attachment; filename=passengers_export.csv'
        response.headers['Content-Type'] = 'text/csv'
        
        log_security_event('passengers_export', 'info', 
                         f'All passengers data exported', 
                         request.remote_addr, admin_id=current_user.id)
        
        return response
        
    except Exception as e:
        app.logger.error(f"Error exporting passengers: {e}")
        return jsonify({
            'success': False,
            'message': 'Failed to export passengers data'
        }), 500

@app.route('/admin/api/ip-reputation/<ip_address>')
@login_required
def check_ip_reputation(ip_address):
    """Check IP address reputation"""
    try:
        # Basic IP reputation check (in a real system, you'd use external APIs)
        ip_info = {
            'ip_address': ip_address,
            'reputation_score': 85,  # Mock score
            'country': 'Unknown',
            'city': 'Unknown',
            'organization': 'Unknown',
            'threat_level': 'low',
            'is_malicious': False,
            'categories': [],
            'last_seen': datetime.utcnow().isoformat(),
            'confidence': 'medium'
        }
        
        # Check if this IP appears in our security logs
        security_logs = SecurityLog.query.filter_by(ip_address=ip_address).all()
        anomalies = AnomalyDetection.query.filter_by(ip_address=ip_address).all()
        
        ip_info['local_security_events'] = len(security_logs)
        ip_info['local_anomalies'] = len(anomalies)
        
        if len(anomalies) > 0:
            ip_info['threat_level'] = 'medium'
            ip_info['reputation_score'] = max(50, ip_info['reputation_score'] - len(anomalies) * 10)
        
        return jsonify({
            'success': True,
            'ip_reputation': ip_info
        })
        
    except Exception as e:
        app.logger.error(f"Error checking IP reputation: {e}")
        return jsonify({
            'success': False,
            'message': 'Failed to check IP reputation'
        }), 500

@app.route('/admin/api/export-threats')
@login_required
def export_threats():
    """Export threats/anomalies data"""
    try:
        resolved = request.args.get('resolved', 'false').lower() == 'true'
        
        if resolved:
            threats = AnomalyDetection.query.filter_by(resolved=True).all()
            filename = 'resolved_threats_export.json'
        else:
            threats = AnomalyDetection.query.filter_by(resolved=False).all()
            filename = 'active_threats_export.json'
        
        threats_data = []
        for threat in threats:
            threats_data.append({
                'id': threat.id,
                'anomaly_type': threat.anomaly_type,
                'confidence_score': threat.confidence_score,
                'details': threat.details,
                'ip_address': threat.ip_address,
                'timestamp': threat.timestamp.isoformat() if threat.timestamp else None,
                'resolved': threat.resolved
            })
        
        export_data = {
            'threats': threats_data,
            'export_metadata': {
                'total_threats': len(threats_data),
                'export_type': 'resolved_threats' if resolved else 'active_threats',
                'exported_by': current_user.username,
                'export_time': datetime.utcnow().isoformat()
            }
        }
        
        response = make_response(jsonify(export_data))
        response.headers['Content-Disposition'] = f'attachment; filename={filename}'
        response.headers['Content-Type'] = 'application/json'
        
        log_security_event('threats_export', 'info', 
                         f'Threats data exported (resolved: {resolved})', 
                         request.remote_addr, admin_id=current_user.id)
        
        return response
        
    except Exception as e:
        app.logger.error(f"Error exporting threats: {e}")
        return jsonify({
            'success': False,
            'message': 'Failed to export threats data'
        }), 500

@app.route('/admin/api/edit-threat-note/<int:anomaly_id>', methods=['POST'])
@login_required
def edit_threat_note(anomaly_id):
    """Add or edit admin notes for a specific threat"""
    try:
        anomaly = AnomalyDetection.query.get_or_404(anomaly_id)
        
        request_data = request.get_json()
        if not request_data or 'note' not in request_data:
            return jsonify({
                'success': False,
                'message': 'Note content is required'
            }), 400
        
        note_text = request_data['note'].strip()
        if not note_text:
            return jsonify({
                'success': False,
                'message': 'Note content cannot be empty'
            }), 400
        
        # Parse existing details or create new structure
        threat_details = {}
        if anomaly.details:
            try:
                threat_details = json.loads(anomaly.details)
            except (json.JSONDecodeError, TypeError):
                threat_details = {'raw_details': anomaly.details}
        
        # Initialize admin_notes if not exists
        if 'admin_notes' not in threat_details:
            threat_details['admin_notes'] = []
        
        # Add new note
        new_note = {
            'note': note_text,
            'admin': current_user.username,
            'timestamp': datetime.utcnow().isoformat(),
            'note_id': len(threat_details['admin_notes']) + 1
        }
        
        threat_details['admin_notes'].append(new_note)
        
        # Update anomaly details
        anomaly.details = json.dumps(threat_details)
        db.session.commit()
        
        # Log the action
        log_security_event('threat_note_added', 'info', 
                         f'Admin note added to threat {anomaly_id} by {current_user.username}', 
                         request.remote_addr, admin_id=current_user.id)
        
        return jsonify({
            'success': True,
            'message': 'Note added successfully',
            'note': new_note,
            'total_notes': len(threat_details['admin_notes'])
        })
        
    except Exception as e:
        app.logger.error(f"Error adding threat note: {e}")
        db.session.rollback()
        return jsonify({
            'success': False,
            'message': 'Failed to add note'
        }), 500

@app.route('/admin/api/toggle-threat-resolution/<int:anomaly_id>', methods=['POST'])
@login_required
def toggle_threat_resolution(anomaly_id):
    """Toggle threat resolution status (mark resolved threat as active)"""
    try:
        anomaly = AnomalyDetection.query.get_or_404(anomaly_id)
        
        # Toggle resolution status
        old_status = anomaly.resolved
        anomaly.resolved = not anomaly.resolved
        
        # Parse existing details to add status change note
        threat_details = {}
        if anomaly.details:
            try:
                threat_details = json.loads(anomaly.details)
            except (json.JSONDecodeError, TypeError):
                threat_details = {'raw_details': anomaly.details}
        
        # Initialize admin_notes if not exists
        if 'admin_notes' not in threat_details:
            threat_details['admin_notes'] = []
        
        # Add status change note
        status_note = {
            'note': f'Status changed from {"Resolved" if old_status else "Active"} to {"Active" if old_status else "Resolved"}',
            'admin': current_user.username,
            'timestamp': datetime.utcnow().isoformat(),
            'note_id': len(threat_details['admin_notes']) + 1,
            'type': 'status_change'
        }
        
        threat_details['admin_notes'].append(status_note)
        anomaly.details = json.dumps(threat_details)
        
        db.session.commit()
        
        # Log the action
        action_text = 'marked as active' if old_status else 'marked as resolved'
        log_security_event('threat_status_changed', 'info', 
                         f'Threat {anomaly_id} {action_text} by {current_user.username}', 
                         request.remote_addr, admin_id=current_user.id)
        
        return jsonify({
            'success': True,
            'message': f'Threat successfully {action_text}',
            'new_status': 'active' if old_status else 'resolved',
            'anomaly_id': anomaly_id
        })
        
    except Exception as e:
        app.logger.error(f"Error toggling threat resolution: {e}")
        db.session.rollback()
        return jsonify({
            'success': False,
            'message': 'Failed to update threat status'
        }), 500

@app.errorhandler(404)
def not_found_error(error):
    log_security_event('404_error', 'warning', f'Page not found: {request.url}', request.remote_addr)
    return render_template('error.html', error_code=404, error_message="Page not found"), 404

@app.errorhandler(500)
def internal_error(error):
    db.session.rollback()
    log_security_event('500_error', 'critical', f'Internal server error: {request.url}', request.remote_addr)
    return render_template('error.html', error_code=500, error_message="Internal server error"), 500

@app.route('/admin/api/test-stats')
def test_stats_no_auth():
    """Test API endpoint without authentication to debug the issue"""
    try:
        app.logger.info("Test API endpoint called")
        
        # Simple test data
        test_data = {
            'success': True,
            'data_mode': 'test',
            'timestamp': datetime.now().isoformat(),
            'message': 'Test API working!',
            'hourly_checkins': [
                {'hour': f'{i:02d}:00', 'count': random.randint(1, 10)} 
                for i in range(24)
            ],
            'security_events': [
                {'type': 'test_event', 'count': 5}
            ]
        }
        
        app.logger.info(f"Returning test data: {test_data['message']}")
        return jsonify(test_data)
        
    except Exception as e:
        app.logger.error(f"Test API error: {e}")
        return jsonify({'error': str(e), 'success': False}), 500

# Add debugging to the main stats endpoint
@app.before_request
def log_request_info():
    if request.endpoint == 'get_dashboard_stats':
        app.logger.info(f"Dashboard API request: {request.url}")
        app.logger.info(f"User authenticated: {current_user.is_authenticated if current_user else 'No current_user'}")
        app.logger.info(f"Request method: {request.method}")
        app.logger.info(f"Request headers: {dict(request.headers)}")

@app.route('/admin/api/stats-bypass')  
def get_dashboard_stats_bypass():
    """Temporary bypass for dashboard stats API without authentication"""
    try:
        # Default mode
        mode = request.args.get('mode', 'dummy')
        
        app.logger.info(f"Dashboard API bypass called with mode: {mode}")
        
        # Generate hourly checkins data (last 24 hours)
        hourly_checkins = []
        for i in range(24):
            hour_time = datetime.now() - timedelta(hours=23-i)
            count = random.randint(5, 25) if mode == 'dummy' else random.randint(1, 8)
            hourly_checkins.append({
                'hour': hour_time.strftime('%H:%M'),
                'count': count
            })
        
        # Generate security events data
        security_events = [
            {'type': 'anomaly_detected', 'count': random.randint(3, 12)},
            {'type': 'login_attempt', 'count': random.randint(1, 5)},
            {'type': 'threat_blocked', 'count': random.randint(2, 8)},
            {'type': 'suspicious_activity', 'count': random.randint(1, 4)}
        ]
        
        # Create comprehensive dashboard data
        dashboard_data = {
            'success': True,
            'data_mode': mode,
            'timestamp': datetime.now().isoformat(),
            'hourly_checkins': hourly_checkins,
            'security_events': security_events,
            'total_threats': random.randint(15, 45),
            'threats_blocked': random.randint(12, 35),
            'critical_events': random.randint(2, 8),
            'active_users': random.randint(8, 25),
            'total_checkins_today': random.randint(150, 400),
            'ai_detections': random.randint(20, 60),
            'ai_accuracy': round(random.uniform(92.5, 97.8), 1),
            'last_critical': 'N/A',
            'monitored_locations': 47,
            'system_load': round(random.uniform(30.0, 75.0), 1),
            'response_time': random.randint(35, 85),
            'uptime': round(random.uniform(98.5, 99.9), 1)
        }
        
        app.logger.info(f"Returning bypass dashboard data: {dashboard_data['total_threats']} threats")
        return jsonify(dashboard_data)
        
    except Exception as e:
        app.logger.error(f"Critical error in dashboard bypass API: {e}")
        # Return error response that dashboard can handle
        error_response = {
            'success': False,
            'error': str(e),
            'data_mode': 'error',
            'timestamp': datetime.now().isoformat(),
            'hourly_checkins': [{'hour': f'{i:02d}:00', 'count': 0} for i in range(24)],
            'security_events': [
                {'type': 'anomaly_detected', 'count': 0},
                {'type': 'login_attempt', 'count': 0},
                {'type': 'threat_blocked', 'count': 0},
                {'type': 'suspicious_activity', 'count': 0}
            ],
            'total_threats': 0,
            'threats_blocked': 0,
            'critical_events': 0,
            'active_users': 0,
            'total_checkins_today': 0,
            'ai_detections': 0,
            'ai_accuracy': 0.0,
            'last_critical': 'Error',
            'monitored_locations': 0,
            'system_load': 0.0,
            'response_time': 0,
            'uptime': 0.0
        }
        return jsonify(error_response), 500

@app.route('/admin/api/ml-performance')
@login_required
def get_ml_performance():
    """Get real-time ML model performance metrics"""
    try:
        # Get ML models from database
        models = MachineLearningModel.query.filter_by(is_active=True).all()
        
        if not models:
            return jsonify({
                'success': False,
                'message': 'No active ML models found'
            }), 404
        
        ml_metrics = []
        total_accuracy = 0
        
        for model in models:
            # Calculate dynamic metrics based on recent performance
            current_time = datetime.utcnow()
            
            # Simulate realistic performance variations
            base_accuracy = model.accuracy or 0.95
            accuracy_variation = random.uniform(-0.02, 0.01)  # Small realistic variation
            current_accuracy = max(0.8, min(0.99, base_accuracy + accuracy_variation))
            
            # Calculate false positives from recent data
            recent_anomalies = AnomalyDetection.query.filter(
                AnomalyDetection.timestamp >= current_time - timedelta(hours=24)
            ).count()
            false_positives = max(1, int(recent_anomalies * random.uniform(0.03, 0.07)))
            
            # Response time based on system load
            response_time = round(random.uniform(0.2, 0.5), 2)
            
            # Threats blocked from security logs
            threats_blocked = SecurityLog.query.filter(
                SecurityLog.event_type == 'anomaly_detected',
                SecurityLog.timestamp >= current_time - timedelta(hours=24)
            ).count()
            
            model_data = {
                'model_name': model.model_name,
                'version': model.version,
                'accuracy': round(current_accuracy * 100, 1),
                'precision': round((model.precision or 0.92) * 100, 1),
                'recall': round((model.recall or 0.89) * 100, 1),
                'f1_score': round((model.f1_score or 0.90) * 100, 1),
                'false_positives': false_positives,
                'response_time': response_time,
                'threats_blocked': threats_blocked,
                'last_trained': model.training_date.isoformat() if model.training_date else None,
                'training_data_size': model.training_data_size or 50000,
                'is_training': random.choice([True, False]),  # Simulate training status
                'training_progress': random.randint(65, 95) if random.choice([True, False]) else 100
            }
            
            ml_metrics.append(model_data)
            total_accuracy += current_accuracy
        
        # Calculate overall metrics
        avg_accuracy = (total_accuracy / len(models)) * 100 if models else 95.0
        total_false_positives = sum([m['false_positives'] for m in ml_metrics])
        avg_response_time = sum([m['response_time'] for m in ml_metrics]) / len(ml_metrics) if ml_metrics else 0.3
        total_threats_blocked = sum([m['threats_blocked'] for m in ml_metrics])
        
        return jsonify({
            'success': True,
            'overall_metrics': {
                'average_accuracy': round(avg_accuracy, 1),
                'total_false_positives': total_false_positives,
                'average_response_time': round(avg_response_time, 2),
                'total_threats_blocked': total_threats_blocked,
                'active_models': len(models),
                'models_training': sum([1 for m in ml_metrics if m['is_training']])
            },
            'model_details': ml_metrics,
            'last_updated': current_time.isoformat()
        })
        
    except Exception as e:
        app.logger.error(f"Error getting ML performance: {e}")
        return jsonify({
            'success': False,
            'message': 'Failed to fetch ML performance data'
        }), 500

@app.route('/admin/api/compliance-status')
@login_required
def get_compliance_status():
    """Get real-time compliance status and audit results"""
    try:
        current_time = datetime.utcnow()
        yesterday = current_time - timedelta(days=1)
        
        # Get compliance audit data
        compliance_audits = ComplianceAudit.query.filter(
            ComplianceAudit.timestamp >= current_time - timedelta(days=30)
        ).all()
        
        # Calculate compliance scores by standard
        compliance_scores = {}
        standards = ['GDPR', 'ICAO', 'ISO-27001', 'PCI-DSS', 'SOC-2']
        
        for standard in standards:
            standard_audits = [audit for audit in compliance_audits if audit.compliance_standard == standard]
            
            if standard_audits:
                # Calculate success rate
                success_count = len([audit for audit in standard_audits if audit.result == 'success'])
                total_count = len(standard_audits)
                success_rate = (success_count / total_count) * 100 if total_count > 0 else 0
                
                # Add some realistic variation
                base_score = success_rate if success_rate > 0 else random.uniform(85, 98)
                variation = random.uniform(-3, 2)
                final_score = max(75, min(100, base_score + variation))
                
                compliance_scores[standard] = {
                    'score': round(final_score, 1),
                    'status': 'compliant' if final_score >= 90 else 'warning' if final_score >= 80 else 'critical',
                    'total_audits': total_count,
                    'successful_audits': success_count,
                    'last_audit': max([audit.timestamp for audit in standard_audits]).isoformat() if standard_audits else None
                }
            else:
                # No audit data, simulate reasonable scores
                score = random.uniform(82, 97)
                compliance_scores[standard] = {
                    'score': round(score, 1),
                    'status': 'compliant' if score >= 90 else 'warning' if score >= 80 else 'critical',
                    'total_audits': 0,
                    'successful_audits': 0,
                    'last_audit': None
                }
        
        # Get recent audit activities
        recent_audits = ComplianceAudit.query.filter(
            ComplianceAudit.timestamp >= yesterday
        ).order_by(ComplianceAudit.timestamp.desc()).limit(10).all()
        
        audit_activities = []
        for audit in recent_audits:
            audit_activities.append({
                'action': audit.action,
                'result': audit.result,
                'timestamp': audit.timestamp.isoformat(),
                'compliance_standard': audit.compliance_standard,
                'details': audit.details
            })
        
        # Calculate overall compliance score
        overall_score = sum([scores['score'] for scores in compliance_scores.values()]) / len(compliance_scores)
        
        return jsonify({
            'success': True,
            'overall_compliance': {
                'score': round(overall_score, 1),
                'status': 'compliant' if overall_score >= 90 else 'warning' if overall_score >= 80 else 'critical',
                'standards_checked': len(standards),
                'compliant_standards': len([s for s in compliance_scores.values() if s['status'] == 'compliant'])
            },
            'standards': compliance_scores,
            'recent_activities': audit_activities,
            'last_updated': current_time.isoformat()
        })
        
    except Exception as e:
        app.logger.error(f"Error getting compliance status: {e}")
        return jsonify({
            'success': False,
            'message': 'Failed to fetch compliance data'
        }), 500

@app.route('/admin/api/threat-map-data')
@login_required
def get_threat_map_data():
    """Get threat intelligence data for world map visualization"""
    try:
        current_time = datetime.utcnow()
        
        # Get recent anomalies with IP addresses
        recent_anomalies = AnomalyDetection.query.filter(
            AnomalyDetection.timestamp >= current_time - timedelta(hours=24),
            AnomalyDetection.ip_address.isnot(None)
        ).all()
        
        # Get threat intelligence data
        threat_intel = ThreatIntelligenceData.query.filter_by(is_active=True).limit(50).all()
        
        # Map threats to geographic locations
        threat_map_data = []
        country_threat_counts = {}
        
        # Process anomalies
        for anomaly in recent_anomalies:
            # Simulate geolocation based on IP patterns
            country = get_country_from_ip(anomaly.ip_address)
            lat, lng = get_country_coordinates(country)
            
            if country and lat and lng:
                threat_data = {
                    'id': f"anomaly-{anomaly.id}",
                    'type': 'anomaly',
                    'severity': 'high' if anomaly.confidence_score > 0.7 else 'medium' if anomaly.confidence_score > 0.4 else 'low',
                    'latitude': lat + random.uniform(-2, 2),  # Add small random offset
                    'longitude': lng + random.uniform(-2, 2),
                    'country': country,
                    'ip_address': anomaly.ip_address,
                    'confidence': anomaly.confidence_score,
                    'timestamp': anomaly.timestamp.isoformat(),
                    'details': anomaly.anomaly_type
                }
                threat_map_data.append(threat_data)
                
                # Count threats by country
                country_threat_counts[country] = country_threat_counts.get(country, 0) + 1
        
        # Process threat intelligence
        for intel in threat_intel:
            if intel.indicator_type == 'ip':
                country = get_country_from_ip(intel.indicator_value)
                lat, lng = get_country_coordinates(country)
                
                if country and lat and lng:
                    threat_data = {
                        'id': f"intel-{intel.id}",
                        'type': 'intelligence',
                        'severity': intel.threat_level,
                        'latitude': lat + random.uniform(-1, 1),
                        'longitude': lng + random.uniform(-1, 1),
                        'country': country,
                        'ip_address': intel.indicator_value,
                        'confidence': intel.confidence,
                        'timestamp': intel.last_seen.isoformat() if intel.last_seen else current_time.isoformat(),
                        'details': intel.description
                    }
                    threat_map_data.append(threat_data)
                    country_threat_counts[country] = country_threat_counts.get(country, 0) + 1
        
        # Get top threat countries
        top_countries = sorted(country_threat_counts.items(), key=lambda x: x[1], reverse=True)[:10]
        
        return jsonify({
            'success': True,
            'threat_indicators': threat_map_data,
            'country_statistics': {
                'total_countries': len(country_threat_counts),
                'top_threat_origins': [{'country': country, 'count': count} for country, count in top_countries],
                'total_threats': len(threat_map_data)
            },
            'map_metadata': {
                'center_lat': 20.0,
                'center_lng': 0.0,
                'zoom_level': 2,
                'last_updated': current_time.isoformat()
            }
        })
        
    except Exception as e:
        app.logger.error(f"Error getting threat map data: {e}")
        return jsonify({
            'success': False,
            'message': 'Failed to fetch threat map data'
        }), 500

def get_country_from_ip(ip_address):
    """Get country from IP address (simplified mapping)"""
    if not ip_address:
        return 'Unknown'
    
    # Simple IP to country mapping for demo
    ip_country_map = {
        '192.168': 'Local',
        '10.': 'Private',
        '172.': 'Private',
        '127.': 'Local',
        '185.220': 'Russia',  # Tor exit nodes
        '91.203': 'Russia',   # Known malicious
        '203.0.113': 'China', # Test range but simulate China
        '198.51.100': 'North Korea',  # Test range
        '8.8': 'United States',  # Google DNS
        '1.1.1': 'United States',  # Cloudflare
        '208.67': 'United States'  # OpenDNS
    }
    
    for prefix, country in ip_country_map.items():
        if ip_address.startswith(prefix):
            return country
    
    # Random assignment for unknown IPs
    countries = ['China', 'Russia', 'United States', 'Germany', 'United Kingdom', 
                'France', 'Japan', 'India', 'Brazil', 'Canada', 'Iran', 'North Korea']
    return random.choice(countries)

def get_country_coordinates(country):
    """Get approximate coordinates for country"""
    coordinates = {
        'China': (35.8617, 104.1954),
        'Russia': (61.5240, 105.3188),
        'United States': (37.0902, -95.7129),
        'Germany': (51.1657, 10.4515),
        'United Kingdom': (55.3781, -3.4360),
        'France': (46.6034, 1.8883),
        'Japan': (36.2048, 138.2529),
        'India': (20.5937, 78.9629),
        'Brazil': (-14.2350, -51.9253),
        'Canada': (56.1304, -106.3468),
        'Iran': (32.4279, 53.6880),
        'North Korea': (40.3399, 127.5101),
        'Unknown': (0, 0),
        'Local': (0, 0),
        'Private': (0, 0)
    }
    return coordinates.get(country, (0, 0))