#!/usr/bin/env python3
"""
CyberSafeCheck - Enhanced Security System Startup Script
=========================================================
This script initializes the advanced AI-powered cybersecurity framework
for airport check-in systems with all enhanced features and sample data.
"""

import os
import sys
import time
import json
from datetime import datetime, date, timedelta
from werkzeug.security import generate_password_hash

# Add the project root to Python path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import app, db
from models import Admin, Passenger, Flight, SecurityLog, AnomalyDetection
from enhanced_models import (
    ThreatIntelligenceData, NetworkAnalysis, BiometricData, 
    SecurityIncident, ComplianceAudit, MachineLearningModel, 
    CyberThreatAnalysis
)
from utils import generate_boarding_pass_code, log_security_event

def print_banner():
    """Display the enhanced system banner"""
    banner = """
╔══════════════════════════════════════════════════════════════════════════════════╗
║                                                                                  ║
║   🛡️  CyberSafeCheck v2.0 - Advanced AI-Powered Airport Security System  🛡️    ║
║                                                                                  ║
║   🚀 Features:                                                                   ║
║   • Multi-Layered AI Security & Behavioral Analytics                            ║
║   • Real-Time Threat Intelligence & Geolocation Analysis                        ║
║   • Advanced Intrusion Detection & Pattern Recognition                          ║
║   • Security Command Center with Live Monitoring                                ║
║   • Comprehensive Audit Trail & Compliance Reporting                            ║
║                                                                                  ║
║   🔒 Enterprise-Grade Security for Critical Aviation Infrastructure             ║
║                                                                                  ║
╚══════════════════════════════════════════════════════════════════════════════════╝
    """
    print(banner)

def create_database_tables():
    """Create all database tables"""
    print("\n🔧 Initializing Database Schema...")
    
    try:
        with app.app_context():
            db.create_all()
            print("   ✅ Core security tables created")
            print("   ✅ Enhanced security models initialized")
            print("   ✅ AI/ML model tables configured")
            print("   ✅ Compliance and audit tables ready")
        return True
    except Exception as e:
        print(f"   ❌ Database initialization failed: {e}")
        return False

def create_admin_users():
    """Create admin users with different security levels"""
    print("\n👤 Setting up Administrative Accounts...")
    
    try:
        with app.app_context():
            # Primary Security Administrator
            if not Admin.query.filter_by(username='admin').first():
                admin = Admin()
                admin.username = 'admin'
                admin.email = 'admin@cybersafecheck.com'
                admin.password_hash = generate_password_hash('SecureAdmin2024!')
                db.session.add(admin)
                print("   ✅ Primary Admin: admin / SecureAdmin2024!")
            
            # Security Analyst Account
            if not Admin.query.filter_by(username='analyst').first():
                analyst = Admin()
                analyst.username = 'analyst'
                analyst.email = 'analyst@cybersafecheck.com'
                analyst.password_hash = generate_password_hash('SecurityAnalyst2024!')
                db.session.add(analyst)
                print("   ✅ Security Analyst: analyst / SecurityAnalyst2024!")
            
            # SOC Manager Account
            if not Admin.query.filter_by(username='socmanager').first():
                manager = Admin()
                manager.username = 'socmanager'
                manager.email = 'soc@cybersafecheck.com'
                manager.password_hash = generate_password_hash('SOCManager2024!')
                db.session.add(manager)
                print("   ✅ SOC Manager: socmanager / SOCManager2024!")
            
            db.session.commit()
        return True
    except Exception as e:
        print(f"   ❌ Admin creation failed: {e}")
        return False

def create_sample_flights():
    """Create sample flight data for testing"""
    print("\n✈️  Setting up Sample Flight Data...")
    
    try:
        with app.app_context():
            sample_flights = [
                {'number': 'AA101', 'destination': 'New York', 'gate': 'A12', 'aircraft': 'Boeing 737'},
                {'number': 'BA205', 'destination': 'London', 'gate': 'B07', 'aircraft': 'Airbus A380'},
                {'number': 'LH401', 'destination': 'Frankfurt', 'gate': 'C15', 'aircraft': 'Boeing 747'},
                {'number': 'AF302', 'destination': 'Paris', 'gate': 'D03', 'aircraft': 'Airbus A320'},
                {'number': 'DL150', 'destination': 'Atlanta', 'gate': 'E09', 'aircraft': 'Boeing 757'},
                {'number': 'UA888', 'destination': 'San Francisco', 'gate': 'F21', 'aircraft': 'Boeing 777'},
                {'number': 'EK215', 'destination': 'Dubai', 'gate': 'G18', 'aircraft': 'Airbus A380'},
                {'number': 'SQ912', 'destination': 'Singapore', 'gate': 'H05', 'aircraft': 'Boeing 787'},
            ]
            
            for flight_data in sample_flights:
                if not Flight.query.filter_by(flight_number=flight_data['number']).first():
                    flight = Flight()
                    flight.flight_number = flight_data['number']
                    flight.destination = flight_data['destination']
                    flight.departure_date = date.today() + timedelta(days=1)
                    flight.departure_time = datetime.now().time()
                    flight.gate = flight_data['gate']
                    flight.aircraft_type = flight_data['aircraft']
                    flight.status = 'scheduled'
                    db.session.add(flight)
            
            db.session.commit()
            print(f"   ✅ {len(sample_flights)} sample flights created")
        return True
    except Exception as e:
        print(f"   ❌ Flight data creation failed: {e}")
        return False

def create_threat_intelligence_data():
    """Create sample threat intelligence data"""
    print("\n🌐 Initializing Threat Intelligence Database...")
    
    try:
        with app.app_context():
            threat_indicators = [
                {'type': 'ip', 'value': '192.168.100.50', 'level': 'high', 'source': 'honeypot'},
                {'type': 'ip', 'value': '10.0.0.100', 'level': 'medium', 'source': 'threat_feed'},
                {'type': 'ip', 'value': '172.16.1.200', 'level': 'critical', 'source': 'manual_analysis'},
                {'type': 'user_agent', 'value': 'malicious_scanner_v1.0', 'level': 'high', 'source': 'signature'},
                {'type': 'domain', 'value': 'malicious-site.com', 'level': 'critical', 'source': 'threat_feed'},
                {'type': 'hash', 'value': 'e3b0c44298fc1c149afbf4c8996fb924', 'level': 'medium', 'source': 'virus_total'},
            ]
            
            for indicator in threat_indicators:
                if not ThreatIntelligenceData.query.filter_by(
                    indicator_type=indicator['type'], 
                    indicator_value=indicator['value']
                ).first():
                    threat = ThreatIntelligenceData()
                    threat.indicator_type = indicator['type']
                    threat.indicator_value = indicator['value']
                    threat.threat_level = indicator['level']
                    threat.source = indicator['source']
                    threat.description = f"Sample {indicator['type']} indicator for testing"
                    threat.confidence = 0.85
                    threat.is_active = True
                    db.session.add(threat)
            
            db.session.commit()
            print(f"   ✅ {len(threat_indicators)} threat indicators loaded")
        return True
    except Exception as e:
        print(f"   ❌ Threat intelligence setup failed: {e}")
        return False

def create_sample_security_events():
    """Create sample security events for dashboard testing"""
    print("\n🚨 Generating Sample Security Events...")
    
    try:
        with app.app_context():
            # Sample security logs
            security_events = [
                {'type': 'successful_checkin', 'severity': 'info', 'details': 'Normal passenger check-in completed'},
                {'type': 'anomaly_detected', 'severity': 'warning', 'details': 'Unusual access pattern detected'},
                {'type': 'failed_login', 'severity': 'warning', 'details': 'Multiple failed login attempts'},
                {'type': 'ip_blocked', 'severity': 'critical', 'details': 'Malicious IP automatically blocked'},
                {'type': 'threat_intel_update', 'severity': 'info', 'details': 'Threat intelligence database updated'},
                {'type': 'security_scan', 'severity': 'info', 'details': 'Automated security scan completed'},
                {'type': 'emergency_lockdown', 'severity': 'critical', 'details': 'Emergency security protocol activated'},
                {'type': 'behavioral_anomaly', 'severity': 'medium', 'details': 'Unusual user behavior pattern identified'},
            ]
            
            for i, event in enumerate(security_events):
                log = SecurityLog()
                log.event_type = event['type']
                log.severity = event['severity']
                log.details = event['details']
                log.ip_address = f"192.168.1.{100 + i}"
                log.timestamp = datetime.utcnow() - timedelta(minutes=i * 10)
                db.session.add(log)
            
            # Sample anomaly detections
            anomalies = [
                {'type': 'suspicious_checkin', 'score': 0.75, 'details': 'Multiple rapid check-in attempts'},
                {'type': 'geolocation_anomaly', 'score': 0.85, 'details': 'Impossible travel pattern detected'},
                {'type': 'behavioral_anomaly', 'score': 0.65, 'details': 'Unusual access time pattern'},
                {'type': 'comprehensive_analysis', 'score': 0.90, 'details': 'Multi-layer security analysis flagged'},
            ]
            
            for i, anomaly in enumerate(anomalies):
                detection = AnomalyDetection()
                detection.anomaly_type = anomaly['type']
                detection.confidence_score = anomaly['score']
                detection.details = anomaly['details']
                detection.ip_address = f"10.0.1.{50 + i}"
                detection.timestamp = datetime.utcnow() - timedelta(hours=i)
                detection.resolved = i % 2 == 0  # Some resolved, some not
                db.session.add(detection)
            
            db.session.commit()
            print(f"   ✅ {len(security_events)} security events created")
            print(f"   ✅ {len(anomalies)} anomaly detections generated")
        return True
    except Exception as e:
        print(f"   ❌ Security events creation failed: {e}")
        return False

def create_ml_model_data():
    """Create ML model tracking data"""
    print("\n🤖 Initializing AI/ML Model Registry...")
    
    try:
        with app.app_context():
            models = [
                {
                    'name': 'Anomaly Detection Engine',
                    'version': '2.1.0',
                    'type': 'isolation_forest',
                    'accuracy': 0.957,
                    'precision': 0.943,
                    'recall': 0.921,
                    'f1_score': 0.932
                },
                {
                    'name': 'Behavioral Analytics Model',
                    'version': '1.8.2', 
                    'type': 'random_forest',
                    'accuracy': 0.889,
                    'precision': 0.876,
                    'recall': 0.902,
                    'f1_score': 0.889
                },
                {
                    'name': 'Threat Classification Model',
                    'version': '3.0.1',
                    'type': 'neural_network',
                    'accuracy': 0.971,
                    'precision': 0.968,
                    'recall': 0.974,
                    'f1_score': 0.971
                }
            ]
            
            for model_data in models:
                if not MachineLearningModel.query.filter_by(
                    model_name=model_data['name'], 
                    version=model_data['version']
                ).first():
                    model = MachineLearningModel()
                    model.model_name = model_data['name']
                    model.version = model_data['version']
                    model.model_type = model_data['type']
                    model.accuracy = model_data['accuracy']
                    model.precision = model_data['precision']
                    model.recall = model_data['recall']
                    model.f1_score = model_data['f1_score']
                    model.training_data_size = 10000 + (len(models) * 1000)
                    model.hyperparameters = json.dumps({'n_estimators': 100, 'max_depth': 10})
                    model.feature_importance = json.dumps({'ip_pattern': 0.3, 'time_analysis': 0.25, 'behavior': 0.45})
                    model.is_active = True
                    db.session.add(model)
            
            db.session.commit()
            print(f"   ✅ {len(models)} ML models registered")
        return True
    except Exception as e:
        print(f"   ❌ ML model setup failed: {e}")
        return False

def create_sample_incidents():
    """Create sample security incidents"""
    print("\n📋 Creating Sample Security Incidents...")
    
    try:
        with app.app_context():
            incidents = [
                {
                    'id': 'INC-2024-001',
                    'title': 'Suspicious Login Activity Detected',
                    'description': 'Multiple failed login attempts from various geographic locations',
                    'severity': 'high',
                    'status': 'investigating'
                },
                {
                    'id': 'INC-2024-002', 
                    'title': 'Automated Bot Traffic Identified',
                    'description': 'High-volume automated requests detected on check-in system',
                    'severity': 'medium',
                    'status': 'resolved'
                },
                {
                    'id': 'INC-2024-003',
                    'title': 'SQL Injection Attempt Blocked',
                    'description': 'Advanced SQL injection payload detected and automatically blocked',
                    'severity': 'critical',
                    'status': 'closed'
                }
            ]
            
            for inc_data in incidents:
                if not SecurityIncident.query.filter_by(incident_id=inc_data['id']).first():
                    incident = SecurityIncident()
                    incident.incident_id = inc_data['id']
                    incident.title = inc_data['title']
                    incident.description = inc_data['description']
                    incident.severity = inc_data['severity']
                    incident.status = inc_data['status']
                    incident.created_at = datetime.utcnow() - timedelta(days=len(incidents))
                    incident.evidence = json.dumps({'automated_analysis': True, 'ml_confidence': 0.92})
                    db.session.add(incident)
            
            db.session.commit()
            print(f"   ✅ {len(incidents)} security incidents created")
        return True
    except Exception as e:
        print(f"   ❌ Incident creation failed: {e}")
        return False

def display_system_info():
    """Display system access information"""
    print("\n🌟 System Ready - Access Information:")
    print("=" * 80)
    print(f"🌐 Web Interface:      http://localhost:5000")
    print(f"🔐 Admin Dashboard:    http://localhost:5000/admin/login")
    print(f"📊 Real-Time Monitor:  http://localhost:5000/admin/real-time-dashboard")
    print(f"✈️  Passenger Check-in: http://localhost:5000/checkin")
    print()
    print("👤 Admin Accounts:")
    print("   Primary Admin:     admin / SecureAdmin2024!")
    print("   Security Analyst:  analyst / SecurityAnalyst2024!")
    print("   SOC Manager:       socmanager / SOCManager2024!")
    print()
    print("🚀 Advanced Features Available:")
    print("   • Multi-layered AI security analysis")
    print("   • Real-time threat intelligence")
    print("   • Behavioral analytics and user profiling")
    print("   • Geolocation-based anomaly detection")
    print("   • Advanced intrusion detection system")
    print("   • Security command center with live monitoring")
    print("   • Comprehensive audit trails and compliance reporting")
    print()
    print("📚 API Endpoints:")
    print("   • /admin/api/stats - Dashboard statistics")
    print("   • /admin/api/live-threats - Real-time threat data")
    print("   • /admin/api/security-metrics - System metrics")
    print("   • /admin/api/system-status - Health monitoring")
    print("=" * 80)

def run_startup_checks():
    """Run system startup checks"""
    print("\n🔍 Running System Health Checks...")
    
    checks = [
        ("Database Connection", lambda: db.engine.connect()),
        ("Admin Users", lambda: Admin.query.count() > 0),
        ("Threat Intelligence", lambda: ThreatIntelligenceData.query.count() > 0),
        ("ML Models", lambda: MachineLearningModel.query.count() > 0),
        ("Security Events", lambda: SecurityLog.query.count() > 0),
    ]
    
    all_passed = True
    
    for check_name, check_func in checks:
        try:
            with app.app_context():
                result = check_func()
                if result:
                    print(f"   ✅ {check_name}: PASSED")
                else:
                    print(f"   ❌ {check_name}: FAILED")
                    all_passed = False
        except Exception as e:
            print(f"   ❌ {check_name}: ERROR - {e}")
            all_passed = False
    
    if all_passed:
        print("   🎉 All system checks passed!")
    else:
        print("   ⚠️  Some checks failed - system may have limited functionality")
    
    return all_passed

def main():
    """Main startup function"""
    print_banner()
    
    print("\n🚀 Starting CyberSafeCheck Enhanced Security System...")
    print("   This may take a few moments to initialize all security components...")
    
    # Initialize all components
    steps = [
        ("Creating Database Schema", create_database_tables),
        ("Setting up Admin Accounts", create_admin_users),
        ("Loading Sample Flight Data", create_sample_flights),
        ("Initializing Threat Intelligence", create_threat_intelligence_data),
        ("Generating Security Events", create_sample_security_events),
        ("Configuring AI/ML Models", create_ml_model_data),
        ("Creating Sample Incidents", create_sample_incidents),
    ]
    
    success_count = 0
    for step_name, step_func in steps:
        if step_func():
            success_count += 1
        time.sleep(0.5)  # Brief pause for visual effect
    
    print(f"\n✨ Initialization Complete: {success_count}/{len(steps)} steps successful")
    
    # Run health checks
    run_startup_checks()
    
    # Display access information
    display_system_info()
    
    print("\n🛡️  CyberSafeCheck is now ready to protect aviation infrastructure!")
    print("   Press Ctrl+C to stop the server when you're done testing.")
    
    # Start the Flask application
    try:
        print("\n🔄 Starting web server...")
        app.run(host='0.0.0.0', port=5000, debug=True, use_reloader=False)
    except KeyboardInterrupt:
        print("\n\n👋 CyberSafeCheck shutdown completed. Thank you for using our security system!")
    except Exception as e:
        print(f"\n❌ Server error: {e}")
        return False
    
    return True

if __name__ == "__main__":
    main() 