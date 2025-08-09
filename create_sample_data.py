"""
Comprehensive Sample Data Generator for CyberSafe Airport Security System
Creates realistic data for thesis demonstration and testing
"""

from datetime import datetime, timedelta, date, time
import random
import hashlib
import json
from werkzeug.security import generate_password_hash
from app import app, db
from models import Admin, Passenger, Flight, SecurityLog, AnomalyDetection
from enhanced_models import (
    ThreatIntelligenceData, NetworkAnalysis, BiometricData, 
    SecurityIncident, ComplianceAudit, MachineLearningModel, CyberThreatAnalysis
)

def create_sample_data():
    """Create comprehensive sample data for thesis demonstration"""
    
    with app.app_context():
        print("🚀 Creating comprehensive sample data for thesis demonstration...")
        
        # Clear existing data
        db.drop_all()
        db.create_all()
        
        # 1. Create Admin Users
        create_admin_users()
        
        # 2. Create Flight Data
        create_flight_data()
        
        # 3. Create Passenger Data
        create_passenger_data()
        
        # 4. Create Security Logs
        create_security_logs()
        
        # 5. Create Anomaly Detection Data
        create_anomaly_data()
        
        # 6. Create Threat Intelligence Data
        create_threat_intelligence()
        
        # 7. Create Network Analysis Data
        create_network_analysis()
        
        # 8. Create Security Incidents
        create_security_incidents()
        
        # 9. Create Compliance Audit Data
        create_compliance_audit()
        
        # 10. Create ML Model Data
        create_ml_models()
        
        # 11. Create Cyber Threat Analysis
        create_cyber_threat_analysis()
        
        # 12. Create Biometric Data
        create_biometric_data()
        
        db.session.commit()
        print("✅ Sample data creation completed successfully!")
        print_data_summary()

def create_admin_users():
    """Create admin users for the system"""
    admins = [
        {
            'username': 'admin',
            'email': 'admin@cybersafe.com',
            'password': 'admin123'
        },
        {
            'username': 'security_analyst',
            'email': 'analyst@cybersafe.com',
            'password': 'analyst123'
        },
        {
            'username': 'soc_manager',
            'email': 'manager@cybersafe.com',
            'password': 'manager123'
        }
    ]
    
    for admin_data in admins:
        admin = Admin(
            username=admin_data['username'],
            email=admin_data['email'],
            password_hash=generate_password_hash(admin_data['password']),
            created_at=datetime.utcnow() - timedelta(days=random.randint(30, 365)),
            last_login=datetime.utcnow() - timedelta(hours=random.randint(1, 48))
        )
        db.session.add(admin)
    
    print("👤 Created admin users")

def create_flight_data():
    """Create realistic flight data"""
    destinations = [
        'New York', 'London', 'Paris', 'Tokyo', 'Dubai', 'Singapore',
        'Los Angeles', 'Frankfurt', 'Amsterdam', 'Hong Kong', 'Sydney',
        'Mumbai', 'Bangkok', 'Istanbul', 'Madrid', 'Rome', 'Berlin',
        'Toronto', 'Vancouver', 'Seoul', 'Beijing', 'Shanghai'
    ]
    
    aircraft_types = ['Boeing 737', 'Airbus A320', 'Boeing 777', 'Airbus A350', 'Boeing 787']
    
    for i in range(50):
        flight_date = date.today() + timedelta(days=random.randint(-7, 30))
        flight_time = time(random.randint(6, 23), random.choice([0, 15, 30, 45]))
        
        flight = Flight(
            flight_number=f"CS{random.randint(100, 999)}",
            destination=random.choice(destinations),
            departure_date=flight_date,
            departure_time=flight_time,
            gate=f"A{random.randint(1, 20)}",
            status=random.choice(['scheduled', 'boarding', 'departed', 'delayed']),
            aircraft_type=random.choice(aircraft_types)
        )
        db.session.add(flight)
    
    print("✈️ Created flight data")

def create_passenger_data():
    """Create realistic passenger check-in data"""
    first_names = ['John', 'Jane', 'Michael', 'Sarah', 'David', 'Emily', 'Robert', 'Lisa', 'James', 'Maria']
    last_names = ['Smith', 'Johnson', 'Williams', 'Brown', 'Jones', 'Garcia', 'Miller', 'Davis', 'Rodriguez', 'Martinez']
    
    flights = Flight.query.all()
    
    for i in range(200):
        checkin_time = datetime.utcnow() - timedelta(
            days=random.randint(0, 7),
            hours=random.randint(0, 23),
            minutes=random.randint(0, 59)
        )
        
        passenger = Passenger(
            first_name=random.choice(first_names),
            last_name=random.choice(last_names),
            passport_number=f"P{random.randint(10000000, 99999999)}",
            flight_number=random.choice(flights).flight_number,
            departure_date=date.today() + timedelta(days=random.randint(0, 30)),
            seat_number=f"{random.randint(1, 30)}{random.choice(['A', 'B', 'C', 'D', 'E', 'F'])}",
            boarding_pass_code=hashlib.md5(f"passenger_{i}_{checkin_time}".encode()).hexdigest()[:12],
            check_in_time=checkin_time,
            status=random.choice(['checked_in', 'boarding', 'boarded']),
            ip_address=f"192.168.{random.randint(1, 255)}.{random.randint(1, 255)}"
        )
        db.session.add(passenger)
    
    print("👥 Created passenger data")

def create_security_logs():
    """Create comprehensive security log data"""
    event_types = [
        'login_attempt', 'anomaly_detected', 'threat_blocked', 'suspicious_activity',
        'failed_authentication', 'privilege_escalation', 'data_access', 'system_scan',
        'malware_detected', 'intrusion_attempt', 'ddos_attack', 'sql_injection'
    ]
    
    severities = ['info', 'warning', 'high', 'critical']
    ip_ranges = ['192.168.1.', '10.0.0.', '172.16.0.', '203.0.113.', '198.51.100.']
    
    for i in range(500):
        log_time = datetime.utcnow() - timedelta(
            days=random.randint(0, 30),
            hours=random.randint(0, 23),
            minutes=random.randint(0, 59)
        )
        
        event_type = random.choice(event_types)
        severity = random.choice(severities)
        
        # Make critical events less frequent but more detailed
        if severity == 'critical':
            details = f"Critical security event: {event_type} detected with high confidence. Immediate action required."
        else:
            details = f"Security event: {event_type} detected from automated monitoring."
        
        security_log = SecurityLog(
            timestamp=log_time,
            event_type=event_type,
            severity=severity,
            ip_address=random.choice(ip_ranges) + str(random.randint(1, 254)),
            user_agent=random.choice([
                'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
                'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36',
                'Mozilla/5.0 (compatible; scanner/1.0)',
                'curl/7.68.0',
                'python-requests/2.25.1'
            ]),
            details=details,
            admin_id=random.choice([1, 2, 3]) if random.random() > 0.7 else None
        )
        db.session.add(security_log)
    
    print("📋 Created security logs")

def create_anomaly_data():
    """Create AI anomaly detection data"""
    anomaly_types = [
        'behavioral_anomaly', 'network_anomaly', 'access_pattern_anomaly',
        'time_based_anomaly', 'geolocation_anomaly', 'device_anomaly',
        'authentication_anomaly', 'data_access_anomaly'
    ]
    
    for i in range(150):
        anomaly_time = datetime.utcnow() - timedelta(
            days=random.randint(0, 14),
            hours=random.randint(0, 23),
            minutes=random.randint(0, 59)
        )
        
        confidence = random.uniform(0.6, 0.99)
        anomaly_type = random.choice(anomaly_types)
        
        anomaly = AnomalyDetection(
            timestamp=anomaly_time,
            anomaly_type=anomaly_type,
            confidence_score=confidence,
            details=f"AI detected {anomaly_type} with {confidence:.2%} confidence. Pattern analysis indicates potential security risk.",
            ip_address=f"192.168.{random.randint(1, 255)}.{random.randint(1, 255)}",
            resolved=random.choice([True, False, False]),  # Most unresolved
            false_positive=random.choice([True, False, False, False])  # Few false positives
        )
        db.session.add(anomaly)
    
    print("🤖 Created anomaly detection data")

def create_threat_intelligence():
    """Create threat intelligence data"""
    malicious_ips = [
        '185.220.101.42', '91.203.67.15', '198.51.100.23', '203.0.113.45',
        '192.0.2.146', '198.51.100.178', '203.0.113.89', '192.0.2.234'
    ]
    
    malicious_domains = [
        'malicious-site.com', 'phishing-bank.net', 'fake-update.org',
        'suspicious-download.info', 'malware-host.biz'
    ]
    
    threat_sources = ['VirusTotal', 'AlienVault', 'Emerging Threats', 'MISP', 'Internal Analysis']
    
    # Add malicious IPs
    for ip in malicious_ips:
        threat = ThreatIntelligenceData(
            indicator_type='ip',
            indicator_value=ip,
            threat_level=random.choice(['medium', 'high', 'critical']),
            source=random.choice(threat_sources),
            first_seen=datetime.utcnow() - timedelta(days=random.randint(1, 90)),
            last_seen=datetime.utcnow() - timedelta(hours=random.randint(1, 48)),
            description=f"Malicious IP address associated with {random.choice(['botnet', 'malware C&C', 'phishing', 'scanning'])} activity",
            confidence=random.uniform(0.7, 0.95)
        )
        db.session.add(threat)
    
    # Add malicious domains
    for domain in malicious_domains:
        threat = ThreatIntelligenceData(
            indicator_type='domain',
            indicator_value=domain,
            threat_level=random.choice(['medium', 'high']),
            source=random.choice(threat_sources),
            first_seen=datetime.utcnow() - timedelta(days=random.randint(1, 60)),
            last_seen=datetime.utcnow() - timedelta(hours=random.randint(1, 24)),
            description=f"Malicious domain used for {random.choice(['phishing', 'malware distribution', 'C&C communication'])}",
            confidence=random.uniform(0.6, 0.9)
        )
        db.session.add(threat)
    
    print("🛡️ Created threat intelligence data")

def create_network_analysis():
    """Create network traffic analysis data"""
    protocols = ['TCP', 'UDP', 'ICMP', 'HTTP', 'HTTPS']
    common_ports = [80, 443, 22, 21, 25, 53, 110, 143, 993, 995]
    
    for i in range(300):
        analysis_time = datetime.utcnow() - timedelta(
            days=random.randint(0, 7),
            hours=random.randint(0, 23),
            minutes=random.randint(0, 59)
        )
        
        is_suspicious = random.random() < 0.15  # 15% suspicious traffic
        
        network_analysis = NetworkAnalysis(
            timestamp=analysis_time,
            source_ip=f"192.168.{random.randint(1, 255)}.{random.randint(1, 255)}",
            destination_ip=f"10.0.{random.randint(1, 255)}.{random.randint(1, 255)}",
            source_port=random.randint(1024, 65535),
            destination_port=random.choice(common_ports),
            protocol=random.choice(protocols),
            packet_size=random.randint(64, 1500),
            connection_duration=random.uniform(0.1, 300.0),
            threat_score=random.uniform(0.7, 0.95) if is_suspicious else random.uniform(0.0, 0.3),
            is_suspicious=is_suspicious,
            geo_location=random.choice(['US', 'UK', 'DE', 'FR', 'CN', 'RU', 'Unknown'])
        )
        db.session.add(network_analysis)
    
    print("🌐 Created network analysis data")

def create_security_incidents():
    """Create security incident data"""
    incident_types = [
        'Malware Detection', 'Unauthorized Access', 'Data Breach Attempt',
        'DDoS Attack', 'Phishing Campaign', 'Insider Threat', 'System Compromise',
        'Privilege Escalation', 'Data Exfiltration', 'Brute Force Attack'
    ]
    
    for i in range(25):
        incident_time = datetime.utcnow() - timedelta(
            days=random.randint(0, 30),
            hours=random.randint(0, 23)
        )
        
        incident_type = random.choice(incident_types)
        severity = random.choice(['low', 'medium', 'high', 'critical'])
        status = random.choice(['open', 'investigating', 'resolved', 'closed'])
        
        incident = SecurityIncident(
            incident_id=f"INC-{datetime.now().year}-{i+1:04d}",
            title=f"{incident_type} - Terminal Security Alert",
            description=f"Security incident involving {incident_type.lower()} detected by automated monitoring systems. Requires immediate investigation and response.",
            severity=severity,
            status=status,
            assigned_to=random.choice([1, 2, 3]),
            created_at=incident_time,
            updated_at=incident_time + timedelta(hours=random.randint(1, 48)),
            resolved_at=incident_time + timedelta(days=random.randint(1, 7)) if status in ['resolved', 'closed'] else None,
            source_ip=f"192.168.{random.randint(1, 255)}.{random.randint(1, 255)}",
            affected_systems=json.dumps(['Terminal-' + str(random.randint(1, 10)), 'Security-Gateway']),
            mitigation_steps="1. Isolated affected systems\n2. Analyzed threat indicators\n3. Applied security patches\n4. Monitored for additional activity",
            evidence=json.dumps({
                'log_entries': random.randint(10, 100),
                'network_captures': random.randint(1, 5),
                'file_hashes': [hashlib.md5(f"evidence_{i}_{j}".encode()).hexdigest() for j in range(3)]
            })
        )
        db.session.add(incident)
    
    print("🚨 Created security incidents")

def create_compliance_audit():
    """Create compliance audit trail"""
    audit_types = ['access', 'data', 'security', 'compliance']
    actions = [
        'user_login', 'data_access', 'configuration_change', 'privilege_grant',
        'system_backup', 'log_review', 'policy_update', 'security_scan'
    ]
    standards = ['PCI-DSS', 'GDPR', 'NIST', 'ISO-27001', 'SOC-2']
    
    for i in range(100):
        audit_time = datetime.utcnow() - timedelta(
            days=random.randint(0, 90),
            hours=random.randint(0, 23)
        )
        
        audit = ComplianceAudit(
            audit_id=f"AUD-{datetime.now().year}-{i+1:05d}",
            audit_type=random.choice(audit_types),
            entity_type=random.choice(['admin', 'passenger', 'system']),
            entity_id=str(random.randint(1, 100)),
            action=random.choice(actions),
            resource=f"/api/v1/{random.choice(['users', 'flights', 'security', 'admin'])}",
            timestamp=audit_time,
            ip_address=f"192.168.{random.randint(1, 255)}.{random.randint(1, 255)}",
            result=random.choice(['success', 'failure', 'denied']),
            details=f"Compliance audit entry for {random.choice(actions)} action",
            compliance_standard=random.choice(standards)
        )
        db.session.add(audit)
    
    print("📊 Created compliance audit data")

def create_ml_models():
    """Create ML model tracking data"""
    models = [
        {
            'name': 'Anomaly Detection Engine',
            'type': 'anomaly_detection',
            'accuracy': 0.957,
            'precision': 0.923,
            'recall': 0.889,
            'f1_score': 0.906
        },
        {
            'name': 'Threat Classification Model',
            'type': 'classification',
            'accuracy': 0.934,
            'precision': 0.912,
            'recall': 0.898,
            'f1_score': 0.905
        },
        {
            'name': 'Behavioral Analysis Model',
            'type': 'behavioral_analysis',
            'accuracy': 0.876,
            'precision': 0.854,
            'recall': 0.832,
            'f1_score': 0.843
        }
    ]
    
    for i, model_data in enumerate(models):
        for version in range(1, 4):  # Create 3 versions of each model
            training_date = datetime.utcnow() - timedelta(days=random.randint(30, 365))
            
            model = MachineLearningModel(
                model_name=model_data['name'],
                version=f"v{version}.{random.randint(0, 9)}",
                model_type=model_data['type'],
                training_date=training_date,
                accuracy=model_data['accuracy'] + random.uniform(-0.05, 0.05),
                precision=model_data['precision'] + random.uniform(-0.05, 0.05),
                recall=model_data['recall'] + random.uniform(-0.05, 0.05),
                f1_score=model_data['f1_score'] + random.uniform(-0.05, 0.05),
                feature_importance=json.dumps({
                    'ip_reputation': random.uniform(0.15, 0.25),
                    'time_patterns': random.uniform(0.10, 0.20),
                    'user_behavior': random.uniform(0.20, 0.30),
                    'network_patterns': random.uniform(0.15, 0.25),
                    'geolocation': random.uniform(0.10, 0.20)
                }),
                hyperparameters=json.dumps({
                    'learning_rate': 0.001,
                    'batch_size': 32,
                    'epochs': 100,
                    'dropout': 0.2
                }),
                training_data_size=random.randint(10000, 50000),
                is_active=(version == 3),  # Latest version is active
                performance_metrics=json.dumps({
                    'training_time': random.randint(300, 3600),
                    'inference_time': random.uniform(0.01, 0.1),
                    'memory_usage': random.randint(512, 2048)
                })
            )
            db.session.add(model)
    
    print("🧠 Created ML model data")

def create_cyber_threat_analysis():
    """Create cyber threat analysis data"""
    threat_actors = ['APT29', 'Lazarus Group', 'FIN7', 'Carbanak', 'Unknown Actor']
    attack_vectors = ['Phishing Email', 'Watering Hole', 'Supply Chain', 'Brute Force', 'Zero-day Exploit']
    
    for i in range(15):
        analysis_date = datetime.utcnow() - timedelta(days=random.randint(1, 180))
        
        analysis = CyberThreatAnalysis(
            analysis_id=f"CTA-{datetime.now().year}-{i+1:03d}",
            threat_actor=random.choice(threat_actors),
            campaign_name=f"Operation {random.choice(['Shadow', 'Dark', 'Silent', 'Ghost', 'Phantom'])}{random.randint(1, 99)}",
            attack_vector=random.choice(attack_vectors),
            ttps=json.dumps({
                'tactics': ['Initial Access', 'Persistence', 'Defense Evasion'],
                'techniques': ['T1566.001', 'T1053.005', 'T1055.012'],
                'procedures': ['Spear phishing attachment', 'Scheduled task creation', 'Process hollowing']
            }),
            iocs=json.dumps({
                'file_hashes': [hashlib.md5(f"malware_{i}_{j}".encode()).hexdigest() for j in range(3)],
                'domains': [f"malicious-{i}-{j}.com" for j in range(2)],
                'ips': [f"203.0.113.{random.randint(1, 254)}" for _ in range(2)]
            }),
            mitre_attack_ids=json.dumps(['T1566.001', 'T1053.005', 'T1055.012']),
            threat_level=random.choice(['medium', 'high', 'critical']),
            confidence=random.uniform(0.6, 0.9),
            analysis_date=analysis_date,
            analyst_id=random.choice([1, 2, 3]),
            status=random.choice(['active', 'monitoring', 'mitigated']),
            countermeasures=json.dumps([
                'Email filtering rules updated',
                'Network signatures deployed',
                'Endpoint detection rules activated',
                'User awareness training conducted'
            ])
        )
        db.session.add(analysis)
    
    print("🔍 Created cyber threat analysis data")

def create_biometric_data():
    """Create biometric authentication data"""
    passengers = Passenger.query.limit(50).all()  # Add biometric data for some passengers
    biometric_types = ['fingerprint', 'facial', 'iris']
    
    for passenger in passengers:
        for bio_type in random.sample(biometric_types, random.randint(1, 3)):
            enrollment_time = passenger.check_in_time - timedelta(days=random.randint(1, 30))
            
            biometric = BiometricData(
                passenger_id=passenger.id,
                biometric_type=bio_type,
                template_hash=hashlib.sha256(f"{passenger.id}_{bio_type}_{enrollment_time}".encode()).hexdigest(),
                confidence_score=random.uniform(0.85, 0.99),
                enrollment_time=enrollment_time,
                last_verification=passenger.check_in_time,
                verification_count=random.randint(1, 10),
                is_verified=True
            )
            db.session.add(biometric)
    
    print("👁️ Created biometric data")

def print_data_summary():
    """Print summary of created data"""
    print("\n" + "="*60)
    print("📊 SAMPLE DATA SUMMARY FOR THESIS DEMONSTRATION")
    print("="*60)
    print(f"👤 Admin Users: {Admin.query.count()}")
    print(f"✈️ Flights: {Flight.query.count()}")
    print(f"👥 Passengers: {Passenger.query.count()}")
    print(f"📋 Security Logs: {SecurityLog.query.count()}")
    print(f"🤖 Anomaly Detections: {AnomalyDetection.query.count()}")
    print(f"🛡️ Threat Intelligence: {ThreatIntelligenceData.query.count()}")
    print(f"🌐 Network Analysis: {NetworkAnalysis.query.count()}")
    print(f"🚨 Security Incidents: {SecurityIncident.query.count()}")
    print(f"📊 Compliance Audits: {ComplianceAudit.query.count()}")
    print(f"🧠 ML Models: {MachineLearningModel.query.count()}")
    print(f"🔍 Threat Analysis: {CyberThreatAnalysis.query.count()}")
    print(f"👁️ Biometric Records: {BiometricData.query.count()}")
    print("="*60)
    print("✅ Database ready for thesis demonstration!")
    print("🔐 Login credentials:")
    print("   - Username: admin, Password: admin123")
    print("   - Username: security_analyst, Password: analyst123")
    print("   - Username: soc_manager, Password: manager123")
    print("="*60)

if __name__ == '__main__':
    create_sample_data()