# Enhanced Security Models for Comprehensive Cybersecurity Framework
from datetime import datetime, timedelta
from app import db
import json

class ThreatIntelligenceData(db.Model):
    """Threat intelligence and IOC (Indicators of Compromise) database"""
    id = db.Column(db.Integer, primary_key=True)
    indicator_type = db.Column(db.String(50), nullable=False)  # ip, domain, hash, etc.
    indicator_value = db.Column(db.String(500), nullable=False)
    threat_level = db.Column(db.String(20), default='medium')  # low, medium, high, critical
    source = db.Column(db.String(100))  # threat feed source
    first_seen = db.Column(db.DateTime, default=datetime.utcnow)
    last_seen = db.Column(db.DateTime, default=datetime.utcnow)
    is_active = db.Column(db.Boolean, default=True)
    description = db.Column(db.Text)
    confidence = db.Column(db.Float, default=0.5)  # 0.0 to 1.0
    
    def __repr__(self):
        return f'<ThreatIntel {self.indicator_type}: {self.indicator_value}>'

class NetworkAnalysis(db.Model):
    """Network traffic analysis and monitoring"""
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    source_ip = db.Column(db.String(45), nullable=False)
    destination_ip = db.Column(db.String(45))
    source_port = db.Column(db.Integer)
    destination_port = db.Column(db.Integer)
    protocol = db.Column(db.String(10))
    packet_size = db.Column(db.Integer)
    connection_duration = db.Column(db.Float)
    flags = db.Column(db.String(50))
    threat_score = db.Column(db.Float, default=0.0)
    is_suspicious = db.Column(db.Boolean, default=False)
    geo_location = db.Column(db.String(100))
    
    def __repr__(self):
        return f'<NetworkAnalysis {self.source_ip}:{self.source_port} -> {self.destination_ip}:{self.destination_port}>'

class BiometricData(db.Model):
    """Biometric authentication data for enhanced security"""
    id = db.Column(db.Integer, primary_key=True)
    passenger_id = db.Column(db.Integer, db.ForeignKey('passenger.id'), nullable=False)
    biometric_type = db.Column(db.String(50), nullable=False)  # fingerprint, facial, iris
    template_hash = db.Column(db.String(256), nullable=False)
    confidence_score = db.Column(db.Float, nullable=False)
    enrollment_time = db.Column(db.DateTime, default=datetime.utcnow)
    last_verification = db.Column(db.DateTime)
    verification_count = db.Column(db.Integer, default=0)
    is_verified = db.Column(db.Boolean, default=False)
    
    def __repr__(self):
        return f'<BiometricData {self.biometric_type} for passenger {self.passenger_id}>'

class SecurityIncident(db.Model):
    """Security incident tracking and response"""
    id = db.Column(db.Integer, primary_key=True)
    incident_id = db.Column(db.String(50), unique=True, nullable=False)
    incident_type = db.Column(db.String(100), nullable=False)  # Added for security flag functionality
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=False)
    details = db.Column(db.Text)  # Added for security flag functionality
    severity = db.Column(db.String(20), default='medium')  # low, medium, high, critical
    status = db.Column(db.String(20), default='open')  # open, investigating, resolved, closed
    assigned_to = db.Column(db.Integer, db.ForeignKey('admin.id'))
    user_id = db.Column(db.Integer, db.ForeignKey('admin.id'))  # Added for security flag functionality
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow)
    resolved_at = db.Column(db.DateTime)
    source_ip = db.Column(db.String(45))
    ip_address = db.Column(db.String(45))  # Added for security flag functionality
    affected_systems = db.Column(db.Text)  # JSON list of affected systems
    mitigation_steps = db.Column(db.Text)
    evidence = db.Column(db.Text)  # JSON data of evidence
    
    def __repr__(self):
        return f'<SecurityIncident {self.incident_id}: {self.title}>'

class ComplianceAudit(db.Model):
    """Compliance and audit trail for regulatory requirements"""
    id = db.Column(db.Integer, primary_key=True)
    audit_id = db.Column(db.String(50), unique=True, nullable=False)
    audit_type = db.Column(db.String(50), nullable=False)  # access, data, security, compliance
    entity_type = db.Column(db.String(50))  # admin, passenger, system
    entity_id = db.Column(db.String(50))
    action = db.Column(db.String(100), nullable=False)
    resource = db.Column(db.String(200))
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    ip_address = db.Column(db.String(45))
    user_agent = db.Column(db.Text)
    result = db.Column(db.String(20))  # success, failure, denied
    details = db.Column(db.Text)
    compliance_standard = db.Column(db.String(50))  # PCI-DSS, GDPR, NIST, etc.
    
    def __repr__(self):
        return f'<ComplianceAudit {self.audit_id}: {self.action}>'

class MachineLearningModel(db.Model):
    """ML model management and versioning"""
    id = db.Column(db.Integer, primary_key=True)
    model_name = db.Column(db.String(100), nullable=False)
    version = db.Column(db.String(20), nullable=False)
    model_type = db.Column(db.String(50), nullable=False)  # anomaly_detection, classification, etc.
    training_date = db.Column(db.DateTime, default=datetime.utcnow)
    accuracy = db.Column(db.Float)
    precision = db.Column(db.Float)
    recall = db.Column(db.Float)
    f1_score = db.Column(db.Float)
    feature_importance = db.Column(db.Text)  # JSON data
    hyperparameters = db.Column(db.Text)  # JSON data
    training_data_size = db.Column(db.Integer)
    is_active = db.Column(db.Boolean, default=False)
    performance_metrics = db.Column(db.Text)  # JSON data
    
    def __repr__(self):
        return f'<MLModel {self.model_name} v{self.version}>'

class CyberThreatAnalysis(db.Model):
    """Advanced cyber threat analysis and attribution"""
    id = db.Column(db.Integer, primary_key=True)
    analysis_id = db.Column(db.String(50), unique=True, nullable=False)
    threat_actor = db.Column(db.String(100))
    campaign_name = db.Column(db.String(100))
    attack_vector = db.Column(db.String(100))
    ttps = db.Column(db.Text)  # Tactics, Techniques, and Procedures (JSON)
    iocs = db.Column(db.Text)  # Indicators of Compromise (JSON)
    mitre_attack_ids = db.Column(db.Text)  # MITRE ATT&CK framework IDs
    threat_level = db.Column(db.String(20), default='medium')
    confidence = db.Column(db.Float, default=0.5)
    analysis_date = db.Column(db.DateTime, default=datetime.utcnow)
    analyst_id = db.Column(db.Integer, db.ForeignKey('admin.id'))
    status = db.Column(db.String(20), default='active')
    countermeasures = db.Column(db.Text)
    
    def __repr__(self):
        return f'<CyberThreatAnalysis {self.analysis_id}: {self.threat_actor}>'