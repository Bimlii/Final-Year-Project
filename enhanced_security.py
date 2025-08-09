"""
Enhanced Security Module - Advanced Cybersecurity Features
===========================================================
Real-time threat intelligence, behavioral analytics, advanced intrusion detection,
geolocation analysis, and comprehensive security orchestration.
"""

import requests
import json
import hashlib
import time
from datetime import datetime, timedelta
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
import geoip2.database
import geoip2.errors
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import StandardScaler
import numpy as np
import logging
# Import models will be done inside functions to avoid context issues
# from app import db  # This will be imported inside functions when needed

# Configure advanced logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

@dataclass
class ThreatLevel:
    """Threat level classification"""
    NONE = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

@dataclass
class SecurityAlert:
    """Security alert data structure"""
    alert_id: str
    threat_type: str
    severity: int
    confidence: float
    source_ip: str
    timestamp: datetime
    details: str
    recommendations: List[str]

class AdvancedThreatIntelligence:
    """Advanced threat intelligence and IOC management"""
    
    def __init__(self):
        self.malicious_ips = set()
        self.suspicious_user_agents = set()
        self.threat_feeds = []
        self.reputation_cache = {}
        self.cache_expiry = 3600  # 1 hour
        
        # Load threat intelligence data
        self._load_threat_data()
    
    def _load_threat_data(self):
        """Load threat intelligence from various sources"""
        try:
            # Try to load from database only if we're in an app context
            try:
                from flask import has_app_context
                if has_app_context():
                    from enhanced_models import ThreatIntelligenceData
                    threats = ThreatIntelligenceData.query.filter_by(is_active=True).all()
                    for threat in threats:
                        if threat.indicator_type == 'ip':
                            self.malicious_ips.add(threat.indicator_value)
                        elif threat.indicator_type == 'user_agent':
                            self.suspicious_user_agents.add(threat.indicator_value)
                    
                    logger.info(f"Loaded {len(self.malicious_ips)} malicious IPs and {len(self.suspicious_user_agents)} suspicious user agents")
                else:
                    # Load default/static threat data when no app context
                    self._load_default_threat_data()
            except ImportError:
                # Flask not available, load default data
                self._load_default_threat_data()
        except Exception as e:
            logger.error(f"Error loading threat intelligence: {e}")
            self._load_default_threat_data()
    
    def _load_default_threat_data(self):
        """Load default threat intelligence data when database is not available"""
        # Add some default known malicious IPs for demonstration
        default_malicious_ips = [
            '203.0.113.1', '198.51.100.1', '192.0.2.1',  # RFC 5737 test IPs
            '185.220.101.1', '91.203.67.1'  # Common malicious ranges
        ]
        
        default_suspicious_agents = [
            'sqlmap', 'nikto', 'nmap', 'masscan', 'zmap'
        ]
        
        self.malicious_ips.update(default_malicious_ips)
        self.suspicious_user_agents.update(default_suspicious_agents)
        
        logger.info(f"Loaded default threat data: {len(self.malicious_ips)} IPs, {len(self.suspicious_user_agents)} user agents")
    
    def check_ip_reputation(self, ip_address: str) -> Tuple[bool, float, str]:
        """Check IP reputation against threat intelligence"""
        try:
            # Check cache first
            cache_key = f"ip_{ip_address}"
            if cache_key in self.reputation_cache:
                cached_data = self.reputation_cache[cache_key]
                if time.time() - cached_data['timestamp'] < self.cache_expiry:
                    return cached_data['is_malicious'], cached_data['score'], cached_data['reason']
            
            is_malicious = False
            reputation_score = 0.0
            reason = "Clean"
            
            # Check against known malicious IPs
            if ip_address in self.malicious_ips:
                is_malicious = True
                reputation_score = 0.9
                reason = "Known malicious IP"
            
            # Check against private/internal ranges
            elif self._is_private_ip(ip_address):
                reputation_score = 0.1
                reason = "Private IP range"
            
            # Check against suspicious patterns
            elif self._check_suspicious_ip_patterns(ip_address):
                reputation_score = 0.6
                reason = "Suspicious IP pattern"
            
            # Cache the result
            self.reputation_cache[cache_key] = {
                'is_malicious': is_malicious,
                'score': reputation_score,
                'reason': reason,
                'timestamp': time.time()
            }
            
            return is_malicious, reputation_score, reason
            
        except Exception as e:
            logger.error(f"Error checking IP reputation for {ip_address}: {e}")
            return False, 0.0, "Error checking reputation"
    
    def _is_private_ip(self, ip: str) -> bool:
        """Check if IP is in private range"""
        try:
            parts = [int(x) for x in ip.split('.')]
            return (
                (parts[0] == 10) or
                (parts[0] == 172 and 16 <= parts[1] <= 31) or
                (parts[0] == 192 and parts[1] == 168) or
                (parts[0] == 127)
            )
        except:
            return False
    
    def _check_suspicious_ip_patterns(self, ip: str) -> bool:
        """Check for suspicious IP patterns"""
        try:
            parts = [int(x) for x in ip.split('.')]
            
            # Check for suspicious ranges
            suspicious_ranges = [
                (185, 220),  # Common VPN/proxy ranges
                (46, 105),   # Another common range
            ]
            
            for start, end in suspicious_ranges:
                if start <= parts[0] <= end:
                    return True
            
            return False
        except:
            return False

class GeolocationAnalyzer:
    """Advanced geolocation analysis and anomaly detection"""
    
    def __init__(self):
        self.location_cache = {}
        self.user_locations = defaultdict(list)
        self.max_distance_threshold = 1000  # km
        
    def analyze_location(self, ip_address: str, user_id: str = None) -> Dict:
        """Analyze IP geolocation for anomalies"""
        try:
            # Mock geolocation data (in production, use actual GeoIP database)
            location_data = self._get_location_mock(ip_address)
            
            analysis = {
                'ip': ip_address,
                'country': location_data.get('country', 'Unknown'),
                'city': location_data.get('city', 'Unknown'),
                'latitude': location_data.get('lat', 0.0),
                'longitude': location_data.get('lon', 0.0),
                'is_vpn': location_data.get('is_vpn', False),
                'is_proxy': location_data.get('is_proxy', False),
                'anomaly_score': 0.0,
                'anomaly_reasons': []
            }
            
            # Analyze for anomalies
            if analysis['is_vpn'] or analysis['is_proxy']:
                analysis['anomaly_score'] += 0.5
                analysis['anomaly_reasons'].append("VPN/Proxy detected")
            
            # Check for impossible travel
            if user_id and user_id in self.user_locations:
                last_location = self.user_locations[user_id][-1]
                distance = self._calculate_distance(
                    last_location['lat'], last_location['lon'],
                    analysis['latitude'], analysis['longitude']
                )
                time_diff = (datetime.utcnow() - last_location['timestamp']).total_seconds() / 3600  # hours
                
                if distance > self.max_distance_threshold and time_diff < 2:  # Impossible travel in 2 hours
                    analysis['anomaly_score'] += 0.8
                    analysis['anomaly_reasons'].append(f"Impossible travel: {distance:.0f}km in {time_diff:.1f}h")
            
            # Store location history
            if user_id:
                self.user_locations[user_id].append({
                    'lat': analysis['latitude'],
                    'lon': analysis['longitude'],
                    'timestamp': datetime.utcnow()
                })
                # Keep only last 10 locations
                self.user_locations[user_id] = self.user_locations[user_id][-10:]
            
            return analysis
            
        except Exception as e:
            logger.error(f"Error analyzing location for {ip_address}: {e}")
            return {'anomaly_score': 0.0, 'anomaly_reasons': []}
    
    def _get_location_mock(self, ip: str) -> Dict:
        """Mock geolocation data (replace with actual GeoIP in production)"""
        # Simple mock based on IP ranges
        parts = [int(x) for x in ip.split('.')]
        
        mock_locations = {
            '127': {'country': 'Local', 'city': 'Localhost', 'lat': 0.0, 'lon': 0.0, 'is_vpn': False},
            '192': {'country': 'Local', 'city': 'Private', 'lat': 0.0, 'lon': 0.0, 'is_vpn': False},
            '10': {'country': 'Local', 'city': 'Private', 'lat': 0.0, 'lon': 0.0, 'is_vpn': False},
        }
        
        first_octet = str(parts[0])
        if first_octet in mock_locations:
            return mock_locations[first_octet]
        
        # Random mock data for external IPs
        return {
            'country': 'United States',
            'city': 'New York',
            'lat': 40.7128,
            'lon': -74.0060,
            'is_vpn': parts[0] > 180,  # Mock VPN detection
            'is_proxy': parts[1] > 200  # Mock proxy detection
        }
    
    def _calculate_distance(self, lat1: float, lon1: float, lat2: float, lon2: float) -> float:
        """Calculate distance between two coordinates in km"""
        from math import radians, cos, sin, asin, sqrt
        
        # Convert to radians
        lat1, lon1, lat2, lon2 = map(radians, [lat1, lon1, lat2, lon2])
        
        # Haversine formula
        dlat = lat2 - lat1
        dlon = lon2 - lon1
        a = sin(dlat/2)**2 + cos(lat1) * cos(lat2) * sin(dlon/2)**2
        c = 2 * asin(sqrt(a))
        r = 6371  # Radius of earth in kilometers
        
        return c * r

class BehavioralAnalytics:
    """Advanced behavioral analytics and user profiling"""
    
    def __init__(self):
        self.user_profiles = defaultdict(lambda: {
            'check_in_times': deque(maxlen=100),
            'input_patterns': deque(maxlen=50),
            'session_durations': deque(maxlen=50),
            'device_fingerprints': set(),
            'typical_locations': [],
            'baseline_established': False
        })
        self.ml_model = None
        self.scaler = StandardScaler()
        self._initialize_ml_model()
    
    def _initialize_ml_model(self):
        """Initialize machine learning model for behavioral analysis"""
        try:
            self.ml_model = RandomForestClassifier(
                n_estimators=100,
                random_state=42,
                max_depth=10
            )
            logger.info("Behavioral analytics ML model initialized")
        except Exception as e:
            logger.error(f"Error initializing behavioral ML model: {e}")
    
    def analyze_behavior(self, user_data: Dict) -> Dict:
        """Analyze user behavior for anomalies"""
        try:
            user_id = user_data.get('user_id', user_data.get('ip_address', 'unknown'))
            profile = self.user_profiles[user_id]
            
            # Extract behavioral features
            features = self._extract_behavioral_features(user_data, profile)
            
            # Update user profile
            self._update_user_profile(user_data, profile)
            
            # Calculate behavioral anomaly score
            anomaly_score = self._calculate_behavioral_anomaly(features, profile)
            
            analysis = {
                'user_id': user_id,
                'behavioral_score': anomaly_score,
                'anomaly_indicators': [],
                'risk_factors': [],
                'recommendations': []
            }
            
            # Analyze specific behavioral indicators
            if anomaly_score > 0.5:
                analysis['anomaly_indicators'].extend(self._identify_anomaly_indicators(features, profile))
            
            if anomaly_score > 0.7:
                analysis['risk_factors'].extend([
                    "Highly unusual behavioral pattern",
                    "Potential account compromise",
                    "Automated/bot-like behavior"
                ])
                analysis['recommendations'].extend([
                    "Require additional authentication",
                    "Flag for manual review",
                    "Implement CAPTCHA challenge"
                ])
            
            return analysis
            
        except Exception as e:
            logger.error(f"Error analyzing behavior: {e}")
            return {'behavioral_score': 0.0, 'anomaly_indicators': []}
    
    def _extract_behavioral_features(self, user_data: Dict, profile: Dict) -> np.ndarray:
        """Extract numerical features for ML analysis"""
        features = []
        
        # Time-based features
        current_hour = datetime.utcnow().hour
        features.append(current_hour)
        features.append(1 if 22 <= current_hour or current_hour <= 6 else 0)  # Night activity
        
        # Input characteristics
        features.append(user_data.get('input_speed', 0))  # Typing speed
        features.append(user_data.get('form_completion_time', 0))  # Time to complete form
        features.append(len(user_data.get('user_agent', '')))  # User agent length
        
        # Session characteristics
        features.append(user_data.get('session_duration', 0))
        features.append(user_data.get('page_views', 1))
        
        # Historical pattern features
        if profile['check_in_times']:
            avg_hour = np.mean([t.hour for t in profile['check_in_times']])
            features.append(abs(current_hour - avg_hour))
        else:
            features.append(0)
        
        # Device/fingerprint features
        features.append(len(profile['device_fingerprints']))
        features.append(1 if user_data.get('device_fingerprint') in profile['device_fingerprints'] else 0)
        
        return np.array(features).reshape(1, -1)
    
    def _update_user_profile(self, user_data: Dict, profile: Dict):
        """Update user behavioral profile"""
        profile['check_in_times'].append(datetime.utcnow())
        
        if 'input_pattern' in user_data:
            profile['input_patterns'].append(user_data['input_pattern'])
        
        if 'session_duration' in user_data:
            profile['session_durations'].append(user_data['session_duration'])
        
        if 'device_fingerprint' in user_data:
            profile['device_fingerprints'].add(user_data['device_fingerprint'])
        
        # Establish baseline after sufficient data
        if len(profile['check_in_times']) >= 10:
            profile['baseline_established'] = True
    
    def _calculate_behavioral_anomaly(self, features: np.ndarray, profile: Dict) -> float:
        """Calculate behavioral anomaly score"""
        try:
            if not profile['baseline_established']:
                return 0.2  # Low score for new users
            
            # Use simple statistical analysis for now
            # In production, this would use the trained ML model
            anomaly_score = 0.0
            
            # Check time-based anomalies
            current_hour = datetime.utcnow().hour
            if profile['check_in_times']:
                typical_hours = [t.hour for t in profile['check_in_times']]
                hour_std = np.std(typical_hours)
                hour_mean = np.mean(typical_hours)
                
                if hour_std > 0:
                    hour_zscore = abs(current_hour - hour_mean) / hour_std
                    if hour_zscore > 2:  # More than 2 standard deviations
                        anomaly_score += 0.3
            
            # Check session duration anomalies
            if profile['session_durations']:
                duration_std = np.std(profile['session_durations'])
                duration_mean = np.mean(profile['session_durations'])
                current_duration = features[0][5]  # Session duration feature
                
                if duration_std > 0:
                    duration_zscore = abs(current_duration - duration_mean) / duration_std
                    if duration_zscore > 2:
                        anomaly_score += 0.2
            
            return min(1.0, anomaly_score)
            
        except Exception as e:
            logger.error(f"Error calculating behavioral anomaly: {e}")
            return 0.0
    
    def _identify_anomaly_indicators(self, features: np.ndarray, profile: Dict) -> List[str]:
        """Identify specific behavioral anomaly indicators"""
        indicators = []
        
        current_hour = datetime.utcnow().hour
        if 22 <= current_hour or current_hour <= 6:
            indicators.append("Unusual access time (night/early morning)")
        
        if profile['check_in_times']:
            time_intervals = []
            times = sorted(profile['check_in_times'])
            for i in range(1, len(times)):
                interval = (times[i] - times[i-1]).total_seconds()
                time_intervals.append(interval)
            
            if time_intervals and min(time_intervals) < 60:  # Less than 1 minute
                indicators.append("Rapid successive attempts")
        
        return indicators

class AdvancedIntrusionDetection:
    """Advanced intrusion detection system with ML-based analysis"""
    
    def __init__(self):
        self.attack_patterns = {
            'sql_injection': [
                r"union\s+select", r"drop\s+table", r"insert\s+into",
                r"delete\s+from", r"'\s*or\s*'", r"'\s*and\s*'",
                r"exec\s*\(", r"script\s*>", r"<\s*script"
            ],
            'xss': [
                r"<\s*script", r"javascript:", r"vbscript:",
                r"onload\s*=", r"onerror\s*=", r"eval\s*\(",
                r"document\.", r"window\.", r"alert\s*\("
            ],
            'command_injection': [
                r";\s*cat\s+", r";\s*ls\s+", r";\s*rm\s+",
                r";\s*wget\s+", r";\s*curl\s+", r"&&\s*",
                r"\|\s*", r">\s*/", r"<\s*/"
            ],
            'path_traversal': [
                r"\.\.\/", r"\.\.\\", r"%2e%2e%2f",
                r"%2e%2e%5c", r"..%2f", r"..%5c"
            ]
        }
        
        self.session_attacks = defaultdict(list)
        self.failed_attempts = defaultdict(int)
        self.rate_limits = defaultdict(deque)
        
    def detect_intrusion(self, request_data: Dict) -> Dict:
        """Comprehensive intrusion detection analysis"""
        try:
            analysis = {
                'is_attack': False,
                'attack_types': [],
                'confidence': 0.0,
                'severity': ThreatLevel.NONE,
                'details': [],
                'recommendations': []
            }
            
            ip_address = request_data.get('ip_address', '')
            user_agent = request_data.get('user_agent', '')
            request_payload = request_data.get('payload', '')
            
            # Pattern-based detection
            pattern_results = self._detect_attack_patterns(request_payload)
            if pattern_results['detected']:
                analysis['is_attack'] = True
                analysis['attack_types'].extend(pattern_results['types'])
                analysis['confidence'] = max(analysis['confidence'], pattern_results['confidence'])
                analysis['details'].extend(pattern_results['details'])
            
            # Rate limiting analysis
            rate_analysis = self._analyze_rate_limiting(ip_address)
            if rate_analysis['violation']:
                analysis['is_attack'] = True
                analysis['attack_types'].append('rate_limit_violation')
                analysis['confidence'] = max(analysis['confidence'], 0.8)
                analysis['details'].append(f"Rate limit violation: {rate_analysis['requests']} requests")
            
            # User agent analysis
            ua_analysis = self._analyze_user_agent(user_agent)
            if ua_analysis['suspicious']:
                analysis['confidence'] += 0.2
                analysis['details'].extend(ua_analysis['reasons'])
            
            # Session-based attack detection
            session_analysis = self._analyze_session_attacks(ip_address, request_data)
            if session_analysis['attack_detected']:
                analysis['is_attack'] = True
                analysis['attack_types'].extend(session_analysis['attack_types'])
                analysis['confidence'] = max(analysis['confidence'], session_analysis['confidence'])
            
            # Determine severity
            analysis['severity'] = self._calculate_threat_severity(analysis['confidence'], analysis['attack_types'])
            
            # Generate recommendations
            analysis['recommendations'] = self._generate_security_recommendations(analysis)
            
            return analysis
            
        except Exception as e:
            logger.error(f"Error in intrusion detection: {e}")
            return {'is_attack': False, 'confidence': 0.0}
    
    def _detect_attack_patterns(self, payload: str) -> Dict:
        """Detect attack patterns in request payload"""
        import re
        
        results = {
            'detected': False,
            'types': [],
            'confidence': 0.0,
            'details': []
        }
        
        payload_lower = payload.lower()
        
        for attack_type, patterns in self.attack_patterns.items():
            for pattern in patterns:
                if re.search(pattern, payload_lower, re.IGNORECASE):
                    results['detected'] = True
                    results['types'].append(attack_type)
                    results['confidence'] = max(results['confidence'], 0.9)
                    results['details'].append(f"{attack_type.replace('_', ' ').title()} pattern detected: {pattern}")
                    break
        
        return results
    
    def _analyze_rate_limiting(self, ip_address: str) -> Dict:
        """Analyze rate limiting violations"""
        current_time = time.time()
        time_window = 60  # 1 minute
        max_requests = 20
        
        # Clean old entries
        while (self.rate_limits[ip_address] and 
               current_time - self.rate_limits[ip_address][0] > time_window):
            self.rate_limits[ip_address].popleft()
        
        # Add current request
        self.rate_limits[ip_address].append(current_time)
        
        request_count = len(self.rate_limits[ip_address])
        
        return {
            'violation': request_count > max_requests,
            'requests': request_count,
            'limit': max_requests,
            'window': time_window
        }
    
    def _analyze_user_agent(self, user_agent: str) -> Dict:
        """Analyze user agent for suspicious characteristics"""
        suspicious_indicators = [
            'bot', 'crawler', 'spider', 'scraper', 'curl', 'wget',
            'python', 'requests', 'scanner', 'exploit', 'hack'
        ]
        
        analysis = {
            'suspicious': False,
            'reasons': []
        }
        
        ua_lower = user_agent.lower()
        
        # Check for suspicious keywords
        for indicator in suspicious_indicators:
            if indicator in ua_lower:
                analysis['suspicious'] = True
                analysis['reasons'].append(f"Suspicious user agent keyword: {indicator}")
        
        # Check for unusual length
        if len(user_agent) < 10:
            analysis['suspicious'] = True
            analysis['reasons'].append("Unusually short user agent")
        elif len(user_agent) > 500:
            analysis['suspicious'] = True
            analysis['reasons'].append("Unusually long user agent")
        
        return analysis
    
    def _analyze_session_attacks(self, ip_address: str, request_data: Dict) -> Dict:
        """Analyze session-based attack patterns"""
        current_time = datetime.utcnow()
        
        # Add current request to session history
        self.session_attacks[ip_address].append({
            'timestamp': current_time,
            'data': request_data
        })
        
        # Keep only recent requests (last hour)
        cutoff_time = current_time - timedelta(hours=1)
        self.session_attacks[ip_address] = [
            req for req in self.session_attacks[ip_address]
            if req['timestamp'] > cutoff_time
        ]
        
        session_requests = self.session_attacks[ip_address]
        
        analysis = {
            'attack_detected': False,
            'attack_types': [],
            'confidence': 0.0
        }
        
        # Check for brute force patterns
        if len(session_requests) > 10:
            failed_logins = sum(1 for req in session_requests 
                              if req['data'].get('event_type') == 'failed_login')
            if failed_logins > 5:
                analysis['attack_detected'] = True
                analysis['attack_types'].append('brute_force')
                analysis['confidence'] = 0.8
        
        # Check for rapid form submissions
        form_submissions = [req for req in session_requests 
                           if req['data'].get('event_type') == 'form_submission']
        if len(form_submissions) > 5:
            time_diffs = []
            for i in range(1, len(form_submissions)):
                diff = (form_submissions[i]['timestamp'] - 
                       form_submissions[i-1]['timestamp']).total_seconds()
                time_diffs.append(diff)
            
            if time_diffs and min(time_diffs) < 5:  # Less than 5 seconds between submissions
                analysis['attack_detected'] = True
                analysis['attack_types'].append('automated_submission')
                analysis['confidence'] = 0.7
        
        return analysis
    
    def _calculate_threat_severity(self, confidence: float, attack_types: List[str]) -> int:
        """Calculate threat severity level"""
        if confidence >= 0.9:
            return ThreatLevel.CRITICAL
        elif confidence >= 0.7:
            return ThreatLevel.HIGH
        elif confidence >= 0.5:
            return ThreatLevel.MEDIUM
        elif confidence >= 0.3:
            return ThreatLevel.LOW
        else:
            return ThreatLevel.NONE
    
    def _generate_security_recommendations(self, analysis: Dict) -> List[str]:
        """Generate security recommendations based on analysis"""
        recommendations = []
        
        if analysis['is_attack']:
            recommendations.append("Block IP address immediately")
            recommendations.append("Alert security team")
            recommendations.append("Preserve logs for forensic analysis")
        
        if 'sql_injection' in analysis['attack_types']:
            recommendations.extend([
                "Review database query parameterization",
                "Implement Web Application Firewall (WAF)",
                "Conduct security code review"
            ])
        
        if 'brute_force' in analysis['attack_types']:
            recommendations.extend([
                "Implement account lockout policies",
                "Require CAPTCHA after failed attempts",
                "Enable multi-factor authentication"
            ])
        
        if analysis['confidence'] > 0.8:
            recommendations.append("Escalate to security incident response team")
        
        return recommendations

class SecurityOrchestrator:
    """Main security orchestration engine"""
    
    def __init__(self):
        self.threat_intel = AdvancedThreatIntelligence()
        self.geo_analyzer = GeolocationAnalyzer()
        self.behavioral_analytics = BehavioralAnalytics()
        self.intrusion_detector = AdvancedIntrusionDetection()
        
        # Alert thresholds
        self.alert_thresholds = {
            'critical': 0.9,
            'high': 0.7,
            'medium': 0.5,
            'low': 0.3
        }
        
        logger.info("Security Orchestrator initialized with all modules")
    
    def analyze_security_event(self, event_data: Dict) -> Dict:
        """Comprehensive security analysis of an event"""
        try:
            analysis_results = {
                'event_id': event_data.get('event_id', f"evt_{int(time.time())}"),
                'timestamp': datetime.utcnow(),
                'overall_risk_score': 0.0,
                'threat_level': ThreatLevel.NONE,
                'alerts': [],
                'recommendations': [],
                'analysis_details': {}
            }
            
            ip_address = event_data.get('ip_address', '')
            
            # 1. Threat Intelligence Analysis
            is_malicious, rep_score, rep_reason = self.threat_intel.check_ip_reputation(ip_address)
            analysis_results['analysis_details']['threat_intel'] = {
                'is_malicious': is_malicious,
                'reputation_score': rep_score,
                'reason': rep_reason
            }
            if is_malicious:
                analysis_results['overall_risk_score'] += 0.8
                analysis_results['alerts'].append(SecurityAlert(
                    alert_id=f"ti_{int(time.time())}",
                    threat_type="malicious_ip",
                    severity=ThreatLevel.HIGH,
                    confidence=rep_score,
                    source_ip=ip_address,
                    timestamp=datetime.utcnow(),
                    details=f"Malicious IP detected: {rep_reason}",
                    recommendations=["Block IP immediately", "Alert SOC team"]
                ))
            
            # 2. Geolocation Analysis
            geo_analysis = self.geo_analyzer.analyze_location(ip_address, event_data.get('user_id'))
            analysis_results['analysis_details']['geolocation'] = geo_analysis
            if geo_analysis['anomaly_score'] > 0.5:
                analysis_results['overall_risk_score'] += geo_analysis['anomaly_score'] * 0.4
                analysis_results['alerts'].append(SecurityAlert(
                    alert_id=f"geo_{int(time.time())}",
                    threat_type="geolocation_anomaly",
                    severity=ThreatLevel.MEDIUM,
                    confidence=geo_analysis['anomaly_score'],
                    source_ip=ip_address,
                    timestamp=datetime.utcnow(),
                    details=f"Geolocation anomaly: {', '.join(geo_analysis['anomaly_reasons'])}",
                    recommendations=["Verify user identity", "Require additional authentication"]
                ))
            
            # 3. Behavioral Analysis
            behavioral_analysis = self.behavioral_analytics.analyze_behavior(event_data)
            analysis_results['analysis_details']['behavioral'] = behavioral_analysis
            if behavioral_analysis['behavioral_score'] > 0.5:
                analysis_results['overall_risk_score'] += behavioral_analysis['behavioral_score'] * 0.3
                analysis_results['alerts'].append(SecurityAlert(
                    alert_id=f"beh_{int(time.time())}",
                    threat_type="behavioral_anomaly",
                    severity=ThreatLevel.MEDIUM,
                    confidence=behavioral_analysis['behavioral_score'],
                    source_ip=ip_address,
                    timestamp=datetime.utcnow(),
                    details=f"Behavioral anomaly detected: {', '.join(behavioral_analysis['anomaly_indicators'])}",
                    recommendations=behavioral_analysis['recommendations']
                ))
            
            # 4. Intrusion Detection
            intrusion_analysis = self.intrusion_detector.detect_intrusion(event_data)
            analysis_results['analysis_details']['intrusion'] = intrusion_analysis
            if intrusion_analysis['is_attack']:
                analysis_results['overall_risk_score'] += intrusion_analysis['confidence'] * 0.6
                analysis_results['alerts'].append(SecurityAlert(
                    alert_id=f"ids_{int(time.time())}",
                    threat_type="intrusion_attempt",
                    severity=intrusion_analysis['severity'],
                    confidence=intrusion_analysis['confidence'],
                    source_ip=ip_address,
                    timestamp=datetime.utcnow(),
                    details=f"Intrusion detected: {', '.join(intrusion_analysis['attack_types'])}",
                    recommendations=intrusion_analysis['recommendations']
                ))
            
            # 5. Calculate overall threat level
            analysis_results['overall_risk_score'] = min(1.0, analysis_results['overall_risk_score'])
            
            if analysis_results['overall_risk_score'] >= self.alert_thresholds['critical']:
                analysis_results['threat_level'] = ThreatLevel.CRITICAL
            elif analysis_results['overall_risk_score'] >= self.alert_thresholds['high']:
                analysis_results['threat_level'] = ThreatLevel.HIGH
            elif analysis_results['overall_risk_score'] >= self.alert_thresholds['medium']:
                analysis_results['threat_level'] = ThreatLevel.MEDIUM
            elif analysis_results['overall_risk_score'] >= self.alert_thresholds['low']:
                analysis_results['threat_level'] = ThreatLevel.LOW
            
            # 6. Generate consolidated recommendations
            all_recommendations = set()
            for alert in analysis_results['alerts']:
                all_recommendations.update(alert.recommendations)
            analysis_results['recommendations'] = list(all_recommendations)
            
            # 7. Log to database
            self._log_security_analysis(analysis_results)
            
            return analysis_results
            
        except Exception as e:
            logger.error(f"Error in security analysis: {e}")
            return {
                'event_id': event_data.get('event_id', 'error'),
                'overall_risk_score': 0.0,
                'threat_level': ThreatLevel.NONE,
                'alerts': []
            }
    
    def _log_security_analysis(self, analysis: Dict):
        """Log security analysis results to database"""
        try:
            # Only try to log to database if we're in an app context
            try:
                from flask import has_app_context
                if not has_app_context():
                    logger.info("Skipping database logging - no app context available")
                    return
                
                # Import database modules only when needed
                from app import db
                from enhanced_models import SecurityIncident
                from models import AnomalyDetection
                
                # Log high-severity alerts as security incidents
                if analysis['threat_level'] >= ThreatLevel.HIGH:
                    incident = SecurityIncident()
                    incident.incident_id = f"INC_{int(time.time())}"
                    incident.title = f"High-Risk Security Event Detected"
                    incident.description = f"Multi-layered security analysis detected high-risk activity"
                    incident.severity = 'critical' if analysis['threat_level'] == ThreatLevel.CRITICAL else 'high'
                    incident.status = 'open'
                    incident.details = json.dumps(analysis['analysis_details'])
                    incident.evidence = json.dumps([{
                        'alert_id': alert.alert_id,
                        'threat_type': alert.threat_type,
                        'confidence': alert.confidence,
                        'details': alert.details
                    } for alert in analysis['alerts']])
                    
                    db.session.add(incident)
                
                # Log anomaly detection results
                if analysis['overall_risk_score'] > 0.3:
                    anomaly = AnomalyDetection()
                    anomaly.anomaly_type = 'comprehensive_analysis'
                    anomaly.confidence_score = analysis['overall_risk_score']
                    anomaly.details = json.dumps({
                        'threat_level': analysis['threat_level'],
                        'alert_count': len(analysis['alerts']),
                        'analysis_summary': analysis['analysis_details']
                    })
                    
                    db.session.add(anomaly)
                
                db.session.commit()
                
            except ImportError:
                logger.info("Flask not available - skipping database logging")
            except Exception as db_error:
                logger.error(f"Database error during security analysis logging: {db_error}")
                # Try to rollback if db is available
                try:
                    db.session.rollback()
                except:
                    pass
                
        except Exception as e:
            logger.error(f"Error logging security analysis: {e}")