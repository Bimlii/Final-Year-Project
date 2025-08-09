import numpy as np
from datetime import datetime, timedelta
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from collections import defaultdict, deque
import pickle
import os

class AnomalyDetector:
    """AI-powered anomaly detection system for cybersecurity monitoring"""
    
    def __init__(self):
        self.model = IsolationForest(contamination=0.1, random_state=42)
        self.scaler = StandardScaler()
        self.is_trained = False
        self.feature_buffer = deque(maxlen=1000)  # Store recent features for training
        self.ip_history = defaultdict(list)  # Track IP access patterns
        self.user_patterns = defaultdict(list)  # Track user behavior patterns
        
        # Load pre-trained model if exists
        self.load_model()
    
    def extract_features(self, check_data):
        """Extract numerical features from check-in data for ML analysis"""
        features = []
        
        # Time-based features
        timestamp = check_data.get('timestamp', datetime.utcnow())
        features.append(timestamp.hour)  # Hour of day
        features.append(timestamp.weekday())  # Day of week
        features.append(timestamp.minute)  # Minute of hour
        
        # Input characteristics
        features.append(check_data.get('input_length', 0))  # Total input length
        
        # IP-based features
        ip = check_data.get('ip_address', '')
        ip_parts = ip.split('.')
        if len(ip_parts) == 4:
            try:
                features.extend([int(part) for part in ip_parts])
            except ValueError:
                features.extend([0, 0, 0, 0])
        else:
            features.extend([0, 0, 0, 0])
        
        # User agent features
        user_agent = check_data.get('user_agent', '')
        features.append(len(user_agent))  # User agent length
        features.append(1 if 'bot' in user_agent.lower() else 0)  # Bot detection
        features.append(1 if 'mobile' in user_agent.lower() else 0)  # Mobile detection
        
        # Flight number pattern (convert to numeric)
        flight_number = check_data.get('flight_number', '')
        flight_numeric = sum(ord(c) for c in flight_number) % 1000 if flight_number else 0
        features.append(flight_numeric)
        
        # Historical patterns
        features.append(self.get_ip_frequency(ip))
        features.append(self.get_recent_activity_count(ip))
        
        return np.array(features).reshape(1, -1)
    
    def get_ip_frequency(self, ip_address):
        """Get frequency of access from this IP"""
        return len(self.ip_history.get(ip_address, []))
    
    def get_recent_activity_count(self, ip_address):
        """Get count of recent activity from this IP (last hour)"""
        if ip_address not in self.ip_history:
            return 0
        
        now = datetime.utcnow()
        recent = [t for t in self.ip_history[ip_address] 
                 if now - t < timedelta(hours=1)]
        return len(recent)
    
    def update_patterns(self, check_data):
        """Update behavior pattern tracking"""
        ip = check_data.get('ip_address', '')
        timestamp = check_data.get('timestamp', datetime.utcnow())
        
        # Update IP history
        self.ip_history[ip].append(timestamp)
        
        # Keep only recent history (last 30 days)
        cutoff = datetime.utcnow() - timedelta(days=30)
        self.ip_history[ip] = [t for t in self.ip_history[ip] if t > cutoff]
    
    def detect_anomaly(self, check_data):
        """Main anomaly detection function"""
        try:
            # Extract features
            features = self.extract_features(check_data)
            
            # Add to buffer for future training
            self.feature_buffer.append(features.flatten())
            
            # Update pattern tracking
            self.update_patterns(check_data)
            
            # Rule-based detection first
            rule_score = self.rule_based_detection(check_data)
            
            # ML-based detection if model is trained
            ml_score = 0.0
            if self.is_trained and len(self.feature_buffer) > 10:
                try:
                    features_scaled = self.scaler.transform(features)
                    ml_prediction = self.model.decision_function(features_scaled)[0]
                    # Convert to 0-1 score (higher = more anomalous)
                    ml_score = max(0, (0.5 - ml_prediction) * 2)
                except Exception as e:
                    print(f"ML detection error: {e}")
                    ml_score = 0.0
            
            # Combine scores
            final_score = max(rule_score, ml_score * 0.7)  # Weight ML score slightly less
            
            # Retrain model periodically
            if len(self.feature_buffer) >= 100 and len(self.feature_buffer) % 50 == 0:
                self.retrain_model()
            
            return min(1.0, final_score)  # Cap at 1.0
            
        except Exception as e:
            print(f"Anomaly detection error: {e}")
            return 0.0
    
    def rule_based_detection(self, check_data):
        """Rule-based anomaly detection"""
        score = 0.0
        ip = check_data.get('ip_address', '')
        user_agent = check_data.get('user_agent', '').lower()
        timestamp = check_data.get('timestamp', datetime.utcnow())
        
        # Suspicious time patterns (very late night/early morning)
        if timestamp.hour < 4 or timestamp.hour > 23:
            score += 0.3
        
        # Too many requests from same IP
        recent_count = self.get_recent_activity_count(ip)
        if recent_count > 10:  # More than 10 requests in last hour
            score += 0.5
        elif recent_count > 5:
            score += 0.3
        
        # Suspicious user agents
        bot_indicators = ['bot', 'crawler', 'spider', 'scraper', 'curl', 'wget']
        if any(indicator in user_agent for indicator in bot_indicators):
            score += 0.4
        
        # Very short or very long user agent
        if len(user_agent) < 10 or len(user_agent) > 500:
            score += 0.2
        
        # Missing or suspicious user agent
        if not user_agent or user_agent == 'unknown':
            score += 0.3
        
        # Input length anomalies
        input_length = check_data.get('input_length', 0)
        if input_length > 200:  # Unusually long input
            score += 0.2
        elif input_length < 10:  # Unusually short input
            score += 0.1
        
        # Rapid successive attempts
        if recent_count >= 3:
            time_diff = 0
            ip_times = self.ip_history.get(ip, [])
            if len(ip_times) >= 2:
                recent_times = sorted(ip_times[-3:])
                if len(recent_times) >= 2:
                    time_diff = (recent_times[-1] - recent_times[0]).total_seconds()
            
            if time_diff < 30:  # 3 attempts in less than 30 seconds
                score += 0.6
        
        return min(1.0, score)
    
    def retrain_model(self):
        """Retrain the ML model with recent data"""
        try:
            if len(self.feature_buffer) < 50:
                return
            
            # Prepare training data
            X = np.array(list(self.feature_buffer))
            
            # Fit scaler
            self.scaler.fit(X)
            X_scaled = self.scaler.transform(X)
            
            # Train isolation forest
            self.model.fit(X_scaled)
            self.is_trained = True
            
            # Save model
            self.save_model()
            
            print(f"Model retrained with {len(X)} samples")
            
        except Exception as e:
            print(f"Model retraining error: {e}")
    
    def save_model(self):
        """Save trained model to disk"""
        try:
            model_data = {
                'model': self.model,
                'scaler': self.scaler,
                'is_trained': self.is_trained
            }
            with open('anomaly_model.pkl', 'wb') as f:
                pickle.dump(model_data, f)
        except Exception as e:
            print(f"Error saving model: {e}")
    
    def load_model(self):
        """Load trained model from disk"""
        try:
            if os.path.exists('anomaly_model.pkl'):
                with open('anomaly_model.pkl', 'rb') as f:
                    model_data = pickle.load(f)
                    self.model = model_data['model']
                    self.scaler = model_data['scaler']
                    self.is_trained = model_data['is_trained']
                print("Anomaly detection model loaded successfully")
        except Exception as e:
            print(f"Error loading model: {e}")
    
    def get_anomaly_explanation(self, check_data, score):
        """Provide human-readable explanation of anomaly detection"""
        explanations = []
        
        if score < 0.3:
            return "Normal behavior detected"
        
        ip = check_data.get('ip_address', '')
        user_agent = check_data.get('user_agent', '').lower()
        timestamp = check_data.get('timestamp', datetime.utcnow())
        
        # Check specific patterns
        if timestamp.hour < 4 or timestamp.hour > 23:
            explanations.append("Access during unusual hours")
        
        recent_count = self.get_recent_activity_count(ip)
        if recent_count > 10:
            explanations.append(f"High frequency access ({recent_count} requests in last hour)")
        
        bot_indicators = ['bot', 'crawler', 'spider', 'scraper']
        if any(indicator in user_agent for indicator in bot_indicators):
            explanations.append("Automated/bot-like user agent detected")
        
        if not user_agent or len(user_agent) < 10:
            explanations.append("Missing or suspicious user agent")
        
        input_length = check_data.get('input_length', 0)
        if input_length > 200:
            explanations.append("Unusually long input detected")
        
        if not explanations:
            explanations.append("ML model detected anomalous patterns")
        
        return "; ".join(explanations)

class ThreatIntelligence:
    """Basic threat intelligence integration"""
    
    def __init__(self):
        # Known malicious IP ranges (example)
        self.malicious_ips = set()
        self.suspicious_user_agents = [
            'sqlmap', 'nikto', 'nmap', 'masscan', 'zap', 'burp'
        ]
    
    def check_ip_reputation(self, ip_address):
        """Check if IP has known malicious reputation"""
        # In a real system, this would query threat intelligence feeds
        return ip_address in self.malicious_ips
    
    def check_user_agent_reputation(self, user_agent):
        """Check if user agent is known to be malicious"""
        user_agent_lower = user_agent.lower()
        return any(sus_ua in user_agent_lower for sus_ua in self.suspicious_user_agents)
