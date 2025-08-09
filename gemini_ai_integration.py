"""
Gemini AI Integration Module for CyberSafeCheck
Provides natural language explanations, security recommendations, and intelligent analysis
"""

import requests
import json
import os
from datetime import datetime
from typing import Dict, List, Any, Optional
import logging

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class GeminiAI:
    """Gemini AI integration for cybersecurity natural language processing"""
    
    def __init__(self, api_key: str = None):
        self.api_key = api_key or "AIzaSyCZ5A-abIFE0bIpg79Gg2u_TJDotxhoSrE"
        self.base_url = "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent"
        self.headers = {
            'Content-Type': 'application/json',
            'X-goog-api-key': self.api_key
        }
        
    def _make_request(self, prompt: str, max_tokens: int = 1000) -> str:
        """Make a request to Gemini AI API"""
        try:
            payload = {
                "contents": [
                    {
                        "parts": [
                            {
                                "text": prompt
                            }
                        ]
                    }
                ],
                "generationConfig": {
                    "maxOutputTokens": max_tokens,
                    "temperature": 0.7
                }
            }
            
            response = requests.post(
                self.base_url,
                headers=self.headers,
                json=payload,
                timeout=30
            )
            
            if response.status_code == 200:
                result = response.json()
                if 'candidates' in result and len(result['candidates']) > 0:
                    return result['candidates'][0]['content']['parts'][0]['text']
                else:
                    return "Unable to generate response"
            else:
                logger.error(f"Gemini API error: {response.status_code} - {response.text}")
                return "AI service temporarily unavailable"
                
        except requests.exceptions.RequestException as e:
            logger.error(f"Request error: {e}")
            return "AI service temporarily unavailable"
        except Exception as e:
            logger.error(f"Unexpected error: {e}")
            return "Error processing request"
    
    def explain_threat(self, threat_data: Dict) -> str:
        """Generate natural language explanation of a security threat"""
        prompt = f"""
        As a cybersecurity expert, explain this security threat in simple, clear language that a non-technical person can understand:

        Threat Type: {threat_data.get('threat_type', 'Unknown')}
        Severity: {threat_data.get('severity', 'Unknown')}
        Confidence Score: {threat_data.get('confidence_score', 0)}
        IP Address: {threat_data.get('ip_address', 'Unknown')}
        Description: {threat_data.get('description', 'No description available')}

        Please provide:
        1. What this threat means in simple terms
        2. Why it's concerning
        3. What could happen if not addressed
        4. Recommended immediate actions

        Keep the explanation concise, professional, and actionable.
        """
        
        return self._make_request(prompt)
    
    def generate_security_recommendations(self, system_metrics: Dict) -> str:
        """Generate intelligent security recommendations based on current system state"""
        prompt = f"""
        As a cybersecurity consultant, analyze this system security status and provide specific recommendations:

        Current Status:
        - Active Threats: {system_metrics.get('active_threats', 0)}
        - Failed Login Attempts: {system_metrics.get('failed_logins', 0)}
        - System Uptime: {system_metrics.get('uptime', 'Unknown')}
        - Total Check-ins Today: {system_metrics.get('checkins_today', 0)}
        - Security Incidents: {system_metrics.get('incidents', 0)}

        Provide:
        1. Assessment of current security posture
        2. Top 3 specific recommendations for improvement
        3. Priority levels for each recommendation
        4. Implementation timeline suggestions

        Be specific, actionable, and prioritize by risk level.
        """
        
        return self._make_request(prompt)
    
    def create_incident_summary(self, incidents: List[Dict]) -> str:
        """Generate a comprehensive incident summary report"""
        incident_details = []
        for incident in incidents[:5]:  # Limit to top 5 incidents
            incident_details.append(f"- {incident.get('type', 'Unknown')}: {incident.get('description', 'No description')}")
        
        prompt = f"""
        Create a professional security incident summary report for the following incidents:

        {chr(10).join(incident_details)}

        Format the report with:
        1. Executive Summary (2-3 sentences)
        2. Key Findings
        3. Risk Assessment
        4. Recommended Actions
        5. Next Steps

        Keep it concise but comprehensive, suitable for management review.
        """
        
        return self._make_request(prompt, max_tokens=1500)
    
    def analyze_user_behavior(self, user_data: Dict) -> str:
        """Analyze user behavior patterns and provide insights"""
        prompt = f"""
        Analyze this user behavior data and provide security insights:

        User Activity:
        - Login Time: {user_data.get('login_time', 'Unknown')}
        - IP Address: {user_data.get('ip_address', 'Unknown')}
        - User Agent: {user_data.get('user_agent', 'Unknown')}
        - Session Duration: {user_data.get('session_duration', 'Unknown')}
        - Actions Performed: {user_data.get('actions', 'Unknown')}

        Provide:
        1. Behavior pattern analysis
        2. Any unusual or suspicious patterns
        3. Risk assessment (Low/Medium/High)
        4. Monitoring recommendations

        Be specific about what makes behavior normal or suspicious.
        """
        
        return self._make_request(prompt)
    
    def generate_security_briefing(self, daily_stats: Dict) -> str:
        """Generate a daily security briefing"""
        prompt = f"""
        Create a daily security briefing based on these statistics:

        Today's Security Metrics:
        - Total Check-ins: {daily_stats.get('total_checkins', 0)}
        - Threats Detected: {daily_stats.get('threats_detected', 0)}
        - Incidents Resolved: {daily_stats.get('incidents_resolved', 0)}
        - System Uptime: {daily_stats.get('uptime', '100%')}
        - Failed Login Attempts: {daily_stats.get('failed_logins', 0)}

        Create a professional briefing with:
        1. Overall Security Status
        2. Key Metrics Summary
        3. Notable Events
        4. Trends Analysis
        5. Recommendations for Tomorrow

        Keep it executive-level, clear, and actionable.
        """
        
        return self._make_request(prompt, max_tokens=1200)
    
    def explain_security_concept(self, concept: str, user_level: str = "beginner") -> str:
        """Explain cybersecurity concepts in user-friendly language"""
        prompt = f"""
        Explain the cybersecurity concept "{concept}" for a {user_level} audience.

        Provide:
        1. Simple definition
        2. Why it matters for airport security
        3. Real-world example
        4. How our system protects against it

        Use clear, jargon-free language appropriate for {user_level} level understanding.
        """
        
        return self._make_request(prompt)
    
    def generate_threat_intelligence_summary(self, threat_data: List[Dict]) -> str:
        """Generate a comprehensive threat intelligence summary"""
        threat_summary = []
        for threat in threat_data[:10]:  # Limit to top 10 threats
            threat_summary.append(f"- {threat.get('type', 'Unknown')}: {threat.get('severity', 'Unknown')} severity")
        
        prompt = f"""
        Create a threat intelligence summary based on recent threat detections:

        Recent Threats:
        {chr(10).join(threat_summary)}

        Provide:
        1. Threat Landscape Overview
        2. Top Threat Categories
        3. Risk Assessment
        4. Recommended Defensive Measures
        5. Monitoring Priorities

        Format as a professional intelligence brief suitable for security teams.
        """
        
        return self._make_request(prompt, max_tokens=1500)
    
    def answer_security_question(self, question: str, context: Dict = None) -> str:
        """Answer security-related questions using AI"""
        context_info = ""
        if context:
            context_info = f"\nCurrent System Context:\n{json.dumps(context, indent=2)}"
        
        prompt = f"""
        As a cybersecurity expert for an airport check-in system, answer this question:

        Question: {question}
        {context_info}

        Provide a clear, accurate, and helpful answer focusing on:
        1. Direct answer to the question
        2. Relevant security implications
        3. Best practices recommendations
        4. Any additional context needed

        Keep the response professional and informative.
        """
        
        return self._make_request(prompt)

# Global instance for easy access
gemini_ai = GeminiAI()

# Utility functions for easy integration
def get_threat_explanation(threat_data: Dict) -> str:
    """Quick function to get threat explanation"""
    return gemini_ai.explain_threat(threat_data)

def get_security_recommendations(system_metrics: Dict) -> str:
    """Quick function to get security recommendations"""
    return gemini_ai.generate_security_recommendations(system_metrics)

def get_incident_summary(incidents: List[Dict]) -> str:
    """Quick function to get incident summary"""
    return gemini_ai.create_incident_summary(incidents)

def get_daily_briefing(daily_stats: Dict) -> str:
    """Quick function to get daily security briefing"""
    return gemini_ai.generate_security_briefing(daily_stats)

def ask_security_question(question: str, context: Dict = None) -> str:
    """Quick function to ask security questions"""
    return gemini_ai.answer_security_question(question, context)

if __name__ == "__main__":
    # Test the integration
    print("Testing Gemini AI Integration...")
    
    # Test basic functionality
    test_response = gemini_ai._make_request("What is cybersecurity?")
    print(f"Test Response: {test_response}") 