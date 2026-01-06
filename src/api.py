from flask import Flask, request, jsonify
from flask_cors import CORS
from datetime import datetime
import time

app = Flask(__name__)
CORS(app)

# Add CORS headers to all responses
@app.after_request
def add_cors_headers(response):
    response.headers['Access-Control-Allow-Origin'] = '*'
    response.headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS'
    response.headers['Access-Control-Allow-Headers'] = 'Content-Type'
    return response

class FraudDetectionEngine:
    """
    Analyzes behavioral biometric data to detect fraudulent transactions.
    Returns 18 factors matching the frontend expectations.
    """
    
    def __init__(self):
        # Define normal ranges for each factor
        self.factor_ranges = {
            'typing_wpm': {'min': 30, 'max': 70, 'name': 'Typing Speed (WPM)'},
            'typing_wps': {'min': 0.5, 'max': 2.0, 'name': 'Typing Speed (WPS)'},
            'typing_cps': {'min': 2, 'max': 5, 'name': 'Characters Per Second (CPS)'},
            'keystroke_interval': {'min': 80, 'max': 300, 'name': 'Keystroke Interval (ms)'},
            'field_focus': {'min': 2, 'max': 10, 'name': 'Field Focus Time (seconds)'},
            'dwell_time': {'min': 5, 'max': 30, 'name': 'Total Dwell Time (seconds)'},
            'mouse_speed': {'min': 200, 'max': 1000, 'name': 'Mouse Speed (px/sec)'},
            'mouse_curvature': {'min': 70, 'max': 100, 'name': 'Mouse Path Smoothness (0-100)'},
            'scroll_speed': {'min': 200, 'max': 500, 'name': 'Scroll Speed (px/sec)'},
            'scroll_events': {'min': 1, 'max': 5, 'name': 'Scroll Events (count)'},
            'click_delay': {'min': 500, 'max': 3000, 'name': 'Click Delay (ms)'},
            'click_interval': {'min': 300, 'max': 2000, 'name': 'Click Interval (ms)'},
            'tab_switches': {'min': 0, 'max': 1, 'name': 'Tab Switches (count)'},
            'time_away': {'min': 0, 'max': 5, 'name': 'Time Away (seconds)'},
            'orientation_events': {'min': 0, 'max': 3, 'name': 'Orientation Changes (count)'},
            'orientation_speed': {'min': 0, 'max': 10, 'name': 'Orientation Speed (°/sec)'},
            'interaction_density': {'min': 1, 'max': 3, 'name': 'Interaction Density (int/sec)'},
        }
        
        # Merchant risk weights
        self.merchant_risks = {
            'grocery': 1,
            'restaurant': 1,
            'gas_station': 1.2,
            'entertainment': 1.3,
            'online_shopping': 1.5,
            'jewelry': 2,
            'electronics': 1.8,
            'travel': 1.6,
            'cryptocurrency': 3,
            'gambling': 2.5,
        }

    def determine_status(self, value, min_val, max_val):
        """Determine if a value is normal, warning, or critical."""
        if value < min_val * 0.5 or value > max_val * 2:
            return 'critical'
        elif value < min_val or value > max_val:
            return 'warning'
        else:
            return 'normal'

    def calculate_risk_contribution(self, status):
        """Calculate risk contribution based on status."""
        if status == 'critical':
            return 8
        elif status == 'warning':
            return 4
        else:
            return 1

    def analyze(self, data):
        """Main analysis function that processes biometric data."""
        
        start_time = time.time()
        risk_score = 0
        factors = []
        
        # Extract all data from request
        amount = float(data.get('amount', 0))
        merchant_type = str(data.get('merchantType', 'restaurant')).lower()
        
        # Typing behavior factors (4)
        typing_wpm = float(data.get('typingWPM', 45))
        typing_wps = float(data.get('typingWPS', 0.75))
        typing_cps = float(data.get('typingCPS', 3.2))
        keystroke_interval = float(data.get('keystrokeInterval', 95))
        keystroke_variance = float(data.get('keystrokeVariance', 22))
        
        # Touch behavior factors (6)
        click_delay = float(data.get('clickDelay', 1200))
        click_interval = float(data.get('clickInterval', 450))
        double_tap_rate = float(data.get('doubleTapRate', 3))
        hold_duration = float(data.get('holdDurationMs', 120))
        pressure_consistency = float(data.get('pressureConsistency', 92))
        touch_path_smoothness = float(data.get('touchPathSmoothness', 87))
        
        # Scroll behavior factors (3)
        scroll_speed = float(data.get('scrollSpeed', 350))
        scroll_distance = float(data.get('scrollDistance', 500))
        scroll_direction_changes = float(data.get('scrollDirectionChanges', 1))
        
        # Field focus factors (2)
        field_focus_time = float(data.get('fieldFocusTimeSec', 3.2))
        tab_switches = float(data.get('tabSwitches', 0))
        
        # Device environment factors (5)
        device_type = str(data.get('deviceType', 'Mobile Device'))
        screen_width = float(data.get('screenWidth', 390))
        screen_height = float(data.get('screenHeight', 844))
        device_orientation = str(data.get('deviceOrientation', 'portrait'))
        timezone_offset = float(data.get('timezoneOffset', 330))
        locale = str(data.get('locale', 'en-IN'))
        
        # Interaction density (1)
        interaction_density = float(data.get('interactionDensity', 1.8))
        
        # ============ FACTOR ANALYSIS ============
        
        # 1. Typing Speed (WPM)
        status = self.determine_status(typing_wpm, 30, 70)
        risk_contribution = self.calculate_risk_contribution(status)
        risk_score += risk_contribution
        factors.append({
            'id': 'typing_wpm',
            'name': 'Typing Speed (WPM)',
            'value': f'{typing_wpm:.0f} WPM',
            'status': status,
            'reason': f'Typing speed at {typing_wpm:.0f} WPM - {"natural rhythm" if status == "normal" else "suspicious pattern"}',
            'threshold': {'min': 30, 'max': 70}
        })
        
        # 2. Typing Speed (WPS)
        status = self.determine_status(typing_wps, 0.5, 2.0)
        risk_contribution = self.calculate_risk_contribution(status)
        risk_score += risk_contribution
        factors.append({
            'id': 'typing_wps',
            'name': 'Typing Speed (WPS)',
            'value': f'{typing_wps:.2f} WPS',
            'status': status,
            'reason': f'Word input rate {typing_wps:.2f} words/sec - {"consistent typing" if status == "normal" else "irregular pattern"}',
            'threshold': {'min': 0.5, 'max': 2.0}
        })
        
        # 3. Characters Per Second (CPS)
        status = self.determine_status(typing_cps, 2, 5)
        risk_contribution = self.calculate_risk_contribution(status)
        risk_score += risk_contribution
        factors.append({
            'id': 'typing_cps',
            'name': 'Characters Per Second (CPS)',
            'value': f'{typing_cps:.1f} CPS',
            'status': status,
            'reason': f'Character input rate {typing_cps:.1f} chars/sec - {"human-like speed" if status == "normal" else "robotic pattern"}',
            'threshold': {'min': 2, 'max': 5}
        })
        
        # 4. Keystroke Interval (ms)
        status = self.determine_status(keystroke_interval, 80, 300)
        risk_contribution = self.calculate_risk_contribution(status)
        risk_score += risk_contribution
        factors.append({
            'id': 'keystroke_interval',
            'name': 'Keystroke Interval (ms)',
            'value': f'{keystroke_interval:.0f} ms',
            'status': status,
            'reason': f'Time between keys: {keystroke_interval:.0f}ms - {"natural rhythm" if status == "normal" else "irregular intervals"}',
            'threshold': {'min': 80, 'max': 300}
        })
        
        # 5. Field Focus Time (seconds)
        status = self.determine_status(field_focus_time, 2, 10)
        risk_contribution = self.calculate_risk_contribution(status)
        risk_score += risk_contribution
        factors.append({
            'id': 'field_focus',
            'name': 'Field Focus Time (seconds)',
            'value': f'{field_focus_time:.1f} sec',
            'status': status,
            'reason': f'Focus duration {field_focus_time:.1f}s on amount field - {"normal focus" if status == "normal" else "unusual behavior"}',
            'threshold': {'min': 2, 'max': 10}
        })
        
        # 6. Total Dwell Time (seconds)
        total_dwell_time = field_focus_time + float(data.get('totalDwellTime', 5))
        status = self.determine_status(total_dwell_time, 5, 30)
        risk_contribution = self.calculate_risk_contribution(status)
        risk_score += risk_contribution
        factors.append({
            'id': 'dwell_time',
            'name': 'Total Dwell Time (seconds)',
            'value': f'{total_dwell_time:.1f} sec',
            'status': status,
            'reason': f'Total interaction time {total_dwell_time:.1f}s - {"natural duration" if status == "normal" else "suspicious timing"}',
            'threshold': {'min': 5, 'max': 30}
        })
        
        # 7. Mouse Speed (px/sec)
        mouse_speed = float(data.get('mouseSpeed', 400))
        status = self.determine_status(mouse_speed, 200, 1000)
        risk_contribution = self.calculate_risk_contribution(status)
        risk_score += risk_contribution
        factors.append({
            'id': 'mouse_speed',
            'name': 'Mouse Speed (px/sec)',
            'value': f'{mouse_speed:.0f} px/sec',
            'status': status,
            'reason': f'Cursor movement speed {mouse_speed:.0f} px/sec - {"natural movement" if status == "normal" else "suspicious pattern"}',
            'threshold': {'min': 200, 'max': 1000}
        })
        
        # 8. Mouse/Touch Path Smoothness
        status = self.determine_status(touch_path_smoothness, 70, 100)
        risk_contribution = self.calculate_risk_contribution(status)
        risk_score += risk_contribution
        factors.append({
            'id': 'mouse_curvature',
            'name': 'Touch Path Smoothness',
            'value': f'{touch_path_smoothness:.0f}/100',
            'status': status,
            'reason': f'Path smoothness score {touch_path_smoothness:.0f}/100 - {"curved natural path" if status == "normal" else "straight robotic path"}',
            'threshold': {'min': 70, 'max': 100}
        })
        
        # 9. Scroll Speed (px/sec)
        status = self.determine_status(scroll_speed, 200, 500)
        risk_contribution = self.calculate_risk_contribution(status)
        risk_score += risk_contribution
        factors.append({
            'id': 'scroll_speed',
            'name': 'Scroll Speed (px/sec)',
            'value': f'{scroll_speed:.0f} px/sec',
            'status': status,
            'reason': f'Scrolling speed {scroll_speed:.0f} px/sec - {"smooth scrolling" if status == "normal" else "erratic scrolling"}',
            'threshold': {'min': 200, 'max': 500}
        })
        
        # 10. Scroll Distance
        scroll_events = float(data.get('scrollEventCount', 2))
        scroll_distance = float(data.get('scrollDistance', 500))
        status = 'normal' if 0 < scroll_events <= 5 else 'critical' if scroll_events == 0 else 'warning'
        risk_contribution = self.calculate_risk_contribution(status)
        risk_score += risk_contribution
        factors.append({
            'id': 'scroll_distance',
            'name': 'Scroll Distance (px)',
            'value': f'{scroll_distance:.0f} px ({scroll_events:.0f} events)',
            'status': status,
            'reason': f'{scroll_events:.0f} scroll events - {"focused browsing" if status == "normal" else "no scrolling detected (bot)"}',
            'threshold': {'min': 1, 'max': 5}
        })
        
        # 11. Click/Tap Delay (ms)
        status = self.determine_status(click_delay, 500, 3000)
        risk_contribution = self.calculate_risk_contribution(status)
        risk_score += risk_contribution
        factors.append({
            'id': 'click_delay',
            'name': 'Click Delay (ms)',
            'value': f'{click_delay:.0f} ms',
            'status': status,
            'reason': f'Delay to first click {click_delay:.0f}ms - {"human reaction time" if status == "normal" else "automation detected"}',
            'threshold': {'min': 500, 'max': 3000}
        })
        
        # 12. Click/Tap Interval (ms)
        status = self.determine_status(click_interval, 300, 2000)
        risk_contribution = self.calculate_risk_contribution(status)
        risk_score += risk_contribution
        factors.append({
            'id': 'click_interval',
            'name': 'Click Interval (ms)',
            'value': f'{click_interval:.0f} ms',
            'status': status,
            'reason': f'Time between clicks {click_interval:.0f}ms - {"natural pacing" if status == "normal" else "suspicious timing"}',
            'threshold': {'min': 300, 'max': 2000}
        })
        
        # 13. Tab Switches
        status = 'normal' if tab_switches <= 1 else 'warning' if tab_switches == 2 else 'critical'
        risk_contribution = self.calculate_risk_contribution(status)
        risk_score += risk_contribution
        factors.append({
            'id': 'tab_switches',
            'name': 'Tab Switches (count)',
            'value': f'{int(tab_switches)} switches',
            'status': status,
            'reason': f'{int(tab_switches)} tab switches - {"focused session" if status == "normal" else "user distraction/bot"}',
            'threshold': {'min': 0, 'max': 1}
        })
        
        # 14. Time Away from Tab
        time_away = float(data.get('timeAwayFromTab', 0))
        status = 'normal' if time_away < 5 else 'warning' if time_away < 15 else 'critical'
        risk_contribution = self.calculate_risk_contribution(status)
        risk_score += risk_contribution
        factors.append({
            'id': 'time_away',
            'name': 'Time Away (seconds)',
            'value': f'{time_away:.1f} sec',
            'status': status,
            'reason': f'Absence from page {time_away:.1f}s - {"continuous attention" if status == "normal" else "user distraction"}',
            'threshold': {'min': 0, 'max': 5}
        })
        
        # 15. Device Orientation Events
        orientation_events = float(data.get('deviceOrientationEvents', 0))
        status = 'critical' if orientation_events == 0 else 'normal' if orientation_events <= 3 else 'warning'
        risk_contribution = self.calculate_risk_contribution(status)
        risk_score += risk_contribution
        factors.append({
            'id': 'orientation_events',
            'name': 'Orientation Changes (count)',
            'value': f'{int(orientation_events)} changes',
            'status': status,
            'reason': f'{int(orientation_events)} orientation changes - {"natural device movement" if status == "normal" else "stationary device (emulator)"}',
            'threshold': {'min': 0, 'max': 3}
        })
        
        # 16. Device Orientation Speed
        orientation_speed = float(data.get('deviceOrientationSpeed', 0))
        status = 'normal' if orientation_speed <= 10 else 'warning'
        risk_contribution = self.calculate_risk_contribution(status)
        risk_score += risk_contribution
        factors.append({
            'id': 'orientation_speed',
            'name': 'Orientation Speed (°/sec)',
            'value': f'{orientation_speed:.1f}°/sec',
            'status': status,
            'reason': f'Device tilt speed {orientation_speed:.1f}°/sec - {"steady device" if status == "normal" else "erratic movement"}',
            'threshold': {'min': 0, 'max': 10}
        })
        
        # 17. Interaction Density
        status = self.determine_status(interaction_density, 1, 3)
        risk_contribution = self.calculate_risk_contribution(status)
        risk_score += risk_contribution
        factors.append({
            'id': 'interaction_density',
            'name': 'Interaction Density (int/sec)',
            'value': f'{interaction_density:.1f} int/sec',
            'status': status,
            'reason': f'{interaction_density:.1f} interactions/sec - {"natural human pace" if status == "normal" else "bot-like automation"}',
            'threshold': {'min': 1, 'max': 3}
        })
        
        # 18. Transaction Context Risk
        amount_risk = 0
        if amount > 50000:
            amount_risk = 15
        elif amount > 20000:
            amount_risk = 10
        elif amount > 5000:
            amount_risk = 5
        
        merchant_risk = self.merchant_risks.get(merchant_type, 0) * 5
        transaction_risk = amount_risk + merchant_risk
        
        status = 'critical' if transaction_risk > 15 else 'warning' if transaction_risk > 5 else 'normal'
        risk_contribution = self.calculate_risk_contribution(status)
        risk_score += risk_contribution
        
        factors.append({
            'id': 'transaction_risk',
            'name': 'Transaction Context Risk',
            'value': f'₹{amount:.0f} ({merchant_type.capitalize()})',
            'status': status,
            'reason': f'Amount ₹{amount:.0f} at {merchant_type.capitalize()} merchant - {"high-risk transaction" if status != "normal" else "typical transaction"}',
            'threshold': {'min': 0, 'max': 20}
        })
        
        # ============ FINAL DECISION ============
        
        # Normalize risk score to 0-100
        risk_score = min(100, max(0, int(risk_score)))
        
        # Determine decision
        is_fraudulent = risk_score > 50
        decision = 'BLOCKED' if is_fraudulent else 'APPROVED'
        
        # Calculate confidence (higher risk = higher confidence in decision)
        confidence = min(99, 75 + abs(risk_score - 50) // 2)
        
        # Processing time
        processing_time_ms = int((time.time() - start_time) * 1000)
        
        return {
            'decision': decision,
            'riskScore': risk_score,
            'confidence': confidence,
            'isFraudulent': is_fraudulent,
            'factors': factors,
            'timestamp': datetime.now().isoformat() + 'Z',
            'processingTime': f'{processing_time_ms}ms'
        }


# Flask routes
fraud_detector = FraudDetectionEngine()

@app.route('/api/analyze', methods=['POST', 'OPTIONS'])
def analyze():
    """Main API endpoint for fraud analysis."""
    if request.method == 'OPTIONS':
        return '', 204
    
    try:
        data = request.get_json(force=True)
        result = fraud_detector.analyze(data)
        return jsonify(result), 200
    except Exception as e:
        return jsonify({
            'error': str(e),
            'decision': 'ERROR',
            'message': 'Backend processing failed'
        }), 500

@app.route('/health', methods=['GET'])
def health():
    """Health check endpoint."""
    return jsonify({
        'status': 'FinShield API Active',
        'version': '1.0.0',
        'timestamp': datetime.now().isoformat() + 'Z'
    }), 200

if __name__ == '__main__':
    print('🚀 FinShield AI Fraud Detection API')
    print('📍 Running on: http://0.0.0.0:3000')
    print('📊 Endpoint: POST /api/analyze')
    print('💚 Health check: GET /health')
    print()
    app.run(host='0.0.0.0', port=3000, debug=True)