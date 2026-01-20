#!/usr/bin/env python3
"""
Flask Web Application for Rogue DHCP Detection
Provides web interface for real-time DHCP analysis and monitoring
"""

from flask import Flask, render_template, request, jsonify, flash, redirect, url_for
import joblib
import pandas as pd
import numpy as np
import os
import sys
from datetime import datetime, timedelta
import json

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from features.feature_extraction import DHCPFeatureExtractor

app = Flask(__name__)
app.secret_key = 'dhcp_detection_secret_key_2024'

class DHCPDetectionApp:
    def __init__(self):
        self.model = None
        self.feature_extractor = None
        self.model_loaded = False
        self.load_model()
    
    def load_model(self):
        """Load the trained model and feature extractor"""
        try:
            # Load model
            model_path = "../model/dhcp_model.pkl"
            if os.path.exists(model_path):
                model_data = joblib.load(model_path)
                self.model = model_data['model']
                print("Model loaded successfully")
            else:
                print(f"Model file {model_path} not found")
                return False
            
            # Load feature extractor
            extractor_path = "../model/feature_extractor.pkl"
            self.feature_extractor = DHCPFeatureExtractor()
            if self.feature_extractor.load_feature_extractor(extractor_path):
                print("Feature extractor loaded successfully")
            else:
                print("Feature extractor not found, using default")
            
            self.model_loaded = True
            return True
            
        except Exception as e:
            print(f"Error loading model: {e}")
            self.model_loaded = False
            return False
    
    def predict_single_packet(self, packet_data):
        """Predict if a single DHCP packet is rogue"""
        if not self.model_loaded:
            return None, "Model not loaded"
        
        try:
            # Create DataFrame from packet data
            df = pd.DataFrame([packet_data])
            
            # Add required derived features
            df['hour'] = datetime.now().hour
            df['day_of_week'] = datetime.now().weekday()
            
            # Convert IP addresses to integers
            def ip_to_int(ip_str):
                try:
                    parts = ip_str.split('.')
                    return sum(int(part) << (8 * (3 - i)) for i, part in enumerate(parts))
                except:
                    return 0
            
            df['server_ip_int'] = df['server_ip'].apply(ip_to_int)
            df['src_ip_int'] = df['src_ip'].apply(ip_to_int)
            
            # MAC vendor code
            df['mac_vendor'] = df['src_mac'].apply(lambda x: x.replace(':', '')[:6])
            
            # Transaction ID patterns
            df['xid_high_byte'] = (df['transaction_id'] >> 24) & 0xFF
            df['xid_pattern'] = df['transaction_id'] % 256
            
            # Extract features using the feature extractor
            if self.feature_extractor:
                features_df = self.feature_extractor.extract_features(df)
                features_df = self.feature_extractor.normalize_features(features_df, fit=False)
            else:
                # Fallback to basic features
                features_df = df[['op_code', 'transaction_id']]
            
            # Make prediction
            prediction = self.model.predict(features_df)[0]
            probability = self.model.predict_proba(features_df)[0]
            
            return {
                'prediction': int(prediction),
                'probability_rogue': float(probability[1]),
                'probability_legitimate': float(probability[0]),
                'confidence': float(max(probability))
            }, None
            
        except Exception as e:
            return None, f"Prediction error: {str(e)}"
    
    def get_recent_packets(self, limit=50):
        """Get recent DHCP packets from the data file"""
        try:
            data_path = "../data/dhcp_packets.csv"
            if not os.path.exists(data_path):
                return []
            
            df = pd.read_csv(data_path)
            if df.empty:
                return []
            
            # Get most recent packets
            df = df.tail(limit)
            
            # Convert to list of dictionaries
            packets = []
            for _, row in df.iterrows():
                packets.append({
                    'timestamp': row['timestamp'],
                    'op_code': row['op_code'],
                    'transaction_id': row['transaction_id'],
                    'server_ip': row['server_ip'],
                    'src_ip': row['src_ip'],
                    'src_mac': row['src_mac']
                })
            
            return packets
            
        except Exception as e:
            print(f"Error reading recent packets: {e}")
            return []

# Initialize the detection app
detection_app = DHCPDetectionApp()

@app.route('/')
def dashboard():
    """Main dashboard page"""
    recent_packets = detection_app.get_recent_packets(10)
    return render_template('dashboard.html', 
                         recent_packets=recent_packets,
                         model_loaded=detection_app.model_loaded)

@app.route('/analyze', methods=['POST'])
def analyze_packet():
    """Analyze a single DHCP packet"""
    try:
        # Get form data
        packet_data = {
            'op_code': int(request.form.get('op_code', 1)),
            'transaction_id': int(request.form.get('transaction_id', 0)),
            'server_ip': request.form.get('server_ip', '0.0.0.0'),
            'src_ip': request.form.get('src_ip', '0.0.0.0'),
            'src_mac': request.form.get('src_mac', '00:00:00:00:00:00'),
            'your_ip': request.form.get('your_ip', '0.0.0.0'),
            'gateway_ip': request.form.get('gateway_ip', '0.0.0.0')
        }
        
        # Make prediction
        result, error = detection_app.predict_single_packet(packet_data)
        
        if error:
            flash(f"Analysis failed: {error}", 'error')
            return redirect(url_for('dashboard'))
        
        # Determine result message
        if result['prediction'] == 1:
            message = f"🚨 Rogue DHCP Detected (Confidence: {result['confidence']:.2%})"
            alert_class = 'alert-danger'
        else:
            message = f"✅ Legitimate DHCP (Confidence: {result['confidence']:.2%})"
            alert_class = 'alert-success'
        
        flash(message, alert_class)
        
        # Store result for display
        session_result = {
            'packet_data': packet_data,
            'result': result,
            'message': message,
            'alert_class': alert_class
        }
        
        return render_template('dashboard.html', 
                             analysis_result=session_result,
                             recent_packets=detection_app.get_recent_packets(10),
                             model_loaded=detection_app.model_loaded)
        
    except Exception as e:
        flash(f"Analysis error: {str(e)}", 'error')
        return redirect(url_for('dashboard'))

@app.route('/api/analyze', methods=['POST'])
def api_analyze():
    """API endpoint for packet analysis"""
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        # Make prediction
        result, error = detection_app.predict_single_packet(data)
        
        if error:
            return jsonify({'error': error}), 500
        
        return jsonify({
            'success': True,
            'prediction': result['prediction'],
            'is_rogue': result['prediction'] == 1,
            'confidence': result['confidence'],
            'probabilities': {
                'rogue': result['probability_rogue'],
                'legitimate': result['probability_legitimate']
            }
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/recent_packets')
def api_recent_packets():
    """API endpoint to get recent packets"""
    try:
        limit = request.args.get('limit', 50, type=int)
        packets = detection_app.get_recent_packets(limit)
        return jsonify({'packets': packets})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/monitoring')
def monitoring():
    """Real-time monitoring page"""
    return render_template('monitoring.html', model_loaded=detection_app.model_loaded)

@app.route('/about')
def about():
    """About page with system information"""
    model_info = {}
    if detection_app.model_loaded and hasattr(detection_app.model, 'feature_importances_'):
        # Get model information
        model_info = {
            'n_features': len(detection_app.model.feature_importances_),
            'n_estimators': getattr(detection_app.model, 'n_estimators', 'N/A'),
            'model_type': type(detection_app.model).__name__
        }
    
    return render_template('about.html', 
                         model_loaded=detection_app.model_loaded,
                         model_info=model_info)

if __name__ == '__main__':
    print("Starting DHCP Rogue Detection Web Application...")
    print(f"Model loaded: {detection_app.model_loaded}")
    
    # Run the Flask app
    app.run(debug=True, host='0.0.0.0', port=5000)