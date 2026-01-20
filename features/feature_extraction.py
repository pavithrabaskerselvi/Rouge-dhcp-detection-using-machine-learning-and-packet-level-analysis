#!/usr/bin/env python3
"""
Feature Extraction Module
Extracts relevant features from preprocessed DHCP data for ML model
"""

import pandas as pd
import numpy as np
from sklearn.preprocessing import LabelEncoder, StandardScaler
import joblib
import os

class DHCPFeatureExtractor:
    def __init__(self):
        self.label_encoders = {}
        self.scaler = StandardScaler()
        self.feature_columns = []
    
    def extract_features(self, df):
        """
        Extract features from preprocessed DHCP data
        """
        if df is None or df.empty:
            print("No data provided for feature extraction")
            return None
        
        print("Extracting features...")
        
        # Create feature DataFrame
        features_df = pd.DataFrame()
        
        # Basic DHCP features
        features_df['op_code'] = df['op_code']
        features_df['transaction_id'] = df['transaction_id']
        
        # Time-based features
        features_df['hour'] = df['hour']
        features_df['day_of_week'] = df['day_of_week']
        
        # IP address features
        features_df['server_ip_int'] = df['server_ip_int']
        features_df['src_ip_int'] = df['src_ip_int']
        
        # Transaction ID patterns
        features_df['xid_high_byte'] = df['xid_high_byte']
        features_df['xid_pattern'] = df['xid_pattern']
        
        # MAC address vendor encoding
        if 'mac_vendor' not in self.label_encoders:
            self.label_encoders['mac_vendor'] = LabelEncoder()
            features_df['mac_vendor_encoded'] = self.label_encoders['mac_vendor'].fit_transform(df['mac_vendor'])
        else:
            # Handle unseen vendors during prediction
            known_vendors = set(self.label_encoders['mac_vendor'].classes_)
            mac_vendors = df['mac_vendor'].apply(lambda x: x if x in known_vendors else 'unknown')
            features_df['mac_vendor_encoded'] = self.label_encoders['mac_vendor'].transform(mac_vendors)
        
        # Statistical features (packet frequency analysis)
        features_df = self._add_statistical_features(features_df, df)
        
        # Network behavior features
        features_df = self._add_network_features(features_df, df)
        
        self.feature_columns = features_df.columns.tolist()
        print(f"Extracted {len(self.feature_columns)} features: {self.feature_columns}")
        
        return features_df
    
    def _add_statistical_features(self, features_df, original_df):
        """Add statistical features based on packet patterns"""
        
        # Transaction ID entropy (measure of randomness)
        features_df['xid_entropy'] = original_df['transaction_id'].apply(
            lambda x: bin(x).count('1') / 32.0  # Bit density
        )
        
        # Time gap features (requires sorted data)
        if len(original_df) > 1:
            # Ensure timestamp is datetime
            timestamps = pd.to_datetime(original_df['timestamp'])
            time_diffs = timestamps.diff().dt.total_seconds().fillna(0)
            features_df['time_gap'] = time_diffs
            features_df['time_gap_log'] = np.log1p(time_diffs)  # Log transform for skewed data
        else:
            features_df['time_gap'] = 0
            features_df['time_gap_log'] = 0
        
        return features_df
    
    def _add_network_features(self, features_df, original_df):
        """Add network-specific behavioral features"""
        
        # Server IP consistency (0 if server IP is 0.0.0.0, 1 otherwise)
        features_df['has_server_ip'] = (original_df['server_ip'] != '0.0.0.0').astype(int)
        
        # Gateway IP presence
        features_df['has_gateway_ip'] = (original_df['gateway_ip'] != '0.0.0.0').astype(int)
        
        # IP address class (A, B, C classification)
        def get_ip_class(ip_int):
            if ip_int == 0:
                return 0
            first_octet = (ip_int >> 24) & 0xFF
            if first_octet < 128:
                return 1  # Class A
            elif first_octet < 192:
                return 2  # Class B
            else:
                return 3  # Class C
        
        features_df['src_ip_class'] = original_df['src_ip_int'].apply(get_ip_class)
        features_df['server_ip_class'] = original_df['server_ip_int'].apply(get_ip_class)
        
        return features_df
    
    def normalize_features(self, features_df, fit=True):
        """
        Normalize numerical features using StandardScaler
        """
        if features_df is None or features_df.empty:
            return None
        
        # Select numerical columns for scaling
        numerical_cols = features_df.select_dtypes(include=[np.number]).columns
        
        if fit:
            # Fit and transform (for training data)
            features_df[numerical_cols] = self.scaler.fit_transform(features_df[numerical_cols])
            print("Features normalized (fitted)")
        else:
            # Transform only (for prediction data)
            features_df[numerical_cols] = self.scaler.transform(features_df[numerical_cols])
            print("Features normalized (transformed)")
        
        return features_df
    
    def save_feature_extractor(self, path="../model/feature_extractor.pkl"):
        """Save the feature extractor for later use"""
        extractor_data = {
            'label_encoders': self.label_encoders,
            'scaler': self.scaler,
            'feature_columns': self.feature_columns
        }
        
        os.makedirs(os.path.dirname(path), exist_ok=True)
        joblib.dump(extractor_data, path)
        print(f"Feature extractor saved to {path}")
    
    def load_feature_extractor(self, path="../model/feature_extractor.pkl"):
        """Load a previously saved feature extractor"""
        try:
            extractor_data = joblib.load(path)
            self.label_encoders = extractor_data['label_encoders']
            self.scaler = extractor_data['scaler']
            self.feature_columns = extractor_data['feature_columns']
            print(f"Feature extractor loaded from {path}")
            return True
        except FileNotFoundError:
            print(f"Feature extractor file {path} not found")
            return False
        except Exception as e:
            print(f"Error loading feature extractor: {e}")
            return False

def extract_features_pipeline(input_file="../data/clean_data.csv", 
                            output_file="../data/features.csv",
                            save_extractor=True):
    """
    Complete feature extraction pipeline
    """
    print("Starting feature extraction pipeline...")
    
    # Load preprocessed data
    try:
        df = pd.read_csv(input_file)
        print(f"Loaded {len(df)} preprocessed records")
    except FileNotFoundError:
        print(f"File {input_file} not found. Please run preprocessing first.")
        return None
    except Exception as e:
        print(f"Error loading data: {e}")
        return None
    
    # Initialize feature extractor
    extractor = DHCPFeatureExtractor()
    
    # Extract features
    features_df = extractor.extract_features(df)
    if features_df is None:
        return None
    
    # Normalize features
    features_df = extractor.normalize_features(features_df, fit=True)
    if features_df is None:
        return None
    
    # Save features
    features_df.to_csv(output_file, index=False)
    print(f"Features saved to {output_file}")
    
    # Save feature extractor
    if save_extractor:
        extractor.save_feature_extractor()
    
    return features_df, extractor

if __name__ == "__main__":
    # Run feature extraction pipeline
    result = extract_features_pipeline()
    
    if result is not None:
        features_df, extractor = result
        print("\nFeature extraction completed successfully!")
        print(f"Features shape: {features_df.shape}")
        print("\nFeature summary:")
        print(features_df.describe())
    else:
        print("Feature extraction failed!")