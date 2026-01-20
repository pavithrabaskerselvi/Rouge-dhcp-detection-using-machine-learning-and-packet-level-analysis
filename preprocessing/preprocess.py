#!/usr/bin/env python3
"""
Data Preprocessing Module
Cleans and prepares DHCP packet data for feature extraction
"""

import pandas as pd
import numpy as np
from datetime import datetime
import os

def load_dhcp_data(file_path="../data/dhcp_packets.csv"):
    """Load DHCP packet data from CSV"""
    try:
        df = pd.read_csv(file_path)
        print(f"Loaded {len(df)} DHCP packets")
        return df
    except FileNotFoundError:
        print(f"File {file_path} not found. Please run packet capture first.")
        return None
    except Exception as e:
        print(f"Error loading data: {e}")
        return None

def clean_data(df):
    """
    Clean and preprocess the DHCP data
    """
    if df is None or df.empty:
        return None
    
    print("Cleaning data...")
    
    # Handle missing values
    df['your_ip'] = df['your_ip'].fillna('0.0.0.0')
    df['server_ip'] = df['server_ip'].fillna('0.0.0.0')
    df['gateway_ip'] = df['gateway_ip'].fillna('0.0.0.0')
    df['src_mac'] = df['src_mac'].fillna('00:00:00:00:00:00')
    df['src_ip'] = df['src_ip'].fillna('0.0.0.0')
    
    # Convert timestamp to datetime
    df['timestamp'] = pd.to_datetime(df['timestamp'])
    
    # Remove duplicates based on transaction_id and timestamp
    df = df.drop_duplicates(subset=['transaction_id', 'timestamp'])
    
    # Sort by timestamp
    df = df.sort_values('timestamp')
    
    print(f"Data cleaned. {len(df)} packets remaining after cleaning.")
    return df

def add_derived_features(df):
    """
    Add derived features for better detection
    """
    if df is None or df.empty:
        return None
    
    print("Adding derived features...")
    
    # Time-based features
    df['hour'] = df['timestamp'].dt.hour
    df['day_of_week'] = df['timestamp'].dt.dayofweek
    
    # IP address features (convert to numeric for analysis)
    def ip_to_int(ip_str):
        try:
            parts = ip_str.split('.')
            return sum(int(part) << (8 * (3 - i)) for i, part in enumerate(parts))
        except:
            return 0
    
    df['server_ip_int'] = df['server_ip'].apply(ip_to_int)
    df['src_ip_int'] = df['src_ip'].apply(ip_to_int)
    
    # MAC address features
    def mac_vendor_code(mac_str):
        """Extract vendor code from MAC address (first 3 octets)"""
        try:
            return mac_str.replace(':', '')[:6]
        except:
            return '000000'
    
    df['mac_vendor'] = df['src_mac'].apply(mac_vendor_code)
    
    # Transaction ID patterns
    df['xid_high_byte'] = df['transaction_id'].apply(lambda x: (x >> 24) & 0xFF)
    df['xid_pattern'] = df['transaction_id'].apply(lambda x: x % 256)
    
    return df

def create_sample_labels(df, output_path="../data/labeled_data.csv"):
    """
    Create sample labels for training (in real scenario, these would be manually labeled)
    This is a simplified labeling strategy for demonstration
    """
    if df is None or df.empty:
        return None
    
    print("Creating sample labels...")
    
    # Simple heuristic labeling (replace with actual labeled data)
    labels = []
    
    for _, row in df.iterrows():
        # Heuristic: Mark as rogue if unusual patterns detected
        is_rogue = 0
        
        # Check for suspicious patterns
        if row['op_code'] not in [1, 2]:  # Normal DHCP operations
            is_rogue = 1
        elif row['server_ip'] == '0.0.0.0' and row['op_code'] == 2:  # DHCP offer with no server IP
            is_rogue = 1
        elif row['hour'] < 6 or row['hour'] > 22:  # Unusual hours (simple heuristic)
            is_rogue = 1
        elif '172.16.0.1' in row['server_ip']:  # Different subnet server (suspicious)
            is_rogue = 1
        elif '10.0.0.2' in row['server_ip']:  # Another suspicious server
            is_rogue = 1
        
        labels.append(is_rogue)
    
    # Create labels DataFrame
    labels_df = pd.DataFrame({
        'transaction_id': df['transaction_id'],
        'timestamp': df['timestamp'],
        'label': labels
    })
    
    # Save labels
    labels_df.to_csv(output_path, index=False)
    print(f"Sample labels created and saved to {output_path}")
    
    rogue_count = sum(labels)
    print(f"Labeled {rogue_count} packets as rogue out of {len(labels)} total packets")
    
    return labels_df

def preprocess_pipeline(input_file="../data/dhcp_packets.csv", 
                       output_file="../data/clean_data.csv"):
    """
    Complete preprocessing pipeline
    """
    print("Starting preprocessing pipeline...")
    
    # Load data
    df = load_dhcp_data(input_file)
    if df is None:
        return None
    
    # Clean data
    df = clean_data(df)
    if df is None:
        return None
    
    # Add derived features
    df = add_derived_features(df)
    if df is None:
        return None
    
    # Create sample labels
    create_sample_labels(df)
    
    # Save cleaned data
    df.to_csv(output_file, index=False)
    print(f"Preprocessed data saved to {output_file}")
    
    return df

if __name__ == "__main__":
    # Run preprocessing pipeline
    result = preprocess_pipeline()
    
    if result is not None:
        print("\nPreprocessing completed successfully!")
        print(f"Dataset shape: {result.shape}")
        print("\nColumn summary:")
        print(result.info())
    else:
        print("Preprocessing failed!")