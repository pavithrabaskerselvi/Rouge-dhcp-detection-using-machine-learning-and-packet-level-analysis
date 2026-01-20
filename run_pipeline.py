#!/usr/bin/env python3
"""
Complete Pipeline Runner for Rogue DHCP Detection System
Runs the entire pipeline from data preprocessing to model training
"""

import os
import sys
import subprocess
import time
from pathlib import Path

def run_command(command, cwd=None, description=""):
    """Run a command and handle errors"""
    print(f"\n{'='*60}")
    print(f"Running: {description}")
    print(f"Command: {command}")
    print(f"Directory: {cwd or 'current'}")
    print(f"{'='*60}")
    
    try:
        result = subprocess.run(
            command, 
            shell=True, 
            cwd=cwd, 
            capture_output=True, 
            text=True,
            timeout=300  # 5 minute timeout
        )
        
        if result.stdout:
            print("STDOUT:")
            print(result.stdout)
        
        if result.stderr:
            print("STDERR:")
            print(result.stderr)
        
        if result.returncode != 0:
            print(f"❌ Command failed with return code {result.returncode}")
            return False
        else:
            print("✅ Command completed successfully")
            return True
            
    except subprocess.TimeoutExpired:
        print("❌ Command timed out")
        return False
    except Exception as e:
        print(f"❌ Error running command: {e}")
        return False

def check_dependencies():
    """Check if required dependencies are installed"""
    print("Checking dependencies...")
    
    # Map package names to import names
    package_imports = {
        'pandas': 'pandas',
        'numpy': 'numpy', 
        'scikit-learn': 'sklearn',
        'flask': 'flask',
        'scapy': 'scapy',
        'joblib': 'joblib'
    }
    
    missing_packages = []
    
    for package, import_name in package_imports.items():
        try:
            __import__(import_name)
            print(f"✅ {package} is installed")
        except ImportError:
            print(f"❌ {package} is missing")
            missing_packages.append(package)
    
    if missing_packages:
        print(f"\nMissing packages: {missing_packages}")
        print("Installing missing packages...")
        
        # Try to install missing packages
        for package in missing_packages:
            install_cmd = f"python -m pip install {package}"
            print(f"Installing {package}...")
            result = subprocess.run(install_cmd, shell=True, capture_output=True, text=True)
            if result.returncode == 0:
                print(f"✅ {package} installed successfully")
            else:
                print(f"❌ Failed to install {package}")
                print(result.stderr)
                return False
    
    return True

def create_directories():
    """Create necessary directories"""
    print("Creating directories...")
    
    directories = ['data', 'model']
    
    for directory in directories:
        Path(directory).mkdir(exist_ok=True)
        print(f"✅ Directory '{directory}' ready")
    
    return True

def create_sample_data():
    """Create sample DHCP packet data for testing"""
    print("Creating sample DHCP packet data...")
    
    sample_data = """timestamp,op_code,your_ip,server_ip,gateway_ip,transaction_id,src_mac,src_ip
2024-01-20 10:30:15,1,0.0.0.0,192.168.1.1,192.168.1.1,123456789,00:11:22:33:44:55,0.0.0.0
2024-01-20 10:30:16,2,192.168.1.100,192.168.1.1,192.168.1.1,123456789,00:11:22:33:44:55,192.168.1.1
2024-01-20 10:30:17,1,0.0.0.0,192.168.1.1,192.168.1.1,987654321,00:aa:bb:cc:dd:ee,0.0.0.0
2024-01-20 10:30:18,2,192.168.1.101,192.168.1.1,192.168.1.1,987654321,00:aa:bb:cc:dd:ee,192.168.1.1
2024-01-20 10:30:19,1,0.0.0.0,10.0.0.1,10.0.0.1,456789123,00:ff:ee:dd:cc:bb,0.0.0.0
2024-01-20 10:30:20,2,10.0.0.100,10.0.0.1,10.0.0.1,456789123,00:ff:ee:dd:cc:bb,10.0.0.1
2024-01-20 10:30:21,1,0.0.0.0,192.168.1.1,192.168.1.1,789123456,00:12:34:56:78:90,0.0.0.0
2024-01-20 10:30:22,2,192.168.1.102,192.168.1.1,192.168.1.1,789123456,00:12:34:56:78:90,192.168.1.1
2024-01-20 10:30:23,2,192.168.1.103,172.16.0.1,192.168.1.1,321654987,00:99:88:77:66:55,172.16.0.1
2024-01-20 10:30:24,1,0.0.0.0,192.168.1.1,192.168.1.1,654987321,00:ab:cd:ef:12:34,0.0.0.0
2024-01-20 10:30:25,2,192.168.1.104,192.168.1.1,192.168.1.1,654987321,00:ab:cd:ef:12:34,192.168.1.1
2024-01-20 10:30:26,1,0.0.0.0,192.168.1.1,192.168.1.1,147258369,00:11:aa:22:bb:33,0.0.0.0
2024-01-20 10:30:27,2,192.168.1.105,192.168.1.1,192.168.1.1,147258369,00:11:aa:22:bb:33,192.168.1.1
2024-01-20 10:30:28,2,10.0.0.101,10.0.0.2,10.0.0.1,258369147,00:cc:dd:ee:ff:00,10.0.0.2
2024-01-20 10:30:29,1,0.0.0.0,192.168.1.1,192.168.1.1,369147258,00:44:55:66:77:88,0.0.0.0
2024-01-20 10:30:30,2,192.168.1.106,192.168.1.1,192.168.1.1,369147258,00:44:55:66:77:88,192.168.1.1"""

    with open('data/dhcp_packets.csv', 'w') as f:
        f.write(sample_data)
    
    print("✅ Sample DHCP packet data created")
    return True

def run_preprocessing():
    """Run data preprocessing"""
    return run_command(
        "python preprocess.py",
        cwd="preprocessing",
        description="Data Preprocessing"
    )

def run_feature_extraction():
    """Run feature extraction"""
    return run_command(
        "python feature_extraction.py",
        cwd="features",
        description="Feature Extraction"
    )

def run_model_training():
    """Run model training"""
    return run_command(
        "python train_model.py",
        cwd="model",
        description="Model Training"
    )

def verify_outputs():
    """Verify that all expected output files exist"""
    print("Verifying pipeline outputs...")
    
    expected_files = [
        'data/dhcp_packets.csv',
        'data/clean_data.csv',
        'data/labeled_data.csv',
        'data/features.csv',
        'model/dhcp_model.pkl',
        'model/feature_extractor.pkl'
    ]
    
    all_exist = True
    
    for file_path in expected_files:
        if os.path.exists(file_path):
            size = os.path.getsize(file_path)
            print(f"✅ {file_path} ({size} bytes)")
        else:
            print(f"❌ {file_path} (missing)")
            all_exist = False
    
    return all_exist

def main():
    """Run the complete pipeline"""
    print("🚀 Starting Rogue DHCP Detection Pipeline")
    print("=" * 60)
    
    start_time = time.time()
    
    # Step 1: Check dependencies
    if not check_dependencies():
        print("❌ Dependency check failed. Please install required packages.")
        return False
    
    # Step 2: Create directories
    if not create_directories():
        print("❌ Failed to create directories")
        return False
    
    # Step 3: Create sample data (if no data exists)
    if not os.path.exists('data/dhcp_packets.csv'):
        if not create_sample_data():
            print("❌ Failed to create sample data")
            return False
    else:
        print("✅ Using existing DHCP packet data")
    
    # Step 4: Run preprocessing
    if not run_preprocessing():
        print("❌ Preprocessing failed")
        return False
    
    # Step 5: Run feature extraction
    if not run_feature_extraction():
        print("❌ Feature extraction failed")
        return False
    
    # Step 6: Run model training
    if not run_model_training():
        print("❌ Model training failed")
        return False
    
    # Step 7: Verify outputs
    if not verify_outputs():
        print("❌ Output verification failed")
        return False
    
    # Success!
    end_time = time.time()
    duration = end_time - start_time
    
    print("\n" + "=" * 60)
    print("🎉 Pipeline completed successfully!")
    print(f"⏱️  Total time: {duration:.2f} seconds")
    print("=" * 60)
    
    print("\nNext steps:")
    print("1. Start the web application:")
    print("   cd app && python app.py")
    print("2. Open your browser to: http://localhost:5000")
    print("3. For real packet capture (requires admin privileges):")
    print("   cd capture && sudo python packet_capture.py")
    
    return True

if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)