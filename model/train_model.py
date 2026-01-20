#!/usr/bin/env python3
"""
Model Training Module
Trains machine learning model for rogue DHCP detection
"""

import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split, cross_val_score, GridSearchCV
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score
import joblib
import os
from datetime import datetime

class DHCPRogueDetector:
    def __init__(self):
        self.model = None
        self.feature_columns = None
        self.training_metrics = {}
    
    def load_data(self, features_file="../data/features.csv", labels_file="../data/labeled_data.csv"):
        """Load features and labels for training"""
        try:
            # Load features
            X = pd.read_csv(features_file)
            print(f"Loaded features: {X.shape}")
            
            # Load labels
            labels_df = pd.read_csv(labels_file)
            y = labels_df['label']
            print(f"Loaded labels: {len(y)} samples")
            
            # Ensure alignment between features and labels
            if len(X) != len(y):
                print(f"Warning: Feature count ({len(X)}) != Label count ({len(y)})")
                min_len = min(len(X), len(y))
                X = X.iloc[:min_len]
                y = y.iloc[:min_len]
                print(f"Aligned to {min_len} samples")
            
            self.feature_columns = X.columns.tolist()
            
            # Check class distribution
            class_counts = y.value_counts()
            print(f"Class distribution: {dict(class_counts)}")
            
            return X, y
            
        except FileNotFoundError as e:
            print(f"File not found: {e}")
            return None, None
        except Exception as e:
            print(f"Error loading data: {e}")
            return None, None
    
    def train_model(self, X, y, test_size=0.2, random_state=42):
        """Train the rogue DHCP detection model"""
        if X is None or y is None:
            print("No data provided for training")
            return False
        
        print("Training rogue DHCP detection model...")
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, random_state=random_state, stratify=y
        )
        
        print(f"Training set: {X_train.shape}, Test set: {X_test.shape}")
        
        # Initialize model with balanced class weights
        self.model = RandomForestClassifier(
            n_estimators=100,
            max_depth=10,
            min_samples_split=5,
            min_samples_leaf=2,
            class_weight='balanced',  # Handle class imbalance
            random_state=random_state,
            n_jobs=-1
        )
        
        # Train model
        self.model.fit(X_train, y_train)
        
        # Evaluate model
        self._evaluate_model(X_train, X_test, y_train, y_test)
        
        return True
    
    def _evaluate_model(self, X_train, X_test, y_train, y_test):
        """Evaluate model performance"""
        print("\nEvaluating model performance...")
        
        # Training accuracy
        train_score = self.model.score(X_train, y_train)
        test_score = self.model.score(X_test, y_test)
        
        print(f"Training Accuracy: {train_score:.4f}")
        print(f"Test Accuracy: {test_score:.4f}")
        
        # Predictions
        y_pred = self.model.predict(X_test)
        
        # Handle probability prediction for single class case
        try:
            y_pred_proba = self.model.predict_proba(X_test)
            if y_pred_proba.shape[1] > 1:
                y_pred_proba = y_pred_proba[:, 1]
            else:
                y_pred_proba = y_pred_proba[:, 0]
        except (IndexError, AttributeError):
            y_pred_proba = y_pred.astype(float)
        
        # Classification report
        print("\nClassification Report:")
        print(classification_report(y_test, y_pred))
        
        # Confusion matrix
        print("\nConfusion Matrix:")
        print(confusion_matrix(y_test, y_pred))
        
        # ROC AUC score
        try:
            if len(set(y_test)) > 1:  # Only compute AUC if we have both classes
                auc_score = roc_auc_score(y_test, y_pred_proba)
                print(f"\nROC AUC Score: {auc_score:.4f}")
            else:
                print("\nROC AUC Score: Cannot compute (single class in test set)")
                auc_score = None
        except ValueError:
            print("\nROC AUC Score: Cannot compute (single class in test set)")
            auc_score = None
        
        # Cross-validation
        cv_scores = cross_val_score(self.model, X_train, y_train, cv=5)
        print(f"\nCross-validation scores: {cv_scores}")
        print(f"Mean CV score: {cv_scores.mean():.4f} (+/- {cv_scores.std() * 2:.4f})")
        
        # Feature importance
        self._analyze_feature_importance()
        
        # Store metrics
        self.training_metrics = {
            'train_accuracy': train_score,
            'test_accuracy': test_score,
            'cv_mean': cv_scores.mean(),
            'cv_std': cv_scores.std(),
            'auc_score': auc_score,
            'training_date': datetime.now().isoformat()
        }
    
    def _analyze_feature_importance(self):
        """Analyze and display feature importance"""
        if self.model is None or self.feature_columns is None:
            return
        
        # Get feature importance
        importance = self.model.feature_importances_
        feature_importance = pd.DataFrame({
            'feature': self.feature_columns,
            'importance': importance
        }).sort_values('importance', ascending=False)
        
        print("\nTop 10 Most Important Features:")
        print(feature_importance.head(10))
        
        return feature_importance
    
    def hyperparameter_tuning(self, X, y):
        """Perform hyperparameter tuning using GridSearchCV"""
        print("Performing hyperparameter tuning...")
        
        param_grid = {
            'n_estimators': [50, 100, 200],
            'max_depth': [5, 10, 15, None],
            'min_samples_split': [2, 5, 10],
            'min_samples_leaf': [1, 2, 4]
        }
        
        rf = RandomForestClassifier(class_weight='balanced', random_state=42, n_jobs=-1)
        
        grid_search = GridSearchCV(
            rf, param_grid, cv=3, scoring='f1', n_jobs=-1, verbose=1
        )
        
        grid_search.fit(X, y)
        
        print(f"Best parameters: {grid_search.best_params_}")
        print(f"Best cross-validation score: {grid_search.best_score_:.4f}")
        
        self.model = grid_search.best_estimator_
        
        return grid_search.best_params_
    
    def predict(self, X):
        """Make predictions on new data"""
        if self.model is None:
            print("Model not trained yet")
            return None
        
        predictions = self.model.predict(X)
        probabilities = self.model.predict_proba(X)[:, 1]
        
        return predictions, probabilities
    
    def save_model(self, path="../model/dhcp_model.pkl"):
        """Save the trained model"""
        if self.model is None:
            print("No model to save")
            return False
        
        model_data = {
            'model': self.model,
            'feature_columns': self.feature_columns,
            'training_metrics': self.training_metrics
        }
        
        os.makedirs(os.path.dirname(path), exist_ok=True)
        joblib.dump(model_data, path)
        print(f"Model saved to {path}")
        
        return True
    
    def load_model(self, path="../model/dhcp_model.pkl"):
        """Load a previously trained model"""
        try:
            model_data = joblib.load(path)
            self.model = model_data['model']
            self.feature_columns = model_data['feature_columns']
            self.training_metrics = model_data.get('training_metrics', {})
            print(f"Model loaded from {path}")
            return True
        except FileNotFoundError:
            print(f"Model file {path} not found")
            return False
        except Exception as e:
            print(f"Error loading model: {e}")
            return False

def train_pipeline(tune_hyperparameters=False):
    """Complete model training pipeline"""
    print("Starting model training pipeline...")
    
    # Initialize detector
    detector = DHCPRogueDetector()
    
    # Load data
    X, y = detector.load_data()
    if X is None or y is None:
        print("Failed to load training data")
        return None
    
    # Hyperparameter tuning (optional)
    if tune_hyperparameters:
        detector.hyperparameter_tuning(X, y)
    
    # Train model
    success = detector.train_model(X, y)
    if not success:
        print("Model training failed")
        return None
    
    # Save model
    detector.save_model()
    
    return detector

if __name__ == "__main__":
    # Run training pipeline
    detector = train_pipeline(tune_hyperparameters=False)
    
    if detector is not None:
        print("\nModel training completed successfully!")
        print(f"Training metrics: {detector.training_metrics}")
    else:
        print("Model training failed!")