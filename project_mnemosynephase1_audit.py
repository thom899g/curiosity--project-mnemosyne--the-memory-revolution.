"""
PHASE 1: Forensic System Audit & Optimization Framework
Objective: Audit running processes, identify non-essential services, and prepare for optimization
Architecture Choice: Using psutil for system introspection with robust fallback handling
"""

import os
import sys
import time
import logging
import json
from datetime import datetime
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, asdict
import psutil
from firebase_admin import firestore, initialize_app, credentials
import firebase_admin

# Configure structured logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@dataclass
class ProcessAuditResult:
    """Structured audit result for each process"""
    pid: int
    name: str
    memory_mb: float
    cpu_percent: float
    essential: bool
    optimization_target: str  # 'keep', 'kill', 'rewrite'
    rewrite_language: Optional[str] = None  # 'rust', 'go', or None
    
    def to_dict(self) -> Dict:
        return asdict(self)

class SystemAuditor:
    """Production-grade system auditor with edge case handling"""
    
    # Essential processes that must never be killed
    ESSENTIAL_PROCESSES = {
        'systemd', 'init', 'kernel', 'sshd', 'firebase', 
        'python', 'node', 'docker', 'postgres', 'redis'
    }
    
    # Processes that are candidates for Rust/Go rewrite
    REWRITE_CANDIDATES = {
        'python': {'target': 'rust', 'threshold_mb': 100},
        'node': {'target': 'go', 'threshold_mb': 200},
        'java': {'target': 'rust', 'threshold_mb': 500}
    }
    
    def __init__(self, firestore_client=None):
        """Initialize auditor with Firebase integration"""
        self.firestore_client = firestore_client
        self.audit_results: List[ProcessAuditResult] = []
        self.total_memory_reclaimed = 0.0
        
        # Initialize Firebase if not provided
        if not self.firestore_client:
            try:
                if not firebase_admin._apps:
                    # Use service account from environment
                    cred = credentials.Certificate(
                        os.getenv('FIREBASE_SERVICE_ACCOUNT', 'firebase-key.json')
                    )
                    initialize_app(cred)
                self.firestore_client = firestore.client()
                logger.info("Firebase Firestore initialized successfully")
            except Exception as e:
                logger.warning(f"Firebase initialization failed: {e}. Using local mode.")
    
    def is_essential_process(self, process_name: str) -> bool:
        """Determine if a process is essential with edge case handling"""
        if not process_name:
            return False
            
        process_name_lower = process_name.lower()
        
        # Check against essential list
        for essential in self.ESSENTIAL_PROCESSES:
            if essential in process_name_lower:
                return True
        
        # Check if it's a system process (running as root)
        try:
            proc = psutil.Process()
            if proc.uids().real == 0:  # Running as root