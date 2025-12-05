#!/usr/bin/env python3
"""
Minimal Real-time Ransomware Detector
Monitors ./test_ransom_dir for mass suspicious file creation
"""

import os
import time
import sys
from collections import deque
import signal

# Config
TARGET_DIR = "./test_ransom_dir"
THRESHOLD = 40  # Alert after 40 suspicious files
TIME_WINDOW = 5  # Within 5 seconds
SUSPICIOUS_EXTS = {'.encrypted', '.locked', '.crypt', '.ransom'}

class MinimalDetector:
    def __init__(self):
        self.detected_files = deque(maxlen=100)
        self.running = True
        signal.signal(signal.SIGINT, self.stop)
        
        print(f"Monitoring: {TARGET_DIR}")
        print(f"Alert: {THRESHOLD}+ suspicious files in {TIME_WINDOW}s")
        print("Press Ctrl+C to stop\n")
    
    def stop(self, sig, frame):
        print("\nStopped")
        self.running = False
        sys.exit(0)
    
    def is_suspicious(self, filename):
        return any(filename.lower().endswith(ext) for ext in SUSPICIOUS_EXTS)
    
    def scan_once(self):
        """Check for new suspicious files"""
        if not os.path.exists(TARGET_DIR):
            return 0
        
        count = 0
        for file in os.listdir(TARGET_DIR):
            if self.is_suspicious(file):
                count += 1
        
        return count
    
    def monitor(self):
        """Main monitoring loop"""
        last_count = self.scan_once()
        
        while self.running:
            time.sleep(0.5)  # Check every 500ms
            
            current_count = self.scan_once()
            new_files = current_count - last_count
            
            if new_files > 0:
                current_time = time.time()
                self.detected_files.extend([current_time] * new_files)
                
                # Remove old entries
                cutoff = current_time - TIME_WINDOW
                while self.detected_files and self.detected_files[0] < cutoff:
                    self.detected_files.popleft()
                
                # Check threshold
                recent_count = len(self.detected_files)
                if recent_count >= THRESHOLD:
                    self.alert(recent_count)
                    self.detected_files.clear()  # Reset after alert
                
                print(f"[{time.strftime('%H:%M:%S')}] +{new_files} suspicious files (Total recent: {recent_count})")
            
            last_count = current_count
    
    def alert(self, count):
        """Trigger alert"""
        print("\n" + "!" * 50)
        print(f"ALERT Condition: {count} suspicious files in {TIME_WINDOW} seconds!")
        print("Possible ransomware encryption in progress!")
        print("!" * 50 + "\n")

if __name__ == "__main__":
    os.makedirs(TARGET_DIR, exist_ok=True)
    detector = MinimalDetector()
    detector.monitor()