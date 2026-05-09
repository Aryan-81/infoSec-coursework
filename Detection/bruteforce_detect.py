import re
import datetime
import time
import os
from collections import defaultdict, deque

# --- Configuration ---
LOG_FILE = '/var/log/secure'
BRUTE_FORCE_THRESHOLD = 5
TIME_WINDOW_SECONDS = 60  # 1 minute
POLL_INTERVAL = 1  # Check every second

# Dictionary to store failed attempts per user: 
# { 'username': deque([timestamp1, timestamp2, ...]) }
failed_attempts = defaultdict(lambda: deque(maxlen=BRUTE_FORCE_THRESHOLD * 10))  # Increased maxlen

# Track whether we've already alerted for a user (to show initial alert vs continuing attempts)
alerted_users = {}

# Regex to match the relevant log lines from su or sshd
LOG_PATTERN = re.compile(
    r'(\w{3})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2}).*?(?:su|sshd).*?: authentication failure.*?user=(\w+)'
)

def parse_log_line(line, current_year):
    """Parse a single log line and return (timestamp, username) or None."""
    match = LOG_PATTERN.search(line)
    if not match:
        return None
    
    month, day, time_str, username = match.groups()
    
    # Convert log timestamp to a Python datetime object
    try:
        log_time_str = f"{month} {day} {current_year} {time_str}"
        log_timestamp = datetime.datetime.strptime(log_time_str, '%b %d %Y %H:%M:%S')
        return log_timestamp, username
    except ValueError:
        return None

def count_recent_attempts(username, current_time):
    """Count attempts within the time window for a user."""
    if username not in failed_attempts:
        return 0
    
    attempts = failed_attempts[username]
    cutoff_time = current_time - datetime.timedelta(seconds=TIME_WINDOW_SECONDS)
    
    # Count attempts within the window (from newest to oldest)
    recent_count = 0
    for attempt_time in reversed(attempts):
        if attempt_time >= cutoff_time:
            recent_count += 1
        else:
            break
    
    return recent_count

def cleanup_old_attempts(current_time):
    """Clean up attempts older than TIME_WINDOW_SECONDS and expired alerts."""
    cutoff_time = current_time - datetime.timedelta(seconds=TIME_WINDOW_SECONDS)
    
    for username in list(failed_attempts.keys()):
        # Remove old timestamps from deque
        while (failed_attempts[username] and 
               failed_attempts[username][0] < cutoff_time):
            failed_attempts[username].popleft()
        
        # Remove empty deques
        if not failed_attempts[username]:
            del failed_attempts[username]
            if username in alerted_users:
                del alerted_users[username]

def process_attempt(username, log_timestamp):
    """Process a single failed login attempt and check for alerts."""
    current_time = datetime.datetime.now()
    
    # Add current attempt to user's history
    if username not in failed_attempts:
        failed_attempts[username] = deque(maxlen=BRUTE_FORCE_THRESHOLD * 10)
    failed_attempts[username].append(log_timestamp)
    
    # Count recent attempts
    recent_count = count_recent_attempts(username, log_timestamp)
    
    # Check for brute force condition
    if recent_count >= BRUTE_FORCE_THRESHOLD:
        current_time_ts = time.time()
        
        # First alert or new spike after cooldown
        if username not in alerted_users:
            alerted_users[username] = {
                'first_alert_time': current_time_ts,
                'last_update_time': current_time_ts,
                'max_count': recent_count
            }
            
            # Initial alert
            print("\n" + "="*60)
            print(f"🚨 BRUTE-FORCE ALERT! 🚨")
            print(f"User: {username}")
            print(f"Time: {log_timestamp}")
            print(f"Failures in last {TIME_WINDOW_SECONDS}s: {recent_count}")
            print("="*60 + "\n")
            return True
        
        else:
            # Update existing alert if there are more attempts
            user_alert = alerted_users[username]
            
            # Only show update if:
            # 1. We have more attempts than before, AND
            # 2. It's been at least 5 seconds since last update (to avoid spam)
            if (recent_count > user_alert['max_count'] and 
                current_time_ts - user_alert['last_update_time'] >= 5):
                
                user_alert['max_count'] = recent_count
                user_alert['last_update_time'] = current_time_ts
                
                # Continuing attack alert
                print("\n" + "="*60)
                print(f"⚠️  ATTACK CONTINUES - INCREASING ATTEMPTS! ⚠️")
                print(f"User: {username}")
                print(f"Time: {log_timestamp}")
                print(f"Failures in last {TIME_WINDOW_SECONDS}s: {recent_count}")
                print(f"Total attempts tracked: {len(failed_attempts[username])}")
                print("="*60 + "\n")
                return True
    
    # Reset alert if attempts drop below threshold
    elif username in alerted_users and recent_count < BRUTE_FORCE_THRESHOLD:
        print(f"\n✅ Attack stopped for user: {username}")
        print(f"   Current attempts: {recent_count} (below threshold {BRUTE_FORCE_THRESHOLD})")
        print()
        del alerted_users[username]
    
    return False

def tail_live_logs():
    """Monitor log file in real-time, similar to tail -f."""
    print(f"🚀 Starting LIVE brute-force detection on {LOG_FILE}...")
    print(f"Threshold: {BRUTE_FORCE_THRESHOLD} attempts per {TIME_WINDOW_SECONDS} seconds")
    print("=" * 60)
    
    # Get initial file size to only read new lines
    try:
        file_size = os.path.getsize(LOG_FILE)
    except FileNotFoundError:
        print(f"❌ Error: Log file not found at {LOG_FILE}")
        return
    
    current_year = datetime.datetime.now().year
    last_cleanup_time = time.time()
    last_status_time = time.time()
    
    while True:
        try:
            current_time = time.time()
            
            # Periodic cleanup every 30 seconds
            if current_time - last_cleanup_time > 30:
                cleanup_old_attempts(datetime.datetime.now())
                last_cleanup_time = current_time
            
            # Show status every 60 seconds
            if current_time - last_status_time > 60:
                print(f"\n📊 Monitoring Status - {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
                print(f"   Active users being tracked: {len(failed_attempts)}")
                print(f"   Active alerts: {len(alerted_users)}")
                last_status_time = current_time
            
            # Check if file has been rotated
            if not os.path.exists(LOG_FILE):
                print(f"⚠️  Log file disappeared, waiting for it to return...")
                time.sleep(POLL_INTERVAL)
                continue
            
            new_size = os.path.getsize(LOG_FILE)
            
            # File was rotated (truncated or new file)
            if new_size < file_size:
                print(f"📁 Log file rotated, resetting position...")
                file_size = 0
            
            # Read new content
            if new_size > file_size:
                with open(LOG_FILE, 'r') as f:
                    # Seek to previous position
                    f.seek(file_size)
                    
                    # Read new lines
                    new_lines = f.readlines()
                    
                    # Process each new line
                    for line in new_lines:
                        result = parse_log_line(line, current_year)
                        if result:
                            log_timestamp, username = result
                            process_attempt(username, log_timestamp)
                    
                    # Update file size
                    file_size = new_size
            
            # Small sleep to prevent CPU hogging
            time.sleep(POLL_INTERVAL)
            
        except KeyboardInterrupt:
            print("\n\n👋 Stopping live monitoring...")
            print(f"Summary:")
            print(f"  Total users tracked: {len(failed_attempts)}")
            print(f"  Active alerts: {len(alerted_users)}")
            for username in alerted_users:
                recent = count_recent_attempts(username, datetime.datetime.now())
                print(f"  - {username}: {recent} recent attempts")
            break
        except Exception as e:
            print(f"⚠️  Error: {e}")
            time.sleep(POLL_INTERVAL)

if __name__ == "__main__":
    tail_live_logs()