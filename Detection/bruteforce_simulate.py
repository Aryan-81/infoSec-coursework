import subprocess
import os
import time

def simulate_brute_force():
    print("Simulating Brute Force Attack...")
    user = "root"

    print("Attempting failed logins (this will generate 'authentication failure' logs)")

    for i in range(10):
        print(f"Attempt ({i+1})/10...")
        try:
            # Using 'su' generates real entries in /var/log/auth.log
            # We send a wrong password
            p = subprocess.Popen(['su', user], stdin=subprocess.PIPE, stderr=subprocess.PIPE, stdout=subprocess.PIPE)
            out, err = p.communicate(input=b'wrongpassword\n')
            # Optional: print the error output from su
            # print(err.decode()) 
        except Exception as e:
            print(f"Error: {e}")
        time.sleep(0.5)

    print("Simulation complete.")

if __name__ == "__main__":
    simulate_brute_force()