# client.py
import requests
import time
from eim import EIM 
from kem import ECDHEKeyExchange

SERVER = "http://127.0.0.1:5000"

USER = input("Enter your username: ").strip()
PEER = input("Enter peer username: ").strip()

def print_green(t): print(f"\033[92m{t}\033[0m")
def print_yellow(t): print(f"\033[93m{t}\033[0m")
def print_red(t): print(f"\033[91m{t}\033[0m")
def print_blue(t): print(f"\033[94m{t}\033[0m")

# ---------------------------------------------------
# GLOBAL COUNTERS
# ---------------------------------------------------
send_count = 0
recv_count = 0
ROTATION_THRESHOLD = 10  # fallback local threshold

# track peer ephemeral pub in hex to detect change during rotation
peer_pub_hex = None

# ---------------------------------------------------
# KEY MANAGEMENT
# ---------------------------------------------------
identity_ke = ECDHEKeyExchange(
    curve_name="x25519",
    identity_key_path=f"{USER}_identity.pem",
    ephemeral=False
)

session_ke = ECDHEKeyExchange(
    curve_name="x25519",
    ephemeral=True,
    rotation_threshold=ROTATION_THRESHOLD
)

def register_identity():
    r = requests.post(f"{SERVER}/register_identity", json={
        "username": USER,
        "identity_public": identity_ke.public_hex()
    })
    if r.status_code in (200, 409):
        print_green("✓ Identity key registered/already exists")
    else:
        print_red("❌ Failed to register identity key")
        print(r.text)
        exit(1)

def update_ephemeral():
    ephem_hex = session_ke.public_hex()
    r = requests.post(f"{SERVER}/update_ephemeral", json={
        "username": USER,
        "ephemeral_public": ephem_hex
    })
    if r.status_code == 200:
        print_green("✓ Ephemeral key updated on server")
    else:
        print_red("❌ Failed to update ephemeral key")
        print(r.text)

def get_peer_pub_entry():
    """Return dict from /get_pubkey/<PEER> or None on error."""
    try:
        r = requests.get(f"{SERVER}/get_pubkey/{PEER}")
        if r.status_code == 200:
            return r.json()
    except Exception as e:
        print_red(f"Error fetching peer key: {e}")
    return None

def get_peer_ephemeral_hex(wait=False, timeout=30, prev_hex=None):
    """
    Fetch peer ephemeral hex. If wait=True, poll until peer ephemeral differs from prev_hex.
    Returns hex or None.
    """
    start = time.time()
    while True:
        entry = get_peer_pub_entry()
        if entry and entry.get("ephemeral_public"):
            hexval = entry["ephemeral_public"]
            if not wait or prev_hex is None or hexval != prev_hex:
                return hexval
        if not wait:
            return None
        if time.time() - start > timeout:
            return None
        time.sleep(1)

# ---------------------------------------------------
# INITIAL SETUP
# ---------------------------------------------------
register_identity()
update_ephemeral()

# fetch peer ephemeral (block until available)
peer_pub_hex = get_peer_ephemeral_hex(wait=True, timeout=300)
if not peer_pub_hex:
    print_red("❌ Could not obtain peer ephemeral key. Exiting.")
    exit(1)

peer_pub = bytes.fromhex(peer_pub_hex)
aes_key = session_ke.derive_shared_key(peer_pub, length=16)
secure_chat = EIM(aes_key=aes_key, mode="gcm")
print_blue(f"\n🔐 AES Session Key: {aes_key.hex()}\n")

# ---------------------------------------------------
# COORDINATED ROTATION
# ---------------------------------------------------
def coordinated_rotate(timeout=30):
    """
    Avoids deadlock by giving one peer priority:
      - Initiator (USER < PEER) uploads new key first.
      - Receiver waits for initiator's key change before uploading its own.
    """
    global secure_chat, aes_key, send_count, recv_count, peer_pub_hex

    IS_INITIATOR = USER < PEER
    print_yellow(f"\n🔄 Starting coordinated rotation (initiator={IS_INITIATOR})...")
    prev_peer_hex = peer_pub_hex

    if IS_INITIATOR:
        # 1️⃣ Initiator uploads first
        session_ke.rotate_ephemeral_key()
        update_ephemeral()
        print_blue("→ Uploaded new ephemeral, waiting for peer’s update...")

        # 2️⃣ Wait for peer’s new key
        new_peer_hex = get_peer_ephemeral_hex(wait=True, timeout=timeout, prev_hex=prev_peer_hex)
        if not new_peer_hex:
            print_red("❌ Timeout waiting for peer to update. Rotation aborted.")
            return False
    else:
        # 1️⃣ Wait for initiator’s new key first
        print_blue("← Waiting for initiator to upload new ephemeral...")
        new_peer_hex = get_peer_ephemeral_hex(wait=True, timeout=timeout, prev_hex=prev_peer_hex)
        if not new_peer_hex:
            print_red("❌ Timeout waiting for initiator. Rotation aborted.")
            return False

        # 2️⃣ Now upload ours
        session_ke.rotate_ephemeral_key()
        update_ephemeral()
        print_blue("→ Uploaded our new ephemeral after initiator.")

    # 3️⃣ Both derive the new shared key
    try:
        peer_pub_hex = new_peer_hex
        peer_pub_bytes = bytes.fromhex(peer_pub_hex)
        aes_key = session_ke.derive_shared_key(peer_pub_bytes, length=16)
        secure_chat = EIM(aes_key=aes_key, mode="gcm")
        send_count = recv_count = 0
        print_blue(f"🔐 New AES Key: {aes_key.hex()}\n")
        print_green("✓ Rotation complete and channel re-established.")
        return True
    except Exception as e:
        print_red(f"❌ Error deriving new key: {e}")
        return False


# ---------------------------------------------------
# MESSAGING
# ---------------------------------------------------
def send_message():
    global send_count
    msg = input("Enter message: ").strip()
    if not msg:
        print_red("Message cannot be empty!")
        return

    enc_package = secure_chat.encrypt_for_send(msg,) 
    payload = {"sender": USER, "receiver": PEER, "payload": enc_package}

    try:
        resp = requests.post(f"{SERVER}/send", json=payload)
    except Exception as e:
        print_red(f"❌ Error sending message: {e}")
        return

    if resp.status_code != 200:
        print_red(f"❌ Send failed: {resp.text}")
        return

    data = resp.json()
    print_green(f"✓ Sent: {msg}")
    send_count += 1

    # If server requests rotation, coordinate
    if data.get("rotate_ephemeral"):
        print_yellow("⚠️ Server requested key rotation.")
        coordinated_rotate()

    # fallback local trigger
    if send_count + recv_count >= ROTATION_THRESHOLD:
        print_yellow("⚠️ Local threshold reached — initiating rotation.")
        coordinated_rotate()

def receive_messages():
    global recv_count, peer_pub_hex
    try:
        r = requests.get(f"{SERVER}/receive/{USER}")
    except Exception as e:
        print_red(f"❌ Error contacting server: {e}")
        return

    if r.status_code != 200:
        print_red(f"❌ Server error: {r.text}")
        return

    data = r.json()
    msgs = data.get("messages", [])
    rotate_flag = data.get("rotate_ephemeral", False)

    if not msgs and not rotate_flag:
        print_yellow("No new messages.")
        return

    for m in msgs:
        enc_package = m["payload"]
        try:
            plaintext = secure_chat.receive_and_decrypt(enc_package)
            if isinstance(plaintext, bytes):
                plaintext = plaintext.decode()
            print_green(f"[{m['from']}] → {plaintext}")
            recv_count += 1
        except Exception as e:
            print_red(f"❌ Failed to decrypt message: {e}")

    # If server told us to rotate, do coordinated rotation
    if rotate_flag:
        print_yellow("⚠️ Server signaled rotation pending for this user.")
        # Before rotating, store current peer pub hex so coordinated_rotate can detect change
        # (get current peer from server in case peer_pub_hex is stale)
        current_peer = get_peer_ephemeral_hex(wait=False)
        if current_peer:
            peer_pub_hex = current_peer
        coordinated_rotate()

    # fallback
    if send_count + recv_count >= ROTATION_THRESHOLD:
        print_yellow("⚠️ Local threshold reached — initiating rotation.")
        coordinated_rotate()

# ---------------------------------------------------
# MAIN LOOP
# ---------------------------------------------------
while True:
    choice = input("\n1: Send | 2: Receive | q: Quit → ").strip().lower()
    if choice == "1":
        send_message()
    elif choice == "2":
        receive_messages()
    elif choice == "q":
        print_green("👋 Exiting. Goodbye!")
        break
    else:
        print_red("Invalid option.")
