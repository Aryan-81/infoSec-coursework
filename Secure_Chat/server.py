from flask import Flask, request, jsonify
from datetime import datetime, timezone
import sqlite3
import json

DB_NAME = "chat.db"
EPHEMERAL_TIMEOUT_SECONDS = 90  # consider ephemeral "recent" within this window
ROTATION_THRESHOLD = 10  # rotate every 10 messages


def init_db():
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()

    # identity_public: long-lived key (X25519 hex)
    # ephemeral_public: latest ephemeral public key (hex)
    # last_seen: UTC ISO timestamp when ephemeral was updated
    c.execute("""
        CREATE TABLE IF NOT EXISTS public_keys (
            username TEXT PRIMARY KEY,
            identity_public TEXT,
            ephemeral_public TEXT,
            last_seen TEXT
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender TEXT NOT NULL,
            receiver TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            payload TEXT NOT NULL
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS message_counters (
            pair TEXT PRIMARY KEY,
            count INTEGER DEFAULT 0
        )
    """)
    
    c.execute("""
    CREATE TABLE IF NOT EXISTS key_versions (
        pair TEXT PRIMARY KEY,
        version INTEGER DEFAULT 1,
        rotation_pending_for_sender INTEGER DEFAULT 0,
        rotation_pending_for_receiver INTEGER DEFAULT 0
    )
""")

    conn.commit()
    conn.close()


def db():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


app = Flask(__name__)


def print_green(text):
    print(f"\033[92m{text}\033[0m")


def error(msg, code=400):
    return jsonify({"status": "error", "message": msg}), code


def success(msg, **extra):
    return jsonify({"status": "ok", "message": msg, **extra}), 200


@app.post("/register_identity")
def register_identity():
    data = request.json or {}
    username = data.get("username")
    identity_public = data.get("identity_public")

    if not username or not identity_public:
        return error("username and identity_public required")

    conn = db()
    c = conn.cursor()
    row = c.execute("SELECT identity_public FROM public_keys WHERE username = ?", (username,)).fetchone()
    if row is None:
        c.execute(
            "INSERT INTO public_keys (username, identity_public) VALUES (?, ?)",
            (username, identity_public)
        )
        conn.commit()
        conn.close()
        print_green(f"[+] Registered identity for {username}")
        return success("identity_registered", username=username)

    if row["identity_public"] != identity_public:
        conn.close()
        return error("identity already registered for this username. Use /replace_identity to rotate.", 409)

    conn.close()
    return success("identity_already_registered")


@app.post("/replace_identity")
def replace_identity():
    data = request.json or {}
    username = data.get("username")
    identity_public = data.get("identity_public")
    force = bool(data.get("force", False))

    if not username or not identity_public:
        return error("username and identity_public required")

    conn = db()
    c = conn.cursor()
    row = c.execute("SELECT identity_public FROM public_keys WHERE username = ?", (username,)).fetchone()
    if row and not force:
        conn.close()
        return error("identity already exists; set force=true to overwrite", 409)

    c.execute("""
        INSERT INTO public_keys (username, identity_public)
        VALUES (?, ?)
        ON CONFLICT(username) DO UPDATE SET identity_public=excluded.identity_public
    """, (username, identity_public))
    conn.commit()
    conn.close()
    print_green(f"[!] Identity for {username} replaced")
    return success("identity_replaced")


@app.post("/update_ephemeral")
def update_ephemeral():
    data = request.json or {}
    username = data.get("username")
    ephemeral_public = data.get("ephemeral_public")

    if not username or not ephemeral_public:
        return error("username and ephemeral_public required")

    now = datetime.now(timezone.utc).isoformat()
    conn = db()
    c = conn.cursor()

    c.execute("""
        INSERT INTO public_keys (username, ephemeral_public, last_seen)
        VALUES (?, ?, ?)
        ON CONFLICT(username) DO UPDATE SET
            ephemeral_public=excluded.ephemeral_public,
            last_seen=excluded.last_seen
    """, (username, ephemeral_public, now))
    conn.commit()
    conn.close()
    print_green(f"[+] Updated ephemeral for {username}")
    return success("ephemeral_updated", last_seen=now)


@app.get("/get_pubkey/<username>")
def get_pubkey(username):
    conn = db()
    row = conn.execute(
        "SELECT identity_public, ephemeral_public, last_seen FROM public_keys WHERE username = ?",
        (username,)
    ).fetchone()
    conn.close()

    if not row:
        return error("No keys found for user", 404)

    return jsonify({
        "status": "ok",
        "identity_public": row["identity_public"],
        "ephemeral_public": row["ephemeral_public"],
        "last_seen": row["last_seen"]
    })


@app.post("/send")
def send_message():
    data = request.get_json() or {}
    sender = data.get("sender")
    receiver = data.get("receiver")
    payload = data.get("payload")

    if not all([sender, receiver, payload]):
        return error("sender, receiver, and payload required")

    now = datetime.now(timezone.utc).isoformat()
    conn = db()
    cur = conn.cursor()

    # Store message
    cur.execute(
        "INSERT INTO messages (sender, receiver, timestamp, payload) VALUES (?, ?, ?, ?)",
        (sender, receiver, now, json.dumps(payload))
    )

    pair = "-".join(sorted([sender, receiver]))
    cur.execute("SELECT count FROM message_counters WHERE pair = ?", (pair,))
    row = cur.fetchone()
    new_count = (row["count"] + 1) if row else 1

    if row:
        cur.execute("UPDATE message_counters SET count=? WHERE pair=?", (new_count, pair))
    else:
        cur.execute("INSERT INTO message_counters (pair, count) VALUES (?, ?)", (pair, new_count))

    rotate_flag = False

    # --- ROTATION TRIGGER ---
    if new_count >= ROTATION_THRESHOLD:
        rotate_flag = True
        cur.execute("UPDATE message_counters SET count=0 WHERE pair=?", (pair,))
        print_green(f"[!] Rotation triggered for {pair}")

        # Manage version table
        cur.execute("SELECT version FROM key_versions WHERE pair=?", (pair,))
        vrow = cur.fetchone()
        if vrow:
            new_ver = vrow["version"] + 1
            cur.execute("""
                UPDATE key_versions
                SET version=?, rotation_pending_for_sender=1, rotation_pending_for_receiver=1
                WHERE pair=?
            """, (new_ver, pair))
        else:
            cur.execute("""
                INSERT INTO key_versions (pair, version, rotation_pending_for_sender, rotation_pending_for_receiver)
                VALUES (?, 1, 1, 1)
            """, (pair,))

    conn.commit()
    conn.close()

    return success("message_stored", rotate_ephemeral=rotate_flag)


@app.get("/receive/<username>")
def receive(username):
    conn = db()
    cur = conn.cursor()
    rows = cur.execute(
        "SELECT id, sender, receiver, timestamp, payload FROM messages WHERE receiver=? ORDER BY id ASC",
        (username,)
    ).fetchall()

    msgs = []
    for r in rows:
        msgs.append({
            "id": r["id"],
            "from": r["sender"],
            "to": r["receiver"],
            "timestamp": r["timestamp"],
            "payload": json.loads(r["payload"])
        })

    # Remove delivered messages
    cur.execute("DELETE FROM messages WHERE receiver=?", (username,))

    # --- Check if rotation pending ---
    pairs = cur.execute("SELECT pair, rotation_pending_for_sender, rotation_pending_for_receiver FROM key_versions").fetchall()
    pending_rotation = False
    for p in pairs:
        users = p["pair"].split("-")
        if username == users[0] and p["rotation_pending_for_sender"]:
            pending_rotation = True
            cur.execute("UPDATE key_versions SET rotation_pending_for_sender=0 WHERE pair=?", (p["pair"],))
        elif username == users[1] and p["rotation_pending_for_receiver"]:
            pending_rotation = True
            cur.execute("UPDATE key_versions SET rotation_pending_for_receiver=0 WHERE pair=?", (p["pair"],))

    conn.commit()
    conn.close()

    return jsonify({"status": "ok", "messages": msgs, "rotate_ephemeral": pending_rotation})

if __name__ == "__main__":
    print_green("Initializing database...")
    init_db()
    print_green("Secure Chat Server running at http://127.0.0.1:5000")
    app.run(host="0.0.0.0", port=5000, debug=True)
