"""
SecureLock - Server
Start med: python server.py
Kræver: pip install flask cryptography
"""

import os
import time
from flask import Flask, request, jsonify
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature
import base64

app = Flask(__name__)

# Simpel database i hukommelsen
active_nonces = {}
registered_users = {}
access_log = []

NONCE_TIMEOUT = 30  # sekunder


def log(event, user_id, success):
    entry = {
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "event": event,
        "user_id": user_id,
        "success": success
    }
    access_log.append(entry)
    print("[LOG]", entry)


def cleanup_old_nonces():
    now = time.time()
    expired = [n for n, d in active_nonces.items() if d["expires"] < now]
    for n in expired:
        del active_nonces[n]


@app.route("/register", methods=["POST"])
def register():
    data = request.get_json()
    user_id = data.get("user_id")
    public_key_pem = data.get("public_key")
    if not user_id or not public_key_pem:
        return jsonify({"error": "Missing User or public_key"}), 400
    public_key = serialization.load_pem_public_key(public_key_pem.encode())
    registered_users[user_id] = public_key
    print(f"[SERVER] Registrered User: {user_id}")
    return jsonify({"status": "ok", "user_id": user_id})


@app.route("/nonce", methods=["GET"])
def get_nonce():
    cleanup_old_nonces()
    user_id = request.args.get("user_id")
    if not user_id:
        return jsonify({"error": "Missing user_id"}), 400
    if user_id not in registered_users:
        return jsonify({"error": "Unknown user"}), 404
    nonce = os.urandom(16).hex()
    active_nonces[nonce] = {"user_id": user_id, "expires": time.time() + NONCE_TIMEOUT}
    print(f"[SERVER] Issue Nonce to {user_id}: {nonce}")
    return jsonify({"nonce": nonce})


@app.route("/verify", methods=["POST"])
def verify():
    cleanup_old_nonces()
    data = request.get_json()
    nonce = data.get("nonce")
    signature_b64 = data.get("signature")
    if not nonce or not signature_b64:
        return jsonify({"access": False, "reason": "Missing Nonce or Signature"}), 400
    if nonce not in active_nonces:
        log("verify", "ukendt", False)
        return jsonify({"access": False, "reason": "Missing Nonce or Signature"}), 400
    nonce_data = active_nonces[nonce]
    if time.time() > nonce_data["expires"]:
        del active_nonces[nonce]
        log("verify", nonce_data["user_id"], False)
        return jsonify({"access": False, "reason": "Nonce Expired"}), 400
    user_id = nonce_data["user_id"]
    public_key = registered_users[user_id]
    try:
        signature = base64.b64decode(signature_b64)
        public_key.verify(signature, nonce.encode(), ec.ECDSA(hashes.SHA256()))
        del active_nonces[nonce]
        log("verify", user_id, True)
        print(f"[SERVER] Access granted to {user_id}")
        return jsonify({"access": True})
    except InvalidSignature:
        del active_nonces[nonce]
        log("verify", user_id, False)
        print(f"[SERVER] Invalid signature from {user_id}")
        return jsonify({"access": False, "reason": "Invalid Signature"})


@app.route("/log", methods=["GET"])
def get_log():
    return jsonify(access_log)


if __name__ == "__main__":
    print("SecureLock server starting on http://192.168.56.1:5000")
    print("Find your IP with 'ipconfig' (Windows) or 'ifconfig' (Mac/Linux)")
    print("Post it in main.py og MainActivity.java")
    app.run(host="0.0.0.0", port=5000, debug=True)
