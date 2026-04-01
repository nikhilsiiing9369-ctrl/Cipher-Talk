"""
SecureChat - End-to-End Encrypted Chat Application
Author: Symonis Cybersecurity Intern Project
Features: RSA Key Exchange, AES-256 Encryption, Digital Signatures, Real-time WebSocket Chat
"""

from flask import Flask, render_template, request, jsonify
from flask_socketio import SocketIO, emit, join_room, leave_room
from encryption import CryptoEngine
import json
import time
import hashlib
import uuid

app = Flask(__name__)
app.config['SECRET_KEY'] = 'symonis-securechat-2024-internship'
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

# In-memory store (use DB in production)
connected_users = {}      # sid -> {username, public_key, room}
rooms = {}                # room_name -> {users: [], messages: []}
crypto_engine = CryptoEngine()


# ─────────────────────────────────────────────
#  HTTP Routes
# ─────────────────────────────────────────────

@app.route('/')
def index():
    return render_template('index.html')


@app.route('/api/generate-keypair', methods=['POST'])
def generate_keypair():
    """Generate RSA key pair for a new user session."""
    data = request.json
    username = data.get('username', 'Anonymous')
    keys = crypto_engine.generate_rsa_keypair()
    return jsonify({
        'status': 'success',
        'username': username,
        'public_key': keys['public_key'],
        'private_key': keys['private_key'],   # In real app: NEVER send private key over network!
        'key_fingerprint': keys['fingerprint'],
        'timestamp': int(time.time())
    })


@app.route('/api/encrypt-demo', methods=['POST'])
def encrypt_demo():
    """Demo endpoint to show encryption in action."""
    data = request.json
    message = data.get('message', '')
    public_key_pem = data.get('public_key', '')

    result = crypto_engine.encrypt_message(message, public_key_pem)
    return jsonify(result)


@app.route('/api/decrypt-demo', methods=['POST'])
def decrypt_demo():
    """Demo endpoint to show decryption."""
    data = request.json
    encrypted_data = data.get('encrypted_data', {})
    private_key_pem = data.get('private_key', '')

    result = crypto_engine.decrypt_message(encrypted_data, private_key_pem)
    return jsonify(result)


@app.route('/api/sign-demo', methods=['POST'])
def sign_demo():
    """Demo: Create digital signature."""
    data = request.json
    message = data.get('message', '')
    private_key_pem = data.get('private_key', '')

    result = crypto_engine.sign_message(message, private_key_pem)
    return jsonify(result)


@app.route('/api/verify-demo', methods=['POST'])
def verify_demo():
    """Demo: Verify digital signature."""
    data = request.json
    message = data.get('message', '')
    signature = data.get('signature', '')
    public_key_pem = data.get('public_key', '')

    result = crypto_engine.verify_signature(message, signature, public_key_pem)
    return jsonify(result)


@app.route('/api/rooms', methods=['GET'])
def get_rooms():
    room_list = []
    for name, room in rooms.items():
        room_list.append({
            'name': name,
            'users': len(room['users']),
            'messages': len(room['messages'])
        })
    return jsonify({'rooms': room_list})


# ─────────────────────────────────────────────
#  WebSocket Events
# ─────────────────────────────────────────────

@socketio.on('connect')
def on_connect():
    print(f"[+] Client connected: {request.sid}")
    emit('connected', {'sid': request.sid, 'timestamp': int(time.time())})


@socketio.on('disconnect')
def on_disconnect():
    sid = request.sid
    if sid in connected_users:
        user = connected_users[sid]
        room_name = user.get('room')
        username = user.get('username', 'Unknown')
        if room_name and room_name in rooms:
            rooms[room_name]['users'] = [u for u in rooms[room_name]['users'] if u != username]
            emit('user_left', {
                'username': username,
                'users': rooms[room_name]['users'],
                'timestamp': int(time.time())
            }, room=room_name)
        del connected_users[sid]
    print(f"[-] Client disconnected: {sid}")


@socketio.on('register_user')
def register_user(data):
    """Register user with their public key."""
    username = data.get('username', f'User_{request.sid[:4]}')
    public_key = data.get('public_key', '')
    fingerprint = data.get('key_fingerprint', '')

    connected_users[request.sid] = {
        'username': username,
        'public_key': public_key,
        'fingerprint': fingerprint,
        'joined_at': int(time.time())
    }

    emit('registered', {
        'status': 'success',
        'username': username,
        'fingerprint': fingerprint,
        'message': f'Welcome to SecureChat, {username}!'
    })


@socketio.on('join_room')
def on_join_room(data):
    room_name = data.get('room', 'general')
    sid = request.sid

    if sid not in connected_users:
        emit('error', {'message': 'Please register first'})
        return

    username = connected_users[sid]['username']
    public_key = connected_users[sid]['public_key']
    fingerprint = connected_users[sid]['fingerprint']

    # Create room if not exists
    if room_name not in rooms:
        rooms[room_name] = {'users': [], 'messages': [], 'public_keys': {}}

    if username not in rooms[room_name]['users']:
        rooms[room_name]['users'].append(username)

    rooms[room_name]['public_keys'][username] = {
        'public_key': public_key,
        'fingerprint': fingerprint
    }

    connected_users[sid]['room'] = room_name
    join_room(room_name)

    # Send existing public keys to the new user
    emit('room_joined', {
        'room': room_name,
        'users': rooms[room_name]['users'],
        'public_keys': rooms[room_name]['public_keys'],
        'message_count': len(rooms[room_name]['messages'])
    })

    # Broadcast new user's public key to room
    emit('user_joined', {
        'username': username,
        'public_key': public_key,
        'fingerprint': fingerprint,
        'users': rooms[room_name]['users'],
        'timestamp': int(time.time())
    }, room=room_name, include_self=False)


@socketio.on('send_message')
def on_send_message(data):
    """
    Receive an encrypted message and broadcast to room.
    Message arrives already encrypted by sender's JS crypto.
    """
    sid = request.sid
    if sid not in connected_users:
        emit('error', {'message': 'Not registered'})
        return

    user = connected_users[sid]
    room_name = user.get('room', 'general')

    message_obj = {
        'id': str(uuid.uuid4()),
        'sender': user['username'],
        'sender_fingerprint': user.get('fingerprint', ''),
        'encrypted_content': data.get('encrypted_content', ''),
        'aes_key_encrypted': data.get('aes_key_encrypted', ''),   # RSA-encrypted AES key (per recipient)
        'iv': data.get('iv', ''),
        'signature': data.get('signature', ''),
        'timestamp': int(time.time() * 1000),
        'room': room_name,
        'message_hash': hashlib.sha256(
            data.get('encrypted_content', '').encode()
        ).hexdigest()[:16]
    }

    if room_name in rooms:
        rooms[room_name]['messages'].append(message_obj)
        # Keep only last 100 messages
        rooms[room_name]['messages'] = rooms[room_name]['messages'][-100:]

    emit('new_message', message_obj, room=room_name)


@socketio.on('key_exchange_init')
def key_exchange_init(data):
    """Diffie-Hellman style key exchange initiation (visual demo)."""
    room_name = connected_users.get(request.sid, {}).get('room', 'general')
    username = connected_users.get(request.sid, {}).get('username', 'Unknown')

    emit('key_exchange_step', {
        'step': 'init',
        'from': username,
        'public_component': data.get('public_component', ''),
        'timestamp': int(time.time())
    }, room=room_name)


if __name__ == '__main__':
    print("""
    ╔═══════════════════════════════════════╗
    ║      SecureChat E2E Encrypted         ║
    ║      Symonis Internship Project       ║
    ╚═══════════════════════════════════════╝
    Running on http://127.0.0.1:5001
    """)
    socketio.run(app, host='0.0.0.0', port=5001, debug=True)
