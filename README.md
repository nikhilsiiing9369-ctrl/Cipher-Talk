# 🔐 SecureChat — End-to-End Encrypted Messenger

<div align="center">

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=flat-square&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.0-000000?style=flat-square&logo=flask)
![WebSocket](https://img.shields.io/badge/WebSocket-Real--time-010101?style=flat-square)
![Encryption](https://img.shields.io/badge/Encryption-AES--256%20%2B%20RSA--2048-00ff88?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-yellow?style=flat-square)

**A production-grade E2E encrypted web chat app built for the Symonis Cybersecurity Internship**

[Features](#features) • [Architecture](#architecture) • [Setup](#setup) • [How It Works](#how-it-works) • [Security Model](#security-model)

</div>

---

## ✨ Features

| Feature | Implementation |
|---|---|
| 🔐 End-to-End Encryption | AES-256-CBC + RSA-2048 OAEP |
| 🔑 Key Exchange | RSA public key broadcast via server |
| ✍️ Digital Signatures | RSA-PSS with SHA-256 |
| 💬 Real-time Chat | Flask-SocketIO WebSockets |
| 📊 Crypto Visualizer | Live key exchange flow & operation log |
| 🖥️ Dark Hacker UI | Beautiful terminal-aesthetic dashboard |
| 🔏 Message Integrity | SHA-256 hash verification |
| 📤 Key Export | JSON keypair export/import |

---

## 🏗️ Architecture

```
SecureChat/
├── app.py                    # Flask + SocketIO server
├── crypto_utils/
│   ├── __init__.py
│   └── encryption.py         # CryptoEngine: RSA, AES, Signatures
├── templates/
│   └── index.html            # Full SPA — all crypto runs in-browser
├── requirements.txt
└── README.md
```

### Encryption Flow

```
SENDER                          SERVER                        RECIPIENT
  │                               │                               │
  ├─ Generate AES-256 key ────────┤                               │
  ├─ Encrypt msg with AES-CBC ────┤                               │
  ├─ Encrypt AES key with ────────┤                               │
  │    Recipient's RSA pubkey     │                               │
  ├─ Sign ciphertext with ────────┤                               │
  │    own RSA private key        │                               │
  ├──────── Send encrypted ──────►│                               │
  │          bundle               ├──── Forward to recipient ────►│
  │                               │                               ├─ Decrypt AES key
  │                               │                               │    with RSA privkey
  │                               │                               ├─ Decrypt msg with AES
  │                               │                               ├─ Verify signature
  │                               │                               │    with sender's pubkey
```

> **The server is a blind relay.** It routes encrypted bundles but can never read messages — it has no private keys.

---

## 🚀 Setup

### Prerequisites
- Python 3.10+
- pip

### Install & Run

```bash
# Clone the repo
git clone https://github.com/YOUR_USERNAME/SecureChat.git
cd SecureChat

# Install dependencies
pip install -r requirements.txt

# Run the server
python app.py
```

Open **http://localhost:5000** in your browser.

To test multi-user E2E encryption, open the URL in **two different browser windows** or devices on the same network.

---

## 🔐 How It Works

### 1. Key Generation
When you join, RSA-2048 keypairs are generated **entirely in your browser** using the [forge.js](https://github.com/digitalbazaar/forge) library. Your private key **never leaves your device**.

```javascript
const keypair = forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 });
```

### 2. Public Key Exchange
Your public key is broadcast to the room via the WebSocket server. Other users store your public key to encrypt messages for you.

### 3. Hybrid Encryption (per message)

```javascript
// a) New AES-256 session key per message
const aesKey = forge.random.getBytesSync(32);
const iv     = forge.random.getBytesSync(16);

// b) Encrypt plaintext
const cipher = forge.cipher.createCipher('AES-CBC', aesKey);
// ...

// c) Wrap AES key with recipient's RSA-2048 public key
const encryptedAesKey = recipientPubKey.encrypt(aesKey, 'RSA-OAEP', { md: sha256 });
```

### 4. Digital Signature

```javascript
const md = forge.md.sha256.create();
md.update(forge.util.encodeUtf8(plaintext));
const signature = myPrivateKey.sign(md);  // RSA-PSS
```

### 5. Verification (receiver side)

```javascript
const pubKey = forge.pki.publicKeyFromPem(senderPublicKeyPem);
const valid  = pubKey.verify(md.digest().bytes(), signature);
```

---

## 🛡️ Security Model

### What's Protected
- ✅ **Confidentiality** — AES-256-CBC with per-message random keys
- ✅ **Authenticity** — RSA-PSS digital signatures prevent spoofing
- ✅ **Integrity** — SHA-256 hash verifies message wasn't tampered
- ✅ **Forward Secrecy** — New AES key per message (no single key compromise)
- ✅ **Server blindness** — Server routes ciphertext only, zero plaintext access

### Known Limitations (Educational Project)
- ⚠️ No persistent key storage (keys lost on refresh)
- ⚠️ No certificate pinning for the WebSocket
- ⚠️ No user authentication (no login/password)
- ⚠️ In-memory message store (no persistence)

For production: add TLS/mTLS, user auth (JWT), key persistence (IndexedDB), and a proper PKI.

---

## 📡 API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/generate-keypair` | Generate RSA-2048 keypair (server-side demo) |
| `POST` | `/api/encrypt-demo` | Encrypt a message demo |
| `POST` | `/api/decrypt-demo` | Decrypt a message demo |
| `POST` | `/api/sign-demo` | Create digital signature |
| `POST` | `/api/verify-demo` | Verify a signature |
| `GET` | `/api/rooms` | List active rooms |

## 🔌 WebSocket Events

| Event | Direction | Description |
|---|---|---|
| `register_user` | Client→Server | Register username + public key |
| `join_room` | Client→Server | Join an encrypted room |
| `send_message` | Client→Server | Send encrypted message bundle |
| `new_message` | Server→Client | Broadcast encrypted message |
| `user_joined` | Server→Client | New user + their public key |
| `room_joined` | Server→Client | Room info + all public keys |

---

## 🧰 Tech Stack

- **Backend:** Python, Flask, Flask-SocketIO
- **Crypto (Server):** `cryptography` library (RSA-2048, AES-256, SHA-256)
- **Crypto (Client):** `forge.js` (browser-side key generation & encryption)
- **Real-time:** WebSockets via Socket.IO
- **Frontend:** Vanilla JS + CSS (zero framework dependencies)

---

## 👨‍💻 Author

**Cybersecurity Intern @ Symonis**
Skills demonstrated: Python · Web Application Security · Cryptography · Networking · Linux · VAPT concepts

---

## 📜 License

MIT — Educational use. For production deployments, conduct a full security audit.
