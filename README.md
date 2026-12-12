# VENOM AUTH — Advanced Cybernetic Licensing Engine & Auth Portal

![VENOM AUTH Cybernetic Theme](public/css/style.css)

**VENOM AUTH** is a state-of-the-art cybernetic web authentication portal and licensing engine designed for software loaders, client applications, resellers, and game utility developers.

---

## ⚡ Features

1. **Cybernetic Dark Glassmorphic Dashboard UI**
   - Dark cyberpunk theme with neon green & electric cyan accents.
   - Micro-animations, responsive data tables, dynamic metric cards.

2. **License Key Generation Engine**
   - Format: `VENOM-XXXX-XXXX-XXXX-XXXX`
   - Key claim, time extension, reseller credit deduction, key termination.

3. **Hardware Lock (HWID) Engine**
   - Auto-binds unique CPU/GPU/Motherboard hardware signatures on first execution.
   - Self-service & Admin HWID Reset portal.

4. **Multi-Application Manager**
   - Manage independent client titles.
   - Generate application secrets (`v_sec_...`) for client loader scripts.
   - Toggle maintenance mode per application.

5. **Client Loader REST API**
   - Pre-built endpoints for C++, C#, and Python software loaders.

---

## 🚀 How to Run & Deploy

### Option 1: Standalone Web Browser (Immediate Access)
Simply open `public/index.html` in any web browser! The system includes an intelligent client-side database simulator with pre-seeded demo accounts:
- **Admin Login**: `admin` / `123`
- **Reseller Login**: `reseller1` / `123`

### Option 2: Deploy Backend Node.js / Express Server (HuggingFace Spaces / VPS / Render)
1. Install Node.js on your server: `npm install`
2. Start the Express server: `npm start`
3. The server runs on `http://localhost:3000` with SQLite database (`venom_auth.db`).

---

## 💻 Loader API Endpoint Integration

### Auth & HWID Verification Endpoint
- **URL**: `POST /api/v1/client/validate`
- **Body**:
```json
{
  "app_secret": "v_sec_your_app_secret_here",
  "username": "user123",
  "password": "password123",
  "hwid": "CPU-8800-GPU-9900-MOTHER-X"
}
```

### Python Integration Snippet
```python
import requests

def authenticate_client(username, password, hwid, app_secret):
    url = "http://localhost:3000/api/v1/client/validate"
    payload = {
        "app_secret": app_secret,
        "username": username,
        "password": password,
        "hwid": hwid
    }
    
    response = requests.post(url, json=payload)
    data = response.json()
    
    if data.get("success"):
        print(f"[+] VENOM AUTH: Granted! Sub Expiry: {data['data']['sub_expires_at']}")
        return True
    else:
        print(f"[-] VENOM AUTH: Denied -> {data.get('error')}")
        return False
```
