# Secure Flask Authentication System

This project implements a comprehensive user authentication system with advanced security features.

## Security Features

- Database Integration: SQLite database with proper schema design
- Secure User Authentication: Bcrypt password hashing
- Brute Force Protection: Rate limiting and account lockouts
- Two-Factor Authentication (2FA): TOTP-based with QR code generation
- OAuth2 Implementation: Authorization Code Flow
- XSS Protection: Input sanitization and output escaping

## Setup Instructions

1. Clone the repository
2. Install required packages:

```bash
pip install -r requirements.txt
```

3. Run the application:

```bash
python app.py

```

## Testing



```python
import requests

# Constants 
CLIENT_ID = "demo-client-id"
CLIENT_SECRET = "demo-client-secret" 
REDIRECT_URI = "http://localhost:5000/callback"

# Step 1: Simulate getting the Authorization Code
auth_data = {
    'client_id': CLIENT_ID,
    'redirect_uri': REDIRECT_URI
}
response = requests.post("http://localhost:5000/approve_auth", data=auth_data)
# Extract auth_code from the response URL
auth_code = response.url.split("code=")[1].split("&")[0]

# Step 2: Exchange Authorization Code for Access Token
token_data = {
    'code': auth_code,
    'redirect_uri': REDIRECT_URI,
    'client_id': CLIENT_ID,
    'client_secret': CLIENT_SECRET
}
response = requests.post("http://localhost:5000/token", data=token_data)
token_info = response.json()
access_token = token_info['access_token']

# Step 3: Access Protected Resource
headers = {'Authorization': f"Bearer {access_token}"}
response = requests.get("http://localhost:5000/protected_resource", headers=headers)
print(response.text)
```

