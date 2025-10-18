from flask import Flask, render_template, request, redirect, url_for, session, flash, abort, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import os
import bcrypt
import pyotp
import qrcode
import io
import base64
from datetime import datetime, timedelta
import hashlib
import re
import requests
from authlib.integrations.flask_client import OAuth
import html
import json
import uuid

# Initialize Flask app
app = Flask(__name__)
# Use a fixed secret key instead of a random one to avoid session issues
app.secret_key = 'secure_flask_secret_key_for_session_management'

# Configure session to be more secure and stable
app.config['SESSION_COOKIE_SECURE'] = False  # Set to True in HTTPS environment
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=1)

# Configure SQLite database
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///secure_app.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)

# Setup rate limiting
limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"]
)
limiter.init_app(app)

# OAuth Configuration
oauth = OAuth(app)
# Google OAuth configuration removed (not using Google OAuth anymore)
# Keeping a placeholder registration to avoid errors in existing code
oauth.register(
    name='google',
    client_id='disabled',
    client_secret='disabled',
    access_token_url='',
    access_token_params=None,
    authorize_url='',
    authorize_params=None,
    api_base_url='',
    client_kwargs={'scope': ''},
)

# GitHub OAuth configuration with your actual credentials
oauth.register(
    name='github',
    client_id='Ov23liDpkzcPDXdQa1Rr',  # Your GitHub Client ID
    client_secret='6bec4efdeb48b9b0c433cfae3549ff0781079027',  # Your GitHub Client Secret
    access_token_url='https://github.com/login/oauth/access_token',
    access_token_params=None,
    authorize_url='https://github.com/login/oauth/authorize',
    authorize_params=None,
    api_base_url='https://api.github.com/',
    client_kwargs={'scope': 'user:email'},
)

# Mock OAuth server for demo purposes
# In a real app, you would use a real OAuth provider like Google, Facebook, etc.
app.config['MOCK_AUTH_CODES'] = {}
app.config['MOCK_TOKENS'] = {}
app.config['MOCK_CLIENT_ID'] = 'demo-client-id'
app.config['MOCK_CLIENT_SECRET'] = 'demo-client-secret'
app.config['MOCK_REDIRECT_URI'] = 'http://localhost:5000/callback'

# Failed login tracking
failed_login_attempts = {}  # Store failed attempts by username or IP
account_lockouts = {}  # Store lockout times by username or IP

# Models
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    email = db.Column(db.String(100), unique=True, nullable=False)
    password = db.Column(db.String(100), nullable=False)  # Bcrypt hashed passwords
    two_factor_secret = db.Column(db.String(32), nullable=True)
    two_factor_enabled = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_login = db.Column(db.DateTime, nullable=True)
    failed_login_attempts = db.Column(db.Integer, default=0)
    lockout_until = db.Column(db.DateTime, nullable=True)
    
class OAuthUser(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    provider = db.Column(db.String(20), nullable=False)  # 'google', 'facebook', etc.
    provider_user_id = db.Column(db.String(100), nullable=False)
    access_token = db.Column(db.String(255), nullable=False)
    refresh_token = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
class Comment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    username = db.Column(db.String(50), nullable=False)
    content = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

# Create database tables
with app.app_context():
    db.create_all()

# Authentication Helper Functions
def hash_password(password):
    """Hash a password with bcrypt"""
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
    return hashed.decode('utf-8')

def check_password(password, hashed_password):
    """Verify password against stored hash"""
    return bcrypt.checkpw(password.encode('utf-8'), hashed_password.encode('utf-8'))

def is_valid_password(password):
    """Check if password meets security requirements"""
    # At least 8 chars, 1 uppercase, 1 lowercase, 1 number, 1 special char
    if len(password) < 8:
        return False
    if not re.search(r'[A-Z]', password):
        return False
    if not re.search(r'[a-z]', password):
        return False
    if not re.search(r'[0-9]', password):
        return False
    if not re.search(r'[!@#$%^&*(),.?":{}|<>\-_\[\]\/\\=+;:]', password):
        return False
    return True

def generate_totp_secret():
    """Generate a random secret for TOTP 2FA"""
    return pyotp.random_base32()

def get_totp_uri(username, secret, issuer_name="SecureFlaskApp"):
    """Generate TOTP URI for QR code"""
    return pyotp.totp.TOTP(secret).provisioning_uri(
        name=username, issuer_name=issuer_name
    )

def generate_qr_code(data):
    """Generate QR code image as base64 string"""
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=10,
        border=4,
    )
    qr.add_data(data)
    qr.make(fit=True)
    
    img = qr.make_image(fill_color="black", back_color="white")
    buffer = io.BytesIO()
    img.save(buffer)
    buffer.seek(0)
    
    img_base64 = base64.b64encode(buffer.getvalue()).decode('utf-8')
    return f"data:image/png;base64,{img_base64}"

def verify_totp(secret, token):
    """Verify a TOTP token"""
    totp = pyotp.TOTP(secret)
    return totp.verify(token)

def get_gravatar_hash(email):
    """Generate Gravatar hash from email"""
    return hashlib.md5(email.lower().encode('utf-8')).hexdigest()

def check_account_lockout(username):
    """Check if account is locked out due to too many failed logins"""
    user = User.query.filter_by(username=username).first()
    if not user:
        return False, None
    
    if user.lockout_until and user.lockout_until > datetime.utcnow():
        return True, user.lockout_until.timestamp()
    return False, None

def register_failed_login(username):
    """Register a failed login attempt and lock account if needed"""
    user = User.query.filter_by(username=username).first()
    if not user:
        return
    
    user.failed_login_attempts += 1
    if user.failed_login_attempts >= 3:  # Lock after 3 failed attempts
        user.lockout_until = datetime.utcnow() + timedelta(minutes=15)
    
    db.session.commit()

def reset_failed_login(username):
    """Reset failed login counter after successful login"""
    user = User.query.filter_by(username=username).first()
    if user:
        user.failed_login_attempts = 0
        user.lockout_until = None
        user.last_login = datetime.utcnow()
        db.session.commit()

# Authentication & Access Control Middleware
@app.before_request
def check_authentication():
    """Protect routes that require authentication"""
    # Public routes that don't need authentication
    public_routes = [
        # Authentication routes
        'login', 'register', 'logout',
        # OAuth routes
        'oauth_login', 'oauth_callback', 
        'github_login', 'github_callback', 
        # Troubleshooting routes
        'oauth_troubleshoot', 'oauth_help',
        'debug_session', 'debug_test_github',
        # Public content routes
        'index', 'static', 'auth', 'token'
    ]
    
    # Debug information
    print(f"[DEBUG] Request endpoint: {request.endpoint}")
    print(f"[DEBUG] Is endpoint public: {request.endpoint in public_routes}")
    print(f"[DEBUG] Is user authenticated: {session.get('authenticated')}")
    
    # Check if current route needs authentication
    if request.endpoint and request.endpoint not in public_routes:
        if not session.get('authenticated'):
            print(f"[DEBUG] Authentication required for {request.endpoint}")
            flash('Please login to access this page', 'warning')
            return redirect(url_for('login', next=request.url))

# Routes
@app.route('/')
def index():
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
@limiter.limit("10 per hour")  # Rate limit registration attempts
def register():
    if request.method == 'POST':
        username = request.form.get('username')
        email = request.form.get('email')
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')
        
        # Basic validation
        if not (username and email and password and confirm_password):
            flash('All fields are required', 'danger')
            return redirect(url_for('register'))
        
        if password != confirm_password:
            flash('Passwords do not match', 'danger')
            return redirect(url_for('register'))
        
        if not is_valid_password(password):
            flash('Password does not meet security requirements', 'danger')
            return redirect(url_for('register'))
        
        # Check if username or email already exists
        if User.query.filter_by(username=username).first():
            flash('Username already exists', 'danger')
            return redirect(url_for('register'))
        
        if User.query.filter_by(email=email).first():
            flash('Email already exists', 'danger')
            return redirect(url_for('register'))
        
        # Create new user with hashed password
        hashed_password = hash_password(password)
        new_user = User(username=username, email=email, password=hashed_password)
        db.session.add(new_user)
        db.session.commit()
        
        flash('Registration successful! Please login', 'success')
        return redirect(url_for('login'))
    
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("10 per minute")  # Rate limit login attempts
def login():
    # Check if user is already logged in
    if session.get('authenticated'):
        flash('You are already logged in.', 'info')
        return redirect(url_for('index'))
        
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        totp_token = request.form.get('totp_token')
        
        # Check for account lockout
        is_locked, lockout_time = check_account_lockout(username)
        if is_locked:
            flash('Account is locked due to too many failed login attempts', 'danger')
            return render_template('login.html', lockout_time=lockout_time)
        
        # First phase - check username and password
        user = User.query.filter_by(username=username).first()
        if not user or not check_password(password, user.password):
            flash('Invalid username or password', 'danger')
            register_failed_login(username)
            return redirect(url_for('login'))
        
        # Second phase - check 2FA if enabled
        if user.two_factor_enabled:
            if not totp_token:
                # First step passed, show 2FA form
                session['username'] = username  # Store temporarily
                return render_template('login.html', show_2fa_form=True)
            
            # Verify TOTP code
            if not verify_totp(user.two_factor_secret, totp_token):
                flash('Invalid 2FA code', 'danger')
                return redirect(url_for('login'))
        
        # Login successful
        reset_failed_login(username)
        session['authenticated'] = True
        session['username'] = user.username
        session['user_id'] = user.id
        flash('Login successful!', 'success')
        
        # Redirect to intended page or default
        next_page = request.args.get('next')
        return redirect(next_page or url_for('index'))
    
    # Check if there's a lockout in progress
    username = request.args.get('username')
    if username:
        is_locked, lockout_time = check_account_lockout(username)
        if is_locked:
            return render_template('login.html', lockout_time=lockout_time)
    
    return render_template('login.html')

@app.route('/setup-2fa', methods=['GET', 'POST'])
def setup_2fa():
    # Ensure user is authenticated
    if not session.get('authenticated'):
        flash('Please login first', 'warning')
        return redirect(url_for('login'))
    
    user = User.query.filter_by(id=session['user_id']).first()
    if not user:
        flash('User not found', 'danger')
        return redirect(url_for('index'))
    
    # Generate 2FA secret if not exists
    if not user.two_factor_secret:
        user.two_factor_secret = generate_totp_secret()
        db.session.commit()
    
    # Generate QR code
    totp_uri = get_totp_uri(user.username, user.two_factor_secret)
    qr_code = generate_qr_code(totp_uri)
    
    if request.method == 'POST':
        token = request.form.get('token')
        
        # Verify token to confirm setup
        if verify_totp(user.two_factor_secret, token):
            user.two_factor_enabled = True
            db.session.commit()
            flash('Two-factor authentication enabled successfully!', 'success')
            return redirect(url_for('profile'))
        else:
            flash('Invalid verification code', 'danger')
    
    return render_template('setup_2fa.html', 
                          qr_code=qr_code,
                          secret_key=user.two_factor_secret)

@app.route('/disable-2fa', methods=['GET', 'POST'])
def disable_2fa():
    if not session.get('authenticated'):
        flash('Please login first', 'warning')
        return redirect(url_for('login'))
    
    user = User.query.filter_by(id=session['user_id']).first()
    
    if request.method == 'POST':
        password = request.form.get('password')
        
        # Verify password before disabling 2FA
        if check_password(password, user.password):
            user.two_factor_enabled = False
            db.session.commit()
            flash('Two-factor authentication has been disabled', 'success')
            return redirect(url_for('profile'))
        else:
            flash('Incorrect password', 'danger')
    
    return render_template('disable_2fa.html')

@app.route('/profile')
def profile():
    if not session.get('authenticated'):
        flash('Please login first', 'warning')
        return redirect(url_for('login'))
    
    user = User.query.filter_by(id=session['user_id']).first()
    if not user:
        flash('User not found', 'danger')
        session.clear()
        return redirect(url_for('login'))
    
    # Check if user has OAuth account linked
    oauth_linked = OAuthUser.query.filter_by(user_id=user.id).first() is not None
    
    # Generate Gravatar hash for profile picture
    gravatar_hash = get_gravatar_hash(user.email)
    
    return render_template('profile.html', 
                          user=user, 
                          oauth_linked=oauth_linked,
                          gravatar_hash=gravatar_hash)

@app.route('/logout')
def logout():
    # Debug the session before clearing
    print(f"[DEBUG] Logout called - Session before clear: {session}")
    
    # Clear the session
    session.clear()
    
    # Debug the session after clearing
    print(f"[DEBUG] Logout called - Session after clear: {session}")
    
    flash('You have been logged out', 'info')
    return redirect(url_for('login'))

@app.route('/comments', methods=['GET', 'POST'])
def comments():
    if request.method == 'POST' and session.get('authenticated'):
        content = request.form.get('content')
        
        # Sanitize input to prevent XSS
        sanitized_content = html.escape(content)
        
        user = User.query.filter_by(id=session['user_id']).first()
        if user:
            comment = Comment(
                user_id=user.id,
                username=user.username,
                content=sanitized_content
            )
            db.session.add(comment)
            db.session.commit()
            flash('Comment added', 'success')
        
    comments = Comment.query.order_by(Comment.created_at.desc()).all()
    return render_template('comments.html', comments=comments)

# OAuth 2.0 Routes
@app.route('/oauth/login')
def oauth_login():
    # Google OAuth is disabled, redirect to GitHub OAuth instead
    flash('Google OAuth has been disabled. Please use GitHub for OAuth login.', 'info')
    return redirect(url_for('github_login'))

@app.route('/github/login')
def github_login():
    # Debug the current session and request to understand the issue
    print(f"[DEBUG] GitHub login attempt - Session: {session}")
    print(f"[DEBUG] Request endpoint: {request.endpoint}")
    print(f"[DEBUG] Current user: {session.get('username')}")
    
    # Check if user is already logged in
    if session.get('authenticated'):
        flash('You are already logged in. Use the "Unlink" option on your profile page before trying to login with GitHub again.', 'info')
        return redirect(url_for('index'))
    
    # Use a hardcoded redirect URI that matches what's registered in GitHub OAuth App
    redirect_uri = "http://localhost:5000/github/callback"
    
    # Generate a secure state parameter and store it in the session
    state = hashlib.sha256(os.urandom(16)).hexdigest()
    session['github_oauth_state'] = state
    
    # Log OAuth attempt for debugging
    print(f"[DEBUG] GitHub OAuth starting with state: {state}")
    
    return oauth.github.authorize_redirect(redirect_uri, state=state)

@app.route('/oauth/callback')
def oauth_callback():
    # Google OAuth is disabled, redirect to login page
    flash('Google OAuth has been disabled. Please use GitHub for OAuth login.', 'info')
    return redirect(url_for('login'))
        
@app.route('/github/callback')
def github_callback():
    # Debug the request and session
    print(f"[DEBUG] GitHub callback received - Session: {session}")
    print(f"[DEBUG] Request args: {request.args}")
    
    # Get the state parameter from the request
    request_state = request.args.get('state')
    session_state = session.pop('github_oauth_state', None)
    
    print(f"[DEBUG] Request state: {request_state}")
    print(f"[DEBUG] Session state: {session_state}")
    
    # Check if state is valid
    if not session_state or request_state != session_state:
        flash('GitHub authentication failed: State parameter mismatch.', 'danger')
        return redirect(url_for('login'))
    
    try:
        token = oauth.github.authorize_access_token()
        
        # Get user info from GitHub API
        resp = oauth.github.get('user', token=token)
        github_user = resp.json()
        
        # GitHub doesn't always include email in user profile, so we make a separate request
        emails_resp = oauth.github.get('user/emails', token=token)
        emails = emails_resp.json()
        
        # Get the primary email address
        email = None
        for email_obj in emails:
            if email_obj.get('primary') and email_obj.get('verified'):
                email = email_obj.get('email')
                break
        
        if not email:
            flash('Could not retrieve your email address from GitHub', 'danger')
            return redirect(url_for('login'))
        
        user_info = {
            'id': str(github_user.get('id')),
            'name': github_user.get('name') or github_user.get('login'),
            'email': email
        }
        
    except Exception as e:
        flash(f'GitHub authentication error: {str(e)}', 'danger')
        return redirect(url_for('login'))
        
    # Check if GitHub OAuth user exists in database
    oauth_user = OAuthUser.query.filter_by(
        provider='github', 
        provider_user_id=user_info['id']
    ).first()
    
    if oauth_user:
        # OAuth user exists, login
        user = User.query.filter_by(id=oauth_user.user_id).first()
        if user:
            session['authenticated'] = True
            session['username'] = user.username
            session['user_id'] = user.id
            flash('Login via GitHub successful!', 'success')
        else:
            flash('User account not found', 'danger')
    else:
        # Check if user with same email exists
        email = user_info.get('email')
        user = User.query.filter_by(email=email).first()
        
        if user:
            # Link OAuth to existing account
            oauth_user = OAuthUser(
                user_id=user.id,
                provider='github',
                provider_user_id=user_info['id'],
                access_token=token['access_token'],
                refresh_token=token.get('refresh_token')
            )
            db.session.add(oauth_user)
            db.session.commit()
            
            session['authenticated'] = True
            session['username'] = user.username
            session['user_id'] = user.id
            flash('Account linked with GitHub!', 'success')
        else:
            # Create new user from OAuth
            username = f"github_{user_info['id'][:8]}"
            password = hash_password(os.urandom(24).hex())  # Random secure password
            
            new_user = User(
                username=username,
                email=email,
                password=password
            )
            db.session.add(new_user)
            db.session.flush()  # Get the user ID without committing
            
            # Create OAuth link
            oauth_user = OAuthUser(
                user_id=new_user.id,
                provider='github',
                provider_user_id=user_info['id'],
                access_token=token['access_token'],
                refresh_token=token.get('refresh_token')
            )
            db.session.add(oauth_user)
            db.session.commit()
            session['authenticated'] = True
            session['username'] = new_user.username
            session['user_id'] = new_user.id
            flash('New account created via GitHub!', 'success')
    
    return redirect(url_for('index'))

@app.route('/unlink-oauth')
@app.route('/unlink_oauth')  # Add the underscore version as well for URL compatibility
def unlink_oauth():
    if not session.get('authenticated'):
        flash('Please login first', 'warning')
        return redirect(url_for('login'))
    
    oauth_user = OAuthUser.query.filter_by(user_id=session['user_id']).first()
    if oauth_user:
        db.session.delete(oauth_user)
        db.session.commit()
        flash('OAuth account unlinked', 'success')
    
    return redirect(url_for('profile'))

# Protected Resource (API endpoint)
@app.route('/protected-resource')
def protected_resource():
    if not session.get('authenticated'):
        flash('Please login first', 'warning')
        return redirect(url_for('login'))
    
    user = User.query.filter_by(id=session['user_id']).first()
    if not user:
        abort(404)
    
    # Get OAuth info if available
    oauth_user = OAuthUser.query.filter_by(user_id=user.id).first()
    user.oauth_user = oauth_user is not None
    
    # Mock API data
    api_data = {
        'user_id': user.id,
        'username': user.username,
        'access_level': 'admin' if user.two_factor_enabled else 'user',
        'timestamp': datetime.utcnow().isoformat(),
        'data': [
            {'id': 1, 'value': 'Protected data item 1'},
            {'id': 2, 'value': 'Protected data item 2'},
            {'id': 3, 'value': 'Protected data item 3'},
        ]
    }
    
    return render_template('protected_resource.html', user=user, api_data=api_data)

# Change Password
@app.route('/change-password', methods=['GET', 'POST'])
def change_password():
    if not session.get('authenticated'):
        flash('Please login first', 'warning')
        return redirect(url_for('login'))
    
    user = User.query.filter_by(id=session['user_id']).first()
    
    if request.method == 'POST':
        current_password = request.form.get('current_password')
        new_password = request.form.get('new_password')
        confirm_password = request.form.get('confirm_password')
        
        # Verify current password
        if not check_password(current_password, user.password):
            flash('Current password is incorrect', 'danger')
            return redirect(url_for('change_password'))
        
        # Validate new password
        if new_password != confirm_password:
            flash('New passwords do not match', 'danger')
            return redirect(url_for('change_password'))
            
        if not is_valid_password(new_password):
            flash('New password does not meet security requirements', 'danger')
            return redirect(url_for('change_password'))
        
        # Update password
        user.password = hash_password(new_password)
        db.session.commit()
        flash('Password updated successfully', 'success')
        return redirect(url_for('profile'))
    
    return render_template('change_password.html')

# OAuth2 Mock Server Implementation (Demo Only)
@app.route('/auth', methods=['GET'])
def auth():
    """
    OAuth2 authorization endpoint (mock implementation for demo)
    """
    client_id = request.args.get('client_id')
    redirect_uri = request.args.get('redirect_uri')
    state = request.args.get('state')
    
    # Validate client_id and redirect_uri
    if client_id != app.config['MOCK_CLIENT_ID']:
        return jsonify({'error': 'invalid_client'}), 400
    
    # In a real implementation, you would show an authorization page
    # For demo, we'll auto-approve
    # Generate authorization code
    auth_code = str(uuid.uuid4())
    app.config['MOCK_AUTH_CODES'][auth_code] = {
        'client_id': client_id,
        'redirect_uri': redirect_uri,
        'expires_at': datetime.utcnow() + timedelta(minutes=10)
    }
    
    # Redirect back to client with auth code
    callback_url = f"{redirect_uri}?code={auth_code}"
    if state:
        callback_url += f"&state={state}"
    
    return redirect(callback_url)

@app.route('/approve-auth', methods=['POST'])
def approve_auth():
    """
    Endpoint for test script to get auth code
    """
    client_id = request.form.get('client_id')
    redirect_uri = request.form.get('redirect_uri')
    
    # Validate client_id
    if client_id != app.config['MOCK_CLIENT_ID']:
        return jsonify({'error': 'invalid_client'}), 400
    
    # Generate auth code
    auth_code = str(uuid.uuid4())
    app.config['MOCK_AUTH_CODES'][auth_code] = {
        'client_id': client_id,
        'redirect_uri': redirect_uri,
        'expires_at': datetime.utcnow() + timedelta(minutes=10)
    }
    
    # Return with code in URL for test script
    return redirect(f"{redirect_uri}?code={auth_code}")

@app.route('/token', methods=['POST'])
def token():
    """
    OAuth2 token endpoint (mock implementation for demo)
    """
    code = request.form.get('code')
    redirect_uri = request.form.get('redirect_uri')
    client_id = request.form.get('client_id')
    client_secret = request.form.get('client_secret')
    
    # Validate client credentials
    if client_id != app.config['MOCK_CLIENT_ID'] or client_secret != app.config['MOCK_CLIENT_SECRET']:
        return jsonify({'error': 'invalid_client'}), 400
    
    # Check if auth code exists and is valid
    auth_data = app.config['MOCK_AUTH_CODES'].get(code)
    if not auth_data:
        return jsonify({'error': 'invalid_grant'}), 400
    
    if auth_data['expires_at'] < datetime.utcnow():
        app.config['MOCK_AUTH_CODES'].pop(code)
        return jsonify({'error': 'expired_code'}), 400
    
    if auth_data['client_id'] != client_id or auth_data['redirect_uri'] != redirect_uri:
        return jsonify({'error': 'invalid_grant'}), 400
    
    # Generate access token
    access_token = str(uuid.uuid4())
    refresh_token = str(uuid.uuid4())
    
    # Store token
    app.config['MOCK_TOKENS'][access_token] = {
        'client_id': client_id,
        'expires_at': datetime.utcnow() + timedelta(hours=1)
    }
    
    # Remove used auth code
    app.config['MOCK_AUTH_CODES'].pop(code)
    
    # Return token response
    return jsonify({
        'access_token': access_token,
        'token_type': 'bearer',
        'expires_in': 3600,
        'refresh_token': refresh_token
    })

# Helper route for OAuth setup
@app.route('/oauth-help')
def oauth_help():
    return app.send_static_file('oauth_help.html')

# Troubleshooting route for OAuth issues
@app.route('/oauth-troubleshoot')
def oauth_troubleshoot():
    return app.send_static_file('oauth_troubleshoot.html')

# Error handlers
@app.errorhandler(404)
def page_not_found(e):
    return render_template('error.html', error="Page not found"), 404

@app.errorhandler(500)
def internal_server_error(e):
    return render_template('error.html', error="Internal server error"), 500

# Debug routes for troubleshooting OAuth issues
@app.route('/debug/session')
def debug_session():
    """Display current session contents (for debugging only)"""
    if not app.debug:
        return "Debug endpoints only available in debug mode", 403
        
    session_data = {k: v for k, v in session.items()}
    return jsonify({
        'session': session_data,
        'authenticated': session.get('authenticated', False),
        'username': session.get('username', None)
    })

@app.route('/debug/test-github')
def debug_test_github():
    """Test GitHub OAuth setup (for debugging only)"""
    if not app.debug:
        return "Debug endpoints only available in debug mode", 403
        
    # Force logout to start with clean session
    session.clear()
    
    # Redirect to GitHub login
    return redirect(url_for('github_login'))

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)