from flask import Flask, render_template, request, jsonify, redirect, url_for, session, flash
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from flask_wtf import FlaskForm, CSRFProtect
from wtforms import StringField, PasswordField, SelectField, BooleanField, TextAreaField, validators
import bcrypt
import os
from datetime import datetime, timedelta
import json
import re
import secrets

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', secrets.token_hex(32))
app.config['SQLALCHEMY_DATABASE_URI'] = os.environ.get('DATABASE_URL', 'sqlite:///cloud_security.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['WTF_CSRF_ENABLED'] = True
app.config['WTF_CSRF_TIME_LIMIT'] = 3600
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=1)
app.config['MAX_LOGIN_ATTEMPTS'] = 5
app.config['ACCOUNT_LOCKOUT_TIME'] = timedelta(minutes=15)

db = SQLAlchemy(app)
csrf = CSRFProtect(app)
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    password = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(50), default='user')
    email = db.Column(db.String(100), unique=True)
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_login = db.Column(db.DateTime)
    failed_login_attempts = db.Column(db.Integer, default=0)
    locked_until = db.Column(db.DateTime)

class SecurityLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    event_type = db.Column(db.String(100), nullable=False)
    severity = db.Column(db.Enum('low', 'medium', 'high', 'critical'), default='low')
    description = db.Column(db.Text)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    source_ip = db.Column(db.String(45))
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'))

class Threat(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    threat_name = db.Column(db.String(100), nullable=False)
    risk_level = db.Column(db.Enum('low', 'medium', 'high', 'critical'), default='low')
    threat_type = db.Column(db.String(50))
    description = db.Column(db.Text)
    detected_time = db.Column(db.DateTime, default=datetime.utcnow)
    status = db.Column(db.Enum('active', 'resolved', 'false_positive'), default='active')
    source_ip = db.Column(db.String(45))

class SystemStatus(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    server_name = db.Column(db.String(100), nullable=False)
    status = db.Column(db.Enum('online', 'offline', 'warning', 'critical'), default='online')
    last_checked = db.Column(db.DateTime, default=datetime.utcnow)
    cpu_usage = db.Column(db.Numeric(5,2))
    memory_usage = db.Column(db.Numeric(5,2))
    disk_usage = db.Column(db.Numeric(5,2))

class Alert(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    message = db.Column(db.Text)
    severity = db.Column(db.Enum('low', 'medium', 'high', 'critical'), default='low')
    status = db.Column(db.Enum('active', 'acknowledged', 'resolved'), default='active')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    resolved_at = db.Column(db.DateTime)

class UserPreferences(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    theme = db.Column(db.String(20), default='light')
    notifications_enabled = db.Column(db.Boolean, default=True)
    language = db.Column(db.String(10), default='en')
    timezone = db.Column(db.String(50), default='UTC')

class APIKey(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    key_name = db.Column(db.String(100), nullable=False)
    api_key = db.Column(db.String(255), unique=True, nullable=False)
    permissions = db.Column(db.Text)  # JSON string of permissions
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_used = db.Column(db.DateTime)
    expires_at = db.Column(db.DateTime)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

class UserForm(FlaskForm):
    username = StringField('Username', [validators.Length(min=4, max=50)])
    email = StringField('Email', [validators.Email()])
    password = PasswordField('Password', [validators.Length(min=8)])
    role = SelectField('Role', choices=[('user', 'User'), ('admin', 'Admin')], default='user')
    is_active = BooleanField('Active')

class LoginForm(FlaskForm):
    username = StringField('Username', [validators.DataRequired()])
    password = PasswordField('Password', [validators.DataRequired()])

def admin_required(f):
    from functools import wraps
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role != 'admin':
            flash('Admin access required.', 'error')
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    return decorated_function

def validate_password(password):
    """Validate password strength"""
    if len(password) < 8:
        return False, "Password must be at least 8 characters long"
    if not re.search(r'[A-Z]', password):
        return False, "Password must contain at least one uppercase letter"
    if not re.search(r'[a-z]', password):
        return False, "Password must contain at least one lowercase letter"
    if not re.search(r'\d', password):
        return False, "Password must contain at least one digit"
    if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        return False, "Password must contain at least one special character"
    return True, "Password is valid"

def log_security_event(event_type, description, severity='low', user_id=None, source_ip=None):
    """Log security events"""
    try:
        user_id = user_id or (current_user.id if current_user.is_authenticated else None)
    except:
        user_id = None
    
    try:
        source_ip = source_ip or request.remote_addr
    except:
        source_ip = None
    
    log = SecurityLog(
        event_type=event_type,
        description=description,
        severity=severity,
        user_id=user_id,
        source_ip=source_ip
    )
    db.session.add(log)
    db.session.commit()

def create_admin():
    password_hash = bcrypt.hashpw("admin123".encode("utf-8"), bcrypt.gensalt()).decode("utf-8")

    user = User.query.filter_by(username='admin').first()
    if user:
        user.password = password_hash
        user.role = 'admin'
        message = "Admin user UPDATED: admin / admin123"
    else:
        user = User(username="admin", password=password_hash, role="admin")
        db.session.add(user)
        message = "Admin user CREATED: admin / admin123"

    db.session.commit()
    log_security_event('admin_created', f'Admin user created/updated: {message}', 'medium')
    return message

@app.route('/')
def index():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        source_ip = request.remote_addr

        user = User.query.filter_by(username=username).first()
        
        # Check if user is locked
        if user and user.locked_until and user.locked_until > datetime.utcnow():
            flash('Account is locked. Please try again later.', 'error')
            log_security_event('login_blocked', f'Login attempt for locked account: {username}', 'medium', source_ip=source_ip)
            return render_template('login.html', form=form)
        
        if user and user.is_active and bcrypt.checkpw(password.encode('utf-8'), user.password.encode('utf-8')):
            # Reset failed attempts on successful login
            user.failed_login_attempts = 0
            user.locked_until = None
            user.last_login = datetime.utcnow()
            db.session.commit()
            
            login_user(user)
            log_security_event('login_success', f'User {username} logged in successfully', 'low', user_id=user.id, source_ip=source_ip)
            return redirect(url_for('dashboard'))
        else:
            # Handle failed login
            if user:
                user.failed_login_attempts += 1
                if user.failed_login_attempts >= app.config['MAX_LOGIN_ATTEMPTS']:
                    user.locked_until = datetime.utcnow() + app.config['ACCOUNT_LOCKOUT_TIME']
                    flash('Account locked due to too many failed attempts. Please try again later.', 'error')
                    log_security_event('account_locked', f'Account {username} locked due to failed attempts', 'high', user_id=user.id, source_ip=source_ip)
                else:
                    remaining_attempts = app.config['MAX_LOGIN_ATTEMPTS'] - user.failed_login_attempts
                    flash(f'Invalid username or password. {remaining_attempts} attempts remaining.', 'error')
                db.session.commit()
            else:
                flash('Invalid username or password.', 'error')
            
            log_security_event('login_failed', f'Failed login attempt for username: {username}', 'medium', source_ip=source_ip)

    return render_template('login.html', form=form)

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

@app.route("/dashboard")
@login_required
def dashboard():
    users = User.query.all()
    return render_template("dashboard.html", users=users)

# API Routes
@app.route('/api/dashboard-data')
@login_required
def dashboard_data():
    # Get summary statistics
    total_threats = Threat.query.count()
    active_alerts = Alert.query.filter_by(status='active').count()
    protected_servers = SystemStatus.query.filter_by(status='online').count()
    
    # Calculate dynamic security score
    base_score = 100
    threat_penalty = min(total_threats * 2, 30)  # Max 30 points penalty
    alert_penalty = min(active_alerts * 5, 25)   # Max 25 points penalty
    server_bonus = max(protected_servers * 2, 0)  # Bonus for protected servers
    
    security_score = max(0, min(100, base_score - threat_penalty - alert_penalty + server_bonus))

    # Get recent threats
    recent_threats = Threat.query.order_by(Threat.detected_time.desc()).limit(5).all()
    threats_data = []
    for threat in recent_threats:
        threats_data.append({
            'id': threat.id,
            'name': threat.threat_name,
            'level': threat.risk_level,
            'time': threat.detected_time.strftime('%Y-%m-%d %H:%M:%S'),
            'type': threat.threat_type
        })

    # Get system status
    systems = SystemStatus.query.all()
    system_data = []
    for system in systems:
        system_data.append({
            'name': system.server_name,
            'status': system.status,
            'cpu': float(system.cpu_usage) if system.cpu_usage else 0,
            'memory': float(system.memory_usage) if system.memory_usage else 0,
            'disk': float(system.disk_usage) if system.disk_usage else 0
        })

    # Get recent logs
    recent_logs = SecurityLog.query.order_by(SecurityLog.timestamp.desc()).limit(10).all()
    logs_data = []
    for log in recent_logs:
        logs_data.append({
            'id': log.id,
            'type': log.event_type,
            'severity': log.severity,
            'description': log.description,
            'timestamp': log.timestamp.strftime('%Y-%m-%d %H:%M:%S'),
            'ip': log.source_ip
        })

    return jsonify({
        'summary': {
            'total_threats': total_threats,
            'active_alerts': active_alerts,
            'protected_servers': protected_servers,
            'security_score': security_score
        },
        'threats': threats_data,
        'systems': system_data,
        'logs': logs_data
    })

@app.route('/api/chart-data')
@login_required
def chart_data():
    # Mock chart data - in real app, this would be calculated from database
    attack_data = {
        'labels': ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'],
        'datasets': [{
            'label': 'Attacks',
            'data': [12, 19, 3, 5, 2, 3, 9],
            'borderColor': 'rgb(59, 130, 246)',
            'backgroundColor': 'rgba(59, 130, 246, 0.1)',
        }]
    }
    
    threat_types = {
        'labels': ['Malware', 'DDoS', 'Injection', 'Brute Force', 'Phishing'],
        'datasets': [{
            'data': [30, 25, 20, 15, 10],
            'backgroundColor': [
                'rgba(239, 68, 68, 0.8)',
                'rgba(245, 101, 101, 0.8)',
                'rgba(251, 146, 60, 0.8)',
                'rgba(34, 197, 94, 0.8)',
                'rgba(59, 130, 246, 0.8)'
            ]
        }]
    }

    system_health = {
        'labels': ['CPU', 'Memory', 'Disk', 'Network'],
        'datasets': [{
            'label': 'Usage %',
            'data': [45, 67, 23, 34],
            'backgroundColor': 'rgba(139, 92, 246, 0.8)'
        }]
    }

    return jsonify({
        'attacks': attack_data,
        'threat_types': threat_types,
        'system_health': system_health
    })

@app.route('/api/logs')
@login_required
def get_logs():
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 20, type=int)

    logs = SecurityLog.query.order_by(SecurityLog.timestamp.desc()).paginate(page=page, per_page=per_page)
    logs_data = []
    for log in logs.items:
        logs_data.append({
            'id': log.id,
            'event_type': log.event_type,
            'severity': log.severity,
            'description': log.description,
            'timestamp': log.timestamp.strftime('%Y-%m-%d %H:%M:%S'),
            'source_ip': log.source_ip
        })

    return jsonify({
        'logs': logs_data,
        'total': logs.total,
        'pages': logs.pages,
        'current_page': logs.page
    })

@app.route('/api/threats')
@login_required
def get_threats():
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 20, type=int)

    threats = Threat.query.order_by(Threat.detected_time.desc()).paginate(page=page, per_page=per_page)
    threats_data = []
    for threat in threats.items:
        threats_data.append({
            'id': threat.id,
            'threat_name': threat.threat_name,
            'risk_level': threat.risk_level,
            'threat_type': threat.threat_type,
            'description': threat.description,
            'detected_time': threat.detected_time.strftime('%Y-%m-%d %H:%M:%S'),
            'status': threat.status,
            'source_ip': threat.source_ip
        })

    return jsonify({
        'threats': threats_data,
        'total': threats.total,
        'pages': threats.pages,
        'current_page': threats.page
    })

@app.route('/api/alerts')
@login_required
def get_alerts():
    alerts = Alert.query.filter_by(status='active').order_by(Alert.created_at.desc()).all()
    alerts_data = []
    for alert in alerts:
        alerts_data.append({
            'id': alert.id,
            'title': alert.title,
            'message': alert.message,
            'severity': alert.severity,
            'created_at': alert.created_at.strftime('%Y-%m-%d %H:%M:%S')
        })

    return jsonify({'alerts': alerts_data})

# User Management Routes
@app.route('/users')
@login_required
@admin_required
def users_page():
    users = User.query.all()
    return render_template('users.html', users=users)

@app.route('/api/users')
@login_required
@admin_required
def api_users():
    users = User.query.all()
    users_data = []
    for user in users:
        users_data.append({
            'id': user.id,
            'username': user.username,
            'email': user.email,
            'role': user.role,
            'is_active': user.is_active,
            'created_at': user.created_at.strftime('%Y-%m-%d %H:%M:%S') if user.created_at else None,
            'last_login': user.last_login.strftime('%Y-%m-%d %H:%M:%S') if user.last_login else None,
            'failed_login_attempts': user.failed_login_attempts,
            'locked_until': user.locked_until.strftime('%Y-%m-%d %H:%M:%S') if user.locked_until else None
        })
    return jsonify({'users': users_data})

@app.route('/api/users/add', methods=['POST'])
@login_required
@admin_required
def add_user():
    data = request.get_json()
    
    # Validate required fields
    if not data.get('username') or not data.get('password'):
        return jsonify({'error': 'Username and password are required'}), 400
    
    # Check if username already exists
    if User.query.filter_by(username=data['username']).first():
        return jsonify({'error': 'Username already exists'}), 400
    
    # Check if email already exists
    if data.get('email') and User.query.filter_by(email=data['email']).first():
        return jsonify({'error': 'Email already exists'}), 400
    
    # Validate password strength
    is_valid, message = validate_password(data['password'])
    if not is_valid:
        return jsonify({'error': message}), 400
    
    # Create user
    password_hash = bcrypt.hashpw(data['password'].encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
    user = User(
        username=data['username'],
        password=password_hash,
        email=data.get('email'),
        role=data.get('role', 'user'),
        is_active=data.get('is_active', True)
    )
    
    db.session.add(user)
    db.session.commit()
    
    log_security_event('user_created', f'User {data["username"]} created by {current_user.username}', 'medium', user_id=user.id)
    
    return jsonify({'message': 'User created successfully', 'user_id': user.id})

@app.route('/api/users/<int:user_id>/update', methods=['PUT'])
@login_required
@admin_required
def update_user(user_id):
    user = User.query.get_or_404(user_id)
    data = request.get_json()
    
    # Prevent self-deactivation
    if user.id == current_user.id and data.get('is_active') == False:
        return jsonify({'error': 'Cannot deactivate your own account'}), 400
    
    # Update fields
    if 'email' in data:
        if data['email'] and User.query.filter(User.email == data['email'], User.id != user_id).first():
            return jsonify({'error': 'Email already exists'}), 400
        user.email = data['email']
    
    if 'role' in data:
        # Prevent self-role change
        if user.id == current_user.id and data['role'] != 'admin':
            return jsonify({'error': 'Cannot change your own admin role'}), 400
        user.role = data['role']
    
    if 'is_active' in data:
        user.is_active = data['is_active']
    
    if 'password' in data and data['password']:
        is_valid, message = validate_password(data['password'])
        if not is_valid:
            return jsonify({'error': message}), 400
        user.password = bcrypt.hashpw(data['password'].encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
    
    db.session.commit()
    
    log_security_event('user_updated', f'User {user.username} updated by {current_user.username}', 'medium', user_id=user.id)
    
    return jsonify({'message': 'User updated successfully'})

@app.route('/api/users/<int:user_id>/delete', methods=['DELETE'])
@login_required
@admin_required
def delete_user(user_id):
    user = User.query.get_or_404(user_id)
    
    # Prevent self-deletion
    if user.id == current_user.id:
        return jsonify({'error': 'Cannot delete your own account'}), 400
    
    username = user.username
    db.session.delete(user)
    db.session.commit()
    
    log_security_event('user_deleted', f'User {username} deleted by {current_user.username}', 'high')
    
    return jsonify({'message': 'User deleted successfully'})

@app.route('/api/users/<int:user_id>/toggle-status', methods=['POST'])
@login_required
@admin_required
def toggle_user_status(user_id):
    user = User.query.get_or_404(user_id)
    
    # Prevent self-deactivation
    if user.id == current_user.id:
        return jsonify({'error': 'Cannot change your own status'}), 400
    
    user.is_active = not user.is_active
    db.session.commit()
    
    status = 'activated' if user.is_active else 'deactivated'
    log_security_event('user_status_changed', f'User {user.username} {status} by {current_user.username}', 'medium', user_id=user.id)
    
    return jsonify({'message': f'User {status} successfully', 'is_active': user.is_active})

@app.route('/api/users/<int:user_id>/status', methods=['PUT'])
@login_required
@admin_required
def update_user_status(user_id):
    """Alternative endpoint for status toggle - matches requirements"""
    return toggle_user_status(user_id)

@app.route('/api/users/<int:user_id>/role', methods=['PUT'])
@login_required
@admin_required
def change_user_role(user_id):
    user = User.query.get_or_404(user_id)
    data = request.get_json()
    
    if 'role' not in data:
        return jsonify({'error': 'Role is required'}), 400
    
    # Prevent self-role change
    if user.id == current_user.id and data['role'] != 'admin':
        return jsonify({'error': 'Cannot change your own admin role'}), 400
    
    old_role = user.role
    user.role = data['role']
    db.session.commit()
    
    log_security_event('role_changed', f'User {user.username} role changed from {old_role} to {data["role"]} by {current_user.username}', 'medium', user_id=user.id)
    
    return jsonify({'message': 'User role updated successfully', 'role': user.role})

# Settings Section Routes
@app.route('/settings')
@login_required
def settings_page():
    return render_template('settings.html')

@app.route('/api/settings/profile', methods=['GET', 'POST'])
@login_required
def update_profile():
    if request.method == 'GET':
        return jsonify({
            'username': current_user.username,
            'email': current_user.email,
            'role': current_user.role,
            'created_at': current_user.created_at.strftime('%Y-%m-%d %H:%M:%S') if current_user.created_at else None,
            'last_login': current_user.last_login.strftime('%Y-%m-%d %H:%M:%S') if current_user.last_login else None
        })
    
    data = request.get_json()
    
    # Update email if provided
    if 'email' in data:
        if data['email'] and User.query.filter(User.email == data['email'], User.id != current_user.id).first():
            return jsonify({'error': 'Email already exists'}), 400
        current_user.email = data['email']
    
    db.session.commit()
    log_security_event('profile_updated', f'Profile updated for user {current_user.username}', 'low')
    
    return jsonify({'message': 'Profile updated successfully'})

@app.route('/api/settings/password', methods=['POST'])
@login_required
def change_password():
    data = request.get_json()
    
    if not data.get('current_password') or not data.get('new_password'):
        return jsonify({'error': 'Current password and new password are required'}), 400
    
    # Verify current password
    if not bcrypt.checkpw(data['current_password'].encode('utf-8'), current_user.password.encode('utf-8')):
        return jsonify({'error': 'Current password is incorrect'}), 400
    
    # Validate new password
    is_valid, message = validate_password(data['new_password'])
    if not is_valid:
        return jsonify({'error': message}), 400
    
    # Update password
    current_user.password = bcrypt.hashpw(data['new_password'].encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
    db.session.commit()
    
    log_security_event('password_changed', f'Password changed for user {current_user.username}', 'medium')
    
    return jsonify({'message': 'Password changed successfully'})

@app.route('/api/settings/preferences', methods=['GET', 'POST'])
@login_required
def user_preferences():
    if request.method == 'GET':
        prefs = UserPreferences.query.filter_by(user_id=current_user.id).first()
        if not prefs:
            prefs = UserPreferences(user_id=current_user.id)
            db.session.add(prefs)
            db.session.commit()
        
        return jsonify({
            'theme': prefs.theme,
            'notifications_enabled': prefs.notifications_enabled,
            'language': prefs.language,
            'timezone': prefs.timezone
        })
    
    data = request.get_json()
    prefs = UserPreferences.query.filter_by(user_id=current_user.id).first()
    if not prefs:
        prefs = UserPreferences(user_id=current_user.id)
        db.session.add(prefs)
    
    # Update preferences
    if 'theme' in data:
        prefs.theme = data['theme']
    if 'notifications_enabled' in data:
        prefs.notifications_enabled = data['notifications_enabled']
    if 'language' in data:
        prefs.language = data['language']
    if 'timezone' in data:
        prefs.timezone = data['timezone']
    
    db.session.commit()
    
    return jsonify({'message': 'Preferences saved successfully'})

@app.route('/api/settings/notifications', methods=['GET', 'POST'])
@login_required
def notification_preferences():
    if request.method == 'GET':
        prefs = UserPreferences.query.filter_by(user_id=current_user.id).first()
        if not prefs:
            prefs = UserPreferences(user_id=current_user.id)
            db.session.add(prefs)
            db.session.commit()
        
        return jsonify({
            'email_notifications': prefs.notifications_enabled,
            'sms_alerts': False,  # Could add this field to DB later
            'weekly_summary': True  # Could add this field to DB later
        })
    
    data = request.get_json()
    prefs = UserPreferences.query.filter_by(user_id=current_user.id).first()
    if not prefs:
        prefs = UserPreferences(user_id=current_user.id)
        db.session.add(prefs)
    
    # Update notification preferences
    if 'email_notifications' in data:
        prefs.notifications_enabled = data['email_notifications']
    
    db.session.commit()
    
    return jsonify({'message': 'Notification preferences saved successfully'})

@app.route('/api/settings/theme', methods=['GET', 'POST'])
@login_required
def theme_settings():
    if request.method == 'GET':
        prefs = UserPreferences.query.filter_by(user_id=current_user.id).first()
        if not prefs:
            prefs = UserPreferences(user_id=current_user.id)
            db.session.add(prefs)
            db.session.commit()
        
        return jsonify({
            'theme': prefs.theme,
            'primary_color': '#3b82f6',  # Default blue
            'sidebar_color': '#1f2937'  # Default dark gray
        })
    
    data = request.get_json()
    prefs = UserPreferences.query.filter_by(user_id=current_user.id).first()
    if not prefs:
        prefs = UserPreferences(user_id=current_user.id)
        db.session.add(prefs)
    
    # Update theme
    if 'theme' in data:
        prefs.theme = data['theme']
    
    db.session.commit()
    
    return jsonify({'message': 'Theme saved successfully', 'theme': prefs.theme})

# Additional API routes for consistency with requirements
@app.route('/api/user/profile', methods=['GET', 'PUT'])
@login_required
def user_profile_alt():
    """Alias for /api/settings/profile"""
    return update_profile()

@app.route('/api/user/change-password', methods=['PUT'])
@login_required
def change_password_alt():
    """Alias for /api/settings/password"""
    return change_password()

@app.route('/api/user/preferences', methods=['GET', 'PUT'])
@login_required
def user_preferences_alt():
    """Alias for /api/settings/preferences"""
    return user_preferences()

@app.route('/api/user/notifications', methods=['PUT'])
@login_required
def notification_preferences_alt():
    """Alias for /api/settings/notifications"""
    return notification_preferences()

@app.route('/api/api-keys', methods=['GET', 'POST'])
@login_required
def api_keys_alt():
    """Alias for /api/settings/api-keys"""
    return api_keys()

@app.route('/api/api-keys/<int:key_id>', methods=['DELETE'])
@login_required
def delete_api_key_alt(key_id):
    """Alias for /api/settings/api-keys/<id>"""
    return delete_api_key(key_id)

@app.route('/api/settings/api-keys', methods=['GET', 'POST'])
@login_required
def api_keys():
    if request.method == 'GET':
        keys = APIKey.query.filter_by(user_id=current_user.id, is_active=True).all()
        keys_data = []
        for key in keys:
            keys_data.append({
                'id': key.id,
                'key_name': key.key_name,
                'api_key': key.api_key[:8] + '...' + key.api_key[-8:],  # Show partial key
                'permissions': json.loads(key.permissions) if key.permissions else [],
                'created_at': key.created_at.strftime('%Y-%m-%d %H:%M:%S'),
                'last_used': key.last_used.strftime('%Y-%m-%d %H:%M:%S') if key.last_used else None,
                'expires_at': key.expires_at.strftime('%Y-%m-%d %H:%M:%S') if key.expires_at else None
            })
        return jsonify({'api_keys': keys_data})
    
    # Create new API key
    data = request.get_json()
    
    if not data.get('key_name'):
        return jsonify({'error': 'Key name is required'}), 400
    
    # Generate API key
    api_key = secrets.token_urlsafe(32)
    permissions = json.dumps(data.get('permissions', []))
    expires_at = None
    
    if data.get('expires_days'):
        expires_at = datetime.utcnow() + timedelta(days=data['expires_days'])
    
    new_key = APIKey(
        user_id=current_user.id,
        key_name=data['key_name'],
        api_key=api_key,
        permissions=permissions,
        expires_at=expires_at
    )
    
    db.session.add(new_key)
    db.session.commit()
    
    log_security_event('api_key_created', f'API key "{data["key_name"]}" created for user {current_user.username}', 'medium')
    
    return jsonify({
        'message': 'API key created successfully',
        'api_key': api_key,  # Return full key only on creation
        'key_id': new_key.id
    })

@app.route('/api/settings/api-keys/<int:key_id>', methods=['DELETE'])
@login_required
def delete_api_key(key_id):
    key = APIKey.query.filter_by(id=key_id, user_id=current_user.id).first()
    if not key:
        return jsonify({'error': 'API key not found'}), 404
    
    key_name = key.key_name
    db.session.delete(key)
    db.session.commit()
    
    log_security_event('api_key_deleted', f'API key "{key_name}" deleted by user {current_user.username}', 'medium')
    
    return jsonify({'message': 'API key deleted successfully'})

@app.route('/api/settings/api-keys/<int:key_id>/toggle', methods=['POST'])
@login_required
def toggle_api_key(key_id):
    key = APIKey.query.filter_by(id=key_id, user_id=current_user.id).first()
    if not key:
        return jsonify({'error': 'API key not found'}), 404
    
    key.is_active = not key.is_active
    db.session.commit()
    
    status = 'activated' if key.is_active else 'deactivated'
    log_security_event('api_key_toggled', f'API key "{key.key_name}" {status} by user {current_user.username}', 'low')
    
    return jsonify({'message': f'API key {status} successfully', 'is_active': key.is_active})

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)