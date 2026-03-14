from flask import Flask, render_template, request, jsonify, redirect, url_for, session, flash
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
import bcrypt
import os
from datetime import datetime, timedelta
import json


app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key-here-change-in-production'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///cloud_security.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    password = db.Column(db.String(255), nullable=False)
    role = db.Column(db.Enum('admin', 'user'), default='user')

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

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

@app.route('/create-admin')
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
    return message

@app.route('/')
def index():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')

        user = User.query.filter_by(username=username).first()
        if user and bcrypt.checkpw(password.encode('utf-8'), user.password.encode('utf-8')):
            login_user(user)
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid username or password', 'error')

    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    return render_template('dashboard.html')

# API Routes
@app.route('/api/dashboard-data')
@login_required
def dashboard_data():
    # Get summary statistics
    total_threats = Threat.query.count()
    active_alerts = Alert.query.filter_by(status='active').count()
    protected_servers = SystemStatus.query.filter_by(status='online').count()
    security_score = 85  # Mock security score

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

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)