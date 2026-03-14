# Cloud Security Management Dashboard

A comprehensive cybersecurity dashboard built with Flask, Tailwind CSS, and SQLite for monitoring cloud infrastructure security, detecting threats, and managing system health.

## Features

- **Authentication System**: Secure login with password hashing and session management
- **Dashboard Overview**: Real-time security metrics and system status
- **Threat Monitoring**: Live threat detection and analysis
- **Security Analytics**: Interactive charts for attack statistics and threat distribution
- **Log Management**: Comprehensive security event logging
- **Alert System**: Real-time notifications for security incidents
- **User Management**: Admin panel for user and permission management
- **Responsive Design**: Modern UI that works on desktop, tablet, and mobile

## Tech Stack

- **Backend**: Python Flask
- **Frontend**: HTML5, Tailwind CSS, JavaScript
- **Database**: SQLite (can be easily switched to MySQL/PostgreSQL)
- **Charts**: Chart.js
- **Icons**: Font Awesome

## Project Structure

```
cloud-security-dashboard/
├── app.py                      # Flask application
├── requirements.txt            # Python dependencies
├── cloud_security.db          # SQLite database (created automatically)
├── database/
│   └── schema.sql             # Database schema
├── static/
│   ├── css/
│   │   └── style.css          # Custom styles
│   └── js/
│       └── script.js          # Frontend JavaScript
└── templates/
    ├── login.html             # Login page
    └── dashboard.html         # Main dashboard
```

## Quick Start

### Prerequisites

- Python 3.8+

### 1. Clone/Download the Project

Navigate to your desired directory and ensure all files are in place.

### 2. Install Dependencies

```bash
pip install -r requirements.txt
```

### 3. Run the Application

```bash
python app.py
```

The application will be available at `http://localhost:5000`

## Default Login Credentials

- **Username**: admin
- **Password**: admin123

## Database Setup

The application uses SQLite by default, which requires no additional setup. The database file `cloud_security.db` will be created automatically when you first run the app.

### Switching to MySQL (Optional)

If you prefer to use MySQL instead of SQLite:

1. Install MySQL server
2. Update `app.py` line 10:
   ```python
   app.config['SQLALCHEMY_DATABASE_URI'] = 'mysql+mysqlconnector://username:password@localhost/cloud_security'
   ```
3. Update `requirements.txt` to include:
   ```
   mysql-connector-python==8.1.0
   ```
4. Create the database and run the schema from `database/schema.sql`

## API Endpoints

- `GET /api/dashboard-data` - Get dashboard summary data
- `GET /api/chart-data` - Get chart data for visualizations
- `GET /api/logs` - Get security logs with pagination
- `GET /api/threats` - Get threats data
- `GET /api/alerts` - Get active alerts

## Database Schema

### Tables

- **users**: User authentication data
- **security_logs**: Security event logs
- **threats**: Detected threats and incidents
- **system_status**: Server and system monitoring data
- **alerts**: Active security alerts

## Features Overview

### Dashboard
- Security score indicator
- Real-time threat counters
- System health monitoring
- Interactive charts and graphs

### Security Monitoring
- Threat detection and classification
- Risk level assessment
- Source IP tracking
- Incident timeline

### Analytics
- Daily attack statistics
- Threat type distribution
- System resource usage
- Security trend analysis

### User Interface
- Dark cybersecurity theme
- Responsive design
- Smooth animations
- Professional SIEM-style layout

## Security Features

- Password hashing with bcrypt
- Session-based authentication
- CSRF protection
- SQL injection prevention
- XSS protection

## Development

### Adding New Features

1. Backend changes in `app.py`
2. Frontend changes in `templates/` and `static/`
3. Database changes in `database/schema.sql`

### Running in Production

1. Set `FLASK_ENV=production` in environment variables
2. Use a production WSGI server like Gunicorn
3. Configure proper database credentials
4. Enable HTTPS
5. Set strong SECRET_KEY

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Submit a pull request

## License

This project is licensed under the MIT License.

## Demo Data

The application comes pre-loaded with sample security data including:
- Mock threats and incidents
- Security logs
- System status information
- Sample alerts

This allows you to immediately explore all dashboard features without needing real security data.# project
