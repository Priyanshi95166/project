#!/usr/bin/env python3
"""
Database reset script for Cloud Security Management
This will delete the existing database and create a new one with updated schema
"""

import os
import sqlite3
from app import app, db, User

def reset_database():
    """Reset the database with updated schema"""
    with app.app_context():
        # Get the database file path
        db_path = app.config['SQLALCHEMY_DATABASE_URI'].replace('sqlite:///', '')
        
        # Close any existing connections
        db.session.close()
        db.drop_all()
        
        # Delete the database file if it exists
        if os.path.exists(db_path):
            os.remove(db_path)
            print(f"✅ Deleted old database: {db_path}")
        
        # Create new tables with updated schema
        db.create_all()
        print("✅ Created new database with updated schema")
        
        # Create admin user
        from app import bcrypt, log_security_event
        password_hash = bcrypt.hashpw("admin123".encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
        
        admin_user = User(
            username="admin",
            password=password_hash,
            role="admin",
            email="admin@example.com",
            is_active=True
        )
        
        db.session.add(admin_user)
        db.session.commit()
        
        print("✅ Created admin user: admin / admin123")
        print("✅ Database reset complete!")

if __name__ == "__main__":
    print("🔄 Resetting database...")
    reset_database()
    print("🚀 You can now run: python app.py")
