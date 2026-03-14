CREATE DATABASE IF NOT EXISTS cloud_security;

USE cloud_security;

-- Users table for authentication
CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) UNIQUE NOT NULL,
    password VARCHAR(255) NOT NULL,
    role ENUM('admin', 'user') DEFAULT 'user',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Security logs table
CREATE TABLE security_logs (
id INT AUTO_INCREMENT PRIMARY KEY,
event_type VARCHAR(100),
severity VARCHAR(20),
timestamp DATETIME
);