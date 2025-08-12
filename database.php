<?php
// Database configuration
define('DB_HOST', 'localhost');
define('DB_USER', 'root');
define('DB_PASS', '');
define('DB_NAME', 'session_demo');

// Create database connection
function getDBConnection() {
    try {
        $pdo = new PDO("mysql:host=" . DB_HOST . ";dbname=" . DB_NAME, DB_USER, DB_PASS);
        $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        return $pdo;
    } catch(PDOException $e) {
        die("Connection failed: " . $e->getMessage());
    }
}

// Initialize database and create tables
function initializeDatabase() {
    try {
        $pdo = new PDO("mysql:host=" . DB_HOST, DB_USER, DB_PASS);
        $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        
        // Create database if it doesn't exist
        $pdo->exec("CREATE DATABASE IF NOT EXISTS " . DB_NAME);
        $pdo->exec("USE " . DB_NAME);
        
        // Create users table
        $sql = "CREATE TABLE IF NOT EXISTS users (
            id INT AUTO_INCREMENT PRIMARY KEY,
            username VARCHAR(50) UNIQUE NOT NULL,
            password_hash VARCHAR(255) NOT NULL,
            email VARCHAR(100),
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP NULL,
            login_attempts INT DEFAULT 0,
            account_locked BOOLEAN DEFAULT FALSE,
            lock_until TIMESTAMP NULL
        )";
        $pdo->exec($sql);
        
        // Create login_logs table for security monitoring
        $sql = "CREATE TABLE IF NOT EXISTS login_logs (
            id INT AUTO_INCREMENT PRIMARY KEY,
            username VARCHAR(50),
            ip_address VARCHAR(45),
            user_agent TEXT,
            login_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            success BOOLEAN,
            session_id VARCHAR(255)
        )";
        $pdo->exec($sql);
        
        // Create active_sessions table to track one active session per user (and its type)
        $sql = "CREATE TABLE IF NOT EXISTS active_sessions (
            user_id INT UNIQUE,
            session_id VARCHAR(255) NOT NULL,
            session_type VARCHAR(20) NOT NULL,
            started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )";
        $pdo->exec($sql);

        // Insert default admin user if not exists
        $stmt = $pdo->prepare("SELECT COUNT(*) FROM users WHERE username = ?");
        $stmt->execute(['admin']);
        if ($stmt->fetchColumn() == 0) {
            $passwordHash = password_hash('password123', PASSWORD_DEFAULT);
            $stmt = $pdo->prepare("INSERT INTO users (username, password_hash, email) VALUES (?, ?, ?)");
            $stmt->execute(['admin', $passwordHash, 'admin@example.com']);
        }
        
        return true;
    } catch(PDOException $e) {
        die("Database initialization failed: " . $e->getMessage());
    }
}

// Log login attempt
function logLoginAttempt($username, $success, $sessionId = null) {
    try {
        $pdo = getDBConnection();
        $stmt = $pdo->prepare("INSERT INTO login_logs (username, ip_address, user_agent, success, session_id) VALUES (?, ?, ?, ?, ?)");
        $stmt->execute([
            $username,
            $_SERVER['REMOTE_ADDR'] ?? 'unknown',
            $_SERVER['HTTP_USER_AGENT'] ?? 'unknown',
            $success,
            $sessionId
        ]);
    } catch(Exception $e) {
        // Log error silently to avoid exposing database errors
        error_log("Failed to log login attempt: " . $e->getMessage());
    }
}

// Update user's last login time
function updateLastLogin($username) {
    try {
        $pdo = getDBConnection();
        $stmt = $pdo->prepare("UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE username = ?");
        $stmt->execute([$username]);
    } catch(Exception $e) {
        error_log("Failed to update last login: " . $e->getMessage());
    }
}

// Check if account is locked
function isAccountLocked($username) {
    try {
        $pdo = getDBConnection();
        $stmt = $pdo->prepare("SELECT account_locked, lock_until FROM users WHERE username = ?");
        $stmt->execute([$username]);
        $user = $stmt->fetch(PDO::FETCH_ASSOC);
        
        if ($user && $user['account_locked']) {
            if ($user['lock_until'] && strtotime($user['lock_until']) > time()) {
                return true; // Still locked
            } else {
                // Lock expired, unlock the account
                $stmt = $pdo->prepare("UPDATE users SET account_locked = FALSE, login_attempts = 0 WHERE username = ?");
                $stmt->execute([$username]);
                return false;
            }
        }
        return false;
    } catch(Exception $e) {
        error_log("Failed to check account lock: " . $e->getMessage());
        return false;
    }
}

// Increment login attempts
function incrementLoginAttempts($username) {
    try {
        $pdo = getDBConnection();
        $stmt = $pdo->prepare("UPDATE users SET login_attempts = login_attempts + 1 WHERE username = ?");
        $stmt->execute([$username]);
        
        // Check if we should lock the account (after 5 failed attempts)
        $stmt = $pdo->prepare("SELECT login_attempts FROM users WHERE username = ?");
        $stmt->execute([$username]);
        $attempts = $stmt->fetchColumn();
        
        if ($attempts >= 5) {
            $stmt = $pdo->prepare("UPDATE users SET account_locked = TRUE, lock_until = DATE_ADD(NOW(), INTERVAL 15 MINUTE) WHERE username = ?");
            $stmt->execute([$username]);
        }
    } catch(Exception $e) {
        error_log("Failed to increment login attempts: " . $e->getMessage());
    }
}

// Reset login attempts on successful login
function resetLoginAttempts($username) {
    try {
        $pdo = getDBConnection();
        $stmt = $pdo->prepare("UPDATE users SET login_attempts = 0, account_locked = FALSE WHERE username = ?");
        $stmt->execute([$username]);
    } catch(Exception $e) {
        error_log("Failed to reset login attempts: " . $e->getMessage());
    }
}

// Change user password securely
function changeUserPassword($userId, $newPassword) {
    try {
        $pdo = getDBConnection();
        $passwordHash = password_hash($newPassword, PASSWORD_DEFAULT);
        $stmt = $pdo->prepare("UPDATE users SET password_hash = ? WHERE id = ?");
        $stmt->execute([$passwordHash, $userId]);
        return true;
    } catch(Exception $e) {
        error_log("Failed to change user password: " . $e->getMessage());
        return false;
    }
}

// Verify a user's current password
function verifyUserPassword($userId, $password) {
    try {
        $pdo = getDBConnection();
        $stmt = $pdo->prepare("SELECT password_hash FROM users WHERE id = ?");
        $stmt->execute([$userId]);
        $hash = $stmt->fetchColumn();
        if (!$hash) { return false; }
        return password_verify($password, $hash);
    } catch(Exception $e) {
        error_log("Failed to verify user password: " . $e->getMessage());
        return false;
    }
}

// Set active session for a user (upsert)
function setActiveSession($userId, $sessionType, $sessionId) {
    try {
        $pdo = getDBConnection();
        // Upsert behavior
        $stmt = $pdo->prepare("INSERT INTO active_sessions (user_id, session_id, session_type) VALUES (?, ?, ?) 
            ON DUPLICATE KEY UPDATE session_id = VALUES(session_id), session_type = VALUES(session_type), last_seen = CURRENT_TIMESTAMP");
        $stmt->execute([$userId, $sessionId, $sessionType]);
    } catch (Exception $e) {
        error_log("Failed to set active session: " . $e->getMessage());
    }
}

// Clear active session for a user (on logout)
function clearActiveSession($userId) {
    try {
        $pdo = getDBConnection();
        $stmt = $pdo->prepare("DELETE FROM active_sessions WHERE user_id = ?");
        $stmt->execute([$userId]);
    } catch (Exception $e) {
        error_log("Failed to clear active session: " . $e->getMessage());
    }
}

// Get active session for a user
function getActiveSession($userId) {
    try {
        $pdo = getDBConnection();
        $stmt = $pdo->prepare("SELECT user_id, session_id, session_type, started_at, last_seen FROM active_sessions WHERE user_id = ?");
        $stmt->execute([$userId]);
        return $stmt->fetch(PDO::FETCH_ASSOC) ?: null;
    } catch (Exception $e) {
        error_log("Failed to get active session: " . $e->getMessage());
        return null;
    }
}

// Initialize database on first run
initializeDatabase();
?> 