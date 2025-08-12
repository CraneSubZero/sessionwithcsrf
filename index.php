<?php
session_start();

// Allow access to index while logged in via INSECURE demo, but block when logged in SECURELY
if (isset($_SESSION['user_id'])) {
    if (isset($_SESSION['is_secure']) && $_SESSION['is_secure'] === true) {
        header("Location: dashboard.php");
        exit();
    }
    // If insecure session, do NOT redirect — keep this page accessible for testing
}
?>

<!DOCTYPE html>
<html>
<head>
    <title>Session Management Demo - Educational System</title>
    <link rel="stylesheet" href="styles.css">
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <style>
        .feature-comparison {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 20px;
            margin: 20px 0;
        }
        
        .secure-features {
            background: linear-gradient(180deg, #d4edda 0%, #c3e6cb 100%);
            border: 2px solid #28a745;
            border-radius: 8px;
            padding: 15px;
        }
        
        .insecure-features {
            background: linear-gradient(180deg, #f8d7da 0%, #f5c6cb 100%);
            border: 2px solid #dc3545;
            border-radius: 8px;
            padding: 15px;
        }
        
        .mfa-highlight {
            background: linear-gradient(180deg, #d1ecf1 0%, #bee5eb 100%);
            border: 2px solid #17a2b8;
            border-radius: 8px;
            padding: 15px;
            margin: 20px 0;
            text-align: center;
        }
        
        .demo-credentials {
            background: linear-gradient(180deg, #fff3cd 0%, #ffeaa7 100%);
            border: 2px solid #ffc107;
            border-radius: 8px;
            padding: 15px;
            margin: 20px 0;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="window-title">
            🎓 Session Management Demo
            <span style="font-size: 12px; opacity: 0.8;">Educational System</span>
        </div>
        
        <h2 style="text-align: center; margin-bottom: 20px; color: #0054d3;">
            Welcome to Session Management Demo
        </h2>
        
        <div class="security-status secure">
            <strong>📚 Educational Purpose:</strong><br>
            This system demonstrates the differences between secure and insecure session management.<br>
            Compare both approaches to understand session security best practices.
        </div>

        <div class="mfa-highlight">
            <strong>🔐 NEW: Multi-Factor Authentication (MFA)</strong><br>
            Experience the enhanced security with two-factor authentication!<br>
            <small>Demo MFA Code: <code>123456</code></small>
        </div>

        <div style="text-align: center; margin: 30px 0;">
            <h3 style="color: #333; margin-bottom: 20px;">Choose Your Login Method:</h3>
            
            <div style="display: flex; gap: 20px; justify-content: center; flex-wrap: wrap;">
                <a href="session.php" class="btn btn-primary" style="min-width: 200px; padding: 15px;">
                    🔒 Secure Login with MFA
                    <br><small style="opacity: 0.8;">Advanced security features</small>
                </a>
                
                <a href="session_not_secure.php" class="btn btn-danger" style="min-width: 200px; padding: 15px;">
                    🚨 Insecure Login (Demo)
                    <br><small style="opacity: 0.8;">Vulnerable system simulation (No CSRF/CAPTCHA)</small>
                </a>
            </div>
        </div>

        <div class="feature-comparison">
            <div class="secure-features">
                <h4 style="color: #28a745; margin-bottom: 10px;">🔒 Secure System Features:</h4>
                <ul style="text-align: left; color: #333; font-size: 13px; line-height: 1.5;">
                    <li><strong>🔐 Multi-Factor Authentication:</strong> Two-step verification</li>
                    <li><strong>🔄 Session Regeneration:</strong> Prevents session fixation</li>
                    <li><strong>⏰ Session Timeout:</strong> Automatic expiration (30 min)</li>
                    <li><strong>🌐 IP Validation:</strong> Detects location changes</li>
                    <li><strong>🔍 User Agent Validation:</strong> Browser fingerprinting</li>
                    <li><strong>🚫 Account Lockout:</strong> Brute force protection</li>
                    <li><strong>🔐 Encrypted Sessions:</strong> Secure data storage</li>
                    <li><strong>🛡️ CSRF Protection:</strong> Anti cross-site request forgery</li>
                    <li><strong>🧠 CAPTCHA + Honeypot:</strong> Bot and script mitigation</li>
                </ul>
            </div>
            
            <div class="insecure-features">
                <h4 style="color: #dc3545; margin-bottom: 10px;">🚨 Insecure System Vulnerabilities:</h4>
                <ul style="text-align: left; color: #333; font-size: 13px; line-height: 1.5;">
                    <li><strong>❌ No MFA:</strong> Single-factor authentication</li>
                    <li><strong>❌ No Session Regeneration:</strong> Session fixation risk</li>
                    <li><strong>❌ No Timeout:</strong> Sessions never expire</li>
                    <li><strong>❌ No IP Validation:</strong> Location changes ignored</li>
                    <li><strong>❌ No User Agent Check:</strong> Browser changes ignored</li>
                    <li><strong>❌ No CSRF/CAPTCHA:</strong> Easy cross-site exploitation</li>
                    <li><strong>❌ Weak Protection:</strong> Vulnerable to attacks</li>
                    <li><strong>❌ Easy Exploitation:</strong> Simple to hack</li>
                </ul>
            </div>
        </div>

        <div class="demo-credentials">
            <h4 style="color: #856404; margin-bottom: 10px;">⚠️ Demo Credentials:</h4>
            <div style="text-align: center; font-family: monospace; font-size: 14px;">
                <strong>Username:</strong> <code>admin</code><br>
                <strong>Password:</strong> <code>password123</code><br>
                <strong>MFA Code:</strong> <code>123456</code> (for secure login)
            </div>
        </div>

        <div class="nav-links">
            <small style="color: #666;">
                <strong>System Requirements:</strong><br>
                • PHP 7.4+ with PDO MySQL extension<br>
                • MySQL/MariaDB database<br>
                • Web server (Apache/Nginx)
            </small>
        </div>
    </div>

    <script>
        // Add Windows 7 style interactions
        document.addEventListener('DOMContentLoaded', function() {
            const buttons = document.querySelectorAll('.btn');
            buttons.forEach(button => {
                button.addEventListener('mouseenter', function() {
                    this.style.transform = 'translateY(-2px)';
                    this.style.boxShadow = '0 4px 8px rgba(0,0,0,0.2)';
                });
                
                button.addEventListener('mouseleave', function() {
                    this.style.transform = 'translateY(0)';
                    this.style.boxShadow = 'none';
                });
                
                button.addEventListener('mousedown', function() {
                    this.style.transform = 'translateY(1px)';
                });
                
                button.addEventListener('mouseup', function() {
                    this.style.transform = 'translateY(-2px)';
                });
            });
        });
    </script>
</body>
</html> 