<?php
require_once 'database.php';
session_start();

// Security validation function
function validateSession() {
    // Check if user is logged in
    if (!isset($_SESSION['user_id']) || !isset($_SESSION['username'])) {
        return false;
    }
    
    // For secure sessions, perform additional checks
    if (isset($_SESSION['is_secure']) && $_SESSION['is_secure'] === true) {
        // Check session timeout
        if (isset($_SESSION['last_activity']) && isset($_SESSION['session_timeout'])) {
            if (time() - $_SESSION['last_activity'] > $_SESSION['session_timeout']) {
                return false; // Session expired
            }
        }
        
        // Check IP address (basic check)
        if (isset($_SESSION['ip_address']) && $_SESSION['ip_address'] !== ($_SERVER['REMOTE_ADDR'] ?? 'unknown')) {
            return false; // IP changed
        }
        
        // Check user agent
        if (isset($_SESSION['user_agent']) && $_SESSION['user_agent'] !== ($_SERVER['HTTP_USER_AGENT'] ?? 'unknown')) {
            return false; // User agent changed
        }
        
        // Check MFA verification for secure sessions
        if (!isset($_SESSION['mfa_verified']) || $_SESSION['mfa_verified'] !== true) {
            return false; // MFA not verified
        }
        
        // Update last activity
        $_SESSION['last_activity'] = time();
    }
    
    return true;
}

// Validate session
if (!validateSession()) {
    // Clear session and redirect to appropriate login
    session_destroy();
    if (isset($_SESSION['is_secure']) && $_SESSION['is_secure'] === true) {
        header("Location: session.php");
    } else {
        header("Location: session_not_secure.php");
    }
    exit();
}

// Get user information from database
try {
    $pdo = getDBConnection();
    $stmt = $pdo->prepare("SELECT username, email, last_login, created_at FROM users WHERE id = ?");
    $stmt->execute([$_SESSION['user_id']]);
    $userInfo = $stmt->fetch(PDO::FETCH_ASSOC);
} catch (Exception $e) {
    $userInfo = null;
    error_log("Failed to get user info: " . $e->getMessage());
}

// Calculate session duration
$sessionDuration = time() - $_SESSION['login_time'];
$sessionMinutes = floor($sessionDuration / 60);
$sessionSeconds = $sessionDuration % 60;

// Get security status
$isSecureSession = isset($_SESSION['is_secure']) && $_SESSION['is_secure'] === true;
$securityStatus = $isSecureSession ? 'secure' : 'insecure';
$securityIcon = $isSecureSession ? '🔒' : '🚨';
$securityTitle = $isSecureSession ? 'SECURE SESSION' : 'VULNERABLE SESSION';
$securityColor = $isSecureSession ? '#28a745' : '#dc3545';
// MFA status should only be true for secure sessions that have been verified
$mfaStatus = $isSecureSession && isset($_SESSION['mfa_verified']) && $_SESSION['mfa_verified'] === true;
?>

<!DOCTYPE html>
<html>
<head>
    <title>Dashboard - Session Demo</title>
    <link rel="stylesheet" href="styles.css">
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <style>
        .dashboard-secure {
            background: linear-gradient(180deg, #e8f5e8 0%, #d4edda 100%);
            border: 2px solid #28a745;
        }
        
        .dashboard-insecure {
            background: linear-gradient(180deg, #ffe6e6 0%, #ffcccc 100%);
            border: 2px solid #dc3545;
        }
        
        .dashboard-header-secure {
            background: linear-gradient(180deg, #28a745 0%, #1e7e34 100%);
        }
        
        .dashboard-header-insecure {
            background: linear-gradient(180deg, #dc3545 0%, #c82333 100%);
        }
        
        .security-badge {
            position: fixed;
            top: 10px;
            right: 10px;
            padding: 5px 10px;
            border-radius: 20px;
            font-size: 12px;
            font-weight: bold;
        }
        
        .security-badge.secure {
            background: #28a745;
            color: white;
            animation: securePulse 2s infinite;
        }
        
        .security-badge.insecure {
            background: #dc3545;
            color: white;
            animation: insecureBlink 1s infinite;
        }
        
        @keyframes securePulse {
            0% { box-shadow: 0 0 10px rgba(40, 167, 69, 0.5); }
            50% { box-shadow: 0 0 20px rgba(40, 167, 69, 0.8); }
            100% { box-shadow: 0 0 10px rgba(40, 167, 69, 0.5); }
        }
        
        @keyframes insecureBlink {
            0%, 50% { opacity: 1; }
            51%, 100% { opacity: 0.3; }
        }
        
        .mfa-status {
            background: linear-gradient(180deg, #d1ecf1 0%, #bee5eb 100%);
            border: 2px solid #17a2b8;
            border-radius: 8px;
            padding: 15px;
            margin-bottom: 20px;
            text-align: center;
        }
        
        .vulnerability-warning {
            background: linear-gradient(180deg, #f8d7da 0%, #f5c6cb 100%);
            border: 2px solid #dc3545;
            border-radius: 8px;
            padding: 15px;
            margin-bottom: 20px;
            text-align: center;
            animation: pulse 2s infinite;
        }
        
        @keyframes pulse {
            0% { box-shadow: 0 0 20px rgba(220, 53, 69, 0.5); }
            50% { box-shadow: 0 0 30px rgba(220, 53, 69, 0.8); }
            100% { box-shadow: 0 0 20px rgba(220, 53, 69, 0.5); }
        }
    </style>
</head>
<body>
    <div class="security-badge <?php echo $securityStatus; ?>">
        <?php echo $securityIcon; ?> <?php echo $securityStatus === 'secure' ? 'SECURE' : 'VULNERABLE'; ?>
    </div>
    
    <div class="dashboard <?php echo $securityStatus === 'secure' ? 'dashboard-secure' : 'dashboard-insecure'; ?>">
        <div class="dashboard-header <?php echo $securityStatus === 'secure' ? 'dashboard-header-secure' : 'dashboard-header-insecure'; ?>">
            <h1><?php echo $securityIcon; ?> User Dashboard</h1>
            <span style="font-size: 12px; opacity: 0.8;">
                <?php echo htmlspecialchars($_SESSION['username']); ?>
            </span>
        </div>

        <?php if (!empty($_GET['blocked'])): ?>
        <div class="error-message" style="margin-top: -10px;">
            <?php if ($_GET['blocked'] === 'insecure'): ?>
                🔐 You are already logged in securely. An attempt to log in via the INSECURE page was detected and blocked.
                <br>🚨 This simulates a session hijacking attempt from another tab/area. Treat this as a potential compromise and consider
                <a href="change_password.php">changing your password</a>.
            <?php else: ?>
                You are logged in via the insecure demo. Switching to secure login is blocked to keep tests isolated. Logout first to switch.
            <?php endif; ?>
        </div>
        <?php endif; ?>
        
        <h2 style="text-align: center; margin-bottom: 20px; color: <?php echo $securityColor; ?>; text-shadow: 1px 1px 2px rgba(0,0,0,0.1);">
            <?php echo $securityTitle; ?>
        </h2>
        
        <?php if ($isSecureSession): ?>
            <div class="mfa-status">
                <strong>🔐 Multi-Factor Authentication Status:</strong><br>
                <?php if ($mfaStatus): ?>
                    ✅ MFA Verified Successfully<br>
                    ✅ Two-Factor Protection Active<br>
                    ✅ Enhanced Security Enabled
                <?php else: ?>
                    ❌ MFA Not Verified<br>
                    ⚠️ Security Compromised
                <?php endif; ?>
            </div>
            
            <div class="security-status <?php echo $securityStatus; ?>">
                <strong><?php echo $securityIcon; ?> Advanced Security Features:</strong><br>
                ✅ Multi-Factor Authentication (MFA)<br>
                ✅ Session regeneration enabled<br>
                ✅ Session timeout: 30 minutes<br>
                ✅ IP validation active<br>
                ✅ User agent validation active<br>
                ✅ Account lockout protection<br>
                ✅ Encrypted session data<br>
                ✅ CSRF protection on forms<br>
                ✅ CAPTCHA + Honeypot bot protection
            </div>
        <?php else: ?>
            <div class="vulnerability-warning">
                <strong>🚨 CRITICAL SECURITY WARNING 🚨</strong><br>
                This session is VULNERABLE to attacks!<br>
                No MFA protection - Easy to exploit!
            </div>
            
            <div class="security-status <?php echo $securityStatus; ?>">
                <strong><?php echo $securityIcon; ?> Security Vulnerabilities:</strong><br>
                ❌ No Multi-Factor Authentication<br>
                ❌ No session regeneration<br>
                ❌ No session timeout<br>
                ❌ No IP validation<br>
                ❌ No user agent validation<br>
                ❌ No CSRF protection on forms<br>
                ❌ No CAPTCHA/bot protection<br>
                ❌ Vulnerable to session hijacking<br>
                ❌ Easy to exploit
            </div>
        <?php endif; ?>

        <div class="user-info">
            <h3>👤 User Information</h3>
            <div class="info-grid">
                <div class="info-item">
                    <span class="info-label">Username:</span>
                    <span class="info-value"><?php echo htmlspecialchars($_SESSION['username']); ?></span>
                </div>
                <div class="info-item">
                    <span class="info-label">Email:</span>
                    <span class="info-value"><?php echo htmlspecialchars($_SESSION['email'] ?? 'N/A'); ?></span>
                </div>
                <div class="info-item">
                    <span class="info-label">Session ID:</span>
                    <span class="info-value"><?php echo substr(session_id(), 0, 8) . '...'; ?></span>
                </div>
                <div class="info-item">
                    <span class="info-label">IP Address:</span>
                    <span class="info-value"><?php echo htmlspecialchars($_SESSION['ip_address'] ?? 'Unknown'); ?></span>
                </div>
                <div class="info-item">
                    <span class="info-label">Login Time:</span>
                    <span class="info-value"><?php echo date('Y-m-d H:i:s', $_SESSION['login_time']); ?></span>
                </div>
                <div class="info-item">
                    <span class="info-label">Session Duration:</span>
                    <span class="info-value"><?php echo $sessionMinutes; ?>m <?php echo $sessionSeconds; ?>s</span>
                </div>
                <div class="info-item">
                    <span class="info-label">MFA Status:</span>
                    <?php if ($isSecureSession && $mfaStatus): ?>
                        <span class="info-value" style="color: #28a745;">✅ Verified</span>
                    <?php elseif ($isSecureSession): ?>
                        <span class="info-value" style="color: #dc3545;">❌ Not Verified</span>
                    <?php else: ?>
                        <span class="info-value" style="color: #dc3545;">❌ Not Available (Insecure Session)</span>
                    <?php endif; ?>
                </div>
                <?php if ($userInfo): ?>
                <div class="info-item">
                    <span class="info-label">Last Login:</span>
                    <span class="info-value"><?php echo $userInfo['last_login'] ? date('Y-m-d H:i:s', strtotime($userInfo['last_login'])) : 'First login'; ?></span>
                </div>
                <div class="info-item">
                    <span class="info-label">Account Created:</span>
                    <span class="info-value"><?php echo date('Y-m-d', strtotime($userInfo['created_at'])); ?></span>
                </div>
                <?php endif; ?>
            </div>
        </div>

        <div class="action-buttons">
            <a href="logout.php" class="btn btn-danger">
                🚪 Logout
            </a>
            <a href="change_password.php" class="btn">
                🔑 Change Password
            </a>
            <a href="<?php echo $isSecureSession ? 'session_not_secure.php' : 'session.php'; ?>" class="btn">
                🔄 Switch Login Method
            </a>
        </div>

        <div class="nav-links">
            <a href="session.php" class="tooltip">
                🔒 Secure Login with MFA
                <span class="tooltiptext">Try the secure version with Multi-Factor Authentication</span>
            </a>
            <a href="session_not_secure.php" class="tooltip">
                🚨 Insecure Login (Demo)
                <span class="tooltiptext">Compare with the vulnerable version</span>
            </a>
        </div>
    </div>

    <script>
        // Auto-refresh session duration
        setInterval(function() {
            const durationElement = document.querySelector('.info-value:last-child');
            if (durationElement) {
                const currentText = durationElement.textContent;
                const parts = currentText.split(' ');
                let minutes = parseInt(parts[0]);
                let seconds = parseInt(parts[1]);
                
                seconds++;
                if (seconds >= 60) {
                    seconds = 0;
                    minutes++;
                }
                
                durationElement.textContent = minutes + 'm ' + seconds + 's';
            }
        }, 1000);

        // Add Windows 7 style interactions
        document.addEventListener('DOMContentLoaded', function() {
            const buttons = document.querySelectorAll('.btn');
            buttons.forEach(button => {
                button.addEventListener('mouseenter', function() {
                    this.style.transform = 'translateY(-1px)';
                });
                
                button.addEventListener('mouseleave', function() {
                    this.style.transform = 'translateY(0)';
                });
                
                button.addEventListener('mousedown', function() {
                    this.style.transform = 'translateY(1px)';
                });
                
                button.addEventListener('mouseup', function() {
                    this.style.transform = 'translateY(-1px)';
                });
            });
        });
    </script>
</body>
</html>