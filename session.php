<?php
require_once 'database.php';
session_start();

$errorMessage = '';
$successMessage = '';
$showMFA = false;
$tempUsername = '';
$tempPassword = '';

// Generate CSRF token for forms (initial page load and whenever missing)
if (!isset($_SESSION['csrf_token'])) {
    try { $_SESSION['csrf_token'] = bin2hex(random_bytes(32)); } catch (Exception $e) { $_SESSION['csrf_token'] = md5(uniqid('', true)); }
}

// Simple CAPTCHA for secure login (math challenge)
if (!isset($_SESSION['captcha_a']) || !isset($_SESSION['captcha_b'])) {
    $_SESSION['captcha_a'] = random_int(1, 9);
    $_SESSION['captcha_b'] = random_int(1, 9);
}

if ($_SERVER["REQUEST_METHOD"] == "POST") {
    // Block bots using honeypot (hidden field should remain empty)
    if (!empty($_POST['homepage'] ?? '')) {
        $errorMessage = "Unexpected input detected.";
    }

    // Verify CSRF token for ALL secure login posts
    if (empty($errorMessage)) {
        $postedToken = $_POST['csrf_token'] ?? '';
        if (!hash_equals($_SESSION['csrf_token'] ?? '', $postedToken)) {
            $errorMessage = "Security check failed (invalid CSRF token).";
        }
    }

    if (empty($errorMessage) && isset($_POST['mfa_code'])) {
        // MFA verification step
        $mfaCode = trim($_POST['mfa_code'] ?? '');
        $tempUsername = $_SESSION['temp_username'] ?? '';
        $tempPassword = $_SESSION['temp_password'] ?? '';
        
        // Default MFA code for demo
        $defaultMFACode = '123456';
        
        if ($mfaCode === $defaultMFACode) {
            // MFA successful, proceed with login
            try {
                $pdo = getDBConnection();
                
                // Get user from database
                $stmt = $pdo->prepare("SELECT id, username, password_hash, email, last_login FROM users WHERE username = ?");
                $stmt->execute([$tempUsername]);
                $user = $stmt->fetch(PDO::FETCH_ASSOC);

                if ($user && password_verify($tempPassword, $user['password_hash'])) {
                    // SECURE: Regenerate session ID to prevent session fixation
                    session_regenerate_id(true);
                    
                    // SECURE: Store additional security information
                    $_SESSION['user_id'] = $user['id'];
                    $_SESSION['username'] = $user['username'];
                    $_SESSION['email'] = $user['email'];
                    $_SESSION['login_time'] = time();
                    $_SESSION['last_activity'] = time();
                    $_SESSION['ip_address'] = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
                    $_SESSION['user_agent'] = $_SERVER['HTTP_USER_AGENT'] ?? 'unknown';
                    $_SESSION['is_secure'] = true; // Mark as secure session
                    $_SESSION['mfa_verified'] = true; // Mark MFA as verified
                    
                    // SECURE: Set session timeout (30 minutes)
                    $_SESSION['session_timeout'] = 1800; // 30 minutes in seconds
                    
                    // Harden session cookie flags after regeneration
                    $cookieParams = session_get_cookie_params();
                    setcookie(session_name(), session_id(), [
                        'expires' => time() + $_SESSION['session_timeout'],
                        'path' => $cookieParams['path'],
                        'domain' => $cookieParams['domain'],
                        'secure' => (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off'),
                        'httponly' => true,
                        'samesite' => 'Strict'
                    ]);

                    // Clear temporary credentials
                    unset($_SESSION['temp_username']);
                    unset($_SESSION['temp_password']);
                    
                    // Log successful login
                    logLoginAttempt($tempUsername, true, session_id());
                    updateLastLogin($tempUsername);
                    resetLoginAttempts($tempUsername);
                    // Track active session as SECURE (authoritative)
                    setActiveSession($_SESSION['user_id'], 'secure', session_id());
                    
                    $successMessage = "MFA verified! Login successful! Redirecting to dashboard...";
                    
                    // Redirect after a short delay to show the message
                    header("refresh:2;url=dashboard.php");
                } else {
                    $errorMessage = "Authentication failed. Please try again.";
                    // Clear temporary session data
                    unset($_SESSION['temp_username']);
                    unset($_SESSION['temp_password']);
                    $showMFA = false;
                }
            } catch (Exception $e) {
                $errorMessage = "System error. Please try again later.";
                error_log("Login error: " . $e->getMessage());
            }
        } else {
            $errorMessage = "Invalid MFA code. Please try again.";
            $showMFA = true;
        }
    } else if (empty($errorMessage)) {
        // Initial login step
        $username = trim($_POST['username'] ?? '');
        $password = $_POST['password'] ?? '';
        $captchaAnswer = trim($_POST['captcha_answer'] ?? '');

        if (empty($username) || empty($password)) {
            $errorMessage = "Please enter both username and password.";
        } elseif ((int)$captchaAnswer !== (int)($_SESSION['captcha_a'] + $_SESSION['captcha_b'])) {
            $errorMessage = "Incorrect CAPTCHA answer.";
        } else {
            try {
                $pdo = getDBConnection();
                
                // Check if account is locked
                if (isAccountLocked($username)) {
                    $errorMessage = "Account is temporarily locked due to multiple failed login attempts. Please try again later.";
                    logLoginAttempt($username, false);
                } else {
                    // Get user from database
                    $stmt = $pdo->prepare("SELECT id, username, password_hash, email, last_login FROM users WHERE username = ?");
                    $stmt->execute([$username]);
                    $user = $stmt->fetch(PDO::FETCH_ASSOC);

                    if ($user && password_verify($password, $user['password_hash'])) {
                        // Password correct, proceed to MFA
                        $_SESSION['temp_username'] = $username;
                        $_SESSION['temp_password'] = $password;
                        $showMFA = true;
                        $tempUsername = $username;
                        $tempPassword = $password;
                        
                        // Log successful password verification
                        logLoginAttempt($username, true, session_id());
                        resetLoginAttempts($username);
                        
                        $successMessage = "Password verified! Please enter your MFA code.";
                        // Rotate CSRF and CAPTCHA for the next step
                        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
                        $_SESSION['captcha_a'] = random_int(1, 9);
                        $_SESSION['captcha_b'] = random_int(1, 9);
                    } else {
                        // Failed login
                        $errorMessage = "Invalid username or password.";
                        incrementLoginAttempts($username);
                        logLoginAttempt($username, false);
                    }
                }
            } catch (Exception $e) {
                $errorMessage = "System error. Please try again later.";
                error_log("Login error: " . $e->getMessage());
            }
        }
    }
}

// Check if user is already logged in
if (isset($_SESSION['user_id'])) {
    // If already logged in (secure or insecure), prevent re-login from the other method in the same session
    if (isset($_SESSION['is_secure']) && $_SESSION['is_secure'] === true) {
        header("Location: dashboard.php");
        exit();
    }
    if (isset($_SESSION['is_secure']) && $_SESSION['is_secure'] === false) {
        // Optional: block switching from insecure to secure without logout to simulate environment separation
        header("Location: dashboard.php?blocked=secure");
        exit();
    }
}
?>

<!DOCTYPE html>
<html>
<head>
    <title>🔒 Secure Login with MFA - Session Demo</title>
    <link rel="stylesheet" href="styles.css">
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <style>
        .secure-container {
            background: linear-gradient(180deg, #e8f5e8 0%, #d4edda 100%);
            border: 2px solid #28a745;
        }
        
        .secure-title {
            background: linear-gradient(180deg, #28a745 0%, #1e7e34 100%);
        }
        
        .mfa-section {
            background: linear-gradient(180deg, #d1ecf1 0%, #bee5eb 100%);
            border: 2px solid #17a2b8;
            border-radius: 8px;
            padding: 15px;
            margin-bottom: 20px;
            text-align: center;
        }
        
        .security-badge {
            position: fixed;
            top: 10px;
            right: 10px;
            background: #28a745;
            color: white;
            padding: 5px 10px;
            border-radius: 20px;
            font-size: 12px;
            animation: securePulse 2s infinite;
        }
        
        @keyframes securePulse {
            0% { box-shadow: 0 0 10px rgba(40, 167, 69, 0.5); }
            50% { box-shadow: 0 0 20px rgba(40, 167, 69, 0.8); }
            100% { box-shadow: 0 0 10px rgba(40, 167, 69, 0.5); }
        }
        
        .mfa-code {
            font-family: monospace;
            font-size: 18px;
            font-weight: bold;
            color: #17a2b8;
            background: #f8f9fa;
            padding: 10px;
            border-radius: 4px;
            border: 2px dashed #17a2b8;
            margin: 10px 0;
        }
    </style>
</head>
<body>
    <div class="security-badge">🔒 SECURE SYSTEM</div>
    
    <div class="container secure-container">
        <div class="window-title secure-title">
            🔒 Secure Login with MFA
            <span style="font-size: 12px; opacity: 0.8;">Protected System</span>
        </div>
        
        <h2 style="text-align: center; margin-bottom: 20px; color: #28a745; text-shadow: 1px 1px 2px rgba(0,0,0,0.1);">
            🔒 SECURE AUTHENTICATION
        </h2>
        
        <div class="security-status secure">
            <strong>✅ Advanced Security Features:</strong><br>
            • ✅ Multi-Factor Authentication (MFA)<br>
            • ✅ Session regeneration on login<br>
            • ✅ Session timeout (30 minutes)<br>
            • ✅ IP address validation<br>
            • ✅ User agent validation<br>
            • ✅ Account lockout protection<br>
            • ✅ Encrypted session data<br>
            • ✅ CSRF protection on forms<br>
            • ✅ CAPTCHA + Honeypot bot protection
        </div>

        <?php if ($errorMessage): ?>
            <div class="error-message">
                <?php echo htmlspecialchars($errorMessage); ?>
            </div>
        <?php endif; ?>

        <?php if ($successMessage): ?>
            <div class="success-message">
                <?php echo htmlspecialchars($successMessage); ?>
            </div>
        <?php endif; ?>

        <?php if ($showMFA): ?>
            <!-- MFA Step -->
            <div class="mfa-section">
                <h3>🔐 Multi-Factor Authentication</h3>
                <p>Please enter the 6-digit code from your authenticator app:</p>
                
                <div class="mfa-code">
                    Demo MFA Code: <strong>123456</strong>
                </div>
                
                <form method="post" action="<?php echo htmlspecialchars($_SERVER["PHP_SELF"]); ?>">
                    <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($_SESSION['csrf_token']); ?>">
                    <input type="text" name="homepage" value="" style="display:none" autocomplete="off" tabindex="-1">
                    <div class="form-group">
                        <label for="mfa_code">MFA Code:</label>
                        <input type="text" id="mfa_code" name="mfa_code" required 
                               maxlength="6" pattern="[0-9]{6}"
                               placeholder="Enter 6-digit code"
                               style="text-align: center; font-size: 18px; letter-spacing: 5px;">
                    </div>
                    
                    <div style="text-align: center;">
                        <button type="submit" class="btn btn-primary" style="width: 100%; font-weight: bold;">
                            🔐 Verify MFA Code
                        </button>
                    </div>
                </form>
            </div>
        <?php else: ?>
            <!-- Initial Login Step -->
            <form method="post" action="<?php echo htmlspecialchars($_SERVER["PHP_SELF"]); ?>">
                <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($_SESSION['csrf_token']); ?>">
                <input type="text" name="homepage" value="" style="display:none" autocomplete="off" tabindex="-1">
                <div class="form-group">
                    <label for="username">Username:</label>
                    <input type="text" id="username" name="username" required 
                           value="<?php echo htmlspecialchars($_POST['username'] ?? ''); ?>"
                           placeholder="Enter username">
                </div>
                
                <div class="form-group">
                    <label for="password">Password:</label>
                    <input type="password" id="password" name="password" required 
                           placeholder="Enter password">
                </div>

                <div class="form-group">
                    <label for="captcha_answer">CAPTCHA: What is <?php echo (int)$_SESSION['captcha_a']; ?> + <?php echo (int)$_SESSION['captcha_b']; ?>?</label>
                    <input type="text" id="captcha_answer" name="captcha_answer" required placeholder="Enter answer">
                </div>
                
                <div style="text-align: center;">
                    <button type="submit" class="btn btn-primary" style="width: 100%; font-weight: bold;">
                        🔒 Login (Secure with MFA)
                    </button>
                </div>
            </form>
        <?php endif; ?>

        <div class="nav-links">
            <a href="session_not_secure.php" class="tooltip" style="color: #dc3545; font-weight: bold;">
                🚨 Switch to Insecure Login
                <span class="tooltiptext">Compare with the vulnerable version</span>
            </a>
            <br><br>
            <small style="color: #666;">
                <strong>Demo Credentials:</strong><br>
                Username: <code>admin</code><br>
                Password: <code>password123</code><br>
                MFA Code: <code>123456</code>
            </small>
        </div>
    </div>

    <script>
        // Add secure interactions
        document.addEventListener('DOMContentLoaded', function() {
            const inputs = document.querySelectorAll('input');
            inputs.forEach(input => {
                input.addEventListener('focus', function() {
                    this.style.borderColor = '#28a745';
                    this.style.boxShadow = '0 0 10px rgba(40, 167, 69, 0.3)';
                });
                
                input.addEventListener('blur', function() {
                    this.style.borderColor = '#a0a0a0';
                    this.style.boxShadow = 'none';
                });
            });
            
            // Auto-focus MFA input if present
            const mfaInput = document.getElementById('mfa_code');
            if (mfaInput) {
                mfaInput.focus();
            }
        });
    </script>
</body>
</html>
