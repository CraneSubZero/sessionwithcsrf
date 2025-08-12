<?php
require_once 'database.php';
session_start();

$errorMessage = '';
$successMessage = '';

if ($_SERVER["REQUEST_METHOD"] == "POST") {
    $username = trim($_POST['username'] ?? '');
    $password = $_POST['password'] ?? '';

    if (empty($username) || empty($password)) {
        $errorMessage = "Please enter both username and password.";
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
                    // If a SECURE session exists for this user elsewhere, show breach message and do not allow insecure login
                    $active = getActiveSession($user['id']);
                    if ($active && $active['session_type'] === 'secure' && $active['session_id'] !== session_id()) {
                        ?>
                        <!DOCTYPE html>
                        <html>
                        <head>
                            <title>Session Expired - Security Breach</title>
                            <link rel="stylesheet" href="styles.css">
                            <meta charset="UTF-8">
                            <meta name="viewport" content="width=device-width, initial-scale=1.0">
                            <style>
                                .overlay { position: fixed; inset: 0; background: rgba(0,0,0,0.65); display: flex; align-items: center; justify-content: center; }
                                .compromise-box { width: 90%; max-width: 520px; background: #fff; border: 4px solid #dc3545; border-radius: 12px; padding: 24px; text-align: center; box-shadow: 0 10px 30px rgba(0,0,0,0.4); }
                                .big-title { font-size: 26px; font-weight: 800; color: #dc3545; margin-bottom: 8px; text-transform: uppercase; }
                                .subtitle { font-size: 14px; color: #333; margin-bottom: 6px; }
                                .breach { font-weight: 700; color: #721c24; }
                                .count { font-family: monospace; font-size: 14px; color: #555; }
                                .ok-btn { margin-top: 12px; background: #dc3545; color: #fff; border: none; border-radius: 6px; padding: 8px 16px; cursor: pointer; }
                            </style>
                            <script>
                                window.addEventListener('DOMContentLoaded', function(){
                                    try { alert('Session Expired. Security breach detected. You will be logged out.'); } catch(e) {}
                                    var seconds = 2, label = null;
                                    var tick = function(){ if(!label){ label = document.getElementById('count'); } if(label){ label.textContent = seconds; } if(seconds-- <= 0){ window.location.replace('logout.php'); } else { setTimeout(tick, 1000); } };
                                    setTimeout(tick, 300);
                                });
                            </script>
                        </head>
                        <body>
                            <div class="overlay">
                                <div class="compromise-box">
                                    <div class="big-title">Session Expired</div>
                                    <div class="subtitle">Security Breach Detected</div>
                                    <p class="subtitle">An active <strong>SECURE</strong> session was detected for this account.</p>
                                    <p class="subtitle breach">This INSECURE login has been blocked and you will be logged out.</p>
                                    <p class="count">Logging out in <span id="count">2</span>s…</p>
                                    <button class="ok-btn" onclick="window.location.href='logout.php'">OK</button>
                                </div>
                            </div>
                        </body>
                        </html>
                        <?php
                        exit();
                    }
                    // SUCCESS - But with INSECURE session handling
                    
                    // INSECURE: No session regeneration
                    // INSECURE: No session timeout
                    // INSECURE: No IP validation
                    // INSECURE: No user agent validation
                    
                    $_SESSION['user_id'] = $user['id'];
                    $_SESSION['username'] = $user['username'];
                    $_SESSION['email'] = $user['email'];
                    $_SESSION['login_time'] = time();
                    $_SESSION['is_secure'] = false; // Mark as insecure session
                    
                    // Log successful login
                    logLoginAttempt($username, true, session_id());
                    updateLastLogin($username);
                    resetLoginAttempts($username);
                    // Note: we intentionally do NOT register insecure sessions in the tracker,
                    // so a secure session elsewhere continues to be authoritative.
                    
                    $successMessage = "Login successful! Redirecting to dashboard...";
                    
                    // Redirect after a short delay to show the message
                    header("refresh:2;url=dashboard.php");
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

// Check if user is already logged in
if (isset($_SESSION['user_id'])) {
    // If already logged in SECURELY, simulate hijack warning then force logout immediately
    if (isset($_SESSION['is_secure']) && $_SESSION['is_secure'] === true) {
        ?><!DOCTYPE html>
        <html>
        <head>
            <title>Session Expired - Security Breach</title>
            <link rel="stylesheet" href="styles.css">
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <style>
                .overlay { position: fixed; inset: 0; background: rgba(0,0,0,0.65); display: flex; align-items: center; justify-content: center; }
                .compromise-box { width: 90%; max-width: 520px; background: #fff; border: 4px solid #dc3545; border-radius: 12px; padding: 24px; text-align: center; box-shadow: 0 10px 30px rgba(0,0,0,0.4); }
                .big-title { font-size: 26px; font-weight: 800; color: #dc3545; margin-bottom: 8px; text-transform: uppercase; }
                .subtitle { font-size: 14px; color: #333; margin-bottom: 6px; }
                .breach { font-weight: 700; color: #721c24; }
                .count { font-family: monospace; font-size: 14px; color: #555; }
                .ok-btn { margin-top: 12px; background: #dc3545; color: #fff; border: none; border-radius: 6px; padding: 8px 16px; cursor: pointer; }
            </style>
            <script>
                // Force logout after short delay to simulate session expiration after breach
                window.addEventListener('DOMContentLoaded', function(){
                    try { alert('Session Expired. Security breach detected. You will be logged out.'); } catch(e) {}
                    var seconds = 2;
                    var label = null;
                    var tick = function(){ if(!label){ label = document.getElementById('count'); } if(label){ label.textContent = seconds; } if(seconds-- <= 0){ window.location.replace('logout.php'); } else { setTimeout(tick, 1000); } };
                    setTimeout(tick, 300);
                });
            </script>
        </head>
        <body>
            <div class="overlay">
                <div class="compromise-box">
                    <div class="big-title">Session Expired</div>
                    <div class="subtitle">Security Breach Detected</div>
                    <p class="subtitle">You are logged in <strong>SECURELY</strong>, but an attempt to use the <strong>INSECURE login</strong> was detected.</p>
                    <p class="subtitle breach">Your account may be compromised. You will be logged out now.</p>
                    <p class="count">Logging out in <span id="count">2</span>s…</p>
                    <button class="ok-btn" onclick="window.location.href='logout.php'">OK</button>
                </div>
            </div>
        </body>
        </html><?php
        exit();
    }
    // If already logged in insecurely, go to dashboard
    if (isset($_SESSION['is_secure']) && $_SESSION['is_secure'] === false) {
        // If a secure session has been recorded as active for this user elsewhere, show breach overlay and logout
        $active = getActiveSession($_SESSION['user_id']);
        if ($active && $active['session_type'] === 'secure' && $active['session_id'] !== session_id()) {
            ?><!DOCTYPE html>
            <html>
            <head>
                <title>Session Expired - Security Breach</title>
                <link rel="stylesheet" href="styles.css">
                <meta charset="UTF-8">
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
                <style>
                    .overlay { position: fixed; inset: 0; background: rgba(0,0,0,0.65); display: flex; align-items: center; justify-content: center; }
                    .compromise-box { width: 90%; max-width: 520px; background: #fff; border: 4px solid #dc3545; border-radius: 12px; padding: 24px; text-align: center; box-shadow: 0 10px 30px rgba(0,0,0,0.4); }
                    .big-title { font-size: 26px; font-weight: 800; color: #dc3545; margin-bottom: 8px; text-transform: uppercase; }
                    .subtitle { font-size: 14px; color: #333; margin-bottom: 6px; }
                    .breach { font-weight: 700; color: #721c24; }
                    .count { font-family: monospace; font-size: 14px; color: #555; }
                    .ok-btn { margin-top: 12px; background: #dc3545; color: #fff; border: none; border-radius: 6px; padding: 8px 16px; cursor: pointer; }
                </style>
                <script>
                    window.addEventListener('DOMContentLoaded', function(){
                        try { alert('Session Expired. Security breach detected. You will be logged out.'); } catch(e) {}
                        var seconds = 2, label = null;
                        var tick = function(){ if(!label){ label = document.getElementById('count'); } if(label){ label.textContent = seconds; } if(seconds-- <= 0){ window.location.replace('logout.php'); } else { setTimeout(tick, 1000); } };
                        setTimeout(tick, 300);
                    });
                </script>
            </head>
            <body>
                <div class="overlay">
                    <div class="compromise-box">
                        <div class="big-title">Session Expired</div>
                        <div class="subtitle">Security Breach Detected</div>
                        <p class="subtitle">An active <strong>SECURE</strong> session was detected for this account in another tab/area.</p>
                        <p class="subtitle breach">This INSECURE session is being terminated to protect your account.</p>
                        <p class="count">Logging out in <span id="count">2</span>s…</p>
                        <button class="ok-btn" onclick="window.location.href='logout.php'">OK</button>
                    </div>
                </div>
            </body>
            </html><?php
            exit();
        }
        header("Location: dashboard.php");
        exit();
    }
}
?>

<!DOCTYPE html>
<html>
<head>
    <title>⚠️ HACKING SIMULATION - Insecure Login</title>
    <link rel="stylesheet" href="styles.css">
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <style>
        .hacking-alert {
            background: linear-gradient(180deg, #ff4444 0%, #cc0000 100%);
            color: white;
            border: 2px solid #ff0000;
            border-radius: 8px;
            padding: 15px;
            margin-bottom: 20px;
            text-align: center;
            animation: pulse 2s infinite;
            box-shadow: 0 0 20px rgba(255, 0, 0, 0.5);
        }
        
        @keyframes pulse {
            0% { box-shadow: 0 0 20px rgba(255, 0, 0, 0.5); }
            50% { box-shadow: 0 0 30px rgba(255, 0, 0, 0.8); }
            100% { box-shadow: 0 0 20px rgba(255, 0, 0, 0.5); }
        }
        
        .hacking-simulation {
            background: linear-gradient(180deg, #fff3cd 0%, #ffeaa7 100%);
            border: 2px solid #ffc107;
            border-radius: 8px;
            padding: 15px;
            margin-bottom: 20px;
            text-align: center;
        }
        
        .insecure-container {
            background: linear-gradient(180deg, #ffe6e6 0%, #ffcccc 100%);
            border: 2px solid #ff4444;
        }
        
        .insecure-title {
            background: linear-gradient(180deg, #ff4444 0%, #cc0000 100%);
        }
        
        .hack-indicator {
            position: fixed;
            top: 10px;
            right: 10px;
            background: #ff0000;
            color: white;
            padding: 5px 10px;
            border-radius: 20px;
            font-size: 12px;
            animation: blink 1s infinite;
        }
        
        @keyframes blink {
            0%, 50% { opacity: 1; }
            51%, 100% { opacity: 0.3; }
        }
    </style>
</head>
<body>
    <div class="hack-indicator">🚨 HACKING SIMULATION</div>
    
    <div class="container insecure-container">
        <div class="window-title insecure-title">
            🚨 HACKING SIMULATION - Insecure Login
            <span style="font-size: 12px; opacity: 0.8;">Vulnerable System</span>
        </div>
        
        <div class="hacking-alert">
            <strong>🚨 WARNING: HACKING SIMULATION ACTIVE 🚨</strong><br>
            This is a DEMO showing how vulnerable systems can be exploited!
        </div>
        
        <div class="hacking-simulation">
            <strong>🎭 Simulation Mode:</strong><br>
            • Session hijacking vulnerability<br>
            • No MFA protection<br>
            • Weak session management<br>
            • Exposed to attacks
        </div>
        
        <h2 style="text-align: center; margin-bottom: 20px; color: #ff0000; text-shadow: 2px 2px 4px rgba(0,0,0,0.3);">
            ⚠️ VULNERABLE SYSTEM
        </h2>
        
        <div class="security-status insecure">
            <strong>🚨 CRITICAL SECURITY WARNINGS:</strong><br>
            • ❌ No session regeneration<br>
            • ❌ No session timeout<br>
            • ❌ No IP validation<br>
            • ❌ No MFA protection<br>
            • ❌ No CSRF protection on forms<br>
            • ❌ No CAPTCHA/bot protection<br>
            • ❌ Vulnerable to session hijacking<br>
            • ❌ Easy to exploit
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

        <!-- Intentionally no CSRF token or CAPTCHA here to demonstrate vulnerability -->
        <form method="post" action="<?php echo htmlspecialchars($_SERVER["PHP_SELF"]); ?>">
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
            
            <div style="text-align: center;">
                <button type="submit" class="btn btn-danger" style="width: 100%; font-weight: bold;">
                    🚨 Login (Vulnerable System)
                </button>
            </div>
        </form>

        <div class="nav-links">
            <a href="session.php" class="tooltip" style="color: #3c763d; font-weight: bold;">
                🔒 Switch to Secure Login
                <span class="tooltiptext">Try the secure version with MFA protection</span>
            </a>
            <br><br>
            <small style="color: #666;">
                <strong>Demo Credentials:</strong><br>
                Username: <code>admin</code><br>
                Password: <code>password123</code>
            </small>
        </div>
    </div>

    <script>
        // Add dramatic effects for insecure login
        document.addEventListener('DOMContentLoaded', function() {
            const inputs = document.querySelectorAll('input');
            inputs.forEach(input => {
                input.addEventListener('focus', function() {
                    this.style.borderColor = '#ff0000';
                    this.style.boxShadow = '0 0 10px rgba(255, 0, 0, 0.5)';
                });
                
                input.addEventListener('blur', function() {
                    this.style.borderColor = '#a0a0a0';
                    this.style.boxShadow = 'none';
                });
            });
            
            // Add typing effect to show vulnerability
            const passwordInput = document.getElementById('password');
            if (passwordInput) {
                passwordInput.addEventListener('input', function() {
                    console.log('Password being entered: ' + this.value.length + ' characters');
                });
            }
        });
    </script>
</body>
</html>

