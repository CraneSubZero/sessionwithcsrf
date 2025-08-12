<?php
require_once 'database.php';
session_start();

// Only logged-in users can change password
if (!isset($_SESSION['user_id'])) {
    header('Location: index.php');
    exit();
}

$isSecureSession = isset($_SESSION['is_secure']) && $_SESSION['is_secure'] === true;

$errorMessage = '';
$successMessage = '';

// Prepare CSRF token for secure flow
if ($isSecureSession && !isset($_SESSION['csrf_token_change'])) {
    try { $_SESSION['csrf_token_change'] = bin2hex(random_bytes(32)); } catch (Exception $e) { $_SESSION['csrf_token_change'] = md5(uniqid('', true)); }
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Insecure flow intentionally lacks CSRF and current password check (to demonstrate vulnerability)
    if ($isSecureSession) {
        // CSRF check
        $postedToken = $_POST['csrf_token'] ?? '';
        if (!hash_equals($_SESSION['csrf_token_change'] ?? '', $postedToken)) {
            $errorMessage = 'Security check failed (invalid CSRF token).';
        }
        // Require current password
        $current = $_POST['current_password'] ?? '';
        if (empty($errorMessage) && !verifyUserPassword($_SESSION['user_id'], $current)) {
            $errorMessage = 'Current password is incorrect.';
        }
        // Basic strength check
        $new = $_POST['new_password'] ?? '';
        $confirm = $_POST['confirm_password'] ?? '';
        if (empty($errorMessage)) {
            if ($new !== $confirm) {
                $errorMessage = 'New passwords do not match.';
            } elseif (strlen($new) < 8 || !preg_match('/[A-Z]/', $new) || !preg_match('/[a-z]/', $new) || !preg_match('/[0-9]/', $new)) {
                $errorMessage = 'Password must be 8+ chars with upper, lower, and number.';
            } else {
                if (changeUserPassword($_SESSION['user_id'], $new)) {
                    $successMessage = 'Password changed successfully.';
                    // Rotate CSRF token
                    $_SESSION['csrf_token_change'] = bin2hex(random_bytes(32));
                } else {
                    $errorMessage = 'Failed to change password.';
                }
            }
        }
    } else {
        // Insecure: no CSRF, no current password, weak validation
        $new = $_POST['new_password'] ?? '';
        if (strlen($new) < 4) {
            $errorMessage = 'New password too short.';
        } else {
            if (changeUserPassword($_SESSION['user_id'], $new)) {
                $successMessage = 'Password changed (insecure flow).';
            } else {
                $errorMessage = 'Failed to change password.';
            }
        }
    }
}
?>

<!DOCTYPE html>
<html>
<head>
    <title>Change Password</title>
    <link rel="stylesheet" href="styles.css">
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <style>
        .warning-box { background: linear-gradient(180deg, #fff3cd 0%, #ffeaa7 100%); border:1px solid #ffe08a; padding: 12px; border-radius: 6px; margin-bottom: 16px; }
        .breach { background: linear-gradient(180deg, #f8d7da 0%, #f5c6cb 100%); border:1px solid #f5c6cb; color:#721c24; padding: 12px; border-radius: 6px; margin-bottom: 16px; }
    </style>
 </head>
 <body>
    <div class="container" style="max-width: 500px;">
        <div class="window-title" style="<?php echo $isSecureSession ? 'background:linear-gradient(180deg,#28a745 0%,#1e7e34 100%);' : 'background:linear-gradient(180deg,#dc3545 0%,#c82333 100%);'; ?>">
            <?php echo $isSecureSession ? '🔒 Change Password (Secure)' : '🚨 Change Password (Insecure Demo)'; ?>
            <span style="font-size: 12px; opacity: 0.8;">Educational Demo</span>
        </div>

        <?php if (!$isSecureSession): ?>
            <div class="breach"><strong>⚠️ Warning:</strong> This is the INSECURE flow. No CSRF protection and no current-password verification. Vulnerable to CSRF attacks!</div>
        <?php else: ?>
            <div class="warning-box"><strong>✅ Secure:</strong> Protected by CSRF token and current-password verification.</div>
        <?php endif; ?>

        <?php if (!empty($errorMessage)): ?>
            <div class="error-message"><?php echo htmlspecialchars($errorMessage); ?></div>
        <?php endif; ?>
        <?php if (!empty($successMessage)): ?>
            <div class="success-message"><?php echo htmlspecialchars($successMessage); ?></div>
        <?php endif; ?>

        <form method="post" action="<?php echo htmlspecialchars($_SERVER['PHP_SELF']); ?>">
            <?php if ($isSecureSession): ?>
                <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($_SESSION['csrf_token_change']); ?>">
            <?php endif; ?>

            <?php if ($isSecureSession): ?>
            <div class="form-group">
                <label for="current_password">Current Password:</label>
                <input type="password" id="current_password" name="current_password" required placeholder="Enter current password">
            </div>
            <?php endif; ?>

            <div class="form-group">
                <label for="new_password">New Password:</label>
                <input type="password" id="new_password" name="new_password" required placeholder="Enter new password">
            </div>
            
            <?php if ($isSecureSession): ?>
            <div class="form-group">
                <label for="confirm_password">Confirm New Password:</label>
                <input type="password" id="confirm_password" name="confirm_password" required placeholder="Confirm new password">
            </div>
            <?php endif; ?>

            <div style="text-align:center;">
                <button type="submit" class="btn btn-primary" style="width:100%; font-weight:bold;">
                    🔑 Update Password
                </button>
            </div>
        </form>

        <div class="nav-links">
            <a href="dashboard.php">⬅️ Back to Dashboard</a>
        </div>
    </div>
 </body>
 </html>

