<?php
require_once 'database.php';
session_start();

// Log logout attempt if user was logged in
if (isset($_SESSION['user_id']) && isset($_SESSION['username'])) {
    try {
        logLoginAttempt($_SESSION['username'], true, session_id());
    } catch (Exception $e) {
        error_log("Failed to log logout: " . $e->getMessage());
    }
}

// Store session type before clearing
$wasSecureSession = isset($_SESSION['is_secure']) && $_SESSION['is_secure'] === true;

// Clear all session data
$_SESSION = array();

// Destroy the session cookie
if (ini_get("session.use_cookies")) {
    $params = session_get_cookie_params();
    setcookie(session_name(), '', time() - 42000,
        $params["path"], $params["domain"],
        $params["secure"], $params["httponly"]
    );
}

// Destroy the session
session_destroy();

// Clear active session record if possible
try {
    if (isset($_SESSION['user_id'])) {
        clearActiveSession($_SESSION['user_id']);
    }
} catch (Exception $e) {
    error_log('Failed to clear active session on logout: ' . $e->getMessage());
}

// Redirect to appropriate login page based on previous session type
if ($wasSecureSession) {
    header("Location: session.php");
} else {
    header("Location: session_not_secure.php");
}
exit();
?>