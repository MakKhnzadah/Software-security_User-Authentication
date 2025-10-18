// Main JavaScript for the Secure Flask App

// Enable Bootstrap tooltips
document.addEventListener('DOMContentLoaded', function() {
    var tooltipTriggerList = [].slice.call(document.querySelectorAll('[data-bs-toggle="tooltip"]'));
    var tooltipList = tooltipTriggerList.map(function (tooltipTriggerEl) {
        return new bootstrap.Tooltip(tooltipTriggerEl);
    });

    // Countdown timer for account lockout
    const lockoutTimerElement = document.getElementById('lockout-timer');
    if (lockoutTimerElement) {
        const endTime = parseInt(lockoutTimerElement.dataset.endTime);
        
        function updateTimer() {
            const now = Math.floor(Date.now() / 1000);
            const secondsLeft = endTime - now;
            
            if (secondsLeft <= 0) {
                lockoutTimerElement.textContent = 'Account unlocked. Please try again.';
                setTimeout(() => {
                    window.location.reload();
                }, 1500);
            } else {
                const minutes = Math.floor(secondsLeft / 60);
                const seconds = secondsLeft % 60;
                lockoutTimerElement.textContent = `Account locked for ${minutes}m ${seconds}s`;
                setTimeout(updateTimer, 1000);
            }
        }
        
        updateTimer();
    }

    // Password strength meter
    const passwordField = document.getElementById('password');
    const strengthMeter = document.getElementById('password-strength-meter');
    const strengthText = document.getElementById('password-strength-text');

    if (passwordField && strengthMeter && strengthText) {
        passwordField.addEventListener('input', function() {
            const strength = calculatePasswordStrength(passwordField.value);
            
            // Update the meter
            strengthMeter.value = strength;
            
            // Update the text indicator
            if (strength < 2) {
                strengthText.textContent = 'Weak';
                strengthText.className = 'text-danger';
            } else if (strength < 3) {
                strengthText.textContent = 'Medium';
                strengthText.className = 'text-warning';
            } else if (strength < 4) {
                strengthText.textContent = 'Strong';
                strengthText.className = 'text-success';
            } else {
                strengthText.textContent = 'Very Strong';
                strengthText.className = 'text-primary';
            }
        });
    }

    function calculatePasswordStrength(password) {
        let strength = 0;
        
        // Length factor
        if (password.length >= 8) strength += 1;
        if (password.length >= 12) strength += 1;
        
        // Complexity factors
        if (/[a-z]/.test(password) && /[A-Z]/.test(password)) strength += 1;
        if (/[0-9]/.test(password)) strength += 1;
        if (/[^a-zA-Z0-9]/.test(password)) strength += 1;
        
        return Math.min(strength, 5);  // Cap at 5
    }
});