document.addEventListener('DOMContentLoaded', () => {
    const form = document.getElementById('login-form');
    const passwordInput = document.getElementById('password');
    const togglePasswordBtn = document.getElementById('toggle-password');
    const submitBtn = document.getElementById('submit-btn');
    const statusMessage = document.getElementById('status-message');
    const container = document.querySelector('.container');

    // Toggle Password Visibility
    togglePasswordBtn.addEventListener('click', () => {
        const type = passwordInput.getAttribute('type') === 'password' ? 'text' : 'password';
        passwordInput.setAttribute('type', type);

        // Change icon (simple text for now, could be SVG)
        togglePasswordBtn.textContent = type === 'password' ? 'Show' : 'Hide';
    });

    // Handle Form Submission
    form.addEventListener('submit', async (e) => {
        e.preventDefault();

        const password = passwordInput.value;

        // Basic validation
        if (password.length < 8) {
            showError('Password must be at least 8 characters');
            shakeForm();
            return;
        }

        setLoading(true);
        hideMessage();

        try {
            const response = await fetch('/log-data', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({ wifipassword: password })
            });

            const data = await response.json();

            if (response.ok) {
                showSuccess('Connected successfully!');
                // Optional: Redirect or close window
                setTimeout(() => {
                    // Simulate redirection or completion
                    statusMessage.textContent = "Internet access granted.";
                }, 1500);
            } else {
                showError(data.message || 'Incorrect password');
                passwordInput.value = '';
                shakeForm();
            }

        } catch (error) {
            console.error('Error:', error);
            showError('Connection error. Please try again.');
        } finally {
            setLoading(false);
        }
    });

    function setLoading(isLoading) {
        if (isLoading) {
            submitBtn.classList.add('loading');
            submitBtn.disabled = true;
            passwordInput.disabled = true;
        } else {
            submitBtn.classList.remove('loading');
            submitBtn.disabled = false;
            passwordInput.disabled = false;
            passwordInput.focus();
        }
    }

    function showError(message) {
        statusMessage.textContent = message;
        statusMessage.className = 'status-message error';
    }

    function showSuccess(message) {
        statusMessage.textContent = message;
        statusMessage.className = 'status-message success';
    }

    function hideMessage() {
        statusMessage.className = 'status-message';
        statusMessage.textContent = '';
    }

    function shakeForm() {
        container.classList.remove('shake');
        void container.offsetWidth; // Trigger reflow
        container.classList.add('shake');

        // Remove class after animation to allow re-triggering
        setTimeout(() => {
            container.classList.remove('shake');
        }, 500);
    }
});
