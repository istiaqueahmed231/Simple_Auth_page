const loginTabBtn = document.getElementById('loginTabBtn');
const signupTabBtn = document.getElementById('signupTabBtn');
const loginForm = document.getElementById('loginForm');
const signupForm = document.getElementById('signupForm');
const alertBox = document.getElementById('alertBox');

// Tab Switching
loginTabBtn.addEventListener('click', () => {
    loginTabBtn.classList.add('active');
    signupTabBtn.classList.remove('active');
    loginForm.classList.remove('hidden');
    signupForm.classList.add('hidden');
    clearAlert();
});

signupTabBtn.addEventListener('click', () => {
    signupTabBtn.classList.add('active');
    loginTabBtn.classList.remove('active');
    signupForm.classList.remove('hidden');
    loginForm.classList.add('hidden');
    clearAlert();
});

function showAlert(message, type = 'error') {
    alertBox.textContent = message;
    alertBox.className = `alert-box alert-${type}`;
}

function clearAlert() {
    alertBox.textContent = '';
    alertBox.className = 'alert-box hidden';
}

// Client-side regex check
function validatePassword(pass) {
    const minLength = pass.length >= 8;
    const hasUpper = /[A-Z]/.test(pass);
    const hasLower = /[a-z]/.test(pass);
    const hasNumber = /[0-9]/.test(pass);
    const hasSpecial = /[^A-Za-z0-9]/.test(pass);
    return minLength && hasUpper && hasLower && hasNumber && hasSpecial;
}

// Sign-Up Handler
signupForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    clearAlert();

    const name = document.getElementById('signupName').value.trim();
    const email = document.getElementById('signupEmail').value.trim();
    const password = document.getElementById('signupPassword').value;

    if (!validatePassword(password)) {
        showAlert('Password must be 8+ chars and include upper, lower, number, and symbol.');
        return;
    }

    try {
        const res = await fetch('/api/signup', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name, email, password })
        });
        const data = await res.json();

        if (!res.ok) throw new Error(data.error);

        showAlert('Account created! Please log in.', 'success');
        signupForm.reset();
        setTimeout(() => loginTabBtn.click(), 1500);
    } catch (err) {
        showAlert(err.message);
    }
});

// Login Handler
loginForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    clearAlert();

    const email = document.getElementById('loginEmail').value.trim();
    const password = document.getElementById('loginPassword').value;

    try {
        const res = await fetch('/api/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email, password })
        });
        const data = await res.json();

        if (!res.ok) throw new Error(data.error);

        showAlert(`Logged in successfully! Welcome, ${data.user.name}`, 'success');
        // Store JWT securely (in sessionStorage for SPAs or pass to auth headers)
        sessionStorage.setItem('token', data.token);
    } catch (err) {
        showAlert(err.message);
    }
});