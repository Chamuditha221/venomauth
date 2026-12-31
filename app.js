// VENOM AUTH — Cybernetic Core Multi-Tenant Developer SaaS Controller
// Supports both REST API backend (Express) and Standalone Cybernetic Browser Mode (LocalStorage Sync)

const API_BASE = '/api/v1';
let authToken = localStorage.getItem('venom_token') || null;
let currentUser = null;
let isRegisterMode = false;
let currentAuthPortal = 'developer'; // 'developer', 'reseller', 'customer', 'admin'
let googleClientId = '';
let googleInitialized = false;
let isOfflineMode = false;
let cachedUsers = [];
let cachedApps = [];
let cachedKeys = [];
let cachedResellersList = [];
let cachedDevelopersList = [];

const DEFAULT_CORE_APPS = [
    { id: 1, app_name: 'VENOM EXTERNAL CHEAT CORE', app_secret: 'v_sec_ext_cheat_core_9988776655', category: 'EXTERNAL CHEAT', version: '1.0.0', owner_username: 'admin', maintenance_mode: 0, created_at: '2026-07-30' },
    { id: 2, app_name: 'VENOM INTERNAL CHEAT CORE', app_secret: 'v_sec_int_cheat_core_1122334455', category: 'INTERNAL CHEAT', version: '2.0.0', owner_username: 'admin', maintenance_mode: 0, created_at: '2026-07-30' }
];

function getMockStorage(key, defaultVal) {
    const data = localStorage.getItem('venom_mock_' + key);
    return data ? JSON.parse(data) : defaultVal;
}

function setMockStorage(key, val) {
    localStorage.setItem('venom_mock_' + key, JSON.stringify(val));
}

function initMockData() {
    if (!localStorage.getItem('venom_mock_seeded_v23')) {
        localStorage.removeItem('venom_mock_apps');
        localStorage.removeItem('venom_mock_users');
        localStorage.removeItem('venom_mock_keys');
        localStorage.removeItem('venom_mock_logs');

        setMockStorage('users', [
            { id: 1, username: 'admin', password: '123', role: 'admin', app_id: 1, hwid: 'CPU-77X-GPU-990-MOTHER-X', hwid_enabled: 1, sub_expires_at: '2099-12-31 23:59:59', credits: 99999, due_lkr: 0, is_banned: 0, created_by: 'SYSTEM', created_at: '2026-07-30' },
            { id: 2, username: 'venomadmin', password: 'admin123', role: 'admin', app_id: 1, hwid: null, hwid_enabled: 1, sub_expires_at: '2099-12-31 23:59:59', credits: 99999, due_lkr: 0, is_banned: 0, created_by: 'SYSTEM', created_at: '2026-07-30' },
            { id: 3, username: 'developer1', password: '123', role: 'developer', app_id: 3, hwid: null, hwid_enabled: 1, sub_expires_at: '2026-12-31 23:59:59', credits: 100, due_lkr: 0, is_banned: 0, created_by: 'SELF_REGISTER', created_at: '2026-07-30' },
            { id: 4, username: 'reseller1', password: '123', role: 'reseller', app_id: 2, hwid: null, hwid_enabled: 1, sub_expires_at: '2026-12-31 23:59:59', credits: 100, due_lkr: 1600, is_banned: 0, created_by: 'admin', created_at: '2026-07-30' },
            { id: 5, username: 'customer_alpha', password: '123', role: 'user', app_id: 2, hwid: 'GPU-8899-HWID', hwid_enabled: 1, sub_expires_at: '2026-08-30 23:59:59', credits: 0, due_lkr: 0, is_banned: 0, created_by: 'reseller1', created_at: '2026-07-30' }
        ]);
        setMockStorage('apps', [
            ...DEFAULT_CORE_APPS,
            { id: 3, app_name: 'My Custom App Loader', app_secret: 'v_sec_dev_custom_app_123', category: 'CUSTOM', version: '1.0.0', owner_username: 'developer1', maintenance_mode: 0, created_at: '2026-07-30' }
        ]);
        setMockStorage('keys', [
            { key_code: 'VENOM-88FA-991A-44BC-7721', app_id: 1, app_name: 'VENOM EXTERNAL CHEAT CORE', category: 'EXTERNAL CHEAT', duration_days: 30, cost_lkr: 300, is_used: 0, used_by: null, created_by: 'admin', created_at: '2026-07-30' },
            { key_code: 'VENOM-1122-3344-5566-7788', app_id: 2, app_name: 'VENOM INTERNAL CHEAT CORE', category: 'INTERNAL CHEAT', duration_days: 60, cost_lkr: 800, is_used: 1, used_by: 'customer_alpha', created_by: 'reseller1', created_at: '2026-07-30' }
        ]);
        setMockStorage('logs', [
            { id: 1, action: 'SYSTEM_BOOT', details: 'VENOM AUTH Cybernetic Portal Initialized', operator: 'SYSTEM', created_at: '2026-07-30 12:00:00' },
            { id: 2, action: 'KEY_GENERATE', details: 'Generated key VENOM-88FA-991A-44BC-7721', operator: 'admin', created_at: '2026-07-30 12:05:00' }
        ]);
        localStorage.setItem('venom_mock_seeded_v23', '1');
    }
}

document.addEventListener('DOMContentLoaded', () => {
    initMockData();
    initApp();

    document.getElementById('login-form').addEventListener('submit', handleAuthSubmit);
    document.getElementById('claim-key-form').addEventListener('submit', handleClaimKey);
    document.getElementById('generate-key-form').addEventListener('submit', handleGenerateKeys);
    
    const createAppForm = document.getElementById('create-app-form');
    if (createAppForm) createAppForm.addEventListener('submit', handleCreateApp);

    document.getElementById('admin-create-user-form').addEventListener('submit', handleAdminCreateUser);
    
    const resUserForm = document.getElementById('reseller-create-user-form');
    if (resUserForm) resUserForm.addEventListener('submit', handleResellerCreateUser);

    const resKeyForm = document.getElementById('reseller-key-form');
    if (resKeyForm) resKeyForm.addEventListener('submit', handleResellerGenerateKeys);

    const createResellerForm = document.getElementById('create-reseller-form');
    if (createResellerForm) createResellerForm.addEventListener('submit', handleAdminCreateReseller);

    const changePassForm = document.getElementById('change-pass-form');
    if (changePassForm) changePassForm.addEventListener('submit', handleSelfChangePassword);

    if (window.location.protocol.startsWith('http')) {
        const sdkElem = document.getElementById('code-venom-class');
        if (sdkElem && sdkElem.textContent.includes('https://venomauth.onrender.com')) {
            sdkElem.textContent = sdkElem.textContent.replaceAll('https://venomauth.onrender.com', window.location.origin);
        }
    }

    initGoogleAuth();
});

async function initApp() {
    if (authToken) {
        try {
            const res = await fetch(`${API_BASE}/auth/me`, {
                headers: { 'Authorization': `Bearer ${authToken}` }
            });
            const data = await res.json();
            if (data.success) {
                currentUser = data.user;
                isOfflineMode = false;
                showDashboard();
                return;
            }
        } catch (e) {
            console.log('[VENOM AUTH] Server API offline. Falling back to Standalone LocalStorage Core.');
            isOfflineMode = true;
            const savedUser = localStorage.getItem('venom_user_session');
            if (savedUser) {
                currentUser = JSON.parse(savedUser);
                showDashboard();
                return;
            }
        }
        logout();
    } else {
        showAuthScreen();
    }
}

function showAuthScreen() {
    document.getElementById('auth-screen').style.display = 'block';
    document.getElementById('dashboard-screen').style.display = 'none';
    document.getElementById('header-user-section').innerHTML = '';
    switchAuthPortal(currentAuthPortal || 'developer');
}

function showDashboard() {
    document.getElementById('auth-screen').style.display = 'none';
    document.getElementById('dashboard-screen').style.display = 'block';

    const roleClass = currentUser.role === 'admin' ? 'admin' : (currentUser.role === 'reseller' ? 'reseller' : '');
    const roleLabel = currentUser.role === 'user' ? 'CUSTOMER' : currentUser.role;
    const avatarHtml = currentUser.avatar_url
        ? `<img src="${currentUser.avatar_url}" alt="" style="width:28px;height:28px;border-radius:50%;border:1px solid var(--neon-red);object-fit:cover;">`
        : '';

    document.getElementById('header-user-section').innerHTML = `
        ${avatarHtml}
        <span class="badge-role ${roleClass}">${roleLabel}</span>
        <span style="font-weight: 600;">${currentUser.username}</span>
        <button class="btn-cyber btn-secondary" onclick="logout()" style="width: auto; padding: 6px 14px; font-size: 11px;">Logout</button>
    `;

    const isReseller = currentUser.role === 'reseller';
    const isAdmin = currentUser.role === 'admin';
    const isDeveloper = currentUser.role === 'developer';
    const isCustomer = currentUser.role === 'user';

    const setRoleVis = (selector, visible) => {
        document.querySelectorAll(selector).forEach(el => {
            if (el.classList.contains('tab-content')) return;
            if (!visible) {
                el.style.display = 'none';
            } else if (el.classList.contains('tab-btn')) {
                el.style.display = 'inline-flex';
            } else if (el.classList.contains('stat-card')) {
                el.style.display = 'flex';
            } else {
                el.style.display = 'block';
            }
        });
    };

    document.querySelectorAll('.non-reseller-only').forEach(el => {
        if (!el.classList.contains('tab-content')) {
            const show = el.classList.contains('user-visible') ? !isReseller : (!isReseller && !isCustomer);
            el.style.display = show ? (el.classList.contains('tab-btn') ? 'inline-flex' : 'block') : 'none';
        }
    });

    setRoleVis('.reseller-only', isReseller);
    setRoleVis('.admin-only', isAdmin);
    setRoleVis('.developer-only', isDeveloper);
    setRoleVis('.user-only', isCustomer);

    // Hide keys/apps stat cards for Customers so their mobile view stays clean
    const keysStatCard = document.getElementById('stat-keys-count')?.closest('.stat-card');
    const appsStatCard = document.getElementById('stat-apps-count')?.closest('.stat-card');
    if (keysStatCard) keysStatCard.style.display = isCustomer ? 'none' : 'flex';
    if (appsStatCard) appsStatCard.style.display = isCustomer ? 'none' : 'flex';

    const hwidStat = document.getElementById('stat-hwid-status');
    if (hwidStat) {
        hwidStat.innerText = currentUser.hwid ? 'Locked' : 'Unbound';
        hwidStat.style.color = currentUser.hwid ? 'var(--neon-green)' : 'var(--neon-red)';
    }

    const hwidDisp = document.getElementById('current-hwid-display');
    if (hwidDisp) {
        hwidDisp.value = currentUser.hwid || 'No Device Bound (Next execution auto-binds)';
    }
    
    const subExp = document.getElementById('stat-sub-expires');
    if (subExp) {
        subExp.innerText = currentUser.sub_expires_at 
            ? currentUser.sub_expires_at.split(' ')[0] 
            : 'No Active Sub';
    }

    const lkrDue = document.getElementById('stat-lkr-due');
    if (lkrDue) {
        lkrDue.innerText = `LKR ${currentUser.due_lkr || 0}`;
    }

    if (isCustomer) {
        loadCustomerFeatures();
        switchTabDirect('customer-exe');
        if (!window._custExePollTimer) {
            window._custExePollTimer = setInterval(() => {
                const custTab = document.getElementById('tab-customer-exe');
                if (authToken && custTab && custTab.style.display !== 'none') {
                    loadCustomerFeatures();
                }
            }, 4000);
        }
        return;
    }

    loadApps();
    loadKeys();
    loadUsers();

    if (isReseller) {
        switchTabDirect('reseller-users');
    } else {
        switchTabDirect('users');
    }

    if (isAdmin) {
        loadLogs();
        loadResellersLedger();
        loadDevelopersLedger();
    }
}

function switchTabDirect(tabId) {
    document.querySelectorAll('.tab-btn').forEach(btn => btn.classList.remove('active'));
    document.querySelectorAll('.tab-content').forEach(content => content.style.display = 'none');

    const targetBtn = Array.from(document.querySelectorAll('.tab-btn')).find(b => b.getAttribute('onclick')?.includes(tabId));
    if (targetBtn) targetBtn.classList.add('active');

    const targetTab = document.getElementById(`tab-${tabId}`);
    if (targetTab) targetTab.style.display = 'block';

    if (tabId === 'customer-exe') loadCustomerFeatures();
    if (tabId === 'reseller-users' || tabId === 'users') {
        loadUsers();
        loadApps();
    }
    if (tabId === 'reseller-keys' || tabId === 'keys') {
        loadKeys();
        loadApps();
    }
    if (tabId === 'apps') loadApps();
    if (tabId === 'admin-resellers' && currentUser?.role === 'admin') loadResellersLedger();
    if (tabId === 'admin-developers' && currentUser?.role === 'admin') loadDevelopersLedger();
}

function switchTab(tabId) {
    switchTabDirect(tabId);
}

function switchAuthPortal(portal) {
    currentAuthPortal = portal;
    isRegisterMode = false;

    document.querySelectorAll('.portal-tab-btn').forEach(b => b.classList.remove('active'));
    const activeBtn = document.getElementById(`portal-btn-${portal}`);
    if (activeBtn) activeBtn.classList.add('active');

    const badge = document.getElementById('auth-portal-badge');
    const title = document.getElementById('auth-title');
    const desc = document.getElementById('auth-desc');
    const submitBtn = document.getElementById('auth-submit-btn');
    const devExtras = document.getElementById('developer-auth-extras');
    const toggleBtn = document.getElementById('toggle-auth-btn');
    const helperNote = document.getElementById('portal-helper-note');
    const appGroup = document.getElementById('customer-app-select-group');
    const appSelect = document.getElementById('customer-login-app-id');

    if (appGroup) appGroup.style.display = 'none';
    if (appSelect) appSelect.innerHTML = '<option value="">-- Select Application --</option>';

    if (portal === 'developer') {
        if (badge) badge.innerText = '👨‍💻 Developer Portal';
        if (title) title.innerText = 'Developer Portal';
        if (desc) desc.innerText = 'Sign in or register with Google to build & license apps';
        if (submitBtn) submitBtn.innerHTML = '<span>Developer Login</span> ➔';
        if (devExtras) devExtras.style.display = 'block';
        if (toggleBtn) toggleBtn.innerText = 'Need Account? Register Developer';
        if (helperNote) helperNote.style.display = 'none';
    } else if (portal === 'reseller') {
        if (badge) badge.innerText = '🤝 Reseller Section';
        if (title) title.innerText = 'Reseller Partner Login';
        if (desc) desc.innerText = 'Dedicated portal to issue license keys & manage customers';
        if (submitBtn) submitBtn.innerHTML = '<span>Reseller Login</span> ➔';
        if (devExtras) devExtras.style.display = 'none';
        if (helperNote) {
            helperNote.style.display = 'block';
            helperNote.innerText = 'Reseller accounts are provisioned by Admin.';
        }
    } else if (portal === 'customer') {
        if (badge) badge.innerText = '🎮 Customer EXE Control';
        if (title) title.innerText = 'Customer EXE Portal';
        if (desc) desc.innerText = 'Log in with your loader credentials to control your EXE remotely';
        if (submitBtn) submitBtn.innerHTML = '<span>Open EXE Controller</span> ➔';
        if (devExtras) devExtras.style.display = 'none';
        if (helperNote) {
            helperNote.style.display = 'block';
            helperNote.innerText = 'Use the username & password created by your Developer or Reseller.';
        }
    } else if (portal === 'admin') {
        if (badge) badge.innerText = '🛡️ Core Administration';
        if (title) title.innerText = 'Admin Command Login';
        if (desc) desc.innerText = 'System-wide reseller, developer & security management';
        if (submitBtn) submitBtn.innerHTML = '<span>Admin Authenticate</span> ➔';
        if (devExtras) devExtras.style.display = 'none';
        if (helperNote) helperNote.style.display = 'none';
    }
}

function toggleAuthMode() {
    if (currentAuthPortal !== 'developer') return;
    isRegisterMode = !isRegisterMode;
    const authHeader = document.getElementById('auth-title');
    const authDesc = document.getElementById('auth-desc');
    const submitBtn = document.getElementById('auth-submit-btn');
    const toggleBtn = document.getElementById('toggle-auth-btn');

    if (isRegisterMode) {
        authHeader.innerText = 'Register Developer Account';
        authDesc.innerText = 'Create your VENOM AUTH Developer Account to register apps';
        submitBtn.innerHTML = '<span>Create Developer Account</span> ➔';
        toggleBtn.innerText = 'Already registered? Login';
    } else {
        authHeader.innerText = 'Developer Portal';
        authDesc.innerText = 'Sign in or register with Google to build & license apps';
        submitBtn.innerHTML = '<span>Developer Login</span> ➔';
        toggleBtn.innerText = 'Need Account? Register Developer';
    }
}

async function initGoogleAuth() {
    try {
        const res = await fetch(`${API_BASE}/auth/config`);
        const data = await res.json();
        if (!data.success || !data.google_enabled || !data.google_client_id) return;

        googleClientId = data.google_client_id;
        let attempts = 0;
        const waitForGsi = setInterval(() => {
            attempts += 1;
            if (window.google?.accounts?.id) {
                clearInterval(waitForGsi);
                window.google.accounts.id.initialize({
                    client_id: googleClientId,
                    callback: handleGoogleCredentialResponse
                });
                const container = document.getElementById('google-gsi-btn-container');
                const fallbackBtn = document.getElementById('google-fallback-btn');
                if (container) {
                    container.innerHTML = '';
                    window.google.accounts.id.renderButton(container, {
                        theme: 'filled_black',
                        size: 'large',
                        shape: 'rectangular',
                        text: 'continue_with',
                        width: Math.min(360, Math.max(260, window.innerWidth - 80))
                    });
                    if (fallbackBtn) fallbackBtn.style.display = 'none';
                }
                googleInitialized = true;
            } else if (attempts > 30) {
                clearInterval(waitForGsi);
            }
        }, 250);
    } catch (e) {}
}

function triggerGoogleSignIn() {
    if (!googleClientId) {
        showToast('Google Sign-In requires GOOGLE_CLIENT_ID in Render Environment Variables.', 'danger');
        return;
    }
    if (googleInitialized && window.google?.accounts?.id) {
        window.google.accounts.id.prompt();
    } else {
        showToast('Google Sign-In is still loading. Please try again.', 'danger');
    }
}

async function handleGoogleCredentialResponse(response) {
    if (!response || !response.credential) return;
    try {
        const res = await fetch(`${API_BASE}/auth/google`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ credential: response.credential })
        });
        const data = await res.json();
        if (data.success) {
            authToken = data.token;
            localStorage.setItem('venom_token', authToken);
            currentUser = data.user;
            showToast(`Welcome, ${currentUser.username}!`, 'success');
            showDashboard();
        } else {
            showToast(data.error || 'Google Sign-In failed.', 'danger');
        }
    } catch (err) {
        showToast('Server unreachable during Google Sign-In.', 'danger');
    }
}

async function handleAuthSubmit(e) {
    e.preventDefault();
    const username = document.getElementById('login-username').value.trim();
    const password = document.getElementById('login-password').value;
    const customerAppId = document.getElementById('customer-login-app-id')?.value || '';

    try {
        let url = `${API_BASE}/auth/login`;
        let payload = { username, password, portal: currentAuthPortal };

        if (currentAuthPortal === 'developer' && isRegisterMode) {
            url = `${API_BASE}/auth/register`;
            payload = { username, password };
        } else if (currentAuthPortal === 'customer') {
            url = `${API_BASE}/auth/customer-login`;
            payload = { username, password, ...(customerAppId ? { app_id: customerAppId } : {}) };
        }

        const res = await fetch(url, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        const data = await res.json();
        if (data.success) {
            if (currentAuthPortal === 'developer' && isRegisterMode) {
                showToast('Developer Account created! Please log in.', 'success');
                toggleAuthMode();
            } else {
                authToken = data.token;
                localStorage.setItem('venom_token', authToken);
                currentUser = data.user;
                showToast(`Welcome, ${currentUser.username}!`, 'success');
                showDashboard();
            }
            return;
        } else if (data.code === 'MULTIPLE_APPS' && Array.isArray(data.apps)) {
            const appGroup = document.getElementById('customer-app-select-group');
            const appSelect = document.getElementById('customer-login-app-id');
            if (appGroup && appSelect) {
                appSelect.innerHTML = `<option value="">-- Select Your Application --</option>` +
                    data.apps.map(a => `<option value="${a.id}">${a.app_name}</option>`).join('');
                appGroup.style.display = 'block';
            }
            showToast(data.error || 'Select your application and login again.', 'danger');
            return;
        } else {
            showToast(data.error || 'Authentication failed', 'danger');
            return;
        }
    } catch (err) {
        if (window.location.protocol !== 'file:') {
            showToast('Server unreachable or starting up. Please retry in a moment.', 'danger');
            return;
        }
        isOfflineMode = true;
        const users = getMockStorage('users', []);
        if (isRegisterMode) {
            if (users.find(u => u.username === username)) {
                showToast('Username already taken', 'danger');
                return;
            }
            const newUser = {
                id: users.length + 1,
                username,
                password,
                role: 'developer',
                hwid: null,
                hwid_enabled: 1,
                sub_expires_at: null,
                credits: 100,
                due_lkr: 0,
                is_banned: 0,
                created_by: 'SELF_REGISTER',
                created_at: new Date().toISOString().substring(0, 10)
            };
            users.push(newUser);
            setMockStorage('users', users);
            addMockLog('USER_REGISTER', `New Developer registered: ${username}`, username);
            showToast('Developer account registered! Please login.', 'success');
            toggleAuthMode();
        } else {
            const user = users.find(u => u.username === username && u.password === password);
            if (user) {
                if (currentAuthPortal === 'customer' && user.role !== 'user') return showToast('Use Developer/Reseller/Admin tab for staff accounts.', 'danger');
                if (currentAuthPortal === 'reseller' && user.role !== 'reseller') return showToast('This section is strictly for Reseller accounts.', 'danger');
                if (currentAuthPortal === 'developer' && user.role !== 'developer') return showToast('Please use the matching portal tab for this account.', 'danger');
                if (currentAuthPortal === 'admin' && user.role !== 'admin') return showToast('Admin privileges required.', 'danger');
                if (user.is_banned) return showToast('Account Banned. Access denied.', 'danger');
                currentUser = user;
                authToken = 'mock_token_' + user.username;
                localStorage.setItem('venom_token', authToken);
                localStorage.setItem('venom_user_session', JSON.stringify(currentUser));
                addMockLog('USER_LOGIN', `User '${username}' (${user.role}) logged into portal`, username);
                showToast(`Welcome, ${user.username}!`, 'success');
                showDashboard();
            } else {
                showToast('Invalid username or password.', 'danger');
            }
        }
    }
}

async function handleSelfChangePassword(e) {
    e.preventDefault();
    const current_password = document.getElementById('self-curr-pass').value;
    const new_password = document.getElementById('self-new-pass').value;

    try {
        const res = await fetch(`${API_BASE}/auth/change-password`, {
            method: 'PATCH',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${authToken}`
            },
            body: JSON.stringify({ current_password, new_password })
        });
        const data = await res.json();
        if (data.success) {
            if (data.token) {
                authToken = data.token;
                localStorage.setItem('venom_token', authToken);
            }
            showToast(data.message, 'success');
            document.getElementById('self-curr-pass').value = '';
            document.getElementById('self-new-pass').value = '';
            return;
        } else {
            showToast(data.error, 'danger');
            return;
        }
    } catch (err) {
        const users = getMockStorage('users', []);
        const u = users.find(x => x.username === currentUser.username);
        if (u) {
            if (u.password !== current_password) {
                showToast('Incorrect current password.', 'danger');
                return;
            }
            u.password = new_password;
            currentUser.password = new_password;
            setMockStorage('users', users);
            localStorage.setItem('venom_user_session', JSON.stringify(currentUser));
            addMockLog('USER_SELF_PASS_CHANGE', `User '${currentUser.username}' changed their password`, currentUser.username);
            showToast('Password updated successfully!', 'success');
            document.getElementById('self-curr-pass').value = '';
            document.getElementById('self-new-pass').value = '';
        }
    }
}

function logout() {
    authToken = null;
    currentUser = null;
    isRegisterMode = false;
    localStorage.removeItem('venom_token');
    localStorage.removeItem('venom_user_session');
    
    const authHeader = document.querySelector('.auth-header h2');
    const authDesc = document.querySelector('.auth-header p');
    const submitBtn = document.querySelector('#login-form button[type="submit"]');
    const toggleBtn = document.getElementById('toggle-auth-btn');

    if (authHeader) authHeader.innerText = 'VENOM AUTH';
    if (authDesc) authDesc.innerText = 'Developer & Portal Access';
    if (submitBtn) submitBtn.innerText = 'Authenticate ➔';
    if (toggleBtn) toggleBtn.innerText = 'Need Account? Register Developer';

    showAuthScreen();
    showToast('Logged out of session', 'info');
}

async function resetHWID() {
    try {
        const res = await fetch(`${API_BASE}/hwid/reset`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${authToken}`
            },
            body: JSON.stringify({ username: currentUser.username })
        });
        const data = await res.json();
        if (data.success) {
            currentUser.hwid = null;
            updateHWIDUI();
            showToast(data.message, 'success');
            return;
        }
    } catch (e) {
        currentUser.hwid = null;
        const users = getMockStorage('users', []);
        const target = users.find(u => u.username === currentUser.username);
        if (target) target.hwid = null;
        setMockStorage('users', users);
        localStorage.setItem('venom_user_session', JSON.stringify(currentUser));
        addMockLog('HWID_RESET', `HWID lock profile unlocked for '${currentUser.username}'`, currentUser.username);
        updateHWIDUI();
        showToast(`HWID binding cleared for ${currentUser.username}! Next loader run auto-binds.`, 'success');
    }
}

function updateHWIDUI() {
    document.getElementById('current-hwid-display').value = 'Unbound (Next execution auto-binds)';
    document.getElementById('stat-hwid-status').innerText = 'Unbound';
    document.getElementById('stat-hwid-status').style.color = 'var(--neon-cyan)';
}

async function handleClaimKey(e) {
    e.preventDefault();
    const keyCode = document.getElementById('claim-key-input').value.trim();
    if (!keyCode) return;

    try {
        const res = await fetch(`${API_BASE}/keys/claim`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${authToken}`
            },
            body: JSON.stringify({ key_code: keyCode })
        });
        const data = await res.json();
        if (data.success) {
            showToast(data.message, 'success');
            document.getElementById('claim-key-input').value = '';
            currentUser.sub_expires_at = data.sub_expires_at;
            document.getElementById('stat-sub-expires').innerText = data.sub_expires_at.split(' ')[0];
            return;
        }
    } catch (err) {
        const keys = getMockStorage('keys', []);
        const keyObj = keys.find(k => k.key_code === keyCode);
        if (!keyObj) return showToast('Invalid or non-existent key.', 'danger');
        if (keyObj.is_used) return showToast('License key already redeemed.', 'danger');

        keyObj.is_used = 1;
        keyObj.used_by = currentUser.username;
        setMockStorage('keys', keys);

        let exp = new Date();
        exp.setDate(exp.getDate() + keyObj.duration_days);
        const expStr = exp.toISOString().substring(0, 10);
        currentUser.sub_expires_at = expStr;
        
        const users = getMockStorage('users', []);
        const u = users.find(x => x.username === currentUser.username);
        if (u) {
            u.sub_expires_at = expStr;
            u.app_id = keyObj.app_id;
        }
        setMockStorage('users', users);
        localStorage.setItem('venom_user_session', JSON.stringify(currentUser));

        addMockLog('KEY_CLAIM', `Key '${keyCode}' claimed by '${currentUser.username}'. Extended sub by ${keyObj.duration_days} days.`, currentUser.username);
        showToast(`Key redeemed! Extended subscription by ${keyObj.duration_days} days!`, 'success');
        document.getElementById('claim-key-input').value = '';
        document.getElementById('stat-sub-expires').innerText = expStr;
    }
}

async function loadKeys() {
    try {
        const res = await fetch(`${API_BASE}/keys`, {
            headers: { 'Authorization': `Bearer ${authToken}` }
        });
        const data = await res.json();
        if (data.success) {
            // STRICT KEY PRIVACY: Users ONLY see keys created by their own account
            cachedKeys = currentUser.role === 'admin' 
                ? data.keys.filter(k => k.created_by === currentUser.username)
                : data.keys.filter(k => k.created_by === currentUser.username);
            renderKeysTable(cachedKeys);
            return;
        }
    } catch (e) {
        const keys = getMockStorage('keys', []);
        cachedKeys = keys.filter(k => k.created_by === currentUser.username);
        renderKeysTable(cachedKeys);
    }
}

function renderKeysTable(keys) {
    document.getElementById('stat-keys-count').innerText = keys.length;
    
    const tbodyStandard = document.getElementById('keys-table-body');
    const tbodyReseller = document.getElementById('reseller-keys-tbody');

    const htmlStandard = keys.length === 0 
        ? `<tr><td colspan="7" style="text-align:center; color: var(--text-muted);">No license keys found.</td></tr>`
        : keys.map(k => `
        <tr>
            <td><span class="key-code">${k.key_code}</span></td>
            <td>${k.app_name || 'My Application'}</td>
            <td>${k.duration_days} Days</td>
            <td>
                <span class="badge ${k.is_used ? 'badge-danger' : 'badge-success'}">
                    ${k.is_used ? 'Redeemed' : 'Active'}
                </span>
            </td>
            <td>${k.used_by || '—'}</td>
            <td>${k.created_by}</td>
            <td>
                ${!k.is_used ? `<button class="btn-cyber btn-secondary" onclick="deleteKey('${k.key_code}')" style="padding: 4px 8px; font-size: 11px; width: auto;">Delete</button>` : '—'}
            </td>
        </tr>
    `).join('');

    if (tbodyStandard) tbodyStandard.innerHTML = htmlStandard;

    if (tbodyReseller) {
        const resellerKeys = keys.filter(k => k.created_by === currentUser.username);
        tbodyReseller.innerHTML = resellerKeys.length === 0
            ? `<tr><td colspan="7" style="text-align:center; color: var(--text-muted);">No license keys issued yet. Generate your keys above!</td></tr>`
            : resellerKeys.map(k => `
            <tr>
                <td><span class="key-code">${k.key_code}</span></td>
                <td><span class="badge" style="background: rgba(16, 185, 129, 0.15); color: var(--neon-green); border: 1px solid var(--neon-green);">${k.category || 'EXTERNAL CHEAT'}</span></td>
                <td>${k.duration_days} Days</td>
                <td style="font-weight: 700; color: #f59e0b;">LKR ${k.cost_lkr || 0}</td>
                <td>
                    <span class="badge ${k.is_used ? 'badge-danger' : 'badge-success'}">
                        ${k.is_used ? 'Redeemed' : 'Active'}
                    </span>
                </td>
                <td>${k.used_by || '—'}</td>
                <td>
                    ${!k.is_used ? `<button class="btn-cyber btn-secondary" onclick="deleteKey('${k.key_code}')" style="padding: 4px 8px; font-size: 11px; width: auto;">Delete</button>` : '—'}
                </td>
            </tr>
        `).join('');
    }
}

function getLKRPriceMock(category, days) {
    const isInternal = (category || '').includes('INTERNAL');
    const d = parseInt(days);
    if (isInternal) {
        if (d <= 7) return 150;
        if (d <= 14) return 250;
        if (d <= 30) return 400;
        if (d <= 60) return 800;
        if (d <= 90) return 1300;
        if (d <= 365) return 3500;
        return 7000;
    } else {
        if (d <= 7) return 100;
        if (d <= 14) return 180;
        if (d <= 30) return 300;
        if (d <= 60) return 600;
        if (d <= 90) return 1000;
        if (d <= 365) return 2500;
        return 5000;
    }
}

function formatDateYmdLocal(dateObj) {
    const y = dateObj.getFullYear();
    const m = String(dateObj.getMonth() + 1).padStart(2, '0');
    const d = String(dateObj.getDate()).padStart(2, '0');
    return `${y}-${m}-${d}`;
}

function getExpiryPickerIds(prefix) {
    return prefix === 'res'
        ? { selectId: 'res-user-days', dateId: 'res-user-expiry-date' }
        : { selectId: 'admin-user-days', dateId: 'admin-user-expiry-date' };
}

function getCustomerSelectedExpiry(prefix) {
    const { selectId, dateId } = getExpiryPickerIds(prefix);
    const selectEl = document.getElementById(selectId);
    const dateEl = document.getElementById(dateId);
    const presetVal = selectEl?.value || '30';
    const dateVal = dateEl?.value || '';

    if (presetVal === '36500') {
        return { durationDays: 36500, expiresAt: null };
    }
    if (dateVal) {
        const today = new Date();
        today.setHours(0, 0, 0, 0);
        const [yy, mm, dd] = dateVal.split('-').map(Number);
        const picked = new Date(yy, (mm || 1) - 1, dd || 1);
        const diffDays = Math.min(36500, Math.max(1, Math.round((picked.getTime() - today.getTime()) / (24 * 60 * 60 * 1000))));
        return { durationDays: diffDays, expiresAt: dateVal };
    }
    return { durationDays: Math.min(36500, Math.max(1, parseInt(presetVal, 10) || 30)), expiresAt: null };
}

function onCustomerDurationPresetChange(prefix) {
    const { selectId, dateId } = getExpiryPickerIds(prefix);
    const selectEl = document.getElementById(selectId);
    const dateEl = document.getElementById(dateId);
    if (!selectEl || !dateEl) return;

    const val = selectEl.value;
    if (val === 'custom') {
        if (!dateEl.value) {
            const d = new Date();
            d.setDate(d.getDate() + 1);
            dateEl.value = formatDateYmdLocal(d);
        }
        dateEl.focus();
    } else if (val === '36500') {
        dateEl.value = '';
    } else {
        const days = parseInt(val, 10) || 30;
        const d = new Date();
        d.setDate(d.getDate() + days);
        dateEl.value = formatDateYmdLocal(d);
    }

    if (prefix === 'res') updateResellerUserPricePreview();
}

function onCustomerExpiryDateChange(prefix) {
    const { selectId, dateId } = getExpiryPickerIds(prefix);
    const selectEl = document.getElementById(selectId);
    const dateEl = document.getElementById(dateId);
    if (!selectEl || !dateEl || !dateEl.value) return;

    const today = new Date();
    today.setHours(0, 0, 0, 0);
    const [yy, mm, dd] = dateEl.value.split('-').map(Number);
    const picked = new Date(yy, (mm || 1) - 1, dd || 1);
    const diffDays = Math.round((picked.getTime() - today.getTime()) / (24 * 60 * 60 * 1000));

    const matchingOpt = Array.from(selectEl.options).find(o => o.value !== 'custom' && parseInt(o.value, 10) === diffDays);
    selectEl.value = matchingOpt ? matchingOpt.value : 'custom';

    if (prefix === 'res') updateResellerUserPricePreview();
}

function initCustomerExpiryPickers() {
    const todayStr = formatDateYmdLocal(new Date());
    ['res', 'admin'].forEach(prefix => {
        const { dateId } = getExpiryPickerIds(prefix);
        const dateEl = document.getElementById(dateId);
        if (dateEl) {
            dateEl.min = todayStr;
            onCustomerDurationPresetChange(prefix);
        }
    });
}

if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initCustomerExpiryPickers);
    } else {
        initCustomerExpiryPickers();
    }
}

function updateResellerUserPricePreview() {
    const category = document.getElementById('res-user-category')?.value || 'EXTERNAL CHEAT';
    const { durationDays: days } = getCustomerSelectedExpiry('res');
    const cost = getLKRPriceMock(category, days);
    
    const tag = document.getElementById('res-user-price-tag');
    if (tag) tag.innerText = `Cost: LKR ${cost} (${category})`;
}

function updateResellerKeyPricePreview() {
    const category = document.getElementById('res-key-category')?.value || 'EXTERNAL CHEAT';
    const days = document.getElementById('res-key-days')?.value || 30;
    const count = parseInt(document.getElementById('res-key-count')?.value) || 1;
    const unitCost = getLKRPriceMock(category, days);
    const totalCost = unitCost * count;

    const tag = document.getElementById('res-key-price-tag');
    if (tag) tag.innerText = `Total Cost: LKR ${totalCost} (${count}x ${category})`;
}

async function handleResellerCreateUser(e) {
    e.preventDefault();
    const username = document.getElementById('res-user-name').value.trim();
    const password = document.getElementById('res-user-pass').value;
    const category = document.getElementById('res-user-category').value;
    const { durationDays: days, expiresAt: resExpiresAt } = getCustomerSelectedExpiry('res');

    const isInternal = category.includes('INTERNAL');
    const appId = isInternal ? 2 : 1;

    try {
        const res = await fetch(`${API_BASE}/auth/register`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${authToken}`
            },
            body: JSON.stringify({ username, password, role: 'user', app_id: appId, duration_days: days, ...(resExpiresAt ? { expires_at: resExpiresAt } : {}), hwid_enabled: true })
        });
        const data = await res.json();
        if (data.success) {
            showToast(data.message, 'success');
            if (data.new_due_lkr !== undefined) {
                currentUser.due_lkr = data.new_due_lkr;
                document.getElementById('stat-lkr-due').innerText = `LKR ${data.new_due_lkr}`;
            }
            document.getElementById('res-user-name').value = '';
            document.getElementById('res-user-pass').value = '';
            loadUsers();
            return;
        } else {
            showToast(data.error || 'Failed to create user', 'danger');
            return;
        }
    } catch (err) {
        const users = getMockStorage('users', []);
        const cost = getLKRPriceMock(category, days);

        let expStr = resExpiresAt ? `${resExpiresAt} 23:59:59` : null;
        if (!expStr) {
            const exp = new Date();
            exp.setDate(exp.getDate() + days);
            expStr = exp.toISOString().substring(0, 10);
        }

        users.push({
            id: users.length + 1,
            username,
            password,
            role: 'user',
            app_id: appId,
            hwid: null,
            hwid_enabled: 1,
            sub_expires_at: expStr,
            credits: 0,
            due_lkr: 0,
            is_banned: 0,
            created_by: currentUser.username,
            created_at: new Date().toISOString().substring(0, 10)
        });
        setMockStorage('users', users);

        currentUser.due_lkr = (currentUser.due_lkr || 0) + cost;
        const uRes = users.find(x => x.id === currentUser.id);
        if (uRes) uRes.due_lkr = currentUser.due_lkr;
        setMockStorage('users', users);
        localStorage.setItem('venom_user_session', JSON.stringify(currentUser));
        document.getElementById('stat-lkr-due').innerText = `LKR ${currentUser.due_lkr}`;

        addMockLog('USER_CREATE_MANUAL', `Reseller '${currentUser.username}' created customer '${username}' bound to ${category} (${days}d, LKR ${cost})`, currentUser.username);
        showToast(`Customer '${username}' bound to ${category}! (${days} Days, LKR ${cost} added to Due)`, 'success');
        document.getElementById('res-user-name').value = '';
        document.getElementById('res-user-pass').value = '';
        loadUsers();
    }
}

async function handleResellerGenerateKeys(e) {
    e.preventDefault();
    const category = document.getElementById('res-key-category').value;
    const days = parseInt(document.getElementById('res-key-days').value) || 30;
    const count = parseInt(document.getElementById('res-key-count').value) || 1;

    const isInternal = category.includes('INTERNAL');
    const appId = isInternal ? 2 : 1;
    const appName = isInternal ? 'VENOM INTERNAL CHEAT CORE' : 'VENOM EXTERNAL CHEAT CORE';

    try {
        const res = await fetch(`${API_BASE}/keys/generate`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${authToken}`
            },
            body: JSON.stringify({ app_id: appId, duration_days: days, amount: count })
        });
        const data = await res.json();
        if (data.success) {
            showToast(data.message, 'success');
            if (data.new_due_lkr !== undefined) {
                currentUser.due_lkr = data.new_due_lkr;
                document.getElementById('stat-lkr-due').innerText = `LKR ${data.new_due_lkr}`;
            }
            loadKeys();
            return;
        }
    } catch (err) {
        const unitCost = getLKRPriceMock(category, days);
        const totalCost = unitCost * count;

        const keys = getMockStorage('keys', []);
        for (let i = 0; i < count; i++) {
            const seg = () => Math.random().toString(36).substring(2, 6).toUpperCase().padStart(4, 'X');
            const kCode = `VENOM-${seg()}-${seg()}-${seg()}-${seg()}`;
            keys.push({
                key_code: kCode,
                app_id: appId,
                app_name: appName,
                category: category,
                duration_days: days,
                cost_lkr: unitCost,
                is_used: 0,
                used_by: null,
                created_by: currentUser.username,
                created_at: new Date().toISOString().substring(0, 10)
            });
        }
        setMockStorage('keys', keys);

        currentUser.due_lkr = (currentUser.due_lkr || 0) + totalCost;
        const users = getMockStorage('users', []);
        const uRes = users.find(x => x.id === currentUser.id);
        if (uRes) uRes.due_lkr = currentUser.due_lkr;
        setMockStorage('users', users);
        localStorage.setItem('venom_user_session', JSON.stringify(currentUser));
        document.getElementById('stat-lkr-due').innerText = `LKR ${currentUser.due_lkr}`;

        addMockLog('KEY_GENERATE', `Reseller '${currentUser.username}' generated ${count} key(s) bound to ${category} (${days}d, LKR ${totalCost})`, currentUser.username);
        showToast(`Generated ${count} key(s) bound to ${category}! (LKR ${totalCost} added to Due)`, 'success');
        loadKeys();
    }
}

async function handleGenerateKeys(e) {
    e.preventDefault();
    const appId = document.getElementById('gen-app-select').value;
    const days = parseInt(document.getElementById('gen-days-input').value) || 30;
    const amount = parseInt(document.getElementById('gen-count-input').value) || 1;

    try {
        const res = await fetch(`${API_BASE}/keys/generate`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${authToken}`
            },
            body: JSON.stringify({ app_id: appId, duration_days: days, amount })
        });
        const data = await res.json();
        if (data.success) {
            showToast(data.message, 'success');
            if (data.new_due_lkr !== undefined) {
                currentUser.due_lkr = data.new_due_lkr;
                document.getElementById('stat-lkr-due').innerText = `LKR ${data.new_due_lkr}`;
            }
            loadKeys();
            return;
        }
    } catch (err) {
        const apps = getMockStorage('apps', DEFAULT_CORE_APPS);
        const appObj = apps.find(a => a.id == appId) || DEFAULT_CORE_APPS[0];
        const unitCost = getLKRPriceMock(appObj.category, days);
        const totalCost = unitCost * amount;

        const keys = getMockStorage('keys', []);
        for (let i = 0; i < amount; i++) {
            const seg = () => Math.random().toString(36).substring(2, 6).toUpperCase().padStart(4, 'X');
            const kCode = `VENOM-${seg()}-${seg()}-${seg()}-${seg()}`;
            keys.push({
                key_code: kCode,
                app_id: appId,
                app_name: appObj.app_name,
                category: appObj.category,
                duration_days: days,
                cost_lkr: unitCost,
                is_used: 0,
                used_by: null,
                created_by: currentUser.username,
                created_at: new Date().toISOString().substring(0, 10)
            });
        }
        setMockStorage('keys', keys);

        addMockLog('KEY_GENERATE', `Generated ${amount} key(s) for app '${appObj.app_name}' (${days} days)`, currentUser.username);
        showToast(`Generated ${amount} key(s) successfully!`, 'success');
        loadKeys();
    }
}

async function deleteKey(code) {
    if (!confirm(`Are you sure you want to terminate key ${code}?`)) return;
    try {
        const res = await fetch(`${API_BASE}/keys/${code}`, {
            method: 'DELETE',
            headers: { 'Authorization': `Bearer ${authToken}` }
        });
        const data = await res.json();
        if (data.success) {
            showToast(data.message, 'success');
            loadKeys();
            if (currentUser.role === 'admin') inspectSelectedReseller();
            return;
        }
    } catch (e) {
        let keys = getMockStorage('keys', []);
        keys = keys.filter(k => k.key_code !== code);
        setMockStorage('keys', keys);
        addMockLog('KEY_DELETE', `Terminated key '${code}'`, currentUser.username);
        showToast(`Key ${code} deleted!`, 'success');
        loadKeys();
        if (currentUser.role === 'admin') inspectSelectedReseller();
    }
}

async function loadApps() {
    let rawApps = [];
    try {
        const res = await fetch(`${API_BASE}/apps`, {
            headers: { 'Authorization': `Bearer ${authToken}` }
        });
        const data = await res.json();
        if (data.success && data.apps && data.apps.length > 0) {
            rawApps = data.apps;
        }
    } catch (e) {
        rawApps = getMockStorage('apps', DEFAULT_CORE_APPS);
    }

    if (!rawApps || rawApps.length === 0) {
        rawApps = DEFAULT_CORE_APPS;
        setMockStorage('apps', DEFAULT_CORE_APPS);
    }

    const isAdmin = !currentUser || currentUser.role === 'admin';
    const isReseller = currentUser && currentUser.role === 'reseller';

    // STRICT APPLICATION ISOLATION: Every account sees strictly their own applications in Applications tab
    if (isAdmin || isReseller) {
        cachedApps = rawApps.filter(a => a.id == 1 || a.id == 2 || a.owner_username === 'admin');
    } else {
        cachedApps = rawApps.filter(a => a.owner_username === currentUser.username && a.id != 1 && a.id != 2);
    }

    renderAppsTable(cachedApps);
}

function renderAppsTable(apps) {
    const isAdmin = !currentUser || currentUser.role === 'admin';
    const isReseller = currentUser && currentUser.role === 'reseller';
    const isDeveloper = currentUser && currentUser.role === 'developer';
    
    const activeAppsForDropdown = (isAdmin || isReseller) ? DEFAULT_CORE_APPS : apps;
    
    const statAppsCount = document.getElementById('stat-apps-count');
    if (statAppsCount) {
        statAppsCount.innerText = isDeveloper ? apps.length : activeAppsForDropdown.length;
    }

    const genSelect = document.getElementById('gen-app-select');
    const userAppSelect = document.getElementById('admin-user-app');
    
    const optionsHtml = (isAdmin || isReseller)
        ? `<option value="1">VENOM EXTERNAL CHEAT CORE (EXTERNAL CHEAT)</option>
           <option value="2">VENOM INTERNAL CHEAT CORE (INTERNAL CHEAT)</option>`
        : (apps.length === 0 
            ? `<option value="">No applications found</option>`
            : apps.map(a => `<option value="${a.id}">${a.app_name}</option>`).join(''));

    if (genSelect) genSelect.innerHTML = optionsHtml;
    if (userAppSelect) userAppSelect.innerHTML = optionsHtml;

    const featureAppSelect = document.getElementById('feature-app-select');
    if (featureAppSelect && !isReseller) {
        const prevVal = featureAppSelect.value;
        featureAppSelect.innerHTML = optionsHtml;
        if (prevVal && Array.from(featureAppSelect.options).some(o => o.value === prevVal)) {
            featureAppSelect.value = prevVal;
        }
        if (featureAppSelect.value) {
            loadAppFeatures();
        }
    }

    const categoryHeader = document.getElementById('th-cheat-category');
    if (categoryHeader) {
        categoryHeader.style.display = isAdmin ? '' : 'none';
    }

    const tbody = document.getElementById('apps-table-body');
    if (!tbody) return;

    const colSpanCount = isAdmin ? 7 : 6;

    if (apps.length === 0) {
        tbody.innerHTML = `<tr><td colspan="${colSpanCount}" style="text-align:center; color: var(--text-muted);">No applications found. Create your custom application above!</td></tr>`;
        return;
    }

    tbody.innerHTML = apps.map(a => `
        <tr>
            <td>#${a.id}</td>
            <td style="font-weight: 700; color: #fff;">${a.app_name}</td>
            ${isAdmin ? `
            <td>
                <span class="badge" style="background: rgba(16, 185, 129, 0.15); color: var(--neon-green); border: 1px solid var(--neon-green);">
                    ${a.category || 'EXTERNAL CHEAT'}
                </span>
            </td>` : ''}
            <td>
                <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
                    <span class="key-code" style="color: var(--neon-green);">${a.app_secret}</span>
                    <button class="btn-cyber btn-secondary" onclick="copyAppSecret('${a.app_secret}')" title="Copy App Secret" style="padding: 3px 8px; font-size: 11px; width: auto; color: var(--neon-red);">
                        📋 Copy
                    </button>
                    <button class="btn-cyber btn-secondary" onclick="rotateAppSecret(${a.id}, '${a.app_name}')" title="Rotate App Secret" style="padding: 3px 8px; font-size: 11px; width: auto; color: #f59e0b;">
                        🔄 Rotate
                    </button>
                </div>
            </td>
            <td>
                <div style="display: flex; align-items: center; gap: 6px;">
                    <span style="font-weight: 600; color: #fff;">v${a.version}</span>
                    <button class="btn-cyber btn-secondary" onclick="editAppVersion(${a.id}, '${a.app_name}', '${a.version}')" style="padding: 2px 6px; font-size: 10px; width: auto; color: #f59e0b;">
                        ✏️ Edit
                    </button>
                </div>
            </td>
            <td>
                <span class="badge ${a.maintenance_mode ? 'badge-warning' : 'badge-success'}">
                    ${a.maintenance_mode ? 'Maintenance ON' : 'Operational'}
                </span>
            </td>
            <td>
                <div style="display:flex; gap:6px;">
                    <button class="btn-cyber btn-secondary" onclick="toggleMaintenance(${a.id})" style="padding: 4px 10px; font-size: 11px; width: auto;">
                        Toggle Maintenance
                    </button>
                    ${!isAdmin && (a.id !== 1 && a.id !== 2) ? `
                    <button class="btn-cyber btn-secondary" onclick="deleteApp(${a.id}, '${a.app_name}')" style="padding: 4px 10px; font-size: 11px; width: auto; color: #ef4444;">
                        Delete
                    </button>` : ''}
                </div>
            </td>
        </tr>
    `).join('');
}

function copyAppSecret(secret) {
    navigator.clipboard.writeText(secret).then(() => {
        showToast('App Secret copied to clipboard! 📋', 'success');
    }).catch(() => {
        showToast(`App Secret: ${secret}`, 'info');
    });
}

// ==========================================
// REMOTE EXE FUNCTION / FEATURE CONTROLLER
// ==========================================
function onFeatureTypeChange() {
    const type = document.getElementById('feature-type-select')?.value || 'boolean';
    const boolSel = document.getElementById('feature-bool-select');
    const valInput = document.getElementById('feature-val-input');
    if (!boolSel || !valInput) return;

    if (type === 'boolean') {
        boolSel.style.display = 'block';
        valInput.style.display = 'none';
    } else {
        boolSel.style.display = 'none';
        valInput.style.display = 'block';
        valInput.placeholder = type === 'number' ? 'Enter numeric value (e.g. 1.5)' : 'Enter string/offset (e.g. 0x1A2B)';
    }
}

async function loadAppFeatures() {
    const appId = document.getElementById('feature-app-select')?.value;
    const tbody = document.getElementById('app-features-tbody');
    if (!tbody) return;
    if (!appId) {
        tbody.innerHTML = `<tr><td colspan="5" style="text-align:center; color: var(--text-muted);">Select an application above to manage its EXE functions.</td></tr>`;
        return;
    }

    try {
        const res = await fetch(`${API_BASE}/apps/${appId}/features`, {
            headers: { 'Authorization': `Bearer ${authToken}` }
        });
        const data = await res.json();
        if (!data.success) {
            tbody.innerHTML = `<tr><td colspan="5" style="text-align:center; color: var(--neon-red);">${data.error || 'Failed to load features.'}</td></tr>`;
            return;
        }
        renderAppFeaturesTable(appId, data.features || []);
    } catch (e) {
        tbody.innerHTML = `<tr><td colspan="5" style="text-align:center; color: var(--text-muted);">Server offline — connect backend to manage EXE functions.</td></tr>`;
    }
}

function renderAppFeaturesTable(appId, features) {
    const tbody = document.getElementById('app-features-tbody');
    if (!tbody) return;
    if (features.length === 0) {
        tbody.innerHTML = `<tr><td colspan="5" style="text-align:center; color: var(--text-muted);">No EXE functions synced yet. Run your EXE with your App Secret to auto-load them here!</td></tr>`;
        return;
    }

    tbody.innerHTML = features.map(f => {
        const isBool = f.feature_type === 'boolean';
        const isAction = f.feature_type === 'action';
        const isToggleable = isBool || isAction;
        const isOn = f.feature_value === 'true' || f.feature_value === '1';
        const canUser = f.user_controllable !== 0;
        const valueBadge = isToggleable
            ? `<span class="badge ${isOn ? 'badge-success' : 'badge-danger'}">${isOn ? 'ENABLED (ON)' : 'DISABLED (OFF)'}</span>`
            : `<span class="key-code">${f.feature_value}</span>`;
        const ctrlBadge = `<span class="badge ${canUser ? 'badge-success' : 'badge-warning'}" style="margin-left:6px;">${canUser ? 'User Allowed' : 'Dev Locked'}</span>`;

        return `
            <tr>
                <td><span class="key-code">${f.feature_key}</span></td>
                <td><span class="badge" style="background: rgba(255, 36, 66, 0.12); color: #ff6b81; border: 1px solid rgba(255, 36, 66, 0.35); text-transform: uppercase;">${isAction ? 'LOAD ACTION' : f.feature_type}</span>${ctrlBadge}</td>
                <td>${valueBadge}</td>
                <td style="color: #cbd5e1;">${f.description || '—'}</td>
                <td>
                    <div style="display:flex; gap:6px; flex-wrap:wrap;">
                        ${isToggleable ? `<button class="btn-cyber btn-secondary" onclick="toggleAppFeature(${appId}, ${f.id})" style="padding: 4px 10px; font-size: 11px; width: auto; color: ${isOn ? '#f59e0b' : 'var(--neon-green)'};">${isOn ? 'Turn OFF' : 'Turn ON'}</button>` : ''}
                        <button class="btn-cyber btn-secondary" onclick="toggleFeatureUserControl(${appId}, ${f.id})" style="padding: 4px 10px; font-size: 11px; width: auto; color: ${canUser ? '#f59e0b' : 'var(--neon-green)'};">${canUser ? 'Lock User' : 'Allow User'}</button>
                        <button class="btn-cyber btn-secondary" onclick="deleteAppFeature(${appId}, ${f.id}, '${f.feature_key}')" style="padding: 4px 10px; font-size: 11px; width: auto; color: #ef4444;">Delete</button>
                    </div>
                </td>
            </tr>
        `;
    }).join('');
}

async function toggleFeatureUserControl(appId, featureId) {
    try {
        const res = await fetch(`${API_BASE}/apps/${appId}/features/${featureId}/toggle-user-control`, {
            method: 'PATCH',
            headers: { 'Authorization': `Bearer ${authToken}` }
        });
        const data = await res.json();
        if (data.success) {
            showToast(data.message, 'success');
            loadAppFeatures();
        } else {
            showToast(data.error || 'Failed to update customer control.', 'danger');
        }
    } catch (err) {
        showToast('Server error updating customer control.', 'danger');
    }
}

// ==========================================
// CUSTOMER PERSONAL EXE CONTROL PANEL
// ==========================================
window.selectedCustomerAppId = window.selectedCustomerAppId || null;

function selectCustomerApp(appId) {
    window.selectedCustomerAppId = parseInt(appId, 10) || null;
    loadCustomerFeatures();
}

function triggerCustomerLoadAction(featureKey) {
    updateCustomerFeature(featureKey, `trigger:${Date.now()}`);
}

async function loadCustomerFeatures() {
    const grid = document.getElementById('customer-exe-features-grid');
    const appBadge = document.getElementById('cust-app-name-badge');
    const statusBadge = document.getElementById('cust-app-status-badge');
    const hintText = document.getElementById('cust-app-hint-text');
    const switcher = document.getElementById('cust-apps-switcher');
    if (!grid) return;

    try {
        const qs = window.selectedCustomerAppId ? `?app_id=${encodeURIComponent(window.selectedCustomerAppId)}` : '';
        const res = await fetch(`${API_BASE}/customer/features${qs}`, {
            headers: { 'Authorization': `Bearer ${authToken}` }
        });
        const data = await res.json();
        if (!data.success) {
            grid.innerHTML = `<p style="color: var(--neon-red);">${data.error || 'Failed to load EXE controls.'}</p>`;
            return;
        }

        if (data.app && data.app.id) {
            window.selectedCustomerAppId = data.app.id;
        }

        if (switcher && Array.isArray(data.apps)) {
            switcher.innerHTML = data.apps.map(a => {
                const isSelected = data.app && a.id === data.app.id;
                const dotColor = a.exe_online ? '#10b981' : '#ef4444';
                return `
                    <button type="button" onclick="selectCustomerApp(${a.id})"
                        class="btn-cyber ${isSelected ? '' : 'btn-secondary'}"
                        style="width:auto; padding:7px 14px; font-size:12px; display:inline-flex; align-items:center; gap:7px; ${isSelected ? 'border:1px solid var(--neon-red);' : ''}">
                        <span style="width:8px; height:8px; border-radius:50%; background:${dotColor}; display:inline-block;"></span>
                        <span>${a.app_name}</span>
                        <span style="font-size:10px; opacity:0.8;">(${a.exe_online ? 'ONLINE' : 'OFFLINE'})</span>
                    </button>
                `;
            }).join('');
        }

        const exeOnline = Boolean(data.exe_online);
        const maint = Boolean(data.app && data.app.maintenance_mode === 1);

        if (appBadge && data.app) {
            appBadge.innerText = `${data.app.app_name} (v${data.app.version})`;
        }
        if (statusBadge && data.app) {
            if (maint) {
                statusBadge.className = 'badge badge-warning';
                statusBadge.innerText = 'MAINTENANCE';
            } else if (exeOnline) {
                statusBadge.className = 'badge badge-success';
                statusBadge.innerText = 'EXE ONLINE';
            } else {
                statusBadge.className = 'badge badge-danger';
                statusBadge.innerText = 'REMOTE OFFLINE';
            }
        }
        if (hintText) {
            hintText.innerText = exeOnline
                ? 'PC EXE connected. Button states match your EXE and sync live.'
                : 'PC EXE panel is closed/offline. Open your EXE and log in to control features.';
        }

        const features = data.features || [];
        if (features.length === 0) {
            grid.innerHTML = `<p style="color: var(--text-muted); font-size: 13px;">No remote EXE functions have been synced for this application yet.</p>`;
            return;
        }

        grid.innerHTML = features.map(f => {
            const isBool = f.feature_type === 'boolean';
            const isAction = f.feature_type === 'action' || f.feature_key.endsWith('_load');
            const isOn = f.effective_value === 'true' || f.effective_value === '1';
            const locked = !exeOnline || !f.user_controllable || ((isBool || isAction) && !f.app_enabled);
            const lockReason = !exeOnline
                ? 'EXE Offline'
                : (!f.user_controllable ? 'Locked by Developer' : (!f.app_enabled ? 'Disabled Globally by Developer' : ''));

            if (isAction) {
                const eff = String(f.effective_value || 'idle');
                const isPending = eff.startsWith('trigger:');
                const isLoaded = eff === 'loaded';
                const statusClass = isLoaded ? 'badge-success' : (isPending ? 'badge-warning' : 'badge-danger');
                const statusLabel = isLoaded ? 'LOADED' : (isPending ? 'LOADING...' : 'NOT LOADED');
                return `
                    <div class="exe-feature-card">
                        <div class="exe-switch-row">
                            <div>
                                <div class="key-code" title="${f.feature_key}" style="margin-bottom: 6px;">${f.feature_key}</div>
                                <div style="font-size: 12px; color: #cbd5e1;">${f.description || 'EXE Load Action'}</div>
                            </div>
                            <button type="button" class="btn-cyber" onclick="triggerCustomerLoadAction('${f.feature_key}')" ${locked ? 'disabled' : ''} style="width:auto; min-width:84px; padding:8px 14px; font-size:12px; ${locked ? 'opacity:0.45; cursor:not-allowed;' : ''}">
                                ⚡ Load
                            </button>
                        </div>
                        <div style="display:flex; justify-content:space-between; align-items:center;">
                            <span class="badge ${statusClass}">${statusLabel}</span>
                            ${locked ? `<span style="font-size:11px;color:#f59e0b;">🔒 ${lockReason}</span>` : `<span style="font-size:11px;color:#94a3b8;">Click Load to inject</span>`}
                        </div>
                    </div>
                `;
            }

            if (isBool) {
                return `
                    <div class="exe-feature-card">
                        <div class="exe-switch-row">
                            <div>
                                <div class="key-code" title="${f.feature_key}" style="margin-bottom: 6px;">${f.feature_key}</div>
                                <div style="font-size: 12px; color: #cbd5e1;">${f.description || 'Remote EXE Function'}</div>
                            </div>
                            <label class="cyber-switch" title="${lockReason || 'Toggle function'}" style="${locked ? 'opacity:0.45; cursor:not-allowed;' : ''}">
                                <input type="checkbox" ${isOn ? 'checked' : ''} ${locked ? 'disabled' : ''} onchange="updateCustomerFeature('${f.feature_key}', this.checked ? 'true' : 'false')">
                                <span class="cyber-slider"></span>
                            </label>
                        </div>
                        <div style="display:flex; justify-content:space-between; align-items:center;">
                            <span class="badge ${isOn ? 'badge-success' : 'badge-danger'}">${isOn ? 'ACTIVE (ON)' : 'OFF'}</span>
                            ${locked ? `<span style="font-size:11px;color:#f59e0b;">🔒 ${lockReason}</span>` : `<span style="font-size:11px;color:#94a3b8;">Tap to toggle</span>`}
                        </div>
                    </div>
                `;
            } else {
                const safeId = 'cust-feat-' + f.feature_key.replace(/[^a-zA-Z0-9_-]/g, '_');
                return `
                    <div class="exe-feature-card">
                        <div>
                            <div class="key-code" style="margin-bottom: 6px;">${f.feature_key}</div>
                            <div style="font-size: 12px; color: #cbd5e1;">${f.description || 'Remote EXE Parameter'}</div>
                        </div>
                        <div style="display:flex; gap:8px; align-items:center;">
                            <input type="${f.feature_type === 'number' ? 'number' : 'text'}" step="any" id="${safeId}" class="input-cyber" value="${String(f.effective_value).replace(/"/g, '&quot;')}" ${locked ? 'disabled' : ''} style="padding:10px 12px; font-family:var(--font-mono);">
                            ${!locked ? `<button type="button" class="btn-cyber" onclick="updateCustomerFeature('${f.feature_key}', document.getElementById('${safeId}').value)" style="width:auto; padding:10px 16px;">Save</button>` : ''}
                        </div>
                        ${locked ? `<span style="font-size:11px;color:#f59e0b;">🔒 ${lockReason}</span>` : ''}
                    </div>
                `;
            }
        }).join('');
    } catch (e) {
        grid.innerHTML = `<p style="color: var(--neon-red);">Server unreachable. Cannot load EXE controls.</p>`;
    }
}

async function updateCustomerFeature(featureKey, featureValue) {
    try {
        const res = await fetch(`${API_BASE}/customer/features`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${authToken}`
            },
            body: JSON.stringify({
                app_id: window.selectedCustomerAppId,
                feature_key: featureKey,
                feature_value: featureValue
            })
        });
        const data = await res.json();
        if (data.success) {
            showToast(data.message, 'success');
            loadCustomerFeatures();
        } else {
            showToast(data.error || 'Failed to update EXE control.', 'danger');
            loadCustomerFeatures();
        }
    } catch (e) {
        showToast('Server error updating EXE control.', 'danger');
        loadCustomerFeatures();
    }
}

async function toggleAppFeature(appId, featureId) {
    try {
        const res = await fetch(`${API_BASE}/apps/${appId}/features/${featureId}/toggle`, {
            method: 'PATCH',
            headers: { 'Authorization': `Bearer ${authToken}` }
        });
        const data = await res.json();
        if (data.success) {
            showToast(data.message, 'success');
            loadAppFeatures();
        } else {
            showToast(data.error || 'Failed to toggle function.', 'danger');
        }
    } catch (err) {
        showToast('Server error toggling function.', 'danger');
    }
}

async function deleteAppFeature(appId, featureId, key) {
    if (!confirm(`Delete remote EXE function '${key}'?`)) return;
    try {
        const res = await fetch(`${API_BASE}/apps/${appId}/features/${featureId}`, {
            method: 'DELETE',
            headers: { 'Authorization': `Bearer ${authToken}` }
        });
        const data = await res.json();
        if (data.success) {
            showToast(data.message, 'success');
            loadAppFeatures();
        } else {
            showToast(data.error || 'Failed to delete function.', 'danger');
        }
    } catch (err) {
        showToast('Server error deleting function.', 'danger');
    }
}

async function rotateAppSecret(id, appName) {
    if (!confirm(`Rotate App Secret for '${appName}'? Existing compiled loader binaries using the old secret will stop authenticating until updated.`)) return;
    try {
        const res = await fetch(`${API_BASE}/apps/${id}/rotate-secret`, {
            method: 'POST',
            headers: { 'Authorization': `Bearer ${authToken}` }
        });
        const data = await res.json();
        if (data.success) {
            showToast(data.message, 'success');
            loadApps();
        } else {
            showToast(data.error || 'Failed to rotate secret', 'danger');
        }
    } catch (e) {
        showToast('Failed to rotate secret (server unreachable).', 'danger');
    }
}

async function editAppVersion(id, appName, currentVersion) {
    const newVersion = prompt(`Enter new version string for '${appName}':`, currentVersion);
    if (!newVersion || newVersion.trim() === '' || newVersion === currentVersion) return;

    try {
        const res = await fetch(`${API_BASE}/apps/${id}/version`, {
            method: 'PATCH',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${authToken}`
            },
            body: JSON.stringify({ version: newVersion.trim() })
        });
        const data = await res.json();
        if (data.success) {
            showToast(data.message, 'success');
            loadApps();
            return;
        } else {
            showToast(data.error, 'danger');
            return;
        }
    } catch (e) {
        const apps = getMockStorage('apps', DEFAULT_CORE_APPS);
        const a = apps.find(x => x.id == id);
        if (a) {
            a.version = newVersion.trim();
            setMockStorage('apps', apps);
            addMockLog('APP_VERSION_UPDATE', `Updated version for '${appName}' to v${newVersion.trim()}`, currentUser.username);
            showToast(`Version for '${appName}' updated to v${newVersion.trim()}!`, 'success');
            loadApps();
        }
    }
}

async function handleCreateApp(e) {
    e.preventDefault();
    if (currentUser && currentUser.role === 'admin') {
        showToast('Admin is strictly restricted to the 2 pre-set Core External and Internal applications.', 'danger');
        return;
    }

    const app_name = document.getElementById('new-app-name').value.trim();
    const version = document.getElementById('new-app-version').value.trim();

    try {
        const res = await fetch(`${API_BASE}/apps`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${authToken}`
            },
            body: JSON.stringify({ app_name, version, category: 'CUSTOM' })
        });
        const data = await res.json();
        if (data.success) {
            showToast(data.message, 'success');
            document.getElementById('new-app-name').value = '';
            loadApps();
            return;
        }
    } catch (err) {
        const apps = getMockStorage('apps', DEFAULT_CORE_APPS);
        const secret = 'v_sec_' + Math.random().toString(36).substring(2, 12) + Math.random().toString(36).substring(2, 12);
        apps.push({
            id: apps.length + 1,
            app_name,
            app_secret: secret,
            category: 'CUSTOM',
            version: version || '1.0.0',
            owner_username: currentUser.username,
            maintenance_mode: 0,
            created_at: new Date().toISOString().substring(0, 10)
        });
        setMockStorage('apps', apps);
        addMockLog('APP_CREATE', `Developer '${currentUser.username}' created app '${app_name}'`, currentUser.username);
        showToast(`Application '${app_name}' created successfully!`, 'success');
        document.getElementById('new-app-name').value = '';
        loadApps();
    }
}

async function toggleMaintenance(id) {
    try {
        const res = await fetch(`${API_BASE}/apps/${id}/toggle-maintenance`, {
            method: 'PATCH',
            headers: { 'Authorization': `Bearer ${authToken}` }
        });
        const data = await res.json();
        if (data.success) {
            showToast(data.message, 'success');
            loadApps();
            return;
        }
    } catch (e) {
        const apps = getMockStorage('apps', DEFAULT_CORE_APPS);
        const a = apps.find(x => x.id == id);
        if (a) {
            a.maintenance_mode = a.maintenance_mode === 1 ? 0 : 1;
            setMockStorage('apps', apps);
            addMockLog('APP_MAINTENANCE_TOGGLE', `Maintenance mode for '${a.app_name}' set to ${a.maintenance_mode ? 'ON' : 'OFF'}`, currentUser.username);
            showToast(`Maintenance mode toggled for ${a.app_name}`, 'success');
            loadApps();
        }
    }
}

async function deleteApp(id, name) {
    if (id === 1 || id === 2) {
        showToast('Core External and Internal applications cannot be deleted.', 'danger');
        return;
    }
    if (!confirm(`Are you sure you want to delete application '${name}'?`)) return;
    try {
        const res = await fetch(`${API_BASE}/apps/${id}`, {
            method: 'DELETE',
            headers: { 'Authorization': `Bearer ${authToken}` }
        });
        const data = await res.json();
        if (data.success) {
            showToast(data.message, 'success');
            loadApps();
            return;
        }
    } catch (e) {
        let apps = getMockStorage('apps', DEFAULT_CORE_APPS);
        apps = apps.filter(a => a.id != id);
        setMockStorage('apps', apps);
        addMockLog('APP_DELETE', `Deleted application '${name}'`, currentUser.username);
        showToast(`Application '${name}' deleted!`, 'success');
        loadApps();
    }
}

// ==========================================
// ADMIN AUDITOR: RESELLER & DEVELOPER INSPECTOR
// ==========================================

async function fetchAllUsersForAdmin() {
    try {
        const res = await fetch(`${API_BASE}/users?role=all`, {
            headers: { 'Authorization': `Bearer ${authToken}` }
        });
        const data = await res.json();
        if (data.success) return data.users;
    } catch (e) {
        const users = getMockStorage('users', []);
        const apps = getMockStorage('apps', DEFAULT_CORE_APPS);
        return users.map(u => {
            const matchedApp = apps.find(a => a.id == u.app_id);
            return { ...u, app_name: matchedApp ? matchedApp.app_name : 'General Account' };
        });
    }
    return [];
}

async function loadResellersLedger() {
    const tbody = document.getElementById('resellers-table-body');
    if (!tbody) return;
    const allUsers = await fetchAllUsersForAdmin();
    cachedResellersList = allUsers.filter(u => u.role === 'reseller');
    renderResellersTable(cachedResellersList);
    populateResellerInspectorDropdown(cachedResellersList);
}

function populateResellerInspectorDropdown(resellers) {
    const select = document.getElementById('admin-reseller-inspector-select');
    if (!select) return;

    const selectedVal = select.value;
    select.innerHTML = `<option value="">-- Select Reseller Account --</option>` + 
        resellers.map(r => `<option value="${r.username}">${r.username} (Due: LKR ${r.due_lkr || 0})</option>`).join('');
    
    if (selectedVal) {
        select.value = selectedVal;
        inspectSelectedReseller();
    }
}

async function inspectSelectedReseller() {
    const select = document.getElementById('admin-reseller-inspector-select');
    if (!select) return;
    const selectedUsername = select.value;

    const dueElem = document.getElementById('inspect-reseller-due');
    const usersCountElem = document.getElementById('inspect-reseller-users-count');
    const keysCountElem = document.getElementById('inspect-reseller-keys-count');
    const clearBtn = document.getElementById('inspect-clear-due-btn');
    
    const usersTbody = document.getElementById('inspect-reseller-users-tbody');
    const keysTbody = document.getElementById('inspect-reseller-keys-tbody');

    if (!selectedUsername) {
        if (dueElem) dueElem.innerText = 'LKR 0';
        if (usersCountElem) usersCountElem.innerText = '0';
        if (keysCountElem) keysCountElem.innerText = '0';
        if (usersTbody) usersTbody.innerHTML = `<tr><td colspan="7" style="text-align: center; color: var(--text-muted);">Select a reseller above to inspect created customers.</td></tr>`;
        if (keysTbody) keysTbody.innerHTML = `<tr><td colspan="8" style="text-align: center; color: var(--text-muted);">Select a reseller above to inspect issued license keys.</td></tr>`;
        return;
    }

    const resellerObj = cachedResellersList.find(r => r.username === selectedUsername);
    if (resellerObj && dueElem && clearBtn) {
        dueElem.innerText = `LKR ${resellerObj.due_lkr || 0}`;
        clearBtn.setAttribute('onclick', `clearResellerDue(${resellerObj.id}, '${resellerObj.username}')`);
    }

    const allUsers = await fetchAllUsersForAdmin();
    const resellerUsers = allUsers.filter(u => u.created_by === selectedUsername);
    if (usersCountElem) usersCountElem.innerText = resellerUsers.length;

    if (usersTbody) {
        usersTbody.innerHTML = resellerUsers.length === 0
            ? `<tr><td colspan="7" style="text-align: center; color: var(--text-muted);">No customers created by reseller '${selectedUsername}' yet.</td></tr>`
            : resellerUsers.map(u => `
                <tr>
                    <td>#${u.display_id ?? u.id}</td>
                    <td style="font-weight: 700; color: #fff;">${u.username}</td>
                    <td><span class="badge" style="background: rgba(255, 36, 66, 0.15); color: #ff6b81; border: 1px solid var(--neon-red);">${u.app_name || 'Application'}</span></td>
                    <td><span class="badge ${u.is_banned ? 'badge-danger' : 'badge-success'}">${u.is_banned ? 'Banned' : 'Active'}</span></td>
                    <td><span class="badge ${u.hwid_enabled ? 'badge-success' : 'badge-warning'}">${u.hwid_enabled ? '🔒 Lock' : '🔓 Free'}</span></td>
                    <td>${u.sub_expires_at ? u.sub_expires_at.split(' ')[0] : 'No Sub'}</td>
                    <td>
                        <button class="btn-cyber btn-secondary" onclick="adminToggleBan(${u.id}, '${u.username}')" style="padding: 2px 6px; font-size: 10px; width: auto; color: ${u.is_banned ? 'var(--neon-green)' : '#f59e0b'};">${u.is_banned ? 'Unban' : 'Ban'}</button>
                        <button class="btn-cyber btn-secondary" onclick="deleteUser(${u.id}, '${u.username}')" style="padding: 2px 6px; font-size: 10px; width: auto; color: #ef4444;">Del</button>
                    </td>
                </tr>
            `).join('');
    }

    const resellerKeys = cachedKeys.filter(k => k.created_by === selectedUsername);
    if (keysCountElem) keysCountElem.innerText = resellerKeys.length;

    if (keysTbody) {
        keysTbody.innerHTML = resellerKeys.length === 0
            ? `<tr><td colspan="8" style="text-align: center; color: var(--text-muted);">No license keys generated by reseller '${selectedUsername}' yet.</td></tr>`
            : resellerKeys.map(k => `
                <tr>
                    <td><span class="key-code">${k.key_code}</span></td>
                    <td>${k.app_name || 'Application'}</td>
                    <td><span class="badge" style="background: rgba(16, 185, 129, 0.15); color: var(--neon-green); border: 1px solid var(--neon-green);">${k.category || 'EXTERNAL CHEAT'}</span></td>
                    <td>${k.duration_days} Days</td>
                    <td style="font-weight: 700; color: #f59e0b;">LKR ${k.cost_lkr || 0}</td>
                    <td><span class="badge ${k.is_used ? 'badge-danger' : 'badge-success'}">${k.is_used ? 'Redeemed' : 'Active'}</span></td>
                    <td>${k.used_by || '—'}</td>
                    <td>
                        ${!k.is_used ? `<button class="btn-cyber btn-secondary" onclick="deleteKey('${k.key_code}')" style="padding: 4px 8px; font-size: 11px; width: auto;">Delete</button>` : '—'}
                    </td>
                </tr>
            `).join('');
    }
}

// DEVELOPER INSPECTOR CONTROLLER (NEW FEATURE FOR ADMIN)
async function loadDevelopersLedger() {
    const select = document.getElementById('admin-developer-inspector-select');
    if (!select) return;
    const allUsers = await fetchAllUsersForAdmin();
    cachedDevelopersList = allUsers.filter(u => u.role === 'developer');
    populateDeveloperInspectorDropdown(cachedDevelopersList);
}

function populateDeveloperInspectorDropdown(developers) {
    const select = document.getElementById('admin-developer-inspector-select');
    if (!select) return;

    const selectedVal = select.value;
    select.innerHTML = `<option value="">-- Select Developer Account --</option>` + 
        developers.map(d => `<option value="${d.username}">${d.username} (${d.created_at ? d.created_at.split(' ')[0] : 'Developer'})</option>`).join('');
    
    if (selectedVal) {
        select.value = selectedVal;
        inspectSelectedDeveloper();
    }
}

async function inspectSelectedDeveloper() {
    const select = document.getElementById('admin-developer-inspector-select');
    if (!select) return;
    const selectedUsername = select.value;

    const appsCountElem = document.getElementById('inspect-dev-apps-count');
    const usersCountElem = document.getElementById('inspect-dev-users-count');
    const keysCountElem = document.getElementById('inspect-dev-keys-count');
    
    const appsTbody = document.getElementById('inspect-dev-apps-tbody');
    const usersTbody = document.getElementById('inspect-dev-users-tbody');
    const keysTbody = document.getElementById('inspect-dev-keys-tbody');

    if (!selectedUsername) {
        if (appsCountElem) appsCountElem.innerText = '0';
        if (usersCountElem) usersCountElem.innerText = '0';
        if (keysCountElem) keysCountElem.innerText = '0';
        if (appsTbody) appsTbody.innerHTML = `<tr><td colspan="6" style="text-align: center; color: var(--text-muted);">Select a developer account above to inspect applications.</td></tr>`;
        if (usersTbody) usersTbody.innerHTML = `<tr><td colspan="7" style="text-align: center; color: var(--text-muted);">Select a developer account above to inspect customers.</td></tr>`;
        if (keysTbody) keysTbody.innerHTML = `<tr><td colspan="6" style="text-align: center; color: var(--text-muted);">Select a developer account above to inspect keys.</td></tr>`;
        return;
    }

    let devApps = [];
    let devUsers = [];
    let devKeys = [];

    try {
        const resApps = await fetch(`${API_BASE}/apps?scope=all`, { headers: { 'Authorization': `Bearer ${authToken}` } });
        const dataApps = await resApps.json();
        if (dataApps.success) {
            devApps = dataApps.apps.filter(a => a.owner_username === selectedUsername);
        }
    } catch (e) {
        const allApps = getMockStorage('apps', DEFAULT_CORE_APPS);
        devApps = allApps.filter(a => a.owner_username === selectedUsername);
    }

    if (appsCountElem) appsCountElem.innerText = devApps.length;
    if (appsTbody) {
        appsTbody.innerHTML = devApps.length === 0
            ? `<tr><td colspan="6" style="text-align: center; color: var(--text-muted);">No applications created by developer '${selectedUsername}' yet.</td></tr>`
            : devApps.map(a => `
                <tr>
                    <td>#${a.id}</td>
                    <td style="font-weight: 700; color: #fff;">${a.app_name}</td>
                    <td>
                        <span class="key-code" style="color: var(--neon-green);">${a.app_secret}</span>
                    </td>
                    <td>v${a.version}</td>
                    <td><span class="badge ${a.maintenance_mode ? 'badge-warning' : 'badge-success'}">${a.maintenance_mode ? 'Maintenance ON' : 'Operational'}</span></td>
                    <td>
                        <button class="btn-cyber btn-secondary" onclick="toggleMaintenance(${a.id})" style="padding: 2px 6px; font-size: 10px; width: auto;">Toggle Maintenance</button>
                    </td>
                </tr>
            `).join('');
    }

    const allUsers = await fetchAllUsersForAdmin();
    devUsers = allUsers.filter(u => u.created_by === selectedUsername);
    if (usersCountElem) usersCountElem.innerText = devUsers.length;
    if (usersTbody) {
        usersTbody.innerHTML = devUsers.length === 0
            ? `<tr><td colspan="7" style="text-align: center; color: var(--text-muted);">No customer accounts registered by developer '${selectedUsername}' yet.</td></tr>`
            : devUsers.map(u => `
                <tr>
                    <td>#${u.display_id ?? u.id}</td>
                    <td style="font-weight: 700; color: #fff;">${u.username}</td>
                    <td><span class="badge" style="background: rgba(255, 36, 66, 0.15); color: #ff6b81; border: 1px solid var(--neon-red);">${u.app_name || 'Application'}</span></td>
                    <td><span class="badge ${u.is_banned ? 'badge-danger' : 'badge-success'}">${u.is_banned ? 'Banned' : 'Active'}</span></td>
                    <td><span class="badge ${u.hwid_enabled ? 'badge-success' : 'badge-warning'}">${u.hwid_enabled ? '🔒 Lock' : '🔓 Free'}</span></td>
                    <td>${u.sub_expires_at ? u.sub_expires_at.split(' ')[0] : 'No Sub'}</td>
                    <td>
                        <button class="btn-cyber btn-secondary" onclick="adminToggleBan(${u.id}, '${u.username}')" style="padding: 2px 6px; font-size: 10px; width: auto; color: ${u.is_banned ? 'var(--neon-green)' : '#f59e0b'};">${u.is_banned ? 'Unban' : 'Ban'}</button>
                        <button class="btn-cyber btn-secondary" onclick="deleteUser(${u.id}, '${u.username}')" style="padding: 2px 6px; font-size: 10px; width: auto; color: #ef4444;">Del</button>
                    </td>
                </tr>
            `).join('');
    }

    devKeys = cachedKeys.filter(k => k.created_by === selectedUsername);
    if (keysCountElem) keysCountElem.innerText = devKeys.length;
    if (keysTbody) {
        keysTbody.innerHTML = devKeys.length === 0
            ? `<tr><td colspan="6" style="text-align: center; color: var(--text-muted);">No license keys generated by developer '${selectedUsername}' yet.</td></tr>`
            : devKeys.map(k => `
                <tr>
                    <td><span class="key-code">${k.key_code}</span></td>
                    <td>${k.app_name || 'Application'}</td>
                    <td>${k.duration_days} Days</td>
                    <td><span class="badge ${k.is_used ? 'badge-danger' : 'badge-success'}">${k.is_used ? 'Redeemed' : 'Active'}</span></td>
                    <td>${k.used_by || '—'}</td>
                    <td>
                        ${!k.is_used ? `<button class="btn-cyber btn-secondary" onclick="deleteKey('${k.key_code}')" style="padding: 4px 8px; font-size: 11px; width: auto;">Delete</button>` : '—'}
                    </td>
                </tr>
            `).join('');
    }
}

function renderResellersTable(resellers) {
    const tbody = document.getElementById('resellers-table-body');
    if (!tbody) return;
    if (resellers.length === 0) {
        tbody.innerHTML = `<tr><td colspan="7" style="text-align:center; color: var(--text-muted);">No reseller accounts found. Register a reseller above!</td></tr>`;
        return;
    }

    tbody.innerHTML = resellers.map(r => `
        <tr>
            <td>#${r.id}</td>
            <td style="font-weight: 700; color: #fff;">${r.username}</td>
            <td><span class="badge ${r.is_banned ? 'badge-danger' : 'badge-success'}">${r.is_banned ? 'Banned' : 'Active'}</span></td>
            <td style="font-weight: 700; color: #f59e0b; font-size: 14px;">LKR ${r.due_lkr || 0}</td>
            <td>${r.credits} Credits</td>
            <td style="color: var(--text-muted);">${r.created_at ? r.created_at.split(' ')[0] : '—'}</td>
            <td>
                <div style="display:flex; gap:6px; flex-wrap:wrap;">
                    <button class="btn-cyber btn-secondary" onclick="clearResellerDue(${r.id}, '${r.username}')" style="padding: 4px 8px; font-size: 11px; width: auto; color: var(--neon-green);">Clear Due</button>
                    <button class="btn-cyber btn-secondary" onclick="adminResetPassword(${r.id}, '${r.username}')" style="padding: 4px 8px; font-size: 11px; width: auto;">Reset Pass</button>
                    <button class="btn-cyber btn-secondary" onclick="adminToggleBan(${r.id}, '${r.username}')" style="padding: 4px 8px; font-size: 11px; width: auto; color: ${r.is_banned ? 'var(--neon-green)' : '#f59e0b'};">${r.is_banned ? 'Unban' : 'Ban'}</button>
                    <button class="btn-cyber btn-secondary" onclick="deleteUser(${r.id}, '${r.username}')" style="padding: 4px 8px; font-size: 11px; width: auto; color: #ef4444;">Delete</button>
                </div>
            </td>
        </tr>
    `).join('');
}

async function handleAdminCreateReseller(e) {
    e.preventDefault();
    const username = document.getElementById('new-reseller-name').value.trim();
    const password = document.getElementById('new-reseller-pass').value;
    const credits = parseInt(document.getElementById('new-reseller-credits').value) || 100;

    try {
        const res = await fetch(`${API_BASE}/auth/register`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${authToken}`
            },
            body: JSON.stringify({ username, password, role: 'reseller', credits })
        });
        const data = await res.json();
        if (data.success) {
            showToast(`Reseller Account '${username}' created!`, 'success');
            document.getElementById('new-reseller-name').value = '';
            document.getElementById('new-reseller-pass').value = '';
            loadResellersLedger();
            return;
        } else {
            showToast(data.error || 'Failed to create reseller account', 'danger');
            return;
        }
    } catch (e) {
        if (window.location.protocol !== 'file:') {
            showToast('Server error creating reseller account.', 'danger');
            return;
        }
        const users = getMockStorage('users', []);
        users.push({
            id: users.length + 1,
            username,
            password,
            role: 'reseller',
            hwid: null,
            hwid_enabled: 1,
            sub_expires_at: '2026-12-31 23:59:59',
            credits,
            due_lkr: 0,
            is_banned: 0,
            created_by: currentUser.username,
            created_at: new Date().toISOString().substring(0, 10)
        });
        setMockStorage('users', users);
        addMockLog('USER_CREATE_MANUAL', `Admin '${currentUser.username}' created Reseller '${username}'`, currentUser.username);
        showToast(`Reseller Account '${username}' created!`, 'success');
        document.getElementById('new-reseller-name').value = '';
        document.getElementById('new-reseller-pass').value = '';
        loadResellersLedger();
    }
}

async function clearResellerDue(id, username) {
    if (!confirm(`Are you sure you want to clear the LKR Due balance for Reseller '${username}'?`)) return;
    try {
        const res = await fetch(`${API_BASE}/resellers/${id}/clear-due`, {
            method: 'POST',
            headers: { 'Authorization': `Bearer ${authToken}` }
        });
        const data = await res.json();
        if (data.success) {
            showToast(data.message, 'success');
            loadResellersLedger();
            inspectSelectedReseller();
            return;
        }
    } catch (e) {
        const users = getMockStorage('users', []);
        const r = users.find(u => u.id === id);
        if (r) {
            r.due_lkr = 0;
            setMockStorage('users', users);
            addMockLog('RESELLER_DUE_CLEAR', `Cleared LKR Due for Reseller '${username}'`, currentUser.username);
            showToast(`LKR Due balance cleared for Reseller '${username}'!`, 'success');
            loadResellersLedger();
            inspectSelectedReseller();
        }
    }
}

// ==========================================
// DEVELOPER & ADMIN CUSTOMER DIRECTORY
// ==========================================

async function loadUsers() {
    try {
        const res = await fetch(`${API_BASE}/users`, {
            headers: { 'Authorization': `Bearer ${authToken}` }
        });
        const data = await res.json();
        if (data.success) {
            // STRICT ACCOUNT PRIVACY: Every account ONLY sees customer accounts created by their own username!
            cachedUsers = data.users.filter(u => u.created_by === currentUser.username && u.role === 'user');
            renderUsersTable(cachedUsers);
            return;
        }
    } catch (e) {
        const users = getMockStorage('users', []);
        const apps = getMockStorage('apps', DEFAULT_CORE_APPS);
        
        cachedUsers = users
            .filter(u => u.created_by === currentUser.username && u.role === 'user')
            .map(u => {
                const matchedApp = apps.find(a => a.id == u.app_id);
                return { ...u, app_name: matchedApp ? matchedApp.app_name : 'Customer Account' };
            });
        renderUsersTable(cachedUsers);
    }
}

function filterUsers() {
    const query = (document.getElementById('user-search-input')?.value || document.getElementById('res-user-search')?.value || '').toLowerCase();
    const filtered = cachedUsers.filter(u => u.username.toLowerCase().includes(query));
    renderUsersTable(filtered);
}

function renderUsersTable(users) {
    const tbodyStandard = document.getElementById('users-table-body');
    const tbodyReseller = document.getElementById('reseller-users-tbody');

    const htmlContent = users.length === 0 
        ? `<tr><td colspan="7" style="text-align:center; color: var(--text-muted);">No accounts found. Create one above!</td></tr>`
        : users.map(u => {
        const isHwidLockEnabled = u.hwid_enabled === 1 || u.hwid_enabled === undefined;
        let roleBadgeColor = 'rgba(255, 36, 66, 0.15)';
        let roleTextColor = '#ff6b81';
        if (u.role === 'admin') { roleBadgeColor = 'rgba(239, 68, 68, 0.2)'; roleTextColor = '#ef4444'; }
        else if (u.role === 'reseller') { roleBadgeColor = 'rgba(245, 158, 11, 0.2)'; roleTextColor = '#f59e0b'; }
        else if (u.role === 'developer') { roleBadgeColor = 'rgba(139, 92, 246, 0.2)'; roleTextColor = 'var(--neon-purple)'; }

        return `
        <tr>
            <td>#${u.display_id ?? u.id}</td>
            <td>
                <span style="font-weight: 700; color: #fff;">${u.username}</span>
                <span class="badge" style="background: ${roleBadgeColor}; color: ${roleTextColor}; border: 1px solid ${roleTextColor}; font-size: 10px; margin-left: 6px; text-transform: uppercase;">${u.role || 'user'}</span>
            </td>
            <td><span class="badge" style="background: rgba(255, 36, 66, 0.15); color: #ff6b81; border: 1px solid var(--neon-red);">${u.app_name || 'Application'}</span></td>
            <td>
                <span class="badge ${u.is_banned ? 'badge-danger' : 'badge-success'}">
                    ${u.is_banned ? 'Banned' : 'Active'}
                </span>
            </td>
            <td>
                <div style="margin-bottom: 4px;">
                    <span class="badge ${isHwidLockEnabled ? 'badge-success' : 'badge-warning'}">
                        ${isHwidLockEnabled ? '🔒 Lock Enabled' : '🔓 Free (No Lock)'}
                    </span>
                </div>
                <span style="font-family: var(--font-mono); font-size: 11px; color: ${u.hwid ? 'var(--neon-green)' : 'var(--text-dim)'};">
                    ${u.hwid || 'Unbound'}
                </span>
                <div style="display: flex; gap: 4px; margin-top: 4px; flex-wrap: wrap;">
                    ${u.hwid ? `<button class="btn-cyber btn-secondary" onclick="adminResetHWID('${u.username}')" style="padding: 2px 6px; font-size: 10px; width:auto;">Clear HWID</button>` : ''}
                    <button class="btn-cyber btn-secondary" onclick="toggleHwidLock(${u.id}, '${u.username}')" style="padding: 2px 6px; font-size: 10px; width:auto; color: ${isHwidLockEnabled ? '#f59e0b' : 'var(--neon-green)'};">
                        ${isHwidLockEnabled ? 'Disable Lock' : 'Enable Lock'}
                    </button>
                </div>
            </td>
            <td>
                ${u.sub_expires_at ? u.sub_expires_at.split(' ')[0] : 'No Sub'}
                <br><button class="btn-cyber btn-secondary" onclick="adminExtendSub(${u.id}, '${u.username}')" style="padding: 2px 6px; font-size: 10px; margin-top:4px; width:auto; color: #ff6b81;">+30 Days</button>
            </td>
            <td>
                <div style="display: flex; gap: 6px; flex-wrap: wrap;">
                    <button class="btn-cyber btn-secondary" onclick="adminToggleBan(${u.id}, '${u.username}')" style="padding: 4px 8px; font-size: 11px; width: auto; color: ${u.is_banned ? 'var(--neon-green)' : '#f59e0b'};">
                        ${u.is_banned ? 'Unban' : 'Ban User'}
                    </button>
                    <button class="btn-cyber btn-secondary" onclick="adminResetPassword(${u.id}, '${u.username}')" style="padding: 4px 8px; font-size: 11px; width: auto;">
                        Pass
                    </button>
                    <button class="btn-cyber btn-secondary" onclick="deleteUser(${u.id}, '${u.username}')" style="padding: 4px 8px; font-size: 11px; width: auto; color: #ef4444;">
                        Delete
                    </button>
                </div>
            </td>
        </tr>
    `;
    }).join('');

    if (tbodyStandard) tbodyStandard.innerHTML = htmlContent;
    if (tbodyReseller) tbodyReseller.innerHTML = htmlContent;
}

async function handleAdminCreateUser(e) {
    e.preventDefault();
    const username = document.getElementById('admin-user-name').value.trim();
    const password = document.getElementById('admin-user-pass').value;
    const appId = document.getElementById('admin-user-app').value;
    const { durationDays: duration_days, expiresAt: adminExpiresAt } = getCustomerSelectedExpiry('admin');
    const hwid_enabled = document.getElementById('admin-user-hwid-lock').checked;

    if (!appId) {
        showToast('Please select a Target Application.', 'danger');
        return;
    }

    try {
        const res = await fetch(`${API_BASE}/auth/register`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${authToken}`
            },
            body: JSON.stringify({ username, password, role: 'user', app_id: appId, duration_days, ...(adminExpiresAt ? { expires_at: adminExpiresAt } : {}), hwid_enabled })
        });
        const data = await res.json();
        if (data.success) {
            showToast(data.message, 'success');
            document.getElementById('admin-user-name').value = '';
            document.getElementById('admin-user-pass').value = '';
            loadUsers();
            return;
        } else {
            showToast(data.error || 'Failed to create customer account', 'danger');
            return;
        }
    } catch (e) {
        if (window.location.protocol !== 'file:') {
            showToast('Server error creating customer account.', 'danger');
            return;
        }
        const users = getMockStorage('users', []);
        const apps = getMockStorage('apps', DEFAULT_CORE_APPS);
        const appObj = apps.find(a => a.id == appId) || DEFAULT_CORE_APPS[0];

        let mockSubExp = adminExpiresAt ? `${adminExpiresAt} 23:59:59` : null;
        if (!mockSubExp && duration_days) {
            const exp = new Date();
            exp.setDate(exp.getDate() + (parseInt(duration_days, 10) || 30));
            mockSubExp = exp.toISOString().replace('T', ' ').substring(0, 19);
        }

        users.push({
            id: users.length + 1,
            username,
            password,
            role: 'user',
            app_id: appId,
            hwid: null,
            hwid_enabled: hwid_enabled ? 1 : 0,
            sub_expires_at: mockSubExp,
            credits: 0,
            due_lkr: 0,
            is_banned: 0,
            created_by: currentUser.username,
            created_at: new Date().toISOString().substring(0, 10)
        });
        setMockStorage('users', users);
        addMockLog('USER_CREATE_MANUAL', `Operator '${currentUser.username}' created customer '${username}' for app '${appObj.app_name}'`, currentUser.username);
        showToast(`Customer account '${username}' registered for '${appObj.app_name}'!`, 'success');
        document.getElementById('admin-user-name').value = '';
        document.getElementById('admin-user-pass').value = '';
        loadUsers();
    }
}

async function toggleHwidLock(id, username) {
    try {
        const res = await fetch(`${API_BASE}/users/${id}/toggle-hwid-lock`, {
            method: 'PATCH',
            headers: { 'Authorization': `Bearer ${authToken}` }
        });
        const data = await res.json();
        if (data.success) {
            showToast(data.message, 'success');
            loadUsers();
            if (currentUser.role === 'admin') {
                loadResellersLedger();
                inspectSelectedReseller();
                inspectSelectedDeveloper();
            }
            return;
        } else {
            showToast(data.error || 'Operation failed.', 'danger');
            return;
        }
    } catch (e) {
        const users = getMockStorage('users', []);
        const u = users.find(x => x.id == id);
        if (u) {
            u.hwid_enabled = u.hwid_enabled === 1 ? 0 : 1;
            setMockStorage('users', users);
            addMockLog('HWID_LOCK_TOGGLE', `HWID lock for '${username}' set to ${u.hwid_enabled ? 'ENABLED' : 'DISABLED'}`, currentUser.username);
            showToast(`HWID Lock for '${username}' ${u.hwid_enabled ? 'Enabled' : 'Disabled'}!`, 'success');
            loadUsers();
            if (currentUser.role === 'admin') {
                inspectSelectedReseller();
                inspectSelectedDeveloper();
            }
        }
    }
}

async function adminToggleBan(id, username) {
    try {
        const res = await fetch(`${API_BASE}/users/${id}/toggle-ban`, {
            method: 'PATCH',
            headers: { 'Authorization': `Bearer ${authToken}` }
        });
        const data = await res.json();
        if (data.success) {
            showToast(data.message, 'success');
            loadUsers();
            if (currentUser.role === 'admin') {
                loadResellersLedger();
                inspectSelectedReseller();
                inspectSelectedDeveloper();
            }
            return;
        } else {
            showToast(data.error || 'Operation failed.', 'danger');
            return;
        }
    } catch (e) {
        const users = getMockStorage('users', []);
        const u = users.find(x => x.id == id);
        if (u) {
            u.is_banned = u.is_banned ? 0 : 1;
            setMockStorage('users', users);
            addMockLog('USER_BAN_TOGGLE', `User '${username}' status set to ${u.is_banned ? 'BANNED' : 'ACTIVE'}`, currentUser.username);
            showToast(`Customer '${username}' ${u.is_banned ? 'banned' : 'unbanned'}!`, 'success');
            loadUsers();
            if (currentUser.role === 'admin') {
                inspectSelectedReseller();
                inspectSelectedDeveloper();
            }
        }
    }
}

async function adminExtendSub(id, username) {
    const days = prompt(`Enter subscription days to add for ${username}:`, "30");
    if (!days) return;

    try {
        const res = await fetch(`${API_BASE}/users/${id}/subscription`, {
            method: 'PATCH',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${authToken}`
            },
            body: JSON.stringify({ add_days: days })
        });
        const data = await res.json();
        if (data.success) {
            showToast(data.message, 'success');
            loadUsers();
            if (currentUser.role === 'admin') {
                loadResellersLedger();
                inspectSelectedReseller();
                inspectSelectedDeveloper();
            }
            return;
        } else {
            showToast(data.error || 'Operation failed.', 'danger');
            return;
        }
    } catch (e) {
        const users = getMockStorage('users', []);
        const u = users.find(x => x.id == id);
        if (u) {
            let exp = u.sub_expires_at ? new Date(u.sub_expires_at) : new Date();
            if (isNaN(exp.getTime()) || exp < new Date()) exp = new Date();
            exp.setDate(exp.getDate() + parseInt(days));
            u.sub_expires_at = exp.toISOString().substring(0, 10);

            if (currentUser.role === 'reseller') {
                const apps = getMockStorage('apps', DEFAULT_CORE_APPS);
                const matchedApp = apps.find(a => a.id == u.app_id) || DEFAULT_CORE_APPS[0];
                const cost = getLKRPriceMock(matchedApp.category, days);
                currentUser.due_lkr = (currentUser.due_lkr || 0) + cost;
                const resellerObj = users.find(r => r.id === currentUser.id);
                if (resellerObj) resellerObj.due_lkr = currentUser.due_lkr;
                document.getElementById('stat-lkr-due').innerText = `LKR ${currentUser.due_lkr}`;
            }

            setMockStorage('users', users);
            addMockLog('USER_SUB_EXTEND', `Extended sub for '${username}' by ${days} days`, currentUser.username);
            showToast(`Subscription extended for ${username}!`, 'success');
            loadUsers();
            if (currentUser.role === 'admin') {
                inspectSelectedReseller();
                inspectSelectedDeveloper();
            }
        }
    }
}

async function adminEditCredits(id, username, currentCredits) {
    const credits = prompt(`Set new reseller credits for ${username}:`, currentCredits);
    if (credits === null) return;

    try {
        const res = await fetch(`${API_BASE}/users/${id}/credits`, {
            method: 'PATCH',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${authToken}`
            },
            body: JSON.stringify({ credits })
        });
        const data = await res.json();
        if (data.success) {
            showToast(data.message, 'success');
            loadUsers();
            if (currentUser.role === 'admin') loadResellersLedger();
            return;
        }
    } catch (e) {
        const users = getMockStorage('users', []);
        const u = users.find(x => x.id == id);
        if (u) {
            u.credits = parseInt(credits) || 0;
            setMockStorage('users', users);
            addMockLog('USER_CREDITS_UPDATE', `Set credits for '${username}' to ${u.credits}`, currentUser.username);
            showToast(`Credits set to ${u.credits} for ${username}!`, 'success');
            loadUsers();
            if (currentUser.role === 'admin') loadResellersLedger();
        }
    }
}

async function adminResetPassword(id, username) {
    const newPass = prompt(`Enter new password for ${username}:`);
    if (!newPass) return;

    try {
        const res = await fetch(`${API_BASE}/users/${id}/reset-password`, {
            method: 'PATCH',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${authToken}`
            },
            body: JSON.stringify({ new_password: newPass })
        });
        const data = await res.json();
        if (data.success) {
            showToast(data.message, 'success');
            return;
        }
    } catch (e) {
        const users = getMockStorage('users', []);
        const u = users.find(x => x.id == id);
        if (u) {
            u.password = newPass;
            setMockStorage('users', users);
            addMockLog('USER_PASSWORD_RESET', `Password reset for '${username}'`, currentUser.username);
            showToast(`Password updated for ${username}!`, 'success');
        }
    }
}

async function adminResetHWID(targetUsername) {
    try {
        const res = await fetch(`${API_BASE}/hwid/reset`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${authToken}`
            },
            body: JSON.stringify({ username: targetUsername })
        });
        const data = await res.json();
        if (data.success) {
            showToast(data.message, 'success');
            loadUsers();
            if (currentUser.role === 'admin') {
                loadResellersLedger();
                inspectSelectedReseller();
                inspectSelectedDeveloper();
            }
            return;
        } else {
            showToast(data.error || 'Operation failed.', 'danger');
            return;
        }
    } catch (e) {
        const users = getMockStorage('users', []);
        const u = users.find(x => x.username === targetUsername);
        if (u) {
            u.hwid = null;
            setMockStorage('users', users);
            addMockLog('HWID_RESET', `Reset HWID for '${targetUsername}'`, currentUser.username);
            showToast(`HWID cleared for ${targetUsername}!`, 'success');
            loadUsers();
            if (currentUser.role === 'admin') {
                inspectSelectedReseller();
                inspectSelectedDeveloper();
            }
        }
    }
}

async function deleteUser(id, username) {
    if (!confirm(`Are you sure you want to delete account '${username}'?`)) return;
    try {
        const res = await fetch(`${API_BASE}/users/${id}`, {
            method: 'DELETE',
            headers: { 'Authorization': `Bearer ${authToken}` }
        });
        const data = await res.json();
        if (data.success) {
            showToast(data.message, 'success');
            loadUsers();
            if (currentUser.role === 'admin') {
                loadResellersLedger();
                inspectSelectedReseller();
                inspectSelectedDeveloper();
            }
            return;
        } else {
            showToast(data.error || 'Operation failed.', 'danger');
            return;
        }
    } catch (e) {
        let users = getMockStorage('users', []);
        users = users.filter(u => u.id !== id);
        setMockStorage('users', users);
        addMockLog('USER_DELETE', `Deleted account ID #${id} (${username})`, currentUser.username);
        showToast(`Account '${username}' removed!`, 'success');
        loadUsers();
        if (currentUser.role === 'admin') {
            inspectSelectedReseller();
            inspectSelectedDeveloper();
        }
    }
}

async function loadLogs() {
    try {
        const res = await fetch(`${API_BASE}/logs`, {
            headers: { 'Authorization': `Bearer ${authToken}` }
        });
        const data = await res.json();
        if (data.success) {
            renderLogs(data.logs);
            return;
        }
    } catch (e) {
        const logs = getMockStorage('logs', []);
        renderLogs(logs);
    }
}

function renderLogs(logs) {
    const container = document.getElementById('logs-container');
    if (!container) return;
    if (logs.length === 0) {
        container.innerHTML = `<div style="color: var(--text-muted);">No logs recorded.</div>`;
        return;
    }

    container.innerHTML = logs.map(l => `
        <div class="log-item">
            <span class="log-time">[${l.created_at ? l.created_at : ''}]</span>
            <span class="log-operator">&lt;${l.operator}&gt;</span>
            <span class="log-action">${l.action}:</span>
            <span class="log-details">${l.details}</span>
        </div>
    `).join('');
}

function addMockLog(action, details, operator) {
    const logs = getMockStorage('logs', []);
    const time = new Date().toLocaleTimeString();
    logs.unshift({ id: logs.length + 1, action, details, operator, created_at: time });
    setMockStorage('logs', logs);
}

function showToast(message, type = 'info') {
    const container = document.getElementById('toast-container');
    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;
    toast.innerText = message;
    container.appendChild(toast);

    setTimeout(() => {
        toast.remove();
    }, 4000);
}

// ==========================================
// INTERACTIVE C++ LOADER CLIENT SIMULATOR
// ==========================================

async function runLoaderSimulation(e) {
    e.preventDefault();
    const app_secret = document.getElementById('sim-app-secret').value.trim();
    const username = document.getElementById('sim-user-name').value.trim();
    const password = document.getElementById('sim-user-pass').value;
    const hwid = document.getElementById('sim-user-hwid').value.trim();

    const consoleCard = document.getElementById('sim-console-card');
    const consoleOutput = document.getElementById('sim-console-output');
    const progressBar = document.getElementById('sim-progress-bar');
    const timeStamp = document.getElementById('sim-time-stamp');

    if (!consoleCard || !consoleOutput || !progressBar) return;

    consoleCard.style.display = 'block';
    consoleOutput.innerHTML = '';
    progressBar.style.width = '10%';
    if (timeStamp) timeStamp.innerText = 'STATUS: RUNNING LOADER TEST';

    const logLine = (msg, color = 'var(--neon-red)') => {
        const time = new Date().toLocaleTimeString();
        const line = document.createElement('div');
        line.style.color = color;
        line.style.marginBottom = '4px';
        line.textContent = `[${time}] ${msg}`;
        consoleOutput.appendChild(line);
        consoleOutput.scrollTop = consoleOutput.scrollHeight;
    };

    logLine('[+] Initializing VENOM AUTH Hardened Client Loader Core...', 'var(--neon-red)');
    await new Promise(r => setTimeout(r, 300));
    progressBar.style.width = '25%';

    const matchedApp = cachedApps.find(a => a.app_secret === app_secret);
    const appVersion = matchedApp ? matchedApp.version : '1.0.0';

    logLine(`[+] Binding Payload: AppSecret=${app_secret.substring(0, 12)}... Username=${username} HWID=${hwid.substring(0, 12)}...`, 'var(--text-muted)');
    await new Promise(r => setTimeout(r, 350));
    progressBar.style.width = '55%';

    logLine('[+] Requesting Anti-Replay Nonce & Sending Signed POST /api/v1/client/validate ...', '#f59e0b');

    try {
        let nonce = Math.random().toString(36).substring(2) + Date.now().toString(36);
        try {
            const chRes = await fetch(`${API_BASE}/client/challenge`);
            const chData = await chRes.json();
            if (chData.success && chData.nonce) nonce = chData.nonce;
        } catch (_) {}

        const reqTimestamp = Date.now();
        const res = await fetch(`${API_BASE}/client/validate`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ app_secret, username, password, hwid, app_version: appVersion, nonce, timestamp: reqTimestamp })
        });
        const data = await res.json();
        
        await new Promise(r => setTimeout(r, 400));
        progressBar.style.width = '100%';

        if (data.success) {
            logLine(`[SUCCESS] ${data.message || 'Authentication Successful!'}`, 'var(--neon-green)');
            logLine(`[+] App Version: v${data.data?.app_version || appVersion}`, '#fff');
            logLine(`[+] Sub Expiry: ${data.data?.sub_expires_at || 'Active'}`, '#fff');
            logLine(`[+] Session Token: ${data.data?.session_token || 'VALIDATED'}`, 'var(--neon-green)');
            if (data.data?.features) {
                logLine(`[+] Remote EXE Features: ${JSON.stringify(data.data.features)}`, '#ff6b81');
            }
            if (data.signature) {
                logLine(`[+] HMAC-SHA256 Sig: ${data.signature.substring(0, 32)}...`, '#f59e0b');
            }
            if (timeStamp) timeStamp.innerText = 'STATUS: AUTH SUCCESS (HMAC VERIFIED)';
            showToast('Client Loader Validation Successful!', 'success');
        } else {
            logLine(`[FAILED] Error: ${data.error || 'Authentication Denied'} (Code: ${data.code || 'DENIED'})`, 'var(--neon-red)');
            if (timeStamp) timeStamp.innerText = 'STATUS: AUTH FAILED';
            showToast(data.error || 'Client Loader Validation Failed', 'danger');
        }
    } catch (err) {
        await new Promise(r => setTimeout(r, 600));
        progressBar.style.width = '100%';

        const users = getMockStorage('users', []);
        const apps = getMockStorage('apps', DEFAULT_CORE_APPS);
        const appObj = apps.find(a => a.app_secret === app_secret);
        const userObj = users.find(u => u.username === username && u.password === password);

        if (!appObj) {
            logLine('[FAILED] Error: Invalid or non-existent Application Secret Key.', 'var(--neon-red)');
            if (timeStamp) timeStamp.innerText = 'STATUS: INVALID_APP_SECRET';
            showToast('Invalid App Secret Key', 'danger');
            return;
        }

        if (appObj.maintenance_mode === 1) {
            logLine(`[FAILED] Error: Application '${appObj.app_name}' is currently DOWN for maintenance!`, 'var(--neon-red)');
            if (timeStamp) timeStamp.innerText = 'STATUS: MAINTENANCE_MODE';
            showToast('Application is down for maintenance', 'danger');
            return;
        }

        if (!userObj) {
            logLine('[FAILED] Error: Invalid customer username or password.', 'var(--neon-red)');
            if (timeStamp) timeStamp.innerText = 'STATUS: INVALID_CREDENTIALS';
            showToast('Invalid Customer Credentials', 'danger');
            return;
        }

        if (userObj.is_banned) {
            logLine('[FAILED] Error: Customer account is BANNED.', 'var(--neon-red)');
            if (timeStamp) timeStamp.innerText = 'STATUS: ACCOUNT_BANNED';
            showToast('Account Banned', 'danger');
            return;
        }

        if (userObj.hwid_enabled && userObj.hwid && userObj.hwid !== hwid) {
            logLine(`[FAILED] Error: HWID Mismatch! Registered: ${userObj.hwid}, Tried: ${hwid}`, 'var(--neon-red)');
            if (timeStamp) timeStamp.innerText = 'STATUS: HWID_MISMATCH';
            showToast('Hardware Mismatch (HWID Lock)', 'danger');
            return;
        }

        if (userObj.hwid_enabled && !userObj.hwid) {
            userObj.hwid = hwid;
            setMockStorage('users', users);
            logLine(`[+] Auto-bound new device HWID: ${hwid}`, 'var(--neon-cyan)');
        }

        logLine(`[SUCCESS] Client Loader Authenticated on '${appObj.app_name}'!`, 'var(--neon-green)');
        logLine(`[+] Sub Expiry: ${userObj.sub_expires_at || 'Active'}`, '#fff');
        logLine(`[+] App Version: v${appObj.version || '1.0.0'}`, '#fff');
        logLine(`[+] Session Token: VENOM-SESS-${Math.random().toString(36).substring(2, 10).toUpperCase()}`, 'var(--neon-green)');
        if (timeStamp) timeStamp.innerText = 'STATUS: AUTH SUCCESS (STANDALONE)';
        showToast('Client Loader Validation Successful!', 'success');
    }
}

function copyCodeBlock(elementId) {
    const elem = document.getElementById(elementId);
    if (!elem) return;
    const text = elem.innerText;
    navigator.clipboard.writeText(text).then(() => {
        showToast('C# Code Snippet copied to clipboard!', 'success');
    }).catch(err => {
        const textarea = document.createElement('textarea');
        textarea.value = text;
        document.body.appendChild(textarea);
        textarea.select();
        document.execCommand('copy');
        document.body.removeChild(textarea);
        showToast('C# Code Snippet copied to clipboard!', 'success');
    });
}
