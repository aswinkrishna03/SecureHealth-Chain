
        // Doctor Global Model Notification & Growth Handling
        let globalModelUpdateCache = null;

        async function checkDoctorModelUpdateNotification() {
            if (!currentUser || currentUser.role !== 'doctor') return;
            try {
                const res = await apiFetch(`${API_BASE}/api/doctor/fl-edge-info`);
                const data = await res.json();
                if (!res.ok || !data.success) return;

                globalModelUpdateCache = data;
                const banner = document.getElementById('doctor-model-update-banner');

                // Update Predictor Badge (only when Cardiovascular mode is selected)
                if (activeScreeningDisease === 'cardiovascular') {
                    const actName = document.getElementById('predict-active-model-name');
                    const actAcc = document.getElementById('predict-active-acc');
                    const actPill = document.getElementById('predict-growth-pill');
                    const actDot = document.getElementById('predict-status-dot');

                    if (actName) actName.textContent = data.active_model?.model_name || 'Local Base Model';
                    if (actAcc) actAcc.textContent = formatAccuracy(data.active_model?.accuracy);
                    if (actPill) {
                        if (data.active_model?.is_global) {
                            actPill.textContent = `Global Synced (+${data.active_model.growth_boost}% Boost)`;
                            actPill.className = 'text-[10px] font-bold text-emerald-300 bg-emerald-950 px-2.5 py-0.5 rounded border border-emerald-700';
                            if (actDot) actDot.className = 'w-2.5 h-2.5 rounded-full bg-emerald-400 animate-pulse';
                        } else {
                            actPill.textContent = 'Local Silo Baseline';
                            actPill.className = 'text-[10px] font-bold text-slate-400 bg-slate-900 px-2.5 py-0.5 rounded border border-slate-700';
                            if (actDot) actDot.className = 'w-2.5 h-2.5 rounded-full bg-[#0381FE]';
                        }
                    }
                }

                // Show Notification Banner if new update is available and not dismissed
                if (banner) {
                    if (data.show_notification) {
                        banner.classList.remove('hidden');
                        const roundBadge = document.getElementById('banner-round-badge');
                        const growthBadge = document.getElementById('banner-growth-badge');
                        const accVal = document.getElementById('banner-acc-val');
                        if (roundBadge) roundBadge.textContent = `Round #${data.available_global_model?.round ?? '—'}`;
                        if (growthBadge) {
                            growthBadge.textContent = (data.growth_boost != null && !Number.isNaN(Number(data.growth_boost)))
                                ? `📈 +${data.growth_boost}% Accuracy Boost`
                                : 'New Verified Global Model';
                        }
                        if (accVal) accVal.textContent = formatAccuracy(data.available_global_model?.accuracy);
                    } else {
                        banner.classList.add('hidden');
                    }
                }
            } catch (err) {
                console.log("Could not check model notification:", err);
            }
        }

        function openGlobalModelModal() {
            const modal = document.getElementById('modal-global-model-update');
            if (!modal) return;
            const data = globalModelUpdateCache;
            if (data) {
                const curAcc = document.getElementById('modal-current-acc');
                const curName = document.getElementById('modal-current-name');
                const newAcc = document.getElementById('modal-new-acc');
                const newRound = document.getElementById('modal-new-round');
                const growthTag = document.getElementById('modal-growth-tag');
                const gHash = document.getElementById('modal-global-hash');
                const cDesc = document.getElementById('modal-clinical-desc');

                if (curAcc) curAcc.textContent = formatAccuracy(data.active_model?.accuracy);
                if (curName) curName.textContent = data.active_model?.model_name || 'Local Hospital Baseline';
                if (newAcc) newAcc.textContent = formatAccuracy(data.available_global_model?.accuracy);
                if (newRound) newRound.textContent = `Round #${data.available_global_model?.round ?? '—'} (FedAvg)`;
                if (growthTag) growthTag.textContent = `+${data.growth_boost}% Growth`;
                if (gHash) gHash.textContent = data.available_global_model?.global_hash || '—';
                if (cDesc && data.global_model_details?.clinical_description) {
                    cDesc.textContent = data.global_model_details.clinical_description;
                }
            }
            modal.classList.remove('hidden');
        }

        function closeGlobalModelModal() {
            const modal = document.getElementById('modal-global-model-update');
            if (modal) modal.classList.add('hidden');
        }

        async function applyGlobalModelUpdate() {
            const note = window.prompt('CMO Benchmark Approval — enter a short review note (min 8 chars):', 'Reviewed local metrics and SHA-256 hash');
            if (!note || note.trim().length < 8) {
                alert('Approval cancelled: enter a review note of at least 8 characters.');
                return;
            }
            try {
                const res = await apiFetch(`${API_BASE}/api/doctor/apply-global-model`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ confirmed: true, approval_note: note.trim() })
                });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'Could not apply global model');

                const banner = document.getElementById('doctor-model-update-banner');
                if (banner) banner.classList.add('hidden');

                alert(`Model saved for this hospital. Review the model version before research use.`);
                await checkDoctorModelUpdateNotification();
                if (typeof fetchDoctorEdgeFLInfo === 'function') fetchDoctorEdgeFLInfo();
            } catch (err) {
                alert("Apply error: " + err.message);
            }
        }

        async function dismissGlobalUpdateNotification() {
            try {
                const response = await apiFetch(`${API_BASE}/api/doctor/dismiss-global-update`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({})
                });
                if (!response.ok) throw new Error('Unable to postpone this update.');
                const banner = document.getElementById('doctor-model-update-banner');
                if (banner) banner.classList.add('hidden');
            } catch (e) {
                alert('Could not postpone the update. Please retry.');
            }
        }



        const API_BASE = "";
        let currentUser = null;
        let pendingMfaChallenge = "";
        const ROLE_TABS = {
            doctor: ['tab-doctor', 'tab-doctor-edge-fl', 'tab-clinic', 'tab-predict', 'tab-verify'],
            patient: ['tab-patient', 'tab-clinic'],
            pharmacist: ['tab-clinic'],
            lab_tech: ['tab-clinic'],
            admin: ['tab-fl', 'tab-blockchain']
        };
        const ROLE_DEFAULT_TAB = {
            doctor: 'tab-doctor',
            patient: 'tab-patient',
            pharmacist: 'tab-clinic',
            lab_tech: 'tab-clinic',
            admin: 'tab-fl'
        };

        // Uses HttpOnly SameSite=Strict cookie — session token is never stored in JS storage.
        const unfinishedWrites = new Map();
        function clinicalRequest(url, body) {
            // Keep only this tab's outstanding forms. No patient details enter browser storage.
            const previous = unfinishedWrites.get(url);
            if (previous && previous.body === body) return previous;
            const id = Array.from(crypto.getRandomValues(new Uint8Array(16)),
                                  n => n.toString(16).padStart(2,'0')).join('');
            const request = {id, body};
            unfinishedWrites.set(url, request);
            return request;
        }

        async function apiFetch(url, options = {}) {
            const headers = new Headers(options.headers || {});
            if (options.body && typeof options.body === 'string' && !headers.has('Content-Type')) {
                headers.set('Content-Type', 'application/json');
            }
            const write = options.method === 'POST' && ['/api/ehr/create', '/api/ehr/update', '/api/fhir/import', '/api/patient/reports/upload']
                .some(path => url === API_BASE + path) ? clinicalRequest(url, options.body) : null;
            if (write) headers.set('Idempotency-Key', write.id);
            const response = await window.fetch(url, { ...options, headers, credentials: 'same-origin' });
            if (write && response.ok) {
                const result = await response.clone().json();
                if (result.success && unfinishedWrites.get(url) === write) unfinishedWrites.delete(url);
            }
            if (currentUser && response.status === 401 && !url.includes('/api/auth/')) {
                currentUser = null;
                document.body.style.visibility = 'hidden';
                window.location.replace(window.location.pathname);
            }
            return response;
        }

        function togglePasswordVisibility(inputId, btn) {
            const input = document.getElementById(inputId);
            if (!input) return;
            const show = input.type === 'password';
            input.type = show ? 'text' : 'password';
            if (btn) {
                btn.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
                btn.innerHTML = show ? '<svg xmlns="http://www.w3.org/2000/svg" width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" class="lucide lucide-eye-off" aria-hidden="true"><path d="M9.88 9.88a3 3 0 1 0 4.24 4.24"></path><path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68"></path><path d="M6.61 6.61A13.526 13.526 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61"></path><line x1="2" x2="22" y1="2" y2="22"></line></svg>' : '<svg xmlns="http://www.w3.org/2000/svg" width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" class="lucide lucide-eye" aria-hidden="true"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"></path><circle cx="12" cy="12" r="3"></circle></svg>';
            }
        }

        function updatePasswordStrength(pw) {
            const bar = document.getElementById('reg-strength-bar');
            const label = document.getElementById('reg-strength-label');
            if (!bar || !label) return;
            let score = 0;
            if (pw.length >= 8) score++;
            if (/[A-Z]/.test(pw)) score++;
            if (/[a-z]/.test(pw)) score++;
            if (/\d/.test(pw)) score++;
            if (/[^A-Za-z0-9]/.test(pw)) score++;
            const styles = [
                ['0%', 'bg-slate-700', ''],
                ['25%', 'bg-rose-500', 'Weak'],
                ['50%', 'bg-amber-500', 'Fair'],
                ['75%', 'bg-sky-500', 'Good'],
                ['100%', 'bg-emerald-500', 'Strong'],
                ['100%', 'bg-emerald-400', 'Strong']
            ];
            const [w, cls, txt] = styles[score];
            bar.style.width = w;
            bar.className = `h-full ${cls} transition-all`;
            label.textContent = txt;
        }

        async function loadPublicHospitalOptions() {
            const status = byId('directory-status');
            const submit = byId('reg-submit');
            const select = byId('reg-hospital');
            submit.disabled = select.disabled = true;
            status.textContent = 'Checking hospital availability…';
            try {
                const res = await fetch(`${API_BASE}/api/hospitals/public-list`);
                const data = await res.json();
                if (!res.ok || !data.success || !Array.isArray(data.hospitals)) throw Error();
                const list = data.hospitals;
                const needsCode = data.invitation_required === true;
                byId('invitation-field').classList.toggle('hidden', !needsCode);
                byId('reg-invitation').required = needsCode;
                submit.disabled = select.disabled = list.length === 0;
                status.textContent = list.length ? '' : 'No hospitals are accepting registration here yet. Contact your hospital for access.';
                const sel = document.getElementById('reg-hospital');
                if (sel && sel.tagName === 'SELECT') {
                    const prev = sel.value;
                    sel.innerHTML = '<option value="">Select your registered hospital…</option>' + list.map(h => {
                        const label = h.city ? `${h.hospital_name} (${h.city})` : h.hospital_name;
                        return `<option value="${escTxt(h.hospital_name)}">${escTxt(label)}</option>`;
                    }).join('');
                    if (prev) sel.value = prev;
                }
                const dl = document.getElementById('hospital-id-options');
                if (dl) {
                    dl.innerHTML = list.map(h => `<option value="${escTxt(h.hospital_id)}">${escTxt(h.hospital_name)}</option>`).join('');
                }
            } catch {
                status.textContent = 'Hospital directory unavailable. Check your connection and select Register as patient again.';
            }
        }

        function showAuthTab(mode) {
            if (mode === 'register') loadPublicHospitalOptions();
            const formSignin = document.getElementById('form-signin');
            const formRegister = document.getElementById('form-register');
            const formMfa = document.getElementById('form-mfa');
            const formForgot = document.getElementById('form-forgot');
            const formReset = document.getElementById('form-reset');
            const tabSignin = document.getElementById('tab-auth-signin');
            const tabRegister = document.getElementById('tab-auth-register');
            if (formMfa) formMfa.classList.add('hidden');
            if (formForgot) formForgot.classList.add('hidden');
            if (formReset) formReset.classList.add('hidden');

            if (mode === 'signin') {
                formSignin.classList.remove('hidden');
                formRegister.classList.add('hidden');
                tabSignin.className = "flex-1 py-2 rounded-xl bg-[#0381FE] text-white shadow font-semibold transition";
                tabRegister.className = "flex-1 py-2 rounded-lg text-slate-400 hover:text-white transition";
            } else {
                formSignin.classList.add('hidden');
                formRegister.classList.remove('hidden');
                tabSignin.className = "flex-1 py-2 rounded-lg text-slate-400 hover:text-white transition";
                tabRegister.className = "flex-1 py-2 rounded-xl bg-[#0381FE] text-white shadow font-semibold transition";
            }
        }

        function openForgotPassword() {
            ['form-signin', 'form-register', 'form-mfa', 'form-reset'].forEach(id => document.getElementById(id)?.classList.add('hidden'));
            document.getElementById('forgot-error')?.classList.add('hidden');
            document.getElementById('forgot-success')?.classList.add('hidden');
            const loginEmail = (document.getElementById('login-email')?.value || '').trim();
            if (loginEmail) document.getElementById('forgot-email').value = loginEmail;
            document.getElementById('form-forgot')?.classList.remove('hidden');
            document.getElementById('forgot-email')?.focus();
        }

        function openResetPasswordForm(prefillToken = '') {
            ['form-signin', 'form-register', 'form-mfa', 'form-forgot'].forEach(id => document.getElementById(id)?.classList.add('hidden'));
            document.getElementById('reset-error')?.classList.add('hidden');
            document.getElementById('reset-success')?.classList.add('hidden');
            if (prefillToken) document.getElementById('reset-token').value = prefillToken;
            document.getElementById('form-reset')?.classList.remove('hidden');
            (prefillToken ? document.getElementById('reset-new-password') : document.getElementById('reset-token'))?.focus();
        }

        async function submitForgotPassword(event) {
            event.preventDefault();
            const btn = document.getElementById('forgot-submit');
            const errBox = document.getElementById('forgot-error');
            const okBox = document.getElementById('forgot-success');
            errBox.classList.add('hidden');
            okBox.classList.add('hidden');
            btn.disabled = true;
            btn.textContent = 'Sending…';
            try {
                const email = document.getElementById('forgot-email').value.trim();
                const res = await apiFetch(`${API_BASE}/api/auth/forgot-password`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ email })
                });
                const data = await res.json();
                if (!res.ok) throw new Error(data.message || 'Could not request reset link');
                okBox.textContent = data.message;
                okBox.classList.remove('hidden');
            } catch (err) {
                errBox.textContent = err.message;
                errBox.classList.remove('hidden');
            } finally {
                btn.disabled = false;
                btn.textContent = 'Send Reset Link';
            }
        }

        async function submitResetPassword(event) {
            event.preventDefault();
            const btn = document.getElementById('reset-submit');
            const errBox = document.getElementById('reset-error');
            const okBox = document.getElementById('reset-success');
            errBox.classList.add('hidden');
            okBox.classList.add('hidden');
            btn.disabled = true;
            btn.textContent = 'Updating…';
            try {
                const token = document.getElementById('reset-token').value.trim();
                const new_password = document.getElementById('reset-new-password').value;
                const res = await apiFetch(`${API_BASE}/api/auth/reset-password`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ token, new_password })
                });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'Password reset failed');
                document.getElementById('reset-token').value = '';
                document.getElementById('reset-new-password').value = '';
                okBox.textContent = data.message;
                okBox.classList.remove('hidden');
                setTimeout(() => showAuthTab('signin'), 1500);
            } catch (err) {
                errBox.textContent = err.message;
                errBox.classList.remove('hidden');
            } finally {
                btn.disabled = false;
                btn.textContent = 'Reset Password';
            }
        }

        async function registerPatient(event) {
            event.preventDefault();
            const btn = document.getElementById('reg-submit');
            const errorBox = document.getElementById('reg-error');
            const successBox = document.getElementById('reg-success');
            errorBox.classList.add('hidden');
            successBox.classList.add('hidden');
            btn.disabled = true;
            btn.textContent = 'Creating account…';

            try {
                const name = document.getElementById('reg-name').value.trim();
                const email = document.getElementById('reg-email').value.trim();
                const hospital_name = document.getElementById('reg-hospital').value.trim();
                const password = document.getElementById('reg-password').value;

                const response = await apiFetch(`${API_BASE}/api/auth/register`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ name, email, hospital_name, password,
                        invitation: byId('reg-invitation').value.trim() })
                });
                const data = await response.json();
                if (!response.ok || !data.success) throw new Error(data.message || 'Registration failed');

                document.getElementById('reg-password').value = '';
                byId('reg-invitation').value = '';
                updatePasswordStrength('');
                successBox.textContent = data.message || 'Registration received. Sign in if your account is available.';
                successBox.classList.remove('hidden');
                setTimeout(() => {
                    document.getElementById('login-email').value = email;
                    document.getElementById('login-password').value = '';
                    showAuthTab('signin');
                    document.getElementById('login-password').focus();
                }, 1200);
            } catch (err) {
                errorBox.textContent = err.message;
                errorBox.classList.remove('hidden');
            } finally {
                btn.disabled = false;
                btn.textContent = 'Create Account';
            }
        }

        async function signIn(event) {
            if (event && event.preventDefault) event.preventDefault();
            const button = document.getElementById('login-submit');
            const errorBox = document.getElementById('login-error');
            const email = (document.getElementById('login-email')?.value || '').trim();
            const password = document.getElementById('login-password')?.value || '';

            if (errorBox) errorBox.classList.add('hidden');
            if (!email) {
                errorBox.textContent = 'Please enter your email.';
                errorBox.classList.remove('hidden');
                document.getElementById('login-email')?.focus();
                return;
            }
            if (!password) {
                errorBox.textContent = 'Please enter your password.';
                errorBox.classList.remove('hidden');
                document.getElementById('login-password')?.focus();
                return;
            }

            button.disabled = true;
            button.innerHTML = '<span class="inline-flex items-center gap-2"><svg class="animate-spin h-4 w-4 text-white" viewBox="0 0 24 24"><circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4" fill="none"></circle><path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8v8H4z"></path></svg>Signing in…</span>';
            try {
                const response = await apiFetch(`${API_BASE}/api/auth/login`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ email, password })
                });
                const data = await response.json();
                if (!response.ok || !data.success) throw new Error(data.message || 'Sign in failed');
                document.getElementById('login-password').value = '';

                if (data.requires_mfa) {
                    pendingMfaChallenge = data.mfa_challenge;
                    document.getElementById('form-signin').classList.add('hidden');
                    document.getElementById('form-mfa').classList.remove('hidden');
                    document.getElementById('mfa-code').value = '';
                    document.getElementById('mfa-error').classList.add('hidden');
                    document.getElementById('mfa-code').focus();
                    return;
                }
                applyRoleAccess(data.user);
                loadRoleDashboard(data.user);
            } catch (error) {
                errorBox.textContent = error.message;
                errorBox.classList.remove('hidden');
            } finally {
                button.disabled = false;
                button.innerHTML = '<span>Sign in</span><svg xmlns="http://www.w3.org/2000/svg" width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" class="lucide lucide-arrow-right" aria-hidden="true"><path d="M5 12h14"></path><path d="m12 5 7 7-7 7"></path></svg>';
            }
        }

        async function verifyMfaLogin(event) {
            event.preventDefault();
            const btn = document.getElementById('mfa-submit');
            const errBox = document.getElementById('mfa-error');
            errBox.classList.add('hidden');
            btn.disabled = true;
            btn.textContent = 'Verifying…';
            try {
                const code = document.getElementById('mfa-code').value.trim();
                const res = await apiFetch(`${API_BASE}/api/auth/mfa/verify-login`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ mfa_challenge: pendingMfaChallenge, code })
                });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'Invalid code');
                pendingMfaChallenge = '';
                applyRoleAccess(data.user);
                loadRoleDashboard(data.user);
            } catch (err) {
                errBox.textContent = err.message;
                errBox.classList.remove('hidden');
            } finally {
                btn.disabled = false;
                btn.textContent = 'Verify & Sign In';
            }
        }

        function cancelMfaLogin() {
            pendingMfaChallenge = '';
            showAuthTab('signin');
        }

        async function restoreSession() {
            // Clear any legacy token left in sessionStorage by older builds
            try { sessionStorage.removeItem('securehealth_token'); } catch { /* Storage may be disabled. */ }
            try {
                const response = await apiFetch(`${API_BASE}/api/auth/me`);
                if (!response.ok) return;
                const data = await response.json();
                applyRoleAccess(data.user);
                loadRoleDashboard(data.user);
            } catch {
                currentUser = null;
            }
        }

        function showSecMsg(id, text, ok) {
            const el = document.getElementById(id);
            if (!el) return;
            el.textContent = text;
            el.className = `text-xs rounded-lg p-2 ${ok ? 'bg-emerald-950/60 text-emerald-400 border border-emerald-800' : 'bg-rose-950/60 text-rose-400 border border-rose-800'}`;
        }

        async function openSecurityModal() {
            document.getElementById('security-modal').classList.remove('hidden');
            document.getElementById('sec-pw-msg').classList.add('hidden');
            document.getElementById('sec-mfa-msg').classList.add('hidden');
            syncMfaModalState();
            await loadActiveSessions();
        }

        function closeSecurityModal() {
            document.getElementById('security-modal').classList.add('hidden');
        }

        function syncMfaModalState() {
            const enabled = Boolean(currentUser && currentUser.mfa_enabled);
            const badge = document.getElementById('sec-mfa-badge');
            badge.textContent = enabled ? 'Enabled' : 'Off';
            badge.className = enabled
                ? 'text-[10px] font-semibold px-2 py-0.5 rounded-full bg-emerald-950 text-emerald-400 border border-emerald-800'
                : 'text-[10px] font-semibold px-2 py-0.5 rounded-full bg-slate-800 text-slate-400';
            document.getElementById('sec-mfa-off-view').classList.toggle('hidden', enabled);
            document.getElementById('sec-mfa-on-view').classList.toggle('hidden', !enabled);
            if (!enabled) document.getElementById('sec-mfa-setup-box').classList.add('hidden');
        }

        async function submitChangePassword(event) {
            event.preventDefault();
            const current_password = document.getElementById('sec-current-pw').value;
            const new_password = document.getElementById('sec-new-pw').value;
            try {
                const res = await apiFetch(`${API_BASE}/api/auth/change-password`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ current_password, new_password })
                });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'Password update failed');
                document.getElementById('sec-current-pw').value = '';
                document.getElementById('sec-new-pw').value = '';
                showSecMsg('sec-pw-msg', data.message, true);
                await loadActiveSessions();
            } catch (err) {
                showSecMsg('sec-pw-msg', err.message, false);
            }
        }

        async function startMfaSetup() {
            try {
                const res = await apiFetch(`${API_BASE}/api/auth/mfa/setup`, { method: 'POST' });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'Could not start 2FA setup');
                document.getElementById('sec-mfa-secret').textContent = data.secret;
                document.getElementById('sec-mfa-setup-box').classList.remove('hidden');
            } catch (err) {
                showSecMsg('sec-mfa-msg', err.message, false);
            }
        }

        async function confirmEnableMfa() {
            const code = document.getElementById('sec-mfa-verify-code').value.trim();
            try {
                const res = await apiFetch(`${API_BASE}/api/auth/mfa/enable`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ code })
                });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'Verification failed');
                currentUser.mfa_enabled = true;
                syncMfaModalState();
                if (Array.isArray(data.recovery_codes) && data.recovery_codes.length) {
                    const box = document.getElementById('sec-mfa-recovery-box');
                    const pre = document.getElementById('sec-mfa-recovery-codes');
                    if (pre) pre.textContent = data.recovery_codes.join('   ');
                    if (box) box.classList.remove('hidden');
                }
                showSecMsg('sec-mfa-msg', data.message, true);
            } catch (err) {
                showSecMsg('sec-mfa-msg', err.message, false);
            }
        }

        async function disableMfa() {
            const password = document.getElementById('sec-mfa-disable-pw').value;
            try {
                const res = await apiFetch(`${API_BASE}/api/auth/mfa/disable`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ password })
                });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'Could not disable 2FA');
                document.getElementById('sec-mfa-disable-pw').value = '';
                currentUser.mfa_enabled = false;
                syncMfaModalState();
                showSecMsg('sec-mfa-msg', data.message, true);
            } catch (err) {
                showSecMsg('sec-mfa-msg', err.message, false);
            }
        }

        async function loadActiveSessions() {
            const list = document.getElementById('sec-sessions-list');
            if (!list) return;
            try {
                const res = await apiFetch(`${API_BASE}/api/auth/sessions`);
                const data = await res.json();
                if (!res.ok || !data.success) return;
                list.innerHTML = '';
                (data.sessions || []).forEach(s => {
                    const row = document.createElement('div');
                    row.className = 'flex items-center justify-between bg-[#121A2D] border border-[#1E2C48] rounded-lg px-2.5 py-1.5';
                    const left = document.createElement('span');
                    left.className = 'truncate pr-2';
                    left.textContent = `${s.ip_address} · ${s.session_id}`;
                    const right = document.createElement('span');
                    right.className = s.is_current ? 'text-emerald-400 font-semibold text-[10px]' : 'text-slate-500 text-[10px]';
                    right.textContent = s.is_current ? 'Current' : 'Active';
                    row.append(left, right);
                    list.appendChild(row);
                });
            } catch {}
        }

        async function revokeOtherSessions() {
            try {
                const res = await apiFetch(`${API_BASE}/api/auth/sessions/revoke-others`, { method: 'POST' });
                const data = await res.json();
                if (res.ok && data.success) await loadActiveSessions();
            } catch {}
        }

        function appendFLLog(message, className = 'text-slate-400') {
            const row = document.createElement('div');
            row.className = className;
            row.textContent = message;
            const terminal = document.getElementById('fl-log-terminal');
            terminal.appendChild(row);
            terminal.scrollTop = terminal.scrollHeight;
        }

        // Tab Switching
        function showTab(tabId) {
            const allowed = ROLE_TABS[currentUser?.role] || [];
            if (!currentUser || !allowed.includes(tabId)) return false;

            ['tab-doctor', 'tab-doctor-edge-fl', 'tab-patient', 'tab-clinic', 'tab-predict', 'tab-verify', 'tab-fl', 'tab-blockchain'].forEach(id => {
                const panel = document.getElementById(id);
                if (panel) {
                    panel.classList.add('hidden');
                    panel.style.display = 'none';
                }
            });
            selectWorkspace(tabId, currentUser);
            const activePanel = document.getElementById(tabId);
            if (activePanel) {
                activePanel.classList.remove('hidden');
                activePanel.style.display = '';
            }

            document.querySelectorAll('.tab-btn').forEach(btn => {
                btn.classList.remove('border-[#0381FE]', 'text-blue-400');
                btn.classList.add('border-transparent', 'text-slate-400');
            });
            const activeNav = {
                'tab-doctor': 'nav-doctor',
                'tab-doctor-edge-fl': 'nav-doctor-edge-fl',
                'tab-patient': 'nav-patient',
                'tab-clinic': 'nav-clinic',
                'tab-predict': 'nav-predict',
                'tab-verify': 'nav-verify',
                'tab-fl': 'nav-fl',
                'tab-blockchain': 'nav-blockchain'
            }[tabId];
            const activeNavEl = document.getElementById(activeNav);
            if (activeNavEl) {
                activeNavEl.classList.add('border-[#0381FE]', 'text-blue-400');
                activeNavEl.classList.remove('border-transparent', 'text-slate-400');
            }

            if (tabId === 'tab-predict') { loadAvailableScreeningModels(); checkDoctorModelUpdateNotification(); }
            if (tabId === 'tab-doctor') checkDoctorModelUpdateNotification();
            if (tabId === 'tab-doctor-edge-fl') { fetchDoctorEdgeFLInfo(); fetchBlockchainStatus(); checkDoctorModelUpdateNotification(); fetchCmoPendingUpdates(); loadHospitalDatasetEligibilityStats('hospital-dataset-stats'); loadDoctorPendingReports(); loadHospitalModelHistory(); }

            if (tabId === 'tab-patient') { fetchPatientRecords(); loadPatientProfile(); loadPatientReports(); loadPatientConsent(); }
            if (tabId === 'tab-clinic' && typeof window.refreshClinicWorkspace === 'function') { window.refreshClinicWorkspace(); }
            if (tabId === 'tab-fl') { fetchFLStatus(); loadAdminHospitalPanel(); refreshActiveFLJob(); loadReconciliationSummary(); }
            if (tabId === 'tab-fl') fetchBlockchainStatus();
            if (tabId === 'tab-blockchain') { fetchBlocks(); fetchBlockchainStatus(); }
            return true;
        }

        async function verifyDoctorOnChain() {
            const btn = document.getElementById('btn-verify-doctor-gate');
            const banner = document.getElementById('doctor-gate-status-text');
            const contractInfo = document.getElementById('doctor-gate-contract-info');
            if (btn) {
                btn.disabled = true;
                btn.textContent = 'Verifying…';
            }
            try {
                const res = await apiFetch(`${API_BASE}/api/doctor/verify-credentials`);
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'Verification check failed');

                if (banner) {
                    if (!data.on_live_evm) {
                        banner.textContent = 'Live registry unavailable';
                        banner.className = 'text-amber-400 font-medium';
                    } else if (data.is_verified_on_chain && data.hospital_registered_on_chain) {
                        banner.textContent = 'Verified on registry';
                        banner.className = 'text-emerald-400 font-medium';
                    } else {
                        banner.textContent = 'Unverified';
                        banner.className = 'text-rose-400 font-medium';
                    }
                }
                if (contractInfo && data.contract_address) {
                    contractInfo.textContent = `Contract: ${data.contract_address}`;
                }
                const hashEl = document.getElementById('gate-doctor-hash');
                if (hashEl && data.doctor_hash) hashEl.textContent = data.doctor_hash;
            } catch (err) {
                if (banner) {
                    banner.textContent = err.message || 'Verification failed';
                    banner.className = 'text-rose-400 font-medium';
                }
            } finally {
                if (btn) {
                    btn.disabled = false;
                    btn.textContent = 'Re-verify Identity';
                }
            }
        }

        async function approveModelByHeadDoctor() {
            const btn = document.getElementById('btn-head-doctor-sign');
            const badge = document.getElementById('edge-head-status-badge');
            const sigRow = document.getElementById('edge-head-sig-row');
            const sigHashEl = document.getElementById('edge-head-sig-hash');
            const btnPush = document.getElementById('btn-push-edge');
            const btnPushText = document.getElementById('btn-push-edge-text');
            const term = document.getElementById('edge-training-terminal');

            if (btn) {
                btn.disabled = true;
                btn.innerHTML = '<span>Signing Clinical Model…</span>';
            }

            const appendLog = (msg, cls = 'text-slate-300') => {
                if (!term) return;
                const d = document.createElement('div');
                d.className = cls;
                d.textContent = msg;
                term.appendChild(d);
                term.scrollTop = term.scrollHeight;
            };

            try {
                const updateHash = document.getElementById('edge-model-hash')?.textContent.trim();
                const res = await apiFetch(`${API_BASE}/api/doctor/approve-edge-update`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ update_hash: updateHash })
                });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'Head Doctor approval failed');

                if (badge) {
                    badge.textContent = '🟢 Approved & Signed by Head Doctor';
                    badge.className = 'text-[10px] font-bold px-2.5 py-0.5 rounded-full bg-emerald-950 text-emerald-400 border border-emerald-800';
                }
                if (sigRow) sigRow.classList.remove('hidden');
                if (sigHashEl) sigHashEl.textContent = data.head_doctor_signature_hash;

                if (btnPush) btnPush.disabled = false;
                if (btnPushText) btnPushText.textContent = '🚀 Push Verified Model Update to Central Server & Blockchain';

                appendLog(`[Clinical Audit Gate] Model update verified and signed by Head Doctor (${data.head_doctor_name})`, 'text-emerald-400 font-bold');
                appendLog(`[CMO Signature Hash] ${data.head_doctor_signature_hash}`, 'text-purple-300 font-mono');
                appendLog('[Ready] Model update is cryptographically cleared for Central Server multi-hospital FedAvg.', 'text-blue-300');

                alert(`✅ Head Doctor Sign-Off Complete!\n\nReviewing CMO: ${data.head_doctor_name}\nSignature Hash: ${data.head_doctor_signature_hash}\nClinical Status: APPROVED\n\nThe local model update is now unlocked to push to the Central Server.`);
            } catch (err) {
                alert("Approval failed: " + err.message);
            } finally {
                if (btn) {
                    btn.disabled = false;
                    btn.innerHTML = '<span>👨‍⚕️ Head Doctor Clinical Sign-Off & Cryptographic Seal</span>';
                }
            }
        }

        function applyRoleAccess(user) {
            if (!user || !ROLE_TABS[user.role]) throw new Error('The signed-in account has no valid portal role.');
            currentUser = user;
            const allowed = new Set(ROLE_TABS[user.role]);
            ['tab-doctor', 'tab-doctor-edge-fl', 'tab-patient', 'tab-clinic', 'tab-predict', 'tab-verify', 'tab-fl', 'tab-blockchain'].forEach(tabId => {
                const isAllowed = allowed.has(tabId);
                const panel = document.getElementById(tabId);
                const nav = document.getElementById('nav-' + tabId.slice(4));
                if (panel) {
                    panel.classList.toggle('hidden', !isAllowed);
                    panel.style.display = isAllowed ? '' : 'none';
                }
                if (nav) {
                    nav.classList.toggle('hidden', !isAllowed);
                    nav.style.display = isAllowed ? '' : 'none';
                }
            });
            const signedInUserEl = document.getElementById('signed-in-user');
            if (signedInUserEl) {
                signedInUserEl.textContent = `${user.name} · ${user.specialty || user.role} (${user.hospital_name || 'Network'})`;
            }

            // Populate Doctor On-Chain Verification Gate and Hospital Silo details
            if (user.role === 'doctor') {
                const gName = document.getElementById('gate-doctor-name');
                const gSpec = document.getElementById('gate-doctor-specialty');
                const gHosp = document.getElementById('gate-hospital-name');
                const gHospId = document.getElementById('gate-hospital-id');
                const gLic = document.getElementById('gate-doctor-license');
                const gHash = document.getElementById('gate-doctor-hash');
                const mDoc = document.getElementById('modal-doc-info');
                const mLic = document.getElementById('modal-doc-license');
                const mHosp = document.getElementById('modal-hospital-name');
                const eHosp = document.getElementById('edge-hosp-name');
                const cmoName = document.getElementById('edge-head-cmo-name');

                if (gName) gName.textContent = user.name;
                if (gSpec) gSpec.textContent = user.specialty || 'General Medicine';
                if (gHosp) gHosp.textContent = user.hospital_name || 'Hospital Silo';
                if (gHospId) gHospId.textContent = `Node: ${user.hospital_id || 'HOSP-METRO-01'}`;
                if (gLic) gLic.textContent = user.license_number || 'License unavailable';
                if (gHash && user.doctor_hash) gHash.textContent = user.doctor_hash;
                if (mDoc) mDoc.textContent = `${user.name} (${user.specialty || 'General Medicine'})`;
                if (mLic) mLic.textContent = `License: ${user.license_number || 'License unavailable'}`;
                if (mHosp) mHosp.value = user.hospital_name || 'Assigned Hospital';
                if (eHosp) eHosp.textContent = user.hospital_name || 'Hospital Silo';
                if (cmoName) {
                    cmoName.textContent = user.is_head_doctor ? `${user.name} (Chief Medical Officer)` : 'See hospital directory';
                }
            }

            const overlay = document.getElementById('login-overlay');
            if (overlay) {
                overlay.classList.add('hidden');
                overlay.style.display = 'none';
            }
            showTab(ROLE_DEFAULT_TAB[user.role]);
            if (user.role === 'doctor') verifyDoctorOnChain();
            byId('site-review').classList.toggle('hidden', !user.site_enrollment);
            byId('patient-invites').classList.toggle('hidden', user.role !== 'admin' || !user.site_enrollment);
            if (user.role === 'admin') fetchDbStatus();
        }

        function loadRoleDashboard(user) {
            if (user.role === 'doctor') { fetchRecords(); fetchDoctorPatients(); fetchDoctorEdgeFLInfo(); fetchCmoPendingUpdates(); }


        }

        async function signOut() {
            try {
                const response = await apiFetch(`${API_BASE}/api/auth/logout`, { method: 'POST' });
                if (!response.ok && response.status !== 401) throw Error();
            } catch {
                alert('Sign-out could not be confirmed. Reconnect and retry before leaving this device.');
                return;
            }
            currentUser = null;
            try { sessionStorage.removeItem('securehealth_token'); } catch { /* Storage may be disabled. */ }
            window.location.reload();
        }


        // ==========================================
        // DOCTOR EDGE FEDERATED LEARNING FUNCTIONS
        // ==========================================
        function updateEpsilonPreview() {
            const epsEl = document.getElementById('edge-dp-epsilon');
            if (!epsEl) return;
            const eps = parseFloat(epsEl.value) || 1.0;
            document.getElementById('dp-epsilon-display').textContent = `ε = ${eps.toFixed(1)}`;
            const delta = 1e-5;
            const sensitivity = 0.05;
            const sigma = Math.sqrt(2.0 * Math.log(1.25 / delta)) * (sensitivity / eps);
            const sigmaEl = document.getElementById('edge-noise-sigma');
            if (sigmaEl) sigmaEl.value = sigma.toFixed(4);
        }

        async function fetchDoctorEdgeFLInfo() {
            try {
                const res = await apiFetch(`${API_BASE}/api/doctor/fl-edge-info`);
                const data = await res.json();
                if (!res.ok || !data.success) return;
                const hospEl = document.getElementById('edge-hosp-name');
                const nodeEl = document.getElementById('edge-node-id');
                const countEl = document.getElementById('edge-records-count');
                if (hospEl) hospEl.textContent = data.hospital_name;
                if (nodeEl) nodeEl.textContent = `Edge Node: ${data.node_id}`;
                if (countEl) countEl.textContent = `${data.local_records_count} Records`;

                if (data.last_update) {
                    displayEdgeTrainingResult(data.last_update);
                }
            } catch (err) {
                console.log("Could not fetch doctor edge info:", err);
            }
        }

        function displayEdgeTrainingResult(res) {
            if (!res) return;
            const lossEl = document.getElementById('edge-metric-loss');
            const accEl = document.getElementById('edge-metric-acc');
            const sampEl = document.getElementById('edge-metric-samples');
            const hashEl = document.getElementById('edge-model-hash');
            const btnPush = document.getElementById('btn-push-edge');
            const btnPushText = document.getElementById('btn-push-edge-text');
            const pill = document.getElementById('edge-status-pill');
            const headBadge = document.getElementById('edge-head-status-badge');
            const headBtn = document.getElementById('btn-head-doctor-sign');
            const headCmo = document.getElementById('edge-head-cmo-name');
            const sigRow = document.getElementById('edge-head-sig-row');
            const sigHash = document.getElementById('edge-head-sig-hash');

            if (lossEl) lossEl.textContent = res.local_loss ?? '--';
            if (accEl) accEl.textContent = res.local_accuracy != null ? `${res.local_accuracy}%` : '--';
            if (sampEl) sampEl.textContent = res.samples_count ?? '--';
            if (hashEl) hashEl.textContent = res.update_hash;
            if (headCmo && res.head_doctor_name) headCmo.textContent = res.head_doctor_name;

            const isApproved = res.approval_status === 'APPROVED_BY_HEAD_DOCTOR' || res.is_head_doctor_approved;

            if (headBadge) {
                if (isApproved) {
                    headBadge.textContent = '🟢 Approved by CMO';
                    headBadge.className = 'text-[10px] font-bold px-2.5 py-0.5 rounded-full bg-emerald-950 text-emerald-400 border border-emerald-800';
                    if (sigRow) sigRow.classList.remove('hidden');
                    if (sigHash && res.head_doctor_signature_hash) sigHash.textContent = res.head_doctor_signature_hash;
                } else {
                    headBadge.textContent = '⚠️ Awaiting CMO Sign-Off';
                    headBadge.className = 'text-[10px] font-bold px-2.5 py-0.5 rounded-full bg-amber-950 text-amber-400 border border-amber-800';
                    if (sigRow) sigRow.classList.add('hidden');
                }
            }

            if (headBtn) {
                headBtn.disabled = isApproved;
                if (isApproved) {
                    headBtn.textContent = '✅ Head Doctor Clinical Audit Signed';
                } else {
                    headBtn.textContent = '👨‍⚕️ Head Doctor Clinical Sign-Off & Cryptographic Seal';
                }
            }

            if (pill) {
                if (res.status === 'COMMITTED_TO_BLOCKCHAIN') {
                    pill.textContent = 'Anchored on Chain';
                    pill.className = 'text-xs font-semibold bg-emerald-950 text-emerald-400 border border-emerald-800 px-2.5 py-1 rounded-lg';
                    if (btnPush) btnPush.disabled = true;
                    if (btnPushText) btnPushText.textContent = '✅ Update Mined on Ethereum Blockchain';
                    if (res.tx_hash) {
                        const receiptEl = document.getElementById('edge-blockchain-receipt');
                        if (receiptEl) receiptEl.classList.remove('hidden');
                        const blockEl = document.getElementById('edge-receipt-block');
                        const txEl = document.getElementById('edge-receipt-tx');
                        if (blockEl) blockEl.textContent = `Block #${res.block_number || '--'}`;
                        if (txEl) txEl.textContent = res.tx_hash;
                    }
                } else if (isApproved) {
                    pill.textContent = 'Approved by CMO · Ready to Push';
                    pill.className = 'text-xs font-semibold bg-emerald-950 text-emerald-400 border border-emerald-800 px-2.5 py-1 rounded-lg';
                    if (btnPush) btnPush.disabled = false;
                    if (btnPushText) btnPushText.textContent = '🚀 Push Verified Model Update to Central Server & Blockchain';
                } else {
                    pill.textContent = 'Awaiting Head Doctor Review';
                    pill.className = 'text-xs font-semibold bg-amber-950 text-amber-400 border border-amber-800 px-2.5 py-1 rounded-lg';
                    if (btnPush) btnPush.disabled = true;
                    if (btnPushText) btnPushText.textContent = '🔒 Push Locked: Awaiting Head Doctor Approval';
                }
            }
        }

        async function runDoctorLocalTraining() {
            const btn = document.getElementById('btn-train-edge');
            const term = document.getElementById('edge-training-terminal');
            if (btn) {
                btn.disabled = true;
                btn.textContent = 'Training on Edge Node…';
            }
            if (term) term.replaceChildren();

            const appendLog = (msg, cls = 'text-slate-300') => {
                if (!term) return;
                const d = document.createElement('div');
                d.className = cls;
                d.textContent = msg;
                term.appendChild(d);
                term.scrollTop = term.scrollHeight;
            };

            appendLog('[1/4] Extracting local hospital patient vitals from secure database...', 'text-blue-400');
            appendLog('[*] Zero-knowledge rule active: Raw EHR records are locked to this node.', 'text-slate-400');

            const epochs = parseInt(document.getElementById('edge-epochs')?.value) || 5;
            const epsilon = parseFloat(document.getElementById('edge-dp-epsilon')?.value) || 1.0;

            try {
                const res = await apiFetch(`${API_BASE}/api/doctor/train-local-model`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ epochs, epsilon })
                });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'Local training failed');

                appendLog(`[1/4] Extracted ${data.result.custom_records_count || 1} entered patient record(s) directly from hospital database.`, 'text-blue-300 font-bold');
                appendLog(`[*] Active local training batch: ${data.result.samples_count} patient vitals vectors (Age, BP, Chol, MaxHR, FBS, Angina).`, 'text-slate-300');
                appendLog(`[2/4] Executing ${epochs} local epochs with Cross-Entropy Loss & Adam Optimizer...`, 'text-blue-400');
                appendLog(`[3/4] Gradient clipping applied (C = 1.0). Injected Gaussian DP Noise (ε = ${epsilon}, σ = ${data.result.noise_scale_sigma})...`, 'text-purple-400');
                appendLog(`[4/4] Local Training Complete! Loss: ${data.result.local_loss} · Accuracy: ${data.result.local_accuracy}%`, 'text-emerald-400');
                appendLog(`[Hash] Cryptographic Model Update Hash: ${data.result.update_hash}`, 'text-amber-300');
                appendLog('[Ready] Update package is sealed and ready to push to central aggregator.', 'text-emerald-400');

                displayEdgeTrainingResult(data.result);
            } catch (err) {
                appendLog(`[Error] Training failed: ${err.message}`, 'text-rose-400');
            } finally {
                if (btn) {
                    btn.disabled = false;
                    btn.textContent = '⚡ Train Local Model & Apply Differential Privacy';
                }
            }
        }

        async function pushDoctorModelUpdate() {
            const btn = document.getElementById('btn-push-edge');
            const term = document.getElementById('edge-training-terminal');
            if (btn) {
                btn.disabled = true;
                btn.textContent = 'Anchoring on Blockchain…';
            }

            const appendLog = (msg, cls = 'text-slate-300') => {
                if (!term) return;
                const d = document.createElement('div');
                d.className = cls;
                d.textContent = msg;
                term.appendChild(d);
                term.scrollTop = term.scrollHeight;
            };

            const updateHash = document.getElementById('edge-model-hash')?.textContent.trim();

            try {
                // Phase 16B/16C: Legacy hash-only push removed — show authoritative pending approval queue!
                const res = await apiFetch(`${API_BASE}/api/lifecycle/pending-approvals`);
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'Could not query approval queue');
                const pending = (data.pending || []).filter(u => !updateHash || u.ciphertext_hash === updateHash);
                appendLog('[Lifecycle] Legacy hash-only push is disabled. Updates submit ONLY after independent CMO ECDSA approval via the genuine mTLS Flower client.', 'text-amber-300');
                appendLog(`[Lifecycle] Pending independent CMO approvals for your hospital: ${(data.pending || []).length}`, 'text-blue-300');
                if (pending.length) {
                    appendLog(`[Lifecycle] Active update ${pending[0].update_id} state=${pending[0].state} expires=${pending[0].expires_at}`, 'text-emerald-400');
                }
                const pill = document.getElementById('edge-status-pill');
                if (pill) {
                    pill.textContent = 'AWAITING CMO / mTLS';
                    pill.className = 'text-xs px-2.5 py-1 rounded-full bg-amber-950 text-amber-300 border border-amber-800';
                }
            } catch (err) {
                appendLog(`[Error] Push to ledger failed: ${err.message}`, 'text-rose-400');
            } finally {
                if (btn) {
                    btn.disabled = false;
                    btn.textContent = '🚀 Push Model Update to Central Server & Blockchain';
                }
            }
        }

        // Fetch and display EHR records
        async function fetchPatientRecords() {
            const status = document.getElementById('patient-records-status');
            const container = document.getElementById('patient-records-container');
            status.textContent = 'Loading your private records…';
            container.replaceChildren();
            try {
                const response = await apiFetch(`${API_BASE}/api/ehr/list`);
                const data = await response.json();
                if (!response.ok) throw new Error(data.message || 'Could not load your records');
                const records = Array.isArray(data.records) ? data.records.sort(newestRecord) : [];
                status.textContent = records.length
                    ? `${records.length} ${records.length === 1 ? "record" : "records"} · Latest entry ${recordDate(records[0].created_at)}`
                    : 'No records are linked to your account yet. Your doctor can add a record after your visit.';

                records.forEach(record => {
                    const card = document.createElement('article');
                    card.className = 'bg-[#121A2D] border border-[#1E2C48] rounded-3xl p-5 shadow space-y-3';

                    const title = document.createElement('h3');
                    title.className = 'text-lg font-bold text-white';
                    title.textContent = record.diagnosis || 'Clinical record';
                    card.appendChild(title);

                    const meta = document.createElement('p');
                    meta.className = 'text-xs text-slate-400';
                    meta.textContent = `Record ${record.record_uuid} · ${recordDate(record.created_at, true)}`;
                    card.appendChild(meta);
                    const sync = document.createElement('p');
                    sync.className = 'text-xs text-slate-400';
                    sync.textContent = ehrAnchorLabel(record);
                    card.appendChild(sync);

                    const clinician = document.createElement('p');
                    clinician.className = 'text-sm text-slate-300';
                    clinician.textContent = `Doctor: ${record.doctor_name || 'Not specified'} · Hospital: ${record.hospital_name || 'Not specified'}`;
                    card.appendChild(clinician);

                    const metrics = document.createElement('dl');
                    metrics.className = 'grid grid-cols-2 gap-2 border-t border-slate-800 pt-3 text-xs';
                    const labels = { age: 'Age', resting_bp: 'Resting BP (mm Hg)', cholesterol: 'Cholesterol (mg/dL)', heart_rate: 'Heart rate (bpm)', max_hr: 'Maximum heart rate (bpm)', blood_glucose: 'Blood glucose (mg/dL)', oxygen_saturation: 'Oxygen saturation (%)' };
                    Object.entries(record.clinical_metrics || {}).forEach(([key, value]) => {
                        const item = document.createElement('div');
                        const label = document.createElement('dt');
                        label.className = 'text-slate-500';
                        label.textContent = labels[key] || observationName(key);
                        const reading = document.createElement('dd');
                        reading.className = 'text-slate-200';
                        reading.textContent = observationValue(key, value);
                        item.append(label, reading);
                        metrics.appendChild(item);
                    });
                    card.appendChild(metrics);

                    const result = document.createElement('p');
                    result.className = 'text-sm text-slate-300';
                    result.setAttribute('role', 'status');
                    card.appendChild(result);

                    const actions = document.createElement('div');
                    actions.className = 'flex flex-wrap gap-2';
                    const verifyButton = document.createElement('button');
                    verifyButton.className = 'px-3.5 py-2 rounded-xl bg-[#0381FE] hover:bg-blue-600 text-sm font-semibold text-white shadow transition';
                    verifyButton.textContent = 'Verify my record';
                    verifyButton.addEventListener('click', () => verifyPatientRecord(record.record_uuid, result));
                    actions.appendChild(verifyButton);

                    if (record.qr_code_url) {
                        const qrButton = document.createElement('button');
                        qrButton.className = 'px-3.5 py-2 rounded-xl bg-[#0D1524] hover:bg-slate-800 text-sm text-blue-300 border border-[#1E2C48] transition';
                        qrButton.textContent = 'View QR code';
                        qrButton.addEventListener('click', () => viewQRCode(record.qr_code_url, record.record_uuid));
                        actions.appendChild(qrButton);
                    }
                    const fhirButton = document.createElement('button');
                    fhirButton.className = 'px-3.5 py-2 rounded-xl bg-[#0D1524] hover:bg-slate-800 text-sm text-emerald-300 border border-[#1E2C48] transition';
                    fhirButton.textContent = 'Export FHIR R4';
                    fhirButton.addEventListener('click', () => exportRecordFhir(record.record_uuid, result));
                    actions.appendChild(fhirButton);
                    card.appendChild(actions);
                    container.appendChild(card);
                });
            } catch (error) {
                status.textContent = error.message || 'Could not load your records.';
                container.replaceChildren();
            }
        }

        async function verifyPatientRecord(recordUuid, resultElement) {
            resultElement.textContent = 'Checking the sealed record…';
            try {
                const response = await apiFetch(`${API_BASE}/api/verify/record`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ record_uuid: recordUuid })
                });
                const data = await response.json();
                if (!response.ok || !data.success) throw new Error(data.message || 'Verification was denied');
                if (data.is_authentic) {
                    resultElement.textContent = 'Verified: record contents match the sealed hash.';
                    resultElement.className = 'text-sm text-emerald-400';
                } else if (data.blockchain_details && data.blockchain_details.exists === false) {
                    resultElement.textContent = data.status === 'UNCONFIRMED' ? 'Anchor unconfirmed. Try again later.' : 'Local only (unanchored)';
                    resultElement.className = 'text-sm text-amber-400';
                } else {
                    resultElement.textContent = 'Alert: record contents do not match the sealed hash.';
                    resultElement.className = 'text-sm text-rose-400';
                }
            } catch (error) {
                resultElement.textContent = error.message || 'Verification failed.';
                resultElement.className = 'text-sm text-rose-400';
            }
        }

        async function fetchRecords() {
            try {
                const res = await apiFetch(`${API_BASE}/api/ehr/list`);
                const data = await res.json();
                const tbody = document.getElementById('records-table-body');
                tbody.innerHTML = "";

                if (!res.ok || !Array.isArray(data.records)) throw Error();
                _cachedDoctorRecords = Object.create(null);
                data.records.forEach(r => {
                    _cachedDoctorRecords[r.record_uuid] = r;
                    const anchor = ehrAnchorLabel(r);
                    const metrics = r.clinical_metrics || {};
                    const vitalSummary = Object.entries(metrics).map(([key, value]) => `${escTxt(observationName(key))}: ${escTxt(observationValue(key, value))}`).join(' · ') || 'No observations recorded';
                    const tr = document.createElement('tr');
                    tr.className = "hover:bg-slate-800/40 transition";
                    tr.innerHTML = `
                        <td class="px-4 py-3 font-mono font-semibold text-blue-400">${escTxt(r.record_uuid)}</td>
                        <td class="px-4 py-3 font-medium text-white">${escTxt(r.patient_name || 'Patient')}</td>
                        <td class="px-4 py-3 text-xs">
                            <span class="text-white font-semibold block">${escTxt(r.doctor_name || 'Doctor')}</span>
                            <span class="text-blue-400 text-[11px] block">${escTxt(r.doctor_specialty || 'General Medicine')} · ${escTxt(r.hospital_name || '')}</span>
                        </td>
                        <td class="px-4 py-3 text-xs text-slate-200">${escTxt(r.diagnosis)}</td>
                        <td class="px-4 py-3 text-xs text-slate-300">${vitalSummary}</td>
                        <td class="px-4 py-3 text-xs text-slate-400">${escTxt(recordDate(r.created_at, true))}</td>
                        <td class="px-4 py-3">
                            <span class="inline-flex items-center gap-1 text-xs font-semibold px-2 py-0.5 rounded-full border ${anchor === 'Anchored' ? 'bg-emerald-950 text-emerald-400 border-emerald-800' : 'bg-amber-950 text-amber-400 border-amber-800'}">
                                ${anchor}
                            </span>
                        </td>
                        <td class="px-4 py-3 text-right space-x-1.5 whitespace-nowrap">
                            <button data-click="openEditEhrModal1" data-arg0="${escTxt(r.record_uuid)}" class="text-xs bg-slate-900 hover:bg-slate-800 text-slate-200 px-2 py-1 rounded border border-slate-700">Edit</button>
                            <button data-click="openEhrHistoryModal1" data-arg0="${escTxt(r.record_uuid)}" class="text-xs bg-slate-900 hover:bg-slate-800 text-slate-300 px-2 py-1 rounded border border-slate-700">History</button>
                            <button data-click="openPatientDocsModal1" data-arg0="${escTxt(r.patient_name || 'Patient')}" data-arg1="${Number(r.patient_id)}" class="text-xs bg-slate-900 hover:bg-slate-800 text-emerald-300 px-2 py-1 rounded border border-slate-700">Reports</button>
                            <button data-click="exportRecordFhir1" data-arg0="${escTxt(r.record_uuid)}" class="text-xs bg-slate-900 hover:bg-slate-800 text-blue-300 px-2 py-1 rounded border border-slate-700" title="Download HL7 FHIR R4 Bundle JSON">FHIR</button>
                            <button data-click="viewQRCode1" data-arg0="${escTxt(r.qr_code_url || '')}" data-arg1="${escTxt(r.record_uuid)}" class="text-xs bg-[#0D1524] hover:bg-slate-800 text-blue-300 px-2 py-1 rounded border border-[#1E2C48]">QR</button>
                            <button data-click="verifyThisRecord1" data-arg0="${escTxt(r.record_uuid)}" class="text-xs bg-blue-950 hover:bg-blue-900 text-blue-300 px-2 py-1 rounded border border-blue-800">Verify</button>
                        </td>
                    `;
                    tr.dataset.time = String(Date.parse(r.created_at) || 0);
                    const labels = ['Record ID','Patient','Clinician','Diagnosis','Observations','Recorded','Status','Actions'];
                    [...tr.cells].forEach((cell,index) => cell.dataset.label = labels[index]);
                    tbody.appendChild(tr);
                });
                sortEntries();
            } catch (err) {
                byId('record-total').textContent = 'Records unavailable';
                byId('records-table-body').replaceChildren();
                _cachedDoctorRecords = Object.create(null);
                document.getElementById('entry-state').textContent = 'Records unavailable. Refresh to try again.';
            }
        }

        async function fetchDoctorPatients() {
            const select = document.getElementById('modal-patient-id');
            try {
                const response = await apiFetch(`${API_BASE}/api/ehr/patients`);
                const data = await response.json();
                if (!response.ok || !data.success) throw new Error(data.message || 'Could not load patients');
                select.replaceChildren();
                (data.patients || []).forEach(patient => {
                    const option = document.createElement('option');
                    option.value = patient.id;
                    option.textContent = patient.name;
                    select.appendChild(option);
                });
                if (!select.options.length) {
                    const option = document.createElement('option');
                    option.value = '';
                    option.textContent = 'No registered patients at this hospital';
                    select.appendChild(option);
                    select.disabled = true;
                } else select.disabled = false;
            } catch (error) {
                select.replaceChildren();
                const option = document.createElement('option');
                option.value = '';
                option.textContent = error.message || 'Could not load patients';
                select.appendChild(option);
                select.disabled = true;
            }
        }

        // Multi-Disease Risk Screening (Cardiovascular FL Global + Diabetes Framingham Baseline)
        let activeScreeningDisease = 'cardiovascular';
        let screeningModelsCache = null;

        async function loadAvailableScreeningModels() {
            try {
                const res = await apiFetch(`${API_BASE}/api/ai/models`, { cache: 'no-store' });
                const data = await res.json();
                if (!res.ok || !data.success || !Array.isArray(data.models)) return;
                screeningModelsCache = Object.create(null);
                data.models.forEach(m => { screeningModelsCache[m.disease] = m; });
                refreshScreeningModelBadge();
            } catch (e) {
                console.log('Could not load screening models:', e);
            }
        }

        function refreshScreeningModelBadge() {
            const actName = document.getElementById('predict-active-model-name');
            const metricWrap = document.getElementById('predict-active-metric-wrap');
            const actPill = document.getElementById('predict-growth-pill');
            const actDot = document.getElementById('predict-status-dot');
            const btn = document.getElementById('btn-run-predict');
            if (activeScreeningDisease === 'diabetes') {
                const dm = screeningModelsCache?.diabetes;
                if (actName) actName.textContent = dm?.name || 'Diabetes Screening Baseline (Framingham)';
                if (metricWrap) {
                    const auc = dm?.metrics_5fold_cv?.roc_auc;
                    metricWrap.innerHTML = auc != null
                        ? `5-fold CV AUC <strong id="predict-active-acc" class="text-slate-200 font-mono">${escTxt(auc)}</strong>`
                        : `Model <strong id="predict-active-acc" class="text-slate-200 font-mono">${dm?.available ? 'Ready' : 'Unavailable'}</strong>`;
                }
                if (actPill) {
                    actPill.textContent = dm?.available ? 'Non-Federated · Research Only' : 'Unavailable';
                    actPill.className = dm?.available
                        ? 'text-[10px] font-bold text-amber-300 bg-amber-950 px-2.5 py-0.5 rounded border border-amber-800'
                        : 'text-[10px] font-bold text-rose-300 bg-rose-950 px-2.5 py-0.5 rounded border border-rose-800';
                }
                if (actDot) actDot.className = `w-2 h-2 rounded-full ${dm?.available ? 'bg-amber-400' : 'bg-rose-400'}`;
                if (btn) {
                    btn.disabled = dm ? !dm.available : false;
                    btn.textContent = 'Run Diabetes Screening';
                }
            } else {
                const cv = screeningModelsCache?.cardiovascular;
                if (actName) actName.textContent = cv?.name || 'Cardiovascular Risk Screening (FL Global)';
                if (metricWrap) metricWrap.innerHTML = `Held-out accuracy <strong id="predict-active-acc" class="text-slate-200 font-mono">—</strong>`;
                if (actPill) {
                    actPill.textContent = 'Federated · Research Only';
                    actPill.className = 'px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-slate-300 font-mono';
                }
                if (actDot) actDot.className = 'w-2 h-2 rounded-full bg-emerald-400';
                if (btn) {
                    btn.disabled = cv ? !cv.available : false;
                    btn.textContent = 'Run Cardiovascular Screening';
                }
            }
        }

        function selectDiseaseMode(disease) {
            activeScreeningDisease = disease === 'diabetes' ? 'diabetes' : 'cardiovascular';
            const isDm = activeScreeningDisease === 'diabetes';
            document.getElementById('predict-form-cardio')?.classList.toggle('hidden', isDm);
            document.getElementById('predict-form-diabetes')?.classList.toggle('hidden', !isDm);

            const cardioBtn = document.getElementById('btn-disease-cardio');
            const dmBtn = document.getElementById('btn-disease-diabetes');
            if (cardioBtn) {
                cardioBtn.setAttribute('aria-pressed', String(!isDm));
                cardioBtn.className = !isDm
                    ? 'px-3 py-1.5 rounded-lg text-xs font-semibold bg-[#0381FE] text-white transition'
                    : 'px-3 py-1.5 rounded-lg text-xs font-semibold text-slate-400 hover:text-white transition';
            }
            if (dmBtn) {
                dmBtn.setAttribute('aria-pressed', String(isDm));
                dmBtn.className = isDm
                    ? 'px-3 py-1.5 rounded-lg text-xs font-semibold bg-[#0381FE] text-white transition'
                    : 'px-3 py-1.5 rounded-lg text-xs font-semibold text-slate-400 hover:text-white transition';
            }

            // Reset output panel cleanly so results from the other disease are never misread
            const pctEl = document.getElementById('risk-percentage');
            const badge = document.getElementById('risk-badge');
            const factorsBox = document.getElementById('risk-factors-box');
            const list = document.getElementById('recommendations-list');
            if (pctEl) { pctEl.innerText = '--%'; pctEl.className = 'text-5xl font-semibold tracking-tight text-slate-200 font-mono'; }
            if (badge) { badge.innerText = 'Awaiting Input'; badge.className = 'mt-3 inline-block text-xs font-medium px-3 py-1 rounded-full bg-slate-800 text-slate-400 border border-slate-700'; }
            if (factorsBox) factorsBox.classList.add('hidden');
            if (list) {
                list.innerHTML = isDm
                    ? '<li>Enter all 8 Framingham clinical inputs and click Run Diabetes Screening.</li><li>Research baseline only (non-federated, not clinically validated).</li>'
                    : '<li>Enter patient vitals and click Run Cardiovascular Screening.</li><li>Evaluated against the CKKS + DP-SGD global model (research only).</li>';
            }
            refreshScreeningModelBadge();
            if (!isDm) checkDoctorModelUpdateNotification();
        }

        async function runRiskPrediction() {
            const btn = document.getElementById('btn-run-predict');
            const pctEl = document.getElementById('risk-percentage');
            const badge = document.getElementById('risk-badge');
            const list = document.getElementById('recommendations-list');
            const factorsBox = document.getElementById('risk-factors-box');
            const factorsList = document.getElementById('risk-factors-list');
            const factorsTitle = document.getElementById('risk-factors-title');
            const isDm = activeScreeningDisease === 'diabetes';

            const endpoint = isDm ? `${API_BASE}/api/ai/predict-diabetes` : `${API_BASE}/api/ai/predict-risk`;
            const payload = isDm ? {
                male: document.getElementById('dm-male').value,
                age: document.getElementById('dm-age').value,
                currentSmoker: document.getElementById('dm-smoker').value,
                prevalentHyp: document.getElementById('dm-hypertension').value,
                totChol: document.getElementById('dm-chol').value,
                sysBP: document.getElementById('dm-sysbp').value,
                BMI: document.getElementById('dm-bmi').value,
                glucose: document.getElementById('dm-glucose').value,
            } : {
                age: document.getElementById('pred-age').value,
                sex: document.getElementById('pred-sex')?.value,
                resting_bp: document.getElementById('pred-bp').value,
                cholesterol: document.getElementById('pred-chol').value,
                max_hr: document.getElementById('pred-hr').value,
                fbs: document.getElementById('pred-fbs').value,
                angina: document.getElementById('pred-angina').value,
                cp: document.getElementById('pred-cp')?.value,
                restecg: document.getElementById('pred-restecg')?.value,
                oldpeak: document.getElementById('pred-oldpeak')?.value,
            };

            if (btn) {
                btn.disabled = true;
                btn.textContent = 'Running inference…';
            }

            try {
                const res = await apiFetch(endpoint, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload)
                });
                let data = {};
                try {
                    data = await res.json();
                } catch {
                    throw new Error(`Server returned invalid response (HTTP ${res.status})`);
                }
                if (!res.ok || !data.success) {
                    throw new Error(data.message || `Inference failed (HTTP ${res.status})`);
                }

                pctEl.innerText = `${data.risk_probability}%`;
                badge.innerText = data.risk_level;

                if (data.risk_probability >= (isDm ? 70 : 65)) {
                    badge.className = "mt-3 inline-block text-xs font-medium px-3 py-1 rounded-full bg-rose-950 text-rose-400 border border-rose-800";
                    pctEl.className = "text-5xl font-semibold tracking-tight text-rose-400 font-mono";
                } else if (data.risk_probability >= 40) {
                    badge.className = "mt-3 inline-block text-xs font-medium px-3 py-1 rounded-full bg-amber-950 text-amber-400 border border-amber-800";
                    pctEl.className = "text-5xl font-semibold tracking-tight text-amber-400 font-mono";
                } else {
                    badge.className = "mt-3 inline-block text-xs font-medium px-3 py-1 rounded-full bg-emerald-950 text-emerald-400 border border-emerald-800";
                    pctEl.className = "text-5xl font-semibold tracking-tight text-emerald-400 font-mono";
                }

                if (factorsBox && factorsList) {
                    factorsList.innerHTML = '';
                    if (isDm && data.cv_metrics) {
                        if (factorsTitle) factorsTitle.textContent = '5-Fold CV Model Metrics';
                        const m = data.cv_metrics;
                        [
                            ['ROC-AUC', String(m.roc_auc)],
                            ['Sensitivity / Specificity', `${m.sensitivity}% / ${m.specificity}%`],
                            ['Balanced Accuracy', `${m.balanced_accuracy}%`],
                            ['Brier Score', String(m.brier_score)],
                            ['Prevalence (Cohort)', `${m.prevalence_pct}%`],
                            ['Model SHA-256', `${String(data.model_hash || '').slice(0, 18)}…`],
                        ].forEach(([k, v]) => {
                            const row = document.createElement('div');
                            row.className = 'flex items-center justify-between bg-[#0B1120] border border-slate-800/80 rounded-md px-2.5 py-1.5';
                            const nameEl = document.createElement('span');
                            nameEl.className = 'text-slate-300';
                            nameEl.textContent = k;
                            const valEl = document.createElement('span');
                            valEl.className = 'text-slate-200 font-mono text-[11px]';
                            valEl.textContent = v;
                            row.append(nameEl, valEl);
                            factorsList.appendChild(row);
                        });
                        factorsBox.classList.remove('hidden');
                    } else if ((data.top_factors || []).length > 0) {
                        if (factorsTitle) factorsTitle.textContent = 'Top Model Factors';
                        (data.top_factors || []).forEach(f => {
                            const row = document.createElement('div');
                            row.className = 'flex items-center justify-between bg-[#0B1120] border border-slate-800/80 rounded-md px-2.5 py-1.5';
                            const nameEl = document.createElement('span');
                            nameEl.className = 'text-slate-300';
                            nameEl.textContent = f.feature;
                            const valEl = document.createElement('span');
                            valEl.className = f.direction === 'increases' ? 'text-rose-400 font-mono' : 'text-emerald-400 font-mono';
                            valEl.textContent = `${f.impact > 0 ? '+' : ''}${f.impact}`;
                            row.append(nameEl, valEl);
                            factorsList.appendChild(row);
                        });
                        factorsBox.classList.remove('hidden');
                    } else {
                        factorsBox.classList.add('hidden');
                    }
                }

                list.innerHTML = "";
                if (isDm) {
                    const liModel = document.createElement('li');
                    liModel.className = 'text-slate-200 font-medium';
                    liModel.textContent = data.model_source || 'Framingham Balanced Logistic Baseline (Non-Federated, Research Only)';
                    list.appendChild(liModel);
                    (data.clinical_notes || []).forEach(rec => {
                        const li = document.createElement('li');
                        li.textContent = rec;
                        list.appendChild(li);
                    });
                } else {
                    if (data.model) {
                        const liModel = document.createElement('li');
                        liModel.className = 'text-slate-200 font-medium';
                        const cvText = data.cv_accuracy ? `5-fold CV ${data.cv_accuracy}%, AUC ${data.cv_roc_auc}` : `Accuracy ${data.held_out_accuracy}%`;
                        const epsText = data.privacy_epsilon ? `, ε=${data.privacy_epsilon}` : '';
                        liModel.textContent = `${data.model} (${cvText}${epsText}).`;
                        list.appendChild(liModel);
                    }
                    (data.recommendations || []).forEach(rec => {
                        const li = document.createElement('li');
                        li.textContent = rec;
                        list.appendChild(li);
                    });
                    if (data.warning) {
                        const liWarn = document.createElement('li');
                        liWarn.className = 'text-slate-500';
                        liWarn.textContent = data.warning;
                        list.appendChild(liWarn);
                    }
                }
            } catch (err) {
                pctEl.innerText = '--%';
                pctEl.className = "text-5xl font-semibold tracking-tight text-slate-500 font-mono";
                badge.innerText = "Error";
                badge.className = "mt-3 inline-block text-xs font-medium px-3 py-1 rounded-full bg-rose-950 text-rose-400 border border-rose-800";
                if (factorsBox) factorsBox.classList.add('hidden');
                list.innerHTML = "";
                const liErr = document.createElement('li');
                liErr.className = 'text-rose-400';
                liErr.textContent = err.message || 'Unable to run risk inference.';
                list.appendChild(liErr);
            } finally {
                if (btn) {
                    btn.disabled = false;
                    btn.textContent = isDm ? 'Run Diabetes Screening' : 'Run Cardiovascular Screening';
                }
            }
        }

        // Verify Record Authenticity
        async function verifyRecordAuthenticity(uuidToVerify) {
            const uuid = uuidToVerify || document.getElementById('verify-uuid').value;
            document.getElementById('verify-uuid').value = uuid;

            try {
                const res = await apiFetch(`${API_BASE}/api/verify/record`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ record_uuid: uuid })
                });
                const data = await res.json();
                const icon = document.getElementById('verify-status-icon');
                const title = document.getElementById('verify-status-title');
                const desc = document.getElementById('verify-status-desc');
                const container = document.getElementById('verify-badge-container');

                document.getElementById('verify-chain-hash').innerText = data.stored_hash || '--';
                document.getElementById('verify-computed-hash').innerText = data.recomputed_hash || '--';
                const serverTs = (data.blockchain_details && data.blockchain_details.timestamp) || data.created_at || '--';
                document.getElementById('verify-timestamp').innerText = `Ledger timestamp: ${serverTs}`;

                if (['UNANCHORED', 'UNCONFIRMED'].includes(data.status)) {
                    icon.innerText = '–';
                    title.innerText = data.status === 'UNANCHORED' ? 'Local only (unanchored)' : 'Anchor unconfirmed';
                    title.className = 'text-lg font-bold text-amber-400';
                    desc.innerText = 'No blockchain verification is available for this version.';
                    container.className = 'p-6 rounded-xl bg-amber-950 border border-amber-800 text-center space-y-3';
                } else if (data.is_authentic) {
                    icon.innerText = "OK";
                    title.innerText = "VERIFIED AUTHENTIC";
                    title.className = "text-lg font-bold text-emerald-400";
                    const modeLabel = (data.blockchain_details && data.blockchain_details.verification_engine) || 'Ledger';
                    desc.innerText = `SHA-256 hash matches sealed value (${modeLabel}, Block #${data.block_number ?? '--'}).`;
                    container.className = "p-6 rounded-xl bg-emerald-950/40 border border-emerald-600 text-center space-y-3";
                } else {
                    icon.innerText = "!";
                    title.innerText = "INTEGRITY CHECK FAILED";
                    title.className = "text-lg font-bold text-rose-500";
                    desc.innerText = data.message || "Hash mismatch detected! The record contents differ from the sealed value.";
                    container.className = "p-6 rounded-xl bg-rose-950/60 border border-rose-600 text-center space-y-3";
                }
            } catch (err) {
                alert("Verification check failed: " + err);
            }
        }

        function verifyThisRecord(uuid) {
            showTab('tab-verify');
            verifyRecordAuthenticity(uuid);
        }

        // Trigger Federated Learning Round
        async function fetchBlockchainStatus() {
            try {
                const res = await apiFetch(`${API_BASE}/api/blockchain/status`);
                const data = await res.json();
                if (!res.ok || !data.success) return;

                const textEl = document.getElementById('blockchain-status-text');
                const dotEl = document.getElementById('blockchain-status-dot');
                showLedgerNetwork(data);
                const bcGanacheEl = document.getElementById('bc-ganache-status');
                const bcTotalBlocks = document.getElementById('bc-total-blocks');
                const bcContractAddr = document.getElementById('bc-contract-addr');

                if (data.is_live_ganache) {
                    if (textEl) textEl.textContent = `Chain #${data.latest_block_number}`;
                    if (dotEl) dotEl.className = 'w-1.5 h-1.5 rounded-full bg-emerald-400';
                    if (bcGanacheEl) {
                        bcGanacheEl.textContent = `Synced (Block #${data.latest_block_number})`;
                        bcGanacheEl.className = 'text-xs font-semibold text-emerald-400 block mt-2';
                    }
                } else {
                    if (textEl) textEl.textContent = 'Local Ledger';
                    if (dotEl) dotEl.className = 'w-1.5 h-1.5 rounded-full bg-slate-400';
                    if (bcGanacheEl) {
                        bcGanacheEl.textContent = 'Local Fallback Ledger';
                        bcGanacheEl.className = 'text-xs font-semibold text-slate-300 block mt-2';
                    }
                }
                if (bcTotalBlocks && data.latest_block_number != null) {
                    bcTotalBlocks.textContent = String(data.latest_block_number + 1);
                }
                if (bcContractAddr && data.contract_address) {
                    bcContractAddr.textContent = data.contract_address;
                }
            } catch (e) {
                console.log("Could not fetch blockchain status:", e);
            }
        }

        function formatAccuracy(value) {
            return Number.isFinite(value) ? value + '%' : '—';
        }

        async function loadPlatformChecks() {
            const panel = document.getElementById('platform-checks');
            const badge = document.getElementById('fl-global-sync-badge');
            badge.className = 'text-xs font-semibold text-slate-300';
            try {
                const res = await apiFetch(API_BASE + '/api/readiness', {cache: 'no-store'});
                const info = await res.json();
                if (![200, 503].includes(res.status) || typeof info.ready !== 'boolean') throw Error();
                renderServiceChecks(info);
                badge.textContent = info.global_model_hash_valid ? 'Local model check passed' : 'Global screening paused';
                return info.global_model_hash_valid === true;
            } catch {
                panel.textContent = 'Checks unavailable. Refresh to retry.';
                byId('last-checked').textContent = '';
                badge.textContent = 'Model status unknown';
                return false;
            }
        }

        async function fetchFLStatus() {
            try {
                const [response, modelOK] = await Promise.all([apiFetch(`${API_BASE}/api/fl/status`), loadPlatformChecks()]);
                const data = await response.json();
                if (!response.ok || !data.success) throw new Error(data.message || 'Could not load FL status');
                const state = data.fl_state || {};
                document.getElementById('fl-rounds-count').textContent = state.total_rounds ?? 0;
                document.getElementById('fl-accuracy').textContent = modelOK ? formatAccuracy(state.current_accuracy) : '—';

                // Update Active Global Model Card
                const gModel = state.latest_global_model || {};
                const gRoundEl = document.getElementById('fl-global-round-num');
                const gAccEl = document.getElementById('fl-global-acc-val');
                const gHashEl = document.getElementById('fl-global-hash-val');
                if (gRoundEl) gRoundEl.textContent = `Round #${gModel.round ?? state.total_rounds ?? 0}`;
                if (gAccEl) gAccEl.textContent = modelOK ? formatAccuracy(gModel.accuracy ?? state.current_accuracy) : '—';
                if (gHashEl) gHashEl.textContent = gModel.global_hash || state.last_global_hash || '—';

                // Fetch and render Incoming Hospital Updates & Verification Gate
                await renderIncomingHospitalUpdates();

                const terminal = document.getElementById('fl-log-terminal');
                terminal.replaceChildren();
                (state.history || []).slice().reverse().slice(0, 3).forEach(round => {
                    appendFLLog(`Round ${round.round} · global model hash: ${round.global_model_hash || '—'} (Ethereum Block: #${round.global_ledger_block || '--'})`, 'text-blue-300');
                    (round.node_updates || []).forEach(node => appendFLLog(`  ${node.hospital} · update hash: ${node.update_hash || '—'} · holdout acc: ${node.local_accuracy || '--'}%`, 'text-slate-400'));
                });
                if (!state.history?.length) appendFLLog('[*] Central Server Ready. Review verified incoming updates above and click "Run FedAvg & Broadcast Global Model".', 'text-blue-400');
            } catch (error) {
                appendFLLog(`Could not load FL status: ${error.message || error}`, 'text-rose-400');
            }
        }

        async function renderIncomingHospitalUpdates() {
            try {
                const res = await apiFetch(`${API_BASE}/api/fl/incoming-updates`);
                const data = await res.json();
                if (!res.ok || !data.success) return;
                const container = document.getElementById('fl-incoming-updates-container');
                if (!container) return;
                container.replaceChildren();

                const updates = data.incoming_updates || [];
                updates.forEach(u => {
                    const card = document.createElement('div');
                    card.className = "bg-[#0D1524] p-4 rounded-3xl border border-[#1E2C48] space-y-3 shadow-md hover:border-blue-600/40 transition";
                    card.innerHTML = `
                        <div class="flex items-center justify-between border-b border-slate-800/80 pb-2.5">
                            <div>
                                <span class="font-bold text-white text-sm block">${u.hospital}</span>
                                <span class="text-[11px] text-slate-500 font-mono">${u.node_id || u.hospital_id}</span>
                            </div>
                            <span class="text-[11px] font-bold px-2.5 py-0.5 rounded-full ${u.is_verified ? 'bg-emerald-950 text-emerald-400 border border-emerald-800' : 'bg-rose-950 text-rose-400 border border-rose-800'}">
                                ${u.is_verified ? '🟢 VERIFIED AUTHENTIC' : '🔴 UNVERIFIED'}
                            </span>
                        </div>

                        <!-- 4-Point On-Chain Verification Checklist (actual API booleans — never hardcoded!) -->
                        <div class="bg-[#121A2D] p-3 rounded-2xl border border-slate-800/80 space-y-2 text-xs">
                            <span class="text-[10px] uppercase font-bold text-slate-400 tracking-wider block border-b border-slate-800/60 pb-1">
                                Central Server 4-Point Blockchain Checklist:
                            </span>
                            <div class="space-y-1.5 text-[11px]">
                                <div class="flex items-center justify-between">
                                    <span class="text-slate-400">Hospital Registered on Chain:</span>
                                    <span class="font-mono font-semibold ${u.hospital_verified_on_chain ? 'text-emerald-400' : 'text-rose-400'}">${u.hospital_verified_on_chain ? '[Passed]' : '[Failed]'}</span>
                                </div>
                                <div class="flex items-center justify-between">
                                    <span class="text-slate-400">Certified Doctor Identity:</span>
                                    <span class="font-mono truncate max-w-[180px] ${u.doctor_verified_on_chain ? 'text-emerald-400' : 'text-rose-400'}">${u.doctor_verified_on_chain ? '[Passed]' : '[Failed]'} ${escTxt(u.doctor_name || '')}</span>
                                </div>
                                <div class="flex items-center justify-between">
                                    <span class="text-slate-400">Head Doctor (CMO) Approval:</span>
                                    <span class="font-mono truncate max-w-[180px] ${u.head_doctor_approved_on_chain ? 'text-emerald-400' : 'text-rose-400'}">${u.head_doctor_approved_on_chain ? '[Passed]' : '[Failed]'} ${escTxt(u.head_doctor_name || '')}</span>
                                </div>
                                <div class="flex items-center justify-between">
                                    <span class="text-slate-400">Model Hash Committed:</span>
                                    <span class="font-mono truncate max-w-[180px] ${u.model_hash_committed_on_chain ? 'text-emerald-400' : 'text-rose-400'}">${u.model_hash_committed_on_chain ? '[Passed]' : '[Failed]'} ${escTxt(u.update_hash ? u.update_hash.slice(0, 12) + '...' : '')}</span>
                                </div>
                            </div>
                        </div>

                        <!-- Training & Differential Privacy Parameters -->
                        <div class="grid grid-cols-2 gap-2 text-[11px] font-mono text-slate-400">
                            <div class="bg-[#121A2D] p-2 rounded-xl border border-slate-800/60">
                                <span class="text-slate-500 block text-[9px] uppercase">Training Samples</span>
                                <span class="text-slate-200 font-bold">${u.samples ?? '—'} EHR Records</span>
                            </div>
                            <div class="bg-[#121A2D] p-2 rounded-xl border border-slate-800/60">
                                <span class="text-slate-500 block text-[9px] uppercase">DP Noise Budget</span>
                                <span class="text-amber-400 font-bold">ε = ${u.epsilon || 1.0}, σ = ${u.noise_sigma || 0.24}</span>
                            </div>
                        </div>

                        <!-- Central Verification Gate Decision -->
                        <div class="bg-[#0A0F1D] p-2.5 rounded-xl text-[10px] text-slate-400 border border-slate-800/80 flex items-center justify-between">
                            <span class="text-slate-500">Central Aggregator Admission:</span>
                            <span class="font-bold font-mono ${u.is_verified ? 'text-emerald-400' : 'text-rose-400'}">
                                ${u.status || (u.is_verified ? 'ACCEPTED IN AGGREGATION POOL' : 'REJECTED: UNVERIFIED')}
                            </span>
                        </div>
                    `;
                    container.appendChild(card);
                });
            } catch (err) {
                console.log("Could not render incoming hospital updates:", err);
            }
        }

        let _qrScanner = null;
        function toggleQrCameraScanner() {
            const box = document.getElementById('qr-camera-reader');
            const btn = document.getElementById('btn-qr-cam');
            if (!box || !window.Html5QrcodeScanner) {
                alert('QR camera scanner library did not load. Enter the Record UUID manually.');
                return;
            }
            if (!box.classList.contains('hidden')) {
                box.classList.add('hidden');
                if (_qrScanner) { _qrScanner.clear().catch(() => {}); _qrScanner = null; }
                if (btn) btn.textContent = 'Scan QR';
                return;
            }
            box.classList.remove('hidden');
            if (btn) btn.textContent = 'Stop Scan';
            _qrScanner = new Html5QrcodeScanner('qr-camera-reader', { fps: 10, qrbox: 220 }, false);
            _qrScanner.render((decoded) => {
                try {
                    const obj = JSON.parse(decoded);
                    document.getElementById('verify-uuid').value = obj.record_uuid || decoded.trim();
                } catch {
                    document.getElementById('verify-uuid').value = decoded.trim();
                }
                toggleQrCameraScanner();
                verifyRecordAuthenticity();
            }, () => {});
        }

        let activeFLRunId = null;

        async function refreshActiveFLJob() {
            const body = document.getElementById('fl-live-job-body');
            const cancelBtn = document.getElementById('btn-cancel-fl-job');
            if (!body) return;
            try {
                const [jr, pr] = await Promise.all([
                    apiFetch(`${API_BASE}/api/fl/jobs`),
                    apiFetch(`${API_BASE}/api/lifecycle/pending-approvals`),
                ]);
                const jd = await jr.json();
                const pd = await pr.json();
                const jobs = jd.jobs || [];
                const active = jobs.find(j => !['COMPLETED', 'FAILED', 'CANCELLED'].includes(j.stage));
                const latest = active || jobs[0];
                activeFLRunId = active ? active.run_id : null;
                if (cancelBtn) cancelBtn.classList.toggle('hidden', !active);
                if (!latest) {
                    body.innerHTML = '<span class="text-slate-500">No federated learning jobs have run yet.</span>';
                    return;
                }
                const pend = (pd.pending || []).filter(u => u.run_id === latest.run_id);
                const pendHtml = pend.length ? `
                    <div class="mt-2 space-y-1.5">
                        <div class="text-amber-300 font-semibold">Action required — sign in as these Head Doctors (CMOs) &amp; click Approve &amp; Sign:</div>
                        ${pend.map(u => {
                            const exp = u.expires_at ? Math.max(0, Math.round((Date.parse(u.expires_at) - Date.now()) / 1000)) : 0;
                            const mm = Math.floor(exp / 60), ss = String(exp % 60).padStart(2, '0');
                            const emails = (u.cmo_emails || []).join(', ') || 'hospital CMO';
                            return `<div class="p-2 rounded bg-amber-950/40 border border-amber-800/70 text-[11px] flex flex-wrap justify-between gap-2">
                                <span><strong class="text-white">${escTxt(u.hospital_id)}</strong> · ${escTxt(emails)} · n=${escTxt(u.sample_count)}</span>
                                <span class="font-mono text-amber-300">${exp > 0 ? `expires in ${mm}:${ss}` : 'EXPIRED'}</span>
                            </div>`;
                        }).join('')}
                    </div>` : '';
                const stageCls = latest.stage === 'COMPLETED' ? 'text-emerald-400' : (latest.stage === 'FAILED' || latest.stage === 'CANCELLED' ? 'text-rose-400' : 'text-amber-300');
                body.innerHTML = `
                    <div class="flex flex-wrap items-center justify-between gap-2">
                        <span class="font-mono text-white">${escTxt(latest.run_id)} · R#${escTxt(latest.round_number)} · <strong class="${stageCls}">${escTxt(latest.stage)}</strong></span>
                        <span class="text-slate-400">Quorum: ${escTxt(latest.required_quorum)} · Pending: ${escTxt(pend.length)}</span>
                    </div>
                    ${latest.global_model_hash ? `<div class="font-mono text-[10px] text-emerald-300 break-all mt-1">Global hash: ${escTxt(latest.global_model_hash)} · Block #${escTxt(latest.blockchain_block || 'n/a')}</div>` : ''}
                    ${latest.error_message ? `<div class="text-rose-400 mt-1">${escTxt(latest.error_message)}</div>` : ''}
                    ${pendHtml}`;
            } catch (e) { body.textContent = e.message; }
        }

        async function cancelActiveFLJob() {
            if (!activeFLRunId) return;
            if (!confirm(`Cancel active FL job ${activeFLRunId}?`)) return;
            try {
                const res = await apiFetch(`${API_BASE}/api/fl/jobs/cancel`, {
                    method: 'POST',
                    body: JSON.stringify({ run_id: activeFLRunId })
                });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'Cancel failed');
                appendFLLog(`[CANCELLED] ${activeFLRunId} cancelled by admin.`, 'text-amber-300');
                await refreshActiveFLJob();
            } catch (e) { appendFLLog(`[ERROR] ${e.message}`, 'text-rose-400'); }
        }

        async function loadReconciliationSummary() {
            const el = document.getElementById('admin-reconcile-summary');
            if (!el) return;
            try {
                const res = await apiFetch(`${API_BASE}/api/reconciliation/audit`);
                const data = await res.json();
                const audit = data.report?.audit;
                if (!audit) return;
                const dup = audit.duplicate_doctors || [];
                const dupMsg = dup.length
                    ? `<div class="text-amber-300 mt-1">Duplicate CMO chain ID flagged (preserved, not deleted): ${dup.map(d => `${escTxt(d.doctor_chain_id)} (${(d.accounts || []).map(a => escTxt(a.email)).join(' & ')})`).join('; ')}</div>`
                    : '';
                el.innerHTML = `<div class="flex flex-wrap justify-between gap-2">
                    <span>Hospital Identity Reconciliation: <strong class="${audit.total_mismatches === 0 ? 'text-emerald-400' : 'text-amber-300'}">${audit.total_mismatches} mismatches</strong> across ${(audit.hospitals || []).length} hospitals</span>
                    <span class="font-mono text-[10px] text-slate-500">Contract: ${escTxt((audit.contract_history?.active_contract || '').slice(0, 12))}… (27-fn=${escTxt(audit.contract_history?.supports_immutable_publications)})</span>
                </div>${dupMsg}`;
            } catch (e) { el.textContent = ''; }
        }

        async function runRealFlowerNetwork() {
            const btn = document.getElementById('btn-run-flower');
            if (btn) { btn.disabled = true; btn.textContent = 'Starting Flower (mTLS+CKKS)...'; }
            appendFLLog('[*] Launching real mTLS + CKKS + ECDSA Flower network (15 min human CMO approval window)...', 'text-blue-400');
            try {
                const res = await apiFetch(`${API_BASE}/api/fl/run-flower-network`, {
                    method: 'POST',
                    body: JSON.stringify({ rounds: 1, epsilon: 1.0, approval_timeout: 900 })
                });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'Flower run failed');
                appendFLLog(`[OK] ${data.message}`, 'text-emerald-400');
                await refreshActiveFLJob();
                fetchFLStatus();
                loadAdminHospitalPanel();
            } catch (e) {
                appendFLLog(`[ERROR] ${e.message}`, 'text-rose-400');
                await refreshActiveFLJob();
            } finally {
                if (btn) { btn.disabled = false; btn.textContent = 'Run Flower Network (CKKS + TLS + ECDSA)'; }
            }
        }

        async function syncLatestGlobalModel() {
            const note = window.prompt('CMO Benchmark Approval — enter a short review note (min 8 chars):', 'Reviewed local metrics and SHA-256 hash');
            if (!note || note.trim().length < 8) {
                alert('Approval cancelled: enter a review note of at least 8 characters.');
                return;
            }
            try {
                const res = await apiFetch(`${API_BASE}/api/doctor/apply-global-model`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ confirmed: true, approval_note: note.trim() })
                });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'Sync failed');
                await fetchDoctorEdgeFLInfo();
                await fetchBlockchainStatus();
                alert(data.message);
            } catch (e) {
                alert("Could not sync global model: " + e.message);
            }
        }

        async function verifyFLUpdates() {
            appendFLLog('[*] Checking submitted update hashes against the local demo ledger…', 'text-amber-400');
            try {
                const response = await apiFetch(`${API_BASE}/api/fl/verify`);
                const data = await response.json();
                if (!response.ok || !data.success) throw new Error(data.message || 'Verification failed');
                appendFLLog(`Ledger verification: ${data.verified_rounds}/${data.total_rounds} rounds verified.`, data.verified_rounds === data.total_rounds ? 'text-emerald-400 font-bold' : 'text-amber-400');
                (data.rounds || []).forEach(round => appendFLLog(`Round ${round.round}: nodes ${round.node_updates_match ? 'match' : 'MISMATCH'}, global model ${round.global_model_match ? 'matches' : 'MISMATCH'}`, round.verified ? 'text-emerald-400' : 'text-rose-400'));
            } catch (error) {
                appendFLLog(`FL verification failed: ${error.message || error}`, 'text-rose-400');
            }
        }

        async function triggerFLRound() {
            const btn = document.getElementById('btn-trigger-fl');
            btn.disabled = true;
            btn.innerText = "Starting Async Flower Job...";
            appendFLLog('[*] Launching real async mTLS + CKKS + ECDSA Flower job (ALLOW_DEV_CMO_AUTOSIGN=0)...', 'text-amber-400 font-bold mt-2');
            try {
                const res = await apiFetch(`${API_BASE}/api/fl/run-flower-network`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ rounds: 1, epsilon: 1.0, approval_timeout: 240 })
                });
                const data = await res.json();
                if (!res.ok || !data.success) {
                    throw new Error(data.message || `Flower job rejected (HTTP ${res.status})`);
                }
                const runId = data.run_id;
                appendFLLog(`   -> Job created: ${escTxt(runId)} (${escTxt(data.message || '')})`, 'text-blue-300');
                let lastStage = '';
                for (let i = 0; i < 150; i++) {
                    await new Promise(r => setTimeout(r, 2000));
                    const jr = await apiFetch(`${API_BASE}/api/fl/jobs/${encodeURIComponent(runId)}`);
                    const jd = await jr.json();
                    const job = jd.job;
                    if (!job) break;
                    if (job.stage !== lastStage) {
                        lastStage = job.stage;
                        appendFLLog(`   -> [${escTxt(runId)}] Stage: ${escTxt(job.stage)} (pending CMO approvals: ${escTxt(job.pending_approval_count ?? 0)})`, job.stage === 'COMPLETED' ? 'text-emerald-400 font-bold' : (job.stage === 'FAILED' || job.stage === 'CANCELLED' ? 'text-rose-400 font-bold' : 'text-slate-300'));
                    }
                    if (job.stage === 'COMPLETED') {
                        appendFLLog(`   -> Global hash: ${escTxt(job.global_model_hash || 'n/a')} | Block #${escTxt(job.blockchain_block || 'n/a')}`, 'text-emerald-400 break-all');
                        if (job.blockchain_tx_hash) appendFLLog(`   -> Tx: ${escTxt(job.blockchain_tx_hash)}`, 'text-slate-400 break-all');
                        break;
                    }
                    if (job.stage === 'FAILED' || job.stage === 'CANCELLED') {
                        throw new Error(job.error_message || `Job ended in ${job.stage}`);
                    }
                }
            } catch (err) {
                appendFLLog(`[Error] ${err.message}`, 'text-rose-400');
            } finally {
                btn.disabled = false;
                btn.innerText = "Run Verified Flower FL Round";
            }
        }

        async function loadLifecyclePendingApprovals(targetId) {
            const el = document.getElementById(targetId || 'cmo-pending-list');
            if (!el) return;
            try {
                const res = await apiFetch(`${API_BASE}/api/lifecycle/pending-approvals`);
                const data = await res.json();
                const rows = data.pending || [];
                el.innerHTML = rows.length ? rows.map(u => `
                    <div class="p-3 rounded border border-slate-700 bg-slate-900/60 text-xs flex justify-between gap-2">
                        <div>
                            <div class="font-mono text-blue-300">${escTxt(u.update_id)} · R#${escTxt(u.round_number)}</div>
                            <div class="text-slate-300">${escTxt(u.hospital_id)} · Doctor ${escTxt(u.doctor_id)} · n=${escTxt(u.sample_count)}</div>
                            <div class="text-slate-500 font-mono">${escTxt((u.ciphertext_hash || '').slice(0, 18))}...</div>
                        </div>
                        <span class="px-2 py-0.5 h-fit rounded bg-amber-950 text-amber-300 border border-amber-800">${escTxt(u.state)}</span>
                    </div>
                `).join('') : '<p class="text-xs text-slate-500">No updates pending CMO authorization.</p>';
            } catch (e) { el.innerHTML = `<p class="text-xs text-rose-400">${escTxt(e.message)}</p>`; }
        }

        async function loadHospitalDatasetEligibilityStats(targetId) {
            const el = document.getElementById(targetId || 'hospital-dataset-stats');
            if (!el) return;
            try {
                const res = await apiFetch(`${API_BASE}/api/hospital/dataset-stats`);
                const data = await res.json();
                const s = data.stats || {};
                el.innerHTML = `<div class="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
                    <div class="p-2 rounded bg-slate-900 border border-slate-700"><div class="text-slate-400">Reports</div><div class="text-white font-semibold">${escTxt(s.total_uploaded_reports ?? 0)}</div></div>
                    <div class="p-2 rounded bg-slate-900 border border-slate-700"><div class="text-slate-400">Labeled EHR</div><div class="text-white font-semibold">${escTxt(s.labeled_ehr_records ?? 0)}</div></div>
                    <div class="p-2 rounded bg-slate-900 border border-slate-700"><div class="text-slate-400">Consented</div><div class="text-emerald-400 font-semibold">${escTxt(s.consented_patients ?? 0)}</div></div>
                    <div class="p-2 rounded bg-slate-900 border border-slate-700"><div class="text-slate-400">Eligible Total</div><div class="text-blue-400 font-semibold">${escTxt(s.total_training_eligible ?? 0)}</div></div>
                </div>`;
            } catch (e) { el.innerHTML = `<p class="text-xs text-rose-400">${escTxt(e.message)}</p>`; }
        }

        // Modals
        function openCreateModal() { document.getElementById('create-modal').classList.remove('hidden'); }
        function closeCreateModal() { document.getElementById('create-modal').classList.add('hidden'); }

        async function submitNewEHR() {
            const patient_id = Number(document.getElementById('modal-patient-id').value);
            const diagnosis = document.getElementById('modal-diagnosis').value;
            const clinical_metrics = {
                age: Number(document.getElementById('modal-age').value),
                resting_bp: Number(document.getElementById('modal-bp').value),
                cholesterol: Number(document.getElementById('modal-chol').value),
                heart_rate: Number(document.getElementById('modal-hr').value),
                blood_glucose: Number(document.getElementById('modal-glucose').value),
                oxygen_saturation: Number(document.getElementById('modal-spo2').value)
            };

            try {
                const res = await apiFetch(`${API_BASE}/api/ehr/create`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ patient_id, diagnosis, clinical_metrics })
                });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'Could not save record');
                closeCreateModal();
                fetchRecords();
                viewQRCode(data.record.qr_code_url, data.record.record_uuid);
            } catch (err) {
                alert("Failed to seal EHR: " + err);
            }
        }

        let qrObjectUrl = null;

        async function viewQRCode(qrUrl, uuid) {
            try {
                const response = await apiFetch(qrUrl);
                if (!response.ok) throw new Error('QR code access is not allowed for this account');
                const blob = await response.blob();
                if (qrObjectUrl) URL.revokeObjectURL(qrObjectUrl);
                qrObjectUrl = URL.createObjectURL(blob);
                document.getElementById('qr-modal-img').src = qrObjectUrl;
                document.getElementById('qr-modal-uuid').innerText = uuid;
                document.getElementById('qr-modal').classList.remove('hidden');
            } catch (error) {
                alert(error.message || 'Could not load QR code');
            }
        }

        function closeQRModal() {
            document.getElementById('qr-modal').classList.add('hidden');
            document.getElementById('qr-modal-img').removeAttribute('src');
            if (qrObjectUrl) {
                URL.revokeObjectURL(qrObjectUrl);
                qrObjectUrl = null;
            }
        }

        function showLedgerNetwork(data) {
            const network = data.consensus_protocol || data.consensus ||
                (data.is_live_ganache ? 'Local Dev Chain (Ganache)' : 'Local Fallback Ledger');
            for (const id of ['bc-consensus', 'fl-ledger-network']) {
                const label = document.getElementById(id);
                if (label) label.textContent = network;
            }
        }

        function ehrAnchorLabel(record) {
            if (record.record_hash && record.blockchain_tx_hash && record.on_chain === true) return 'Anchored';
            if (record.blockchain_tx_hash && record.on_chain == null) return 'Anchor unconfirmed';
            if (record.anchor_state === 'queued' || record.anchor_state === 'running') return 'Saved locally · Anchor pending';
            if (record.anchor_state === 'review') return 'Saved locally · Review needed';
            return 'Local only (unanchored)';
        }

        // Fetch and render Blockchain Blocks
        async function fetchBlocks() {
            try {
                const res = await apiFetch(`${API_BASE}/api/blockchain/blocks`);
                const data = await res.json();
                document.getElementById('bc-total-blocks').innerText = data.total_blocks;
                document.getElementById('bc-contract-addr').innerText = data.contract_address;
                showLedgerNetwork(data);
                const ganacheStatus = document.getElementById('bc-ganache-status');
                if (data.is_live_ganache) {
                    ganacheStatus.innerText = "🟢 Ganache Testnet Synced";
                    ganacheStatus.className = "text-xs font-bold text-emerald-400 block mt-2";
                } else {
                    ganacheStatus.innerText = "Local Fallback Ledger";
                    ganacheStatus.className = "text-xs font-bold text-blue-400 block mt-2";
                }

                const container = document.getElementById('blocks-container');
                container.innerHTML = "";

                data.blocks.forEach(b => {
                    const blockCard = document.createElement('div');
                    blockCard.className = "p-4 rounded-2xl bg-[#0D1524] border border-[#1E2C48] space-y-2 hover:border-blue-600/40 transition";

                    let txsHtml = b.transactions.map(t => `
                        <div class="p-2 rounded bg-[#121A2D] border border-[#1E2C48] text-xs font-mono space-y-1">
                            <div class="flex items-center justify-between text-blue-400 font-bold">
                                <span>Action: ${t.tx_type}</span>
                                <span class="text-slate-500 font-normal">${t.timestamp}</span>
                            </div>
                            <div class="text-slate-400 truncate">Tx: ${t.tx_hash}</div>
                            <div class="text-slate-500 truncate">Payload: ${JSON.stringify(t.payload)}</div>
                        </div>
                    `).join("");

                    blockCard.innerHTML = `
                        <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-1 border-b border-slate-800/80 pb-2">
                            <span class="font-extrabold text-sm text-blue-400 font-mono">Block #${b.block_number}</span>
                            <span class="text-xs text-slate-400 font-mono">Validator: <span class="text-purple-400">${b.validator}</span></span>
                            <span class="text-xs text-slate-500">${b.timestamp}</span>
                        </div>
                        <div class="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs font-mono text-slate-400 pt-1">
                            <div class="truncate"><span class="text-slate-500">Hash: </span><span class="text-emerald-400">${b.block_hash}</span></div>
                            <div class="truncate"><span class="text-slate-500">Prev: </span><span>${b.previous_hash}</span></div>
                        </div>
                        <div class="pt-2 space-y-1.5">
                            <span class="text-xs font-bold text-slate-400 block">Block Transactions (${b.transactions_count}):</span>
                            ${txsHtml}
                        </div>
                    `;
                    container.appendChild(blockCard);
                });
            } catch (err) {
                console.error("Failed to load blockchain blocks", err);
            }
        }

        async function fetchDbStatus() {
            try {
                const res = await window.fetch(`${API_BASE}/api/db/status`);
                const data = await res.json();
                if (data && data.db_status) {
                    const st = data.db_status;
                    const pillText = document.getElementById('db-status-text');
                    const pillDot = document.getElementById('db-status-dot');
                    const pillContainer = document.getElementById('db-status-pill');
                    const engineStatus = document.getElementById('db-engine-status');

                    if (st.connected) {
                        if (pillText) pillText.textContent = 'DB Online';
                        if (pillDot) pillDot.className = 'w-1.5 h-1.5 rounded-full bg-emerald-400';
                        if (pillContainer) pillContainer.className = 'hidden lg:flex items-center gap-1.5 text-[11px] text-slate-400 px-2 py-1 rounded-md bg-slate-900/80 border border-slate-800';
                        if (engineStatus) {
                            engineStatus.textContent = `MySQL connected`;
                            engineStatus.className = 'text-xs font-semibold text-emerald-400 block mt-2';
                        }
                    } else {
                        if (pillText) pillText.textContent = 'DB Offline';
                        if (pillDot) pillDot.className = 'w-1.5 h-1.5 rounded-full bg-amber-400';
                        if (pillContainer) pillContainer.className = 'hidden lg:flex items-center gap-1.5 text-[11px] text-slate-400 px-2 py-1 rounded-md bg-slate-900/80 border border-slate-800';
                        if (engineStatus) {
                            engineStatus.textContent = `Persistent storage unavailable`;
                            engineStatus.className = 'text-xs font-semibold text-amber-400 block mt-2';
                        }
                    }
                }
            } catch (e) {
                console.log('DB status check note:', e);
            }
        }

        // ==========================================
        // PRIORITY 1: PATIENT PORTAL, EHR EDIT/HISTORY, CMO QUEUE & ADMIN REGISTRY
        // ==========================================
        function escTxt(v) {
            return String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
        }

        async function loadPatientProfile() {
            const form = document.getElementById('patient-profile-form');
            if (!form) return;
            try {
                const res = await apiFetch(`${API_BASE}/api/patient/profile`);
                const data = await res.json();
                if (!res.ok || !data.success) return;
                const p = data.profile || {};
                document.getElementById('prof-full-name').value = p.full_name || '';
                document.getElementById('prof-phone').value = p.phone || '';
                document.getElementById('prof-dob').value = p.date_of_birth || '';
                document.getElementById('prof-blood-group').value = p.blood_group || '';
                document.getElementById('prof-emergency').value = p.emergency_contact || '';
                document.getElementById('prof-allergies').value = p.allergies || '';
                document.getElementById('prof-address').value = p.address || '';
            } catch (e) { console.log('Profile load note:', e); }
        }

        async function savePatientProfile(ev) {
            ev.preventDefault();
            const status = document.getElementById('prof-status');
            status.textContent = 'Saving…';
            status.className = 'text-xs text-slate-400';
            try {
                const res = await apiFetch(`${API_BASE}/api/patient/profile`, {
                    method: 'POST',
                    body: JSON.stringify({
                        full_name: document.getElementById('prof-full-name').value.trim(),
                        phone: document.getElementById('prof-phone').value.trim(),
                        date_of_birth: document.getElementById('prof-dob').value.trim(),
                        blood_group: document.getElementById('prof-blood-group').value.trim(),
                        emergency_contact: document.getElementById('prof-emergency').value.trim(),
                        allergies: document.getElementById('prof-allergies').value.trim(),
                        address: document.getElementById('prof-address').value.trim()
                    })
                });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'Save failed');
                status.textContent = 'Profile saved.';
                status.className = 'text-xs text-emerald-400';
            } catch (e) {
                status.textContent = e.message;
                status.className = 'text-xs text-rose-400';
            }
        }

        async function loadPatientReports() {
            const list = document.getElementById('patient-reports-list');
            if (!list) return;
            try {
                const res = await apiFetch(`${API_BASE}/api/patient/reports`);
                const data = await res.json();
                if (!res.ok || !data.success) return;
                const rows = data.reports || [];
                if (!rows.length) {
                    list.innerHTML = '<p class="text-slate-500 py-2">No uploaded medical reports yet.</p>';
                    return;
                }
                list.innerHTML = rows.map(r => `
                    <div class="py-2 flex items-center justify-between gap-2">
                        <div class="min-w-0">
                            <span class="text-slate-200 font-medium block truncate">${escTxt(r.original_filename)}</span><span class="review-label">${escTxt(reportReview(r.review_status))}</span>
                            <span class="text-[11px] text-slate-500">${escTxt(r.report_type || 'Report')} · ${(r.size_bytes / 1024).toFixed(1)} KB · ${r.encrypted_at_rest ? '<span class="text-emerald-400">AES-256-GCM</span>' : 'Legacy'} · <span class="font-mono">${escTxt((r.file_hash || '').slice(0, 12))}...</span></span>
                        </div>
                        <div class="flex items-center gap-2 shrink-0">
                            <button type="button" data-click="verifyPatientReport1" data-arg0="${escTxt(r.report_uuid)}" class="text-[11px] text-emerald-400 hover:text-emerald-300">Verify</button>
                            <a href="${API_BASE}/api/reports/download/${encodeURIComponent(r.report_uuid)}" class="text-[11px] text-blue-400 hover:text-blue-300">Download</a>
                            <button type="button" data-click="deletePatientReport1" data-arg0="${escTxt(r.report_uuid)}" class="text-[11px] text-rose-400 hover:text-rose-300">Delete</button>
                        </div>
                    </div>
                `).join('');
            } catch (e) { console.log('Reports load note:', e); }
        }

        async function verifyPatientReport(reportUuid) {
            const st = document.getElementById('rpt-status');
            if (st) { st.textContent = 'Verifying SHA-256 & ledger…'; st.className = 'text-xs text-slate-400'; }
            try {
                const res = await apiFetch(`${API_BASE}/api/patient/reports/verify`, {
                    method: 'POST', body: JSON.stringify({ report_uuid: reportUuid })
                });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'Verify failed');
                if (['UNANCHORED', 'UNCONFIRMED'].includes(data.status)) {
                    if (st) {
                        st.textContent = 'Local file matches. Blockchain confirmation is pending.';
                        st.className = 'text-xs text-amber-400';
                    }
                    return;
                }
                const msg = data.is_authentic ? `Verified authentic (${reportUuid}).` : `Integrity check failed (${reportUuid}).`;
                if (st) { st.textContent = msg; st.className = data.is_authentic ? 'text-xs text-emerald-400' : 'text-xs text-rose-400'; }
                else alert(msg);
            } catch (e) { if (st) { st.textContent = e.message; st.className = 'text-xs text-rose-400'; } }
        }

        async function deletePatientReport(reportUuid) {
            if (!confirm('Delete this uploaded report from hospital storage?')) return;
            try {
                const res = await apiFetch(`${API_BASE}/api/patient/reports/delete`, {
                    method: 'POST', body: JSON.stringify({ report_uuid: reportUuid })
                });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'Delete failed');
                loadPatientReports();
            } catch (e) { alert(e.message); }
        }

        let consentRequest = 0;
        async function loadPatientConsent() {
            const patient = currentUser;
            const request = ++consentRequest;
            const history = document.getElementById('consent-history');
            const research = document.getElementById('consent-research');
            const sharing = document.getElementById('consent-sharing');
            const save = document.getElementById('save-consent');
            const updated = document.getElementById('consent-updated-at');
            history.textContent = 'Loading history…';
            updated.textContent = '';
            research.checked = sharing.checked = false;
            research.disabled = sharing.disabled = save.disabled = true;
            const stale = () => currentUser !== patient || request !== consentRequest;
            try {
                const res = await apiFetch(API_BASE + '/api/patient/consent', {cache:'no-store'});
                const data = await res.json();
                if (stale()) return;
                if (!res.ok || !data.success || !data.consent) throw Error();
                const c = data.consent;
                research.checked = !!c.research_consent;
                sharing.checked = !!c.record_sharing_consent;
                updated.textContent = c.updated_at ? 'Updated ' + new Date(c.updated_at).toLocaleString() : 'Default: opt-out';
                research.disabled = sharing.disabled = save.disabled = false;
            } catch {
                if (!stale()) updated.textContent = 'Could not load choices. Reopen this tab to retry.';
            }
            if (stale()) return;
            try {
                const res = await apiFetch(API_BASE + '/api/patient/consent/history', {cache:'no-store'});
                const data = await res.json();
                if (stale()) return;
                if (!res.ok || !data.success || !Array.isArray(data.history)) throw Error();
                history.textContent = data.history.length ? '' : 'No choices recorded yet.';
                for (const entry of data.history) {
                    const row = document.createElement('li');
                    row.className = 'py-2 leading-5';
                    row.textContent = [new Date(entry.recorded_at).toLocaleString(),
                        entry.research_consent ? 'Research allowed' : 'Research off',
                        entry.record_sharing_consent ? 'Sharing allowed' : 'Sharing off',
                        'Version ' + entry.consent_version].join(' · ');
                    history.appendChild(row);
                }
            } catch {
                if (!stale()) history.textContent = 'History unavailable. Reopen this tab to retry.';
            }
        }

        async function savePatientConsent() {
            const patient = currentUser;
            const save = document.getElementById('save-consent');
            if (save.disabled) return;
            save.disabled = true;
            const st = document.getElementById('consent-status');
            st.textContent = 'Saving…'; st.className = 'text-xs text-slate-400';
            try {
                const res = await apiFetch(`${API_BASE}/api/patient/consent`, {
                    method: 'POST',
                    body: JSON.stringify({
                        research_consent: document.getElementById('consent-research').checked,
                        record_sharing_consent: document.getElementById('consent-sharing').checked
                    })
                });
                const data = await res.json();
                if (currentUser !== patient) return;
                if (!res.ok || !data.success) throw new Error(data.message || 'Save failed');
                st.textContent = 'Consent preferences saved.'; st.className = 'text-xs text-emerald-400';
                loadPatientConsent();
            } catch (e) {
                if (currentUser !== patient) return;
                save.disabled = false;
                st.textContent = e.message;
                st.className = 'text-xs text-rose-400';
            }
        }

        let _activeDocsPatientId = null;
        async function openPatientDocsModal(patientId, patientName) {
            _activeDocsPatientId = patientId;
            document.getElementById('pdocs-title').textContent = `Documents · ${patientName}`;
            document.getElementById('pdocs-status').textContent = '';
            document.getElementById('patient-docs-modal').classList.remove('hidden');
            await refreshDoctorPatientDocs();
        }
        function closePatientDocsModal() { document.getElementById('patient-docs-modal').classList.add('hidden'); }
        async function refreshDoctorPatientDocs() {
            const list = document.getElementById('pdocs-list');
            try {
                const res = await apiFetch(`${API_BASE}/api/patient/reports?patient_id=${encodeURIComponent(_activeDocsPatientId)}`);
                const data = await res.json();
                const rows = data.reports || [];
                list.innerHTML = rows.length ? rows.map(r => `
                    <div class="py-2 flex items-center justify-between gap-2">
                        <div class="min-w-0">
                            <span class="text-white font-medium block truncate">${escTxt(r.original_filename)}</span>
                            <span class="text-[11px] text-slate-500">${escTxt(r.report_type)} · ${(r.size_bytes / 1024).toFixed(1)} KB · ${r.encrypted_at_rest ? 'AES-256-GCM' : 'Legacy'}</span>
                        </div>
                        <a href="${API_BASE}/api/reports/download/${encodeURIComponent(r.report_uuid)}" class="text-xs text-blue-400 hover:text-blue-300 shrink-0">Download</a>
                    </div>
                `).join('') : '<p class="text-slate-500 py-2">No uploaded documents for this patient yet.</p>';
            } catch { list.innerHTML = '<p class="text-rose-400">Could not load documents.</p>'; }
        }
        async function uploadDoctorPatientReport(ev) {
            ev.preventDefault();
            const st = document.getElementById('pdocs-status');
            const f = document.getElementById('pdocs-file').files[0];
            if (!f) { st.textContent = 'Select a file.'; return; }
            st.textContent = 'Encrypting & uploading…'; st.className = 'text-xs text-slate-400';
            const reader = new FileReader();
            reader.onload = async () => {
                try {
                    const res = await apiFetch(`${API_BASE}/api/patient/reports/upload`, {
                        method: 'POST',
                        body: JSON.stringify({
                            patient_id: _activeDocsPatientId,
                            filename: f.name,
                            content_type: f.type || 'application/octet-stream',
                            content_base64: reader.result,
                            report_type: document.getElementById('pdocs-type').value,
                            notes: document.getElementById('pdocs-notes').value.trim()
                        })
                    });
                    const data = await res.json();
                    if (!res.ok || !data.success) throw new Error(data.message || 'Upload failed');
                    st.textContent = 'Uploaded & encrypted (AES-256-GCM).'; st.className = 'text-xs text-emerald-400';
                    ev.target.reset();
                    refreshDoctorPatientDocs();
                } catch (e) { st.textContent = e.message; st.className = 'text-xs text-rose-400'; }
            };
            reader.readAsDataURL(f);
        }

        async function uploadPatientReport(ev) {
            ev.preventDefault();
            const status = document.getElementById('rpt-status');
            const fileInput = document.getElementById('rpt-file');
            const file = fileInput.files && fileInput.files[0];
            if (!file) { status.textContent = 'Select a file.'; return; }
            if (file.size > 5 * 1024 * 1024) { status.textContent = 'Max file size is 5 MB.'; status.className = 'text-xs text-rose-400'; return; }
            status.textContent = 'Uploading & hashing…';
            status.className = 'text-xs text-slate-400';
            const reader = new FileReader();
            reader.onload = async () => {
                try {
                    const res = await apiFetch(`${API_BASE}/api/patient/reports/upload`, {
                        method: 'POST',
                        body: JSON.stringify({
                            filename: file.name,
                            content_type: file.type || 'application/octet-stream',
                            content_base64: reader.result,
                            report_type: document.getElementById('rpt-type').value,
                            notes: document.getElementById('rpt-notes').value.trim()
                        })
                    });
                    const data = await res.json();
                    if (!res.ok || !data.success) throw new Error(data.message || 'Upload failed');
                    status.textContent = data.report?.blockchain_tx_hash ? 'Uploaded and anchored.' : 'Uploaded. Local only (unanchored)';
                    status.className = data.report?.blockchain_tx_hash ? 'text-xs text-emerald-400' : 'text-xs text-amber-400';
                    fileInput.value = '';
                    document.getElementById('rpt-notes').value = '';
                    loadPatientReports();
                } catch (e) {
                    status.textContent = e.message;
                    status.className = 'text-xs text-rose-400';
                }
            };
            reader.readAsDataURL(file);
        }

        let _cachedDoctorRecords = Object.create(null);

        function openEditEhrModal(recordUuid) {
            const rec = _cachedDoctorRecords[recordUuid];
            if (!rec) return;
            document.getElementById('edit-ehr-uuid').value = recordUuid;
            document.getElementById('edit-ehr-title').textContent = `Update Record ${recordUuid}`;
            document.getElementById('edit-ehr-diagnosis').value = rec.diagnosis || '';
            const m = rec.clinical_metrics || {};
            document.getElementById('edit-ehr-bp').value = m.resting_bp ?? '';
            document.getElementById('edit-ehr-chol').value = m.cholesterol ?? '';
            document.getElementById('edit-ehr-hr').value = m.heart_rate ?? '';
            document.getElementById('edit-ehr-note').value = '';
            byId('edit-ehr-note').required = Boolean(currentUser?.site_bound);
            byId('confirm-revision-field').classList.toggle('hidden', !currentUser?.site_bound);
            byId('confirm-revision').required = Boolean(currentUser?.site_bound);
            byId('confirm-revision').checked = false;
            byId('edit-ehr-uuid').dataset.version = String(rec.version || 1);
            document.getElementById('edit-ehr-status').textContent = '';
            document.getElementById('edit-ehr-modal').classList.remove('hidden');
        }

        function closeEditEhrModal() {
            document.getElementById('edit-ehr-modal').classList.add('hidden');
        }

        async function submitEditEhr(ev) {
            ev.preventDefault();
            const uuid = document.getElementById('edit-ehr-uuid').value;
            const rec = _cachedDoctorRecords[uuid] || {};
            const metrics = Object.assign({}, rec.clinical_metrics || {});
            const bp = document.getElementById('edit-ehr-bp').value;
            const chol = document.getElementById('edit-ehr-chol').value;
            const hr = document.getElementById('edit-ehr-hr').value;
            if (bp !== '') metrics.resting_bp = Number(bp);
            if (chol !== '') metrics.cholesterol = Number(chol);
            if (hr !== '') metrics.heart_rate = Number(hr);
            const st = document.getElementById('edit-ehr-status');
            st.textContent = 'Saving new version & sealing on ledger…';
            st.className = 'text-xs text-slate-400';
            try {
                const res = await apiFetch(`${API_BASE}/api/ehr/update`, {
                    method: 'POST',
                    body: JSON.stringify({
                        record_uuid: uuid,
                        diagnosis: document.getElementById('edit-ehr-diagnosis').value.trim(),
                        clinical_metrics: metrics,
                        confirmed: byId('confirm-revision').checked,
                        expected_version: Number(byId('edit-ehr-uuid').dataset.version),
                        change_note: document.getElementById('edit-ehr-note').value.trim() || (currentUser?.site_bound ? '' : 'Clinical update')
                    })
                });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'Update failed');
                closeEditEhrModal();
                fetchRecords();
            } catch (e) {
                st.textContent = e.message;
                st.className = 'text-xs text-rose-400';
            }
        }

        async function openEhrHistoryModal(recordUuid) {
            document.getElementById('hist-ehr-title').textContent = `Version History · ${recordUuid}`;
            const body = document.getElementById('hist-ehr-body');
            body.innerHTML = '<p class="text-slate-400">Loading…</p>';
            document.getElementById('ehr-history-modal').classList.remove('hidden');
            try {
                const res = await apiFetch(`${API_BASE}/api/ehr/versions?record_uuid=${encodeURIComponent(recordUuid)}`);
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'Could not load history');
                const vers = data.versions || [];
                body.innerHTML = vers.length ? vers.map(v => `
                    <div class="p-3 rounded-lg bg-[#0B1120] border border-slate-800 space-y-1">
                        <div class="flex items-center justify-between">
                            <span class="font-semibold text-white">v${escTxt(v.version)} · ${escTxt(v.updated_by_name || 'Physician')}</span>
                            <span class="text-[11px] text-slate-500">${escTxt((v.created_at || '').slice(0, 19).replace('T', ' '))}</span>
                        </div>
                        <p class="text-slate-300">${escTxt(v.diagnosis)}</p>
                        <p class="text-[11px] text-slate-500">${escTxt(v.change_note || '')} · Hash: <span class="font-mono text-slate-400">${escTxt((v.record_hash || '').slice(0, 16))}...</span></p>
                    </div>
                `).join('') : '<p class="text-slate-500">No version history recorded.</p>';
            } catch (e) {
                body.innerHTML = `<p class="text-rose-400">${escTxt(e.message)}</p>`;
            }
        }

        // HL7 FHIR R4 Export & Import (Doctor + Patient)
        async function exportRecordFhir(recordUuid, statusEl = null) {
            if (statusEl) {
                statusEl.textContent = 'Exporting HL7 FHIR R4 Bundle…';
                statusEl.className = 'text-sm text-slate-300';
            }
            try {
                const res = await apiFetch(`${API_BASE}/api/fhir/export/${encodeURIComponent(recordUuid)}`, { cache: 'no-store' });
                const data = await res.json();
                if (!res.ok) throw new Error(data.message || `Export failed (HTTP ${res.status})`);
                const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/fhir+json' });
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = `${recordUuid}.fhir.json`;
                document.body.appendChild(a);
                a.click();
                a.remove();
                setTimeout(() => URL.revokeObjectURL(url), 1000);
                if (statusEl) {
                    statusEl.textContent = `Downloaded ${recordUuid}.fhir.json (${(data.entry || []).length} FHIR resources).`;
                    statusEl.className = 'text-sm text-emerald-400';
                }
            } catch (e) {
                if (statusEl) {
                    statusEl.textContent = e.message || 'FHIR export failed.';
                    statusEl.className = 'text-sm text-rose-400';
                } else {
                    alert(e.message || 'FHIR export failed.');
                }
            }
        }

        async function openFhirImportModal() {
            const modal = document.getElementById('fhir-import-modal');
            const status = document.getElementById('fhir-import-status');
            if (status) status.classList.add('hidden');
            const fileInput = document.getElementById('fhir-import-file');
            if (fileInput) fileInput.value = '';
            const jsonEl = document.getElementById('fhir-import-json');
            if (jsonEl) jsonEl.value = '';
            await fetchDoctorPatients();
            const srcSelect = document.getElementById('modal-patient-id');
            const dstSelect = document.getElementById('fhir-import-patient-id');
            if (srcSelect && dstSelect) {
                dstSelect.innerHTML = srcSelect.innerHTML;
                dstSelect.disabled = srcSelect.disabled;
            }
            if (modal) modal.classList.remove('hidden');
        }

        function closeFhirImportModal() {
            document.getElementById('fhir-import-modal')?.classList.add('hidden');
        }

        function loadFhirImportFile(inputEl) {
            const file = inputEl?.files?.[0];
            if (!file) return;
            const status = document.getElementById('fhir-import-status');
            const reader = new FileReader();
            reader.onload = () => {
                const ta = document.getElementById('fhir-import-json');
                if (ta) ta.value = String(reader.result || '');
                if (status) {
                    status.textContent = `Loaded ${file.name}. Review JSON and click Import Bundle.`;
                    status.className = 'text-xs rounded-lg p-2 bg-slate-900/80 text-blue-300 border border-slate-700';
                }
            };
            reader.readAsText(file);
        }

        async function submitFhirImport(ev) {
            ev.preventDefault();
            const btn = document.getElementById('btn-submit-fhir-import');
            const status = document.getElementById('fhir-import-status');
            const showErr = msg => {
                if (status) {
                    status.textContent = msg;
                    status.className = 'text-xs rounded-lg p-2 bg-rose-950/60 text-rose-300 border border-rose-800';
                }
            };
            const patientId = Number(document.getElementById('fhir-import-patient-id')?.value);
            if (!Number.isInteger(patientId) || patientId <= 0) {
                showErr('Select a registered patient at this hospital.');
                return;
            }
            let bundle;
            try {
                bundle = JSON.parse(document.getElementById('fhir-import-json')?.value || '');
            } catch {
                showErr('Invalid JSON. Paste or upload a valid HL7 FHIR R4 Bundle JSON file.');
                return;
            }
            if (btn) { btn.disabled = true; btn.textContent = 'Importing…'; }
            try {
                const res = await apiFetch(`${API_BASE}/api/fhir/import`, {
                    method: 'POST',
                    body: JSON.stringify({ patient_id: patientId, bundle })
                });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || `Import failed (HTTP ${res.status})`);
                if (status) {
                    const mCount = Object.keys(data.record?.clinical_metrics || {}).length;
                    status.textContent = `Imported ${data.record?.record_uuid} (${mCount} LOINC observations saved).`;
                    status.className = 'text-xs rounded-lg p-2 bg-emerald-950/60 text-emerald-300 border border-emerald-800';
                }
                await fetchRecords();
                setTimeout(() => closeFhirImportModal(), 1200);
            } catch (e) {
                showErr(e.message || 'FHIR import failed.');
            } finally {
                if (btn) { btn.disabled = false; btn.textContent = 'Import Bundle'; }
            }
        }

        function closeEhrHistoryModal() {
            document.getElementById('ehr-history-modal').classList.add('hidden');
        }

        async function decideLifecycleUpdate(updateId, ciphertextHash, decision) {
            const reason = decision === 'REJECT' ? (prompt('Rejection reason (required for audit log):') || '') : '';
            if (decision === 'REJECT' && !reason.trim()) return;
            try {
                const res = await apiFetch(`${API_BASE}/api/lifecycle/cmo-sign-and-decide`, {
                    method: 'POST',
                    body: JSON.stringify({ update_id: updateId, decision, reason })
                });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'Lifecycle CMO decision failed');
                fetchCmoPendingUpdates();
            } catch (e) { alert(e.message); }
        }

        async function loadDoctorPendingReports() {
            const el = document.getElementById('doctor-pending-reports-list');
            if (!el) return;
            try {
                const res = await apiFetch(`${API_BASE}/api/doctor/pending-reports`);
                const data = await res.json();
                const rows = data.reports || [];
                el.innerHTML = rows.length ? rows.map(r => `
                    <div class="p-3 rounded-lg bg-[#0B1120] border border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                        <div class="min-w-0">
                            <div class="font-medium text-white">${escTxt(r.original_filename)} <span class="text-slate-500 font-mono text-[10px]">${escTxt(r.report_uuid)}</span></div>
                            <div class="text-[11px] text-slate-400">Patient #${escTxt(r.patient_id)} · Review: <strong class="text-blue-300">${escTxt(r.review_status)}</strong> · Training: <strong class="text-emerald-400">${escTxt(r.eligibility_status)}</strong></div>
                        </div>
                        <button data-click="markReportUnderReview1" data-arg0="${escTxt(r.report_uuid)}" class="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded text-[11px] shrink-0">Start Review</button>
                    </div>
                `).join('') : '<p class="text-slate-500">No uploaded patient reports queued for review.</p>';
            } catch (e) { el.innerHTML = `<p class="text-rose-400">${escTxt(e.message)}</p>`; }
        }

        async function markReportUnderReview(reportUuid) {
            try {
                const res = await apiFetch(`${API_BASE}/api/doctor/review-report`, {
                    method: 'POST',
                    body: JSON.stringify({ report_uuid: reportUuid, mark_under_review: true })
                });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'Review update failed');
                loadDoctorPendingReports();
            } catch (e) { alert(e.message); }
        }

        async function loadHospitalModelHistory() {
            const el = document.getElementById('hospital-model-history-list');
            if (!el) return;
            try {
                const res = await apiFetch(`${API_BASE}/api/hospital/models`);
                const data = await res.json();
                const rows = data.models || [];
                el.innerHTML = rows.length ? rows.map(m => `
                    <div class="p-3 rounded-lg bg-[#0B1120] border ${m.is_active ? 'border-emerald-700' : 'border-slate-800'} flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                        <div class="min-w-0">
                            <div class="text-white font-mono text-[11px]">R#${escTxt(m.round_number)} · ${escTxt(m.decision_status)} ${m.is_active ? '<span class="ml-1 px-1.5 py-0.5 bg-emerald-950 text-emerald-300 border border-emerald-700 rounded text-[10px]">ACTIVE</span>' : ''}</div>
                            <div class="text-[10px] font-mono text-slate-500 truncate">${escTxt(m.global_model_hash)}</div>
                            <div class="text-[11px] text-slate-400">${escTxt(m.decision_reason || '')}</div>
                        </div>
                        ${(!m.is_active && m.verified_hash_match && m.decision_status === 'ACCEPTED') ? `<button data-click="rollbackHospitalModel1" data-arg0="${Number(m.id)}" class="px-2.5 py-1 bg-amber-900 hover:bg-amber-800 text-amber-100 rounded text-[11px] shrink-0">Activate / Rollback</button>` : ''}
                    </div>
                `).join('') : '<p class="text-slate-500">No global model versions evaluated at this hospital yet.</p>';
            } catch (e) { el.innerHTML = `<p class="text-rose-400">${escTxt(e.message)}</p>`; }
        }

        async function rollbackHospitalModel(modelId) {
            const reason = prompt('Reason for switching/rolling back active hospital model:');
            if (!reason || !reason.trim()) return;
            try {
                const res = await apiFetch(`${API_BASE}/api/hospital/select-model`, {
                    method: 'POST',
                    body: JSON.stringify({ model_id: modelId, reason })
                });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'Model switch failed');
                loadHospitalModelHistory();
            } catch (e) { alert(e.message); }
        }

        async function fetchCmoPendingUpdates() {
            const card = document.getElementById('cmo-review-queue-card');
            if (!card) return;
            if (!currentUser || !currentUser.is_head_doctor) {
                card.classList.add('hidden');
                return;
            }
            card.classList.remove('hidden');
            const lcList = document.getElementById('cmo-lifecycle-pending-list');
            if (lcList) {
                try {
                    const lcRes = await apiFetch(`${API_BASE}/api/lifecycle/pending-approvals`);
                    const lcData = await lcRes.json();
                    const lcRows = lcData.pending || [];
                    lcList.innerHTML = lcRows.length ? `
                        <div class="p-2.5 rounded-lg bg-[#0B1120] border border-slate-800 space-y-2 mb-2">
                            <div class="text-[11px] font-semibold text-blue-300 uppercase tracking-wide">Cryptographic Lifecycle Approvals (${lcRows.length})</div>
                            ${lcRows.map(u => `
                                <div class="p-2.5 rounded border border-slate-700 bg-slate-900/60 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                                    <div class="min-w-0">
                                        <div class="font-mono text-blue-300 text-[11px]">${escTxt(u.update_id)} · R#${escTxt(u.round_number)} · ${escTxt(u.state)}</div>
                                        <div class="text-slate-300 text-[11px]">${escTxt(u.hospital_id)} · Doctor ${escTxt(u.doctor_id)} · n=${escTxt(u.sample_count)}</div>
                                        <div class="font-mono text-[10px] text-slate-500 truncate">${escTxt(u.ciphertext_hash)}</div>
                                    </div>
                                    <div class="flex gap-2 shrink-0">
                                        <button data-click="decideLifecycleUpdate1" data-arg0="${escTxt(u.update_id)}" data-arg1="${escTxt(u.ciphertext_hash)}" class="px-2.5 py-1 bg-emerald-700 hover:bg-emerald-600 text-white rounded text-[11px] font-medium">Approve &amp; Sign</button>
                                        <button data-click="decideLifecycleUpdate2" data-arg0="${escTxt(u.update_id)}" data-arg1="${escTxt(u.ciphertext_hash)}" class="px-2.5 py-1 bg-rose-900 hover:bg-rose-800 text-rose-100 rounded text-[11px] font-medium">Reject</button>
                                    </div>
                                </div>
                            `).join('')}
                        </div>
                    ` : '';
                } catch (e) { lcList.innerHTML = `<p class="text-[11px] text-rose-400">Lifecycle queue error: ${escTxt(e.message)}</p>`; }
            }
            const list = document.getElementById('cmo-pending-list');
            try {
                const res = await apiFetch(`${API_BASE}/api/doctor/pending-updates`);
                const data = await res.json();
                if (!res.ok || !data.success) return;
                const updates = data.updates || [];
                if (!updates.length) {
                    list.innerHTML = '<p class="text-slate-500">No local model updates submitted yet for your hospital.</p>';
                    return;
                }
                list.innerHTML = updates.map(u => `
                    <div class="p-3 rounded-lg bg-[#0B1120] border border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                        <div class="min-w-0">
                            <span class="font-semibold text-white">${escTxt(u.doctor_name)} (${escTxt(u.doctor_specialty)})</span>
                            <span class="text-slate-400 block">Acc: ${escTxt(u.local_accuracy)}% · Samples: ${escTxt(u.samples_count)} · Status: <strong class="text-slate-200">${escTxt(u.approval_status)}</strong></span>
                            <span class="font-mono text-[11px] text-slate-500 truncate block">${escTxt(u.update_hash)}</span>
                        </div>
                        <div class="flex gap-2 shrink-0">
                            <button data-click="decideCmoUpdate1" data-arg0="${escTxt(u.update_hash)}" class="px-3 py-1.5 bg-emerald-700 hover:bg-emerald-600 text-white rounded-lg text-xs font-medium">Approve</button>
                            <button data-click="decideCmoUpdate2" data-arg0="${escTxt(u.update_hash)}" class="px-3 py-1.5 bg-rose-900 hover:bg-rose-800 text-rose-100 rounded-lg text-xs font-medium">Reject</button>
                        </div>
                    </div>
                `).join('');
            } catch (e) { console.log('CMO queue note:', e); }
        }

        async function decideCmoUpdate(updateHash, decision) {
            try {
                const res = await apiFetch(`${API_BASE}/api/doctor/approve-edge-update`, {
                    method: 'POST',
                    body: JSON.stringify({ update_hash: updateHash, decision })
                });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'Decision failed');
                fetchCmoPendingUpdates();
                fetchDoctorEdgeFLInfo();
            } catch (e) { alert(e.message); }
        }

        function configureReview() {
            const kind = byId('review-action').value;
            const doctor = kind === 'doctor' || kind === 'suspend';
            byId('review-doctor-field').classList.toggle('hidden', !doctor);
            byId('review-doctor').required = doctor;
            for (const name of ['expiry', 'evidence', 'reason']) {
                const field = byId('review-' + name);
                field.required = kind === 'hospital' || kind === 'doctor' || (kind === 'suspend' && name === 'reason');
                field.disabled = !field.required;
                field.closest('label').classList.toggle('hidden', field.disabled);
            }
            const details = byId('review-details');
            details.textContent = doctor ? (byId('review-doctor').selectedOptions[0]?.dataset.details || 'No clinician selected.')
                                         : details.dataset.hospital || '';
            byId('site-review').querySelector('[type=checkbox]').checked = false;
        }

        async function loadSiteReview() {
            const summary = byId('review-summary');
            const select = byId('review-doctor');
            const details = byId('review-details');
            const submit = byId('site-review').querySelector('button');
            submit.disabled = true;
            select.replaceChildren(new Option('Select clinician', ''));
            details.dataset.hospital = '';
            try {
                const [h, d] = await Promise.all(['hospitals', 'doctors'].map(async part => {
                    const res = await apiFetch(API_BASE + '/api/identity/' + part);
                    if (!res.ok) throw Error();
                    return res.json();
                }));
                const hospital = h.hospitals.find(item => item.hospital_id === currentUser.hospital_id);
                summary.textContent = hospital ? hospital.hospital_name + ' · ' + hospital.status + ' · Manual document review'
                                               : 'Register this hospital before requesting a review.';
                if (hospital) {
                    details.dataset.hospital = [hospital.legal_registration_no, hospital.institutional_licence_no,
                        hospital.evidence_doc_sha256].join(' · ');
                }
                for (const doc of d.doctors) {
                    const opt = new Option(doc.doctor_name + ' · ' + doc.status, doc.doctor_id);
                    opt.dataset.details = [doc.medical_reg_no, doc.registration_council, doc.specialty,
                        doc.evidence_doc_sha256].join(' · ');
                    select.add(opt);
                }
                submit.disabled = !hospital;
            } catch {
                summary.textContent = 'Credential registry unavailable. Refresh to retry.';
            }
            configureReview();
        }

        async function submitSiteReview(ev) {
            ev.preventDefault();
            const kind = byId('review-action').value;
            const status = byId('review-result');
            const btn = byId('site-review').querySelector('button');
            const reason = byId('review-reason').value.trim();
            const body = { hospital_id: currentUser.hospital_id };
            const actions = {hospital: 'hospitals/verify', activate: 'hospitals/activate',
                             doctor: 'doctors/verify', suspend: 'doctors/status'};
            if (kind === 'doctor' || kind === 'suspend') body.doctor_id = byId('review-doctor').value;
            if (kind === 'suspend') Object.assign(body, {reason, status: 'SUSPENDED'});
            if (kind === 'hospital' || kind === 'doctor') {
                Object.assign(body, {review_reason: reason, evidence_doc_ref: byId('review-evidence').value.trim(),
                    verification_source: 'manual_document_review',
                    credential_expires_at: new Date(byId('review-expiry').value).toISOString()});
                if (kind === 'hospital') body.approve = true;
                else body.verify_affiliation = true;
            }
            btn.disabled = true;
            try {
                const res = await apiFetch(API_BASE + '/api/identity/' + actions[kind],
                                           {method: 'POST', body: JSON.stringify(body)});
                const data = await res.json();
                if (!res.ok || !data.success) throw Error(data.message || 'Review not recorded.');
                status.textContent = 'Decision recorded.';
                byId('site-review').reset();
                await loadSiteReview();
                loadPublicHospitalOptions();
            } catch (error) {
                status.textContent = error.message;
                btn.disabled = false;
            }
        }

        document.addEventListener('change', event => {
            if (['review-doctor', 'review-action'].includes(event.target.id)) configureReview();
        });

        let queueRequest = 0;
        async function loadAnchorQueue(retry = null) {
            const panel = byId('anchor-panel');
            const hid = byId('anchor-site').value;
            const status = byId('anchor-summary');
            const list = byId('anchor-jobs');
            const request = ++queueRequest;
            list.replaceChildren();
            panel.classList.toggle('hidden', !hid);
            if (!hid) return;
            status.textContent = 'Checking saved records…';
            try {
                const path = API_BASE + '/api/admin/anchors';
                const res = retry
                    ? await apiFetch(path + '/retry', {method:'POST', body:JSON.stringify({
                        hospital_id:hid, record_uuid:retry.record_uuid, version:retry.version})})
                    : await apiFetch(path + '?hospital_id=' + encodeURIComponent(hid));
                const data = await res.json();
                if (request !== queueRequest) return;
                if (!res.ok || !data.success) throw Error(data.message || 'Queue unavailable.');
                const counts = data.counts;
                const pending = (counts.queued || 0) + (counts.running || 0);
                status.textContent = [
                    (counts.confirmed || 0) + ' confirmed', pending + ' pending',
                    (counts.review || 0) + ' need review', (counts.local || 0) + ' local only',
                    data.audit_valid ? 'Local audit chain intact' : 'Audit mismatch · Contact the operator'
                ].join(' · ');
                for (const job of data.jobs) {
                    const row = document.createElement('li');
                    const text = document.createElement('span');
                    text.textContent = job.record_uuid + ' · v' + job.version + ' · ' +
                        (job.reason || job.state).replaceAll('_', ' ') + ' · Attempts ' + job.attempts;
                    row.appendChild(text);
                    if (data.audit_valid && job.state === 'review' &&
                            ['retry_limit','reverted','credentials_inactive','missing_target'].includes(job.reason)) {
                        const button = document.createElement('button');
                        button.type = 'button';
                        button.textContent = 'Retry';
                        button.addEventListener('click', () => {
                            if (window.confirm('Confirm the approved ledger deployment and retry this version?')) loadAnchorQueue(job);
                        });
                        row.appendChild(button);
                    }
                    list.appendChild(row);
                }
            } catch (err) {
                if (request === queueRequest) status.textContent = err.message || 'Queue unavailable. Refresh to retry.';
            }
        }

        document.addEventListener('DOMContentLoaded', () => {
            byId('anchor-site').addEventListener('change', () => loadAnchorQueue());
            byId('anchor-refresh').addEventListener('click', () => loadAnchorQueue());
        });

        async function loadAdminHospitalPanel() {
            if (currentUser?.site_enrollment) loadSiteReview();
            loadPublicHospitalOptions();
            const tbody = document.getElementById('admin-db-stats-body');
            if (!tbody) return;
            try {
                const res = await apiFetch(`${API_BASE}/api/hospitals/databases`);
                const data = await res.json();
                if (!res.ok || !data.success || !Array.isArray(data.databases)) throw Error();
                const picker = byId('anchor-site');
                const previous = picker.value;
                picker.replaceChildren(...data.databases.map(row => new Option(row.hospital_id, row.hospital_id)));
                if (data.databases.some(row => row.hospital_id === previous)) picker.value = previous;
                loadAnchorQueue();
                byId('fl-hospital-count').textContent = data.databases.length;
                const totals = data.databases.map(row => row.reports_count);
                byId('fl-report-count').textContent = totals.every(Number.isSafeInteger)
                    ? totals.reduce((sum,n) => sum+n,0).toLocaleString() : '—';
                tbody.innerHTML = data.databases.map(d => `
                    <tr>
                        <td class="px-3 py-2 font-mono text-white">${escTxt(d.hospital_id)}</td>
                        <td class="px-3 py-2 font-mono text-slate-400">${escTxt(d.db_file)}</td>
                        <td class="px-3 py-2">${escTxt(d.ehr_count)}</td>
                        <td class="px-3 py-2">${escTxt(d.reports_count)}</td>
                        <td class="px-3 py-2 text-emerald-400 font-medium">${escTxt(d.training_samples)}</td>
                        <td class="px-3 py-2 text-slate-400">${escTxt(d.size_kb)} KB</td>
                    </tr>
                `).join('');
                const headers = tbody.closest('table').tHead.rows[0].cells;
                for (const row of tbody.rows) {
                    Array.from(row.cells).forEach((cell, i) => cell.dataset.label = headers[i].textContent);
                }
            } catch {
                byId('fl-hospital-count').textContent = byId('fl-report-count').textContent = '—';
                tbody.innerHTML = '<tr><td colspan="6">Hospital inventory unavailable. Refresh to retry.</td></tr>';
            }
        }

        async function submitRegisterHospital(ev) {
            ev.preventDefault();
            const st = document.getElementById('reg-hosp-status');
            st.textContent = 'Registering…';
            try {
                const res = await apiFetch(`${API_BASE}/api/hospitals/register`, {
                    method: 'POST',
                    body: JSON.stringify({
                        hospital_id: document.getElementById('reg-hosp-id').value.trim(),
                        hospital_name: document.getElementById('reg-hosp-name').value.trim(),
                        city: byId('reg-hosp-city').value.trim(),
                        legal_registration_no: byId('reg-hosp-legal').value.trim(),
                        institutional_licence_no: byId('reg-hosp-licence').value.trim(),
                        evidence_doc_sha256: byId('reg-hosp-evidence').value.trim(),
                        evidence_doc_ref: byId('reg-hosp-ref').value.trim(),
                        node_address: byId('reg-hosp-node').value.trim()
                    })
                });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'Registration failed');
                st.textContent = 'Hospital submitted. Independent verification and activation are pending.';
                st.className = 'text-xs text-emerald-400';
                ev.target.reset();
                loadAdminHospitalPanel();
            } catch (e) {
                st.textContent = e.message;
                st.className = 'text-xs text-rose-400';
            }
        }

        let inviteTimer;
        async function submitPatientInvite(ev) {
            ev.preventDefault();
            const form = byId('patient-invites');
            const status = byId('invite-result');
            const buttons = form.querySelectorAll('button');
            clearTimeout(inviteTimer);
            status.textContent = 'Checking enrollment…';
            buttons.forEach(button => { button.disabled = true; });
            try {
                const result = await apiFetch(API_BASE + '/api/admin/patient-invitations', {
                    method: 'POST',
                    body: JSON.stringify({
                        action: ev.submitter?.value || 'issue',
                        identity_checked: byId('invite-checked').checked,
                        email: byId('invite-email').value.trim(),
                        chart_ref: byId('invite-chart').value.trim()
                    })
                });
                const data = await result.json();
                if (!result.ok || !data.success) throw Error(data.message || 'Enrollment unavailable.');
                form.reset();
                status.textContent = data.invitation
                    ? 'Copy now. This code disappears in 60 seconds. ' + data.invitation
                    : 'Invitation revoked.';
                inviteTimer = setTimeout(() => { status.textContent = ''; }, 60000);
            } catch (error) {
                status.textContent = error.message;
            } finally {
                buttons.forEach(button => { button.disabled = false; });
            }
        }

        async function submitAssignDoctor(ev) {
            ev.preventDefault();
            const st = document.getElementById('asn-doc-status');
            st.textContent = 'Adding doctor…';
            try {
                const res = await apiFetch(`${API_BASE}/api/hospitals/assign-doctor`, {
                    method: 'POST',
                    body: JSON.stringify({
                        hospital_id: document.getElementById('asn-hosp-id').value.trim(),
                        name: document.getElementById('asn-doc-name').value.trim(),
                        email: document.getElementById('asn-doc-email').value.trim(),
                        password: document.getElementById('asn-doc-pw').value,
                        specialty: document.getElementById('asn-doc-spec').value.trim(),
                        license_number: document.getElementById('asn-doc-lic').value.trim(),
                        registration_council: byId('asn-doc-council').value.trim(),
                        evidence_doc_sha256: byId('asn-doc-evidence').value.trim(),
                        is_head_doctor: false
                    })
                });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'Failed');
                st.textContent = data.identity_status === 'PENDING_VERIFICATION'
                    ? 'Account created. Clinical privileges are pending verification.'
                    : 'Account created without clinical privileges. Submit credentials to the identity registry.';
                st.className = 'text-xs text-emerald-400';
                ev.target.reset();
                if (currentUser?.site_enrollment) loadSiteReview();
            } catch (e) {
                st.textContent = e.message;
                st.className = 'text-xs text-rose-400';
            }
        }

        async function aggregateVerifiedUpdates() {
            const btn = document.getElementById('btn-agg-verified');
            if (btn) btn.disabled = true;
            try {
                const res = await apiFetch(`${API_BASE}/api/fl/aggregate-verified`, { method: 'POST', body: '{}' });
                const data = await res.json();
                if (!res.ok || !data.success) throw new Error(data.message || 'Aggregation failed');
                appendFLLog(`[OK] ${data.message}`, 'text-emerald-400');
                fetchFLStatus();
            } catch (e) {
                appendFLLog(`[REJECTED] ${e.message}`, 'text-amber-400');
            } finally {
                if (btn) btn.disabled = false;
            }
        }

        // Initialize on load
        window.onload = function() {
            const urlParams = new URLSearchParams(window.location.hash.slice(1) || window.location.search);
            const resetTok = urlParams.get('reset_token');
            if (resetTok) {
                window.history.replaceState({}, document.title, window.location.pathname);
                openResetPasswordForm(resetTok);
            } else {
                restoreSession();
            }

        };

// Bind click events for static and dynamically rendered controls.
document.addEventListener("click", event => {
    const el = event.target.closest("[data-click]");
    if (!el) return;
    switch (el.dataset.click) {
        case "showAuthTab1": showAuthTab('signin'); break;
        case "showAuthTab2": showAuthTab('register'); break;
        case "openForgotPassword1": openForgotPassword(); break;
        case "togglePasswordVisibility1": togglePasswordVisibility('login-password', el); break;
        case "openResetPasswordForm1": openResetPasswordForm(); break;
        case "togglePasswordVisibility2": togglePasswordVisibility('reset-new-password', el); break;
        case "cancelMfaLogin1": cancelMfaLogin(); break;
        case "togglePasswordVisibility3": togglePasswordVisibility('reg-password', el); break;
        case "toggleMenu1": toggleMenu(false); break;
        case "toggleMenu2": toggleMenu(); break;
        case "openSecurityModal1": openSecurityModal(); break;
        case "showTab1": showTab('tab-doctor'); break;
        case "showTab2": showTab('tab-doctor-edge-fl'); break;
        case "showTab3": showTab('tab-patient'); break;
        case "showTab4": showTab('tab-predict'); break;
        case "showTab5": showTab('tab-verify'); break;
        case "showTab6": showTab('tab-fl'); break;
        case "showTab7": showTab('tab-blockchain'); break;
        case "showTab8": showTab('tab-clinic'); break;
        case "toggleMenu3": toggleMenu(false);openSecurityModal(); break;
        case "signOut1": signOut(); break;
        case "dismissGlobalUpdateNotification1": dismissGlobalUpdateNotification(); break;
        case "openGlobalModelModal1": openGlobalModelModal(); break;
        case "applyGlobalModelUpdate1": applyGlobalModelUpdate(); break;
        case "savePatientConsent1": savePatientConsent(); break;
        case "openCreateModal1": openCreateModal(); break;
        case "openFhirImportModal1": openFhirImportModal(); break;
        case "closeFhirImportModal1": closeFhirImportModal(); break;
        case "exportRecordFhir1": exportRecordFhir(el.dataset.arg0); break;
        case "selectDiseaseMode1": selectDiseaseMode('cardiovascular'); break;
        case "selectDiseaseMode2": selectDiseaseMode('diabetes'); break;
        case "verifyDoctorOnChain1": verifyDoctorOnChain(); break;
        case "fetchRecords1": fetchRecords(); break;
        case "runDoctorLocalTraining1": runDoctorLocalTraining(); break;
        case "approveModelByHeadDoctor1": approveModelByHeadDoctor(); break;
        case "pushDoctorModelUpdate1": pushDoctorModelUpdate(); break;
        case "syncLatestGlobalModel1": syncLatestGlobalModel(); break;
        case "loadHospitalDatasetEligibilityStats1": loadHospitalDatasetEligibilityStats('hospital-dataset-stats'); break;
        case "loadDoctorPendingReports1": loadDoctorPendingReports(); break;
        case "loadHospitalModelHistory1": loadHospitalModelHistory(); break;
        case "fetchCmoPendingUpdates1": fetchCmoPendingUpdates(); break;
        case "runRiskPrediction1": runRiskPrediction(); break;
        case "toggleQrCameraScanner1": toggleQrCameraScanner(); break;
        case "verifyRecordAuthenticity1": verifyRecordAuthenticity(); break;
        case "fetchFLStatus1": fetchFLStatus(); break;
        case "verifyFLUpdates1": verifyFLUpdates(); break;
        case "aggregateVerifiedUpdates1": aggregateVerifiedUpdates(); break;
        case "runRealFlowerNetwork1": runRealFlowerNetwork(); break;
        case "refreshActiveFLJob1": refreshActiveFLJob(); break;
        case "cancelActiveFLJob1": cancelActiveFLJob(); break;
        case "loadAdminHospitalPanel1": loadAdminHospitalPanel(); break;
        case "fetchBlocks1": fetchBlocks(); break;
        case "closeCreateModal1": closeCreateModal(); break;
        case "submitNewEHR1": submitNewEHR(); break;
        case "closeQRModal1": closeQRModal(); break;
        case "closeSecurityModal1": closeSecurityModal(); break;
        case "startMfaSetup1": startMfaSetup(); break;
        case "confirmEnableMfa1": confirmEnableMfa(); break;
        case "disableMfa1": disableMfa(); break;
        case "revokeOtherSessions1": revokeOtherSessions(); break;
        case "openEditEhrModal1": openEditEhrModal(el.dataset.arg0); break;
        case "openEhrHistoryModal1": openEhrHistoryModal(el.dataset.arg0); break;
        case "openPatientDocsModal1": openPatientDocsModal(Number(el.dataset.arg1), el.dataset.arg0); break;
        case "viewQRCode1": viewQRCode(el.dataset.arg0, el.dataset.arg1); break;
        case "verifyThisRecord1": verifyThisRecord(el.dataset.arg0); break;
        case "verifyPatientReport1": verifyPatientReport(el.dataset.arg0); break;
        case "deletePatientReport1": deletePatientReport(el.dataset.arg0); break;
        case "markReportUnderReview1": markReportUnderReview(el.dataset.arg0); break;
        case "rollbackHospitalModel1": rollbackHospitalModel(Number(el.dataset.arg0)); break;
        case "decideLifecycleUpdate1": decideLifecycleUpdate(el.dataset.arg0, el.dataset.arg1, 'APPROVE'); break;
        case "decideLifecycleUpdate2": decideLifecycleUpdate(el.dataset.arg0, el.dataset.arg1, 'REJECT'); break;
        case "decideCmoUpdate1": decideCmoUpdate(el.dataset.arg0, 'approve'); break;
        case "decideCmoUpdate2": decideCmoUpdate(el.dataset.arg0, 'reject'); break;
        case "closePatientDocsModal1": closePatientDocsModal(); break;
        case "closeEditEhrModal1": closeEditEhrModal(); break;
        case "closeEhrHistoryModal1": closeEhrHistoryModal(); break;
        case "closeGlobalModelModal1": closeGlobalModelModal(); break;
        case "applyGlobalModelUpdate2": applyGlobalModelUpdate(); closeGlobalModelModal(); break;
    }
});

// Bind input events for static and dynamically rendered controls.
document.addEventListener("input", event => {
    const el = event.target.closest("[data-input]");
    if (!el) return;
    switch (el.dataset.input) {
        case "updatePasswordStrength1": updatePasswordStrength(el.value); break;
        case "updateEpsilonPreview1": updateEpsilonPreview(); break;
        case "loadFhirImportFile1": loadFhirImportFile(el); break;
    }
});

// Bind submit events for static and dynamically rendered controls.
document.addEventListener("submit", event => {
    const el = event.target.closest("[data-submit]");
    if (!el) return;
    switch (el.dataset.submit) {
        case "signIn1": signIn(event); break;
        case "submitForgotPassword1": submitForgotPassword(event); break;
        case "submitResetPassword1": submitResetPassword(event); break;
        case "verifyMfaLogin1": verifyMfaLogin(event); break;
        case "registerPatient1": registerPatient(event); break;
        case "savePatientProfile1": savePatientProfile(event); break;
        case "uploadPatientReport1": uploadPatientReport(event); break;
        case "submitRegisterHospital1": submitRegisterHospital(event); break;
        case "siteReview": submitSiteReview(event); break;
        case "patientInvite": submitPatientInvite(event); break;
        case "submitAssignDoctor1": submitAssignDoctor(event); break;
        case "submitChangePassword1": submitChangePassword(event); break;
        case "uploadDoctorPatientReport1": uploadDoctorPatientReport(event); break;
        case "submitEditEhr1": submitEditEhr(event); break;
        case "submitFhirImport1": submitFhirImport(event); break;
    }
});
