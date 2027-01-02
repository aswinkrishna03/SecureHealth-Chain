// Presentation state only. Role permissions remain in the portal and API.
function byId(id) { return document.getElementById(id); }
function toggleMenu(open = !document.body.classList.contains('menu-open')) {
    const toggle = document.querySelector('.menu');
    const wasOpen = document.body.classList.contains('menu-open');
    document.body.classList.toggle('menu-open', open);
    toggle.setAttribute('aria-expanded', String(open));
    if (open) byId('rail').focus();
    else if (wasOpen && toggle.getClientRects().length) toggle.focus();
}
function filterEntries() {
    const term = byId('find-record').value.trim().toLowerCase();
    const rows = [...byId('records-table-body').rows];
    let count = 0;
    for (const row of rows) {
        row.hidden = !Array.from(row.cells).slice(0, 5).some(cell => cell.textContent.toLowerCase().includes(term));
        if (!row.hidden) count++;
    }
    byId('record-total').textContent = term ? count + ' of ' + rows.length + ' matching' : count + (count === 1 ? ' record' : ' records');
    byId('entry-state').textContent = count ? '' : rows.length ? 'No matches. Try another name or record ID.' : 'No records yet. Choose New record to create the first entry.';
}
function selectWorkspace(tab, user) {
    const get = byId;
    toggleMenu(false);
    const patient = user.role === 'patient';
    document.body.dataset.role = user.role;
    get('role').textContent = user.is_head_doctor ? 'Head doctor' : ({patient:'Patient',admin:'Administrator',doctor:'Doctor',pharmacist:'Pharmacist',lab_tech:'Lab technician'})[user.role];
    const name = user.name || get('role').textContent;
    get('signed-in-user').textContent = name;
    get('initials').textContent = name.replace(/^Dr\.?\s+/i,'').split(/\s+/).slice(0,2).map(i=>i[0]).join('').toUpperCase();
    get('facility').textContent = user.hospital_name || 'Hospital network';
    get('today').textContent = new Date().toLocaleDateString('en-GB',{weekday:'long',month:'long',day:'numeric'});
    document.querySelectorAll('#rail .tab-btn').forEach(btn => {
        if (btn.id === tab.replace('tab-', 'nav-')) btn.setAttribute('aria-current','page');
        else btn.removeAttribute('aria-current');
    });
    const messages = {
        'tab-doctor':['Welcome, ' + name, 'Review your patients’ records and manage clinical entries.'],
        'tab-patient':['Welcome, ' + name, 'Your records, reports and privacy choices in one place.'],
        'tab-clinic':['Clinic care','Appointments, e-prescriptions and laboratory orders for your hospital.'],
        'tab-fl':['Network overview','Monitor hospital participation and research model updates.'],
        'tab-blockchain':['Ledger activity','Review recorded transactions and registry status.'],
        'tab-predict':['Research screening','For research use only. Results cannot establish a diagnosis.'],
        'tab-verify':['Record verification','Compare a record with its registered fingerprint.'],
        'tab-doctor-edge-fl':['Clinical research','Review eligible data, model updates and approvals.']
    };
    const [title, desc] = messages[tab];
    get('greeting').textContent = title;
    get('overview').textContent = desc;
    document.title = (patient ? 'My records' : document.querySelector('#rail [aria-current]')?.textContent || 'Portal') + ' · SecureHealth Chain';
    window.scrollTo(0,0);
}
document.addEventListener('DOMContentLoaded', () => {
    const overlay = byId('login-overlay');
    function updateAccess() {
        const mode = overlay.querySelector('form:not(.hidden)')?.id;
        const copy = {
            'form-signin':['Welcome back','Access your records or staff workspace.'],
            'form-register':['Create an account','Register as a patient with your hospital.']
        }[mode];
        overlay.querySelector('.welcome').hidden = !copy;
        overlay.querySelector('.auth-switch').hidden = !copy;
        if (copy) {
            overlay.querySelector('h1').textContent = copy[0];
            overlay.querySelector('.welcome p').textContent = copy[1];
        }
        for (const key of ['signin','register']) byId('tab-auth-'+key).setAttribute('aria-pressed',String(mode==='form-'+key));
    }
    const syncAccess = () => document.body.classList.toggle('access-open', !overlay.classList.contains('hidden'));
    new MutationObserver(syncAccess).observe(overlay, {attributes:true, attributeFilter:['class']});
    syncAccess();
    const observer = new MutationObserver(updateAccess);
    overlay.querySelectorAll('form').forEach(form=>observer.observe(form,{attributes:true, attributeFilter:['class']}));
    updateAccess();
    byId('find-record').addEventListener('input',filterEntries);
    byId('theme').onclick = () => {
        const dark = document.body.classList.toggle('night');
        try {localStorage.setItem('shc-theme',dark?'night':'day');} catch {}
    };
    try {document.body.classList.toggle('night',localStorage.getItem('shc-theme')==='night');} catch {}
    document.querySelectorAll('[data-jump]').forEach(btn=>btn.onclick=()=>{
        toggleMenu(false);
        const target = byId(btn.dataset.jump);
        const card = target.closest('.rounded-xl.p-5') || target;
        card.scrollIntoView({behavior:matchMedia('(prefers-reduced-motion: reduce)').matches?'instant':'smooth',block:'start'});
        card.tabIndex=-1;
        card.focus({preventScroll:true});
    });
    const desktop = matchMedia('(min-width:1061px)');
    const resetMenu = () => { if (desktop.matches) toggleMenu(false); };
    if (desktop.addEventListener) desktop.addEventListener('change', resetMenu);
    else desktop.addListener(resetMenu);
    setupDialogNavigation();
});

// Display dates in the viewer's local time. Missing timestamps stay explicitly unknown.
function recordDate(raw, withTime = false) {
    if (!raw || !Number.isFinite(Date.parse(raw))) return 'Date unavailable';
    return new Date(raw).toLocaleString('en-GB', {
        dateStyle: 'medium', ...(withTime ? {timeStyle: 'short'} : {})
    });
}
function newestRecord(a, b) {
    return (Date.parse(b.created_at) || 0) - (Date.parse(a.created_at) || 0);
}
function observationName(key) {
    const fields = new Map([
        ['resting_bp','Resting BP (mm Hg)'], ['max_hr','Maximum heart rate (bpm)'],
        ['cholesterol','Cholesterol (mg/dL)'], ['angina','Angina'],
        ['fasting_blood_sugar','Fasting blood sugar flag']
    ]);
    return fields.get(key) || key.replaceAll('_',' ').replace(/^./, first=>first.toUpperCase());
}
function observationValue(key, value) {
    if (value === null || value === undefined || value === '') return 'Not recorded';
    if (['fasting_blood_sugar','angina'].includes(key)) {
        if ([0,false,'0'].includes(value)) return 'No';
        if ([1,true,'1'].includes(value)) return 'Yes';
    }
    return String(value);
}
function reportReview(state) {
    if (!state) return 'Review status unavailable';
    return state === 'PENDING_DOCTOR_REVIEW' ? 'Awaiting doctor review'
        : String(state).replaceAll('_',' ').toLowerCase().replace(/^./,first=>first.toUpperCase());
}
function sortEntries() {
    const mode = byId('record-sort').value;
    const body = byId('records-table-body');
    const rows = Array.from(body.rows);
    rows.sort((a,b)=>{
        if (mode === 'name') return a.cells[1].textContent.localeCompare(b.cells[1].textContent);
        const first = Number(a.dataset.time), second = Number(b.dataset.time);
        if (!first || !second) return Number(!first) - Number(!second);
        return mode === 'oldest' ? first-second : second-first;
    });
    body.replaceChildren(...rows);
    filterEntries();
}
function renderServiceChecks(info) {
    const container = byId('platform-checks');
    const checks = [
        ['Database',info.mysql_connected,'Connected','Offline','Check MySQL before saving records.'],
        ['Registry',info.ganache_live && info.registry_abi_supported,'Connected',info.ganache_live?'Update needed':'Offline','Check the ledger connection and contract.'],
        ['Training certificates',info.flower_tls_valid,'Valid',info.flower_tls_certs_present?'Invalid':'Missing','Check certificate expiry, trust and key pairing.'],
        ...(info.clamav_required ? [['Malware scanner',info.clamav_ready,'Connected','Unavailable','File uploads require ClamAV.']] : []),
        ['Global model',info.global_model_hash_valid,'Local check passed',info.model_issue==='simulation'?'Simulation only':'Unavailable','Screening is paused. Review the model before use.']
    ];
    container.replaceChildren();
    for (const [title,ok,yes,no,note] of checks) {
        const row = document.createElement('div');
        const label = document.createElement('strong');
        const status = document.createElement('span');
        const detail = document.createElement('small');
        label.textContent = title;
        status.textContent = ok ? yes : no;
        status.className = ok ? 'available' : 'attention';
        detail.textContent = ok ? '' : note;
        row.append(label,status,detail);
        container.appendChild(row);
    }
    byId('last-checked').textContent = (info.demo_seed_active ? 'Demo data · ' : '') +
        'Checked at ' + new Date().toLocaleTimeString();
}
document.addEventListener('DOMContentLoaded',()=>{
    byId('record-sort').addEventListener('change', sortEntries);
    const refresh = byId('refresh-network');
    refresh.addEventListener('click',async()=>{
        refresh.disabled = true;
        refresh.textContent = 'Checking…';
        try {await Promise.allSettled([fetchFLStatus(),loadAdminHospitalPanel(),fetchDbStatus(),fetchBlockchainStatus()]);}
        finally {refresh.disabled=false; refresh.textContent='Refresh status';}
    });
});

// Keep keyboard navigation inside the topmost visible dialog or mobile navigation.
function setupDialogNavigation() {
    const stack = [];
    const selectable = 'button, a[href], input, select, textarea, [tabindex]';
    const sync = dialog => {
        const index = stack.findIndex(item => item.dialog === dialog);
        if (dialog.classList.contains('hidden')) {
            if (index === -1) return;
            const [closed] = stack.splice(index, 1);
            if (index === stack.length) {
                const target = closed.trigger;
                if (target?.isConnected && target.getClientRects().length) target.focus({preventScroll:true});
                else stack[stack.length-1]?.dialog.focus();
            }
        } else if (index === -1) {
            stack.push({dialog,trigger:document.activeElement});
            dialog.scrollTop = 0;
            dialog.focus({preventScroll:true});
        }
        document.body.classList.toggle('dialog-open', stack.length > 0);
    };
    document.querySelectorAll('body > [role=dialog]').forEach(dialog => {
        new MutationObserver(()=>sync(dialog)).observe(dialog,{attributes:true,attributeFilter:['class']});
        sync(dialog);
    });
    document.addEventListener('keydown', e => {
        const active = stack[stack.length-1]?.dialog;
        const region = active || (document.body.classList.contains('menu-open') && byId('rail'));
        if (!region || e.defaultPrevented) return;
        if (e.key === 'Escape') {
            if (active) active.querySelector('button[data-click^="close"]')?.click();
            else toggleMenu(false);
            return;
        }
        if (e.key !== 'Tab') return;
        const controls = [...region.querySelectorAll(selectable)].filter(el =>
            el.tabIndex >= 0 && !el.disabled && el.getClientRects().length);
        const current = controls.indexOf(document.activeElement);
        if (current === -1 || (e.shiftKey ? current === 0 : current === controls.length-1)) {
            e.preventDefault();
            (controls[e.shiftKey ? controls.length-1 : 0] || region).focus();
        }
    });
}
