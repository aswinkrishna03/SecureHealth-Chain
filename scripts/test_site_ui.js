// Execute portal handlers against named form controls and deterministic API responses.
const fs = require('node:fs');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const path = require('node:path');
const folder = path.join(__dirname, '..', 'backend', 'static');
const source = fs.readFileSync(path.join(folder, 'workflows.js'), 'utf8');
const html = fs.readFileSync(path.join(folder, 'index.html'), 'utf8');
const controls = new Map();
const sent = [];
let site = false;
let timer;
function byId(id) {
    assert.ok(html.includes('id="' + id + '"'), id);
    if (!controls.has(id)) {
        const element = {
            value: '', dataset: {}, selectedOptions: [], textContent: '', reset(){},
            tagName: id === 'reg-hospital' ? 'SELECT' : 'INPUT',
            closest(){ return this; }, querySelector(){ return this; }, querySelectorAll(){ return []; },
            classList: {toggle(name, value){this[name] = value;}, add(){}, remove(){}}
        };
        controls.set(id, element);
    }
    return controls.get(id);
}
const context = {
    currentUser: {hospital_id:'HOSP-A', site_bound:true},
    _cachedDoctorRecords: {fixture: {version:2, diagnosis:'Fixture'}},
    byId, API_BASE:'', document:{getElementById:byId, addEventListener(){}},
    fetch:async () => ({ok:true, json:async () => ({success:true, invitation_required:site,
        hospitals:[{hospital_id:'HOSP-A', hospital_name:'Test Hospital'}]})}),
    apiFetch:async (url, options) => {
        sent.push([url, JSON.parse(options.body)]);
        return {ok:true,json:async()=>({success:true,invitation:'temporary-code'})};
    },
    escTxt:value=>value, setTimeout:fn=>{timer=fn;}, clearTimeout(){}, updatePasswordStrength(){}, fetchRecords(){}
};
for (const [start, end] of [
    ['async function loadPublicHospitalOptions(', 'function showAuthTab('],
    ['async function registerPatient(', 'async function signIn('],
    ['function configureReview(', 'async function loadAdminHospitalPanel('],
    ['let inviteTimer;', 'async function submitAssignDoctor('],
    ['function openEditEhrModal(', 'async function showEhrVersions('],
]) {
    const a = source.indexOf(start);
    let b = source.indexOf(end, a);
    if (end.includes('showEhrVersions')) b = source.indexOf('async function ', source.indexOf('async function submitEditEhr(',a)+18);
    assert(a>=0 && b>a, start);
    vm.runInNewContext(source.slice(a,b),context);
}
const event = {preventDefault(){},submitter:{value:'issue'}};
(async () => {
    for (site of [false,true]) {
        await context.loadPublicHospitalOptions();
        assert.equal(byId('reg-invitation').required, site);
        assert.equal(byId('invitation-field').classList.hidden, !site);
        assert.equal(byId('reg-submit').disabled, false);
    }
    byId('reg-invitation').value = 'fixture-code';
    await context.registerPatient(event);
    assert.equal(sent.at(-1)[1].invitation, 'fixture-code');
    assert.equal(byId('reg-invitation').value, '');
    byId('invite-checked').checked = true;
    await context.submitPatientInvite(event);
    assert.equal(sent.at(-1)[1].identity_checked, true);
    assert.match(byId('invite-result').textContent,/temporary-code/);
    timer();
    assert.equal(byId('invite-result').textContent,'');
    for (const action of ['doctor','hospital','activate','suspend']) {
        byId('review-action').value = action;
        context.configureReview();
        assert.equal(byId('review-doctor').required, ['doctor','suspend'].includes(action));
        assert.equal(byId('review-expiry').required, ['doctor','hospital'].includes(action));
        assert.equal(byId('review-reason').required, action !== 'activate');
    }
    context.openEditEhrModal('fixture');
    byId('edit-ehr-note').value='Reason';
    byId('confirm-revision').checked=true;
    await context.submitEditEhr(event);
    assert.equal(sent.at(-1)[1].expected_version,2);
    assert.equal(sent.at(-1)[1].confirmed,true);
    console.log('PASS legacy and site registration, code clearing, review fields and correction confirmation');
})().catch(error => { console.error(error); process.exitCode=1; });
