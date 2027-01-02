// Exercise actual clinic handlers using synthetic role-specific API responses.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const code = fs.readFileSync(path.join(__dirname, '../backend/static/clinical_ops.js'), 'utf8');
const nodes = new Map();
function field(id) {
    if (!nodes.has(id)) nodes.set(id, {
        value: '', parentElement:{}, classList:{toggle(){}, add(){}, remove(){}},
        addEventListener(event, handler) {this[event] = handler;},
        add(option) {this.option = option;},
        replaceChildren() {this.innerHTML = ''; this.value = '';},
        getAttribute() {return id;}
    });
    return nodes.get(id);
}
const buttons = ['appointments','prescriptions','labs'].map(field);
const document = {
    body: {dataset:{role:'pharmacist'}},
    getElementById:field, querySelectorAll:() => buttons,
    addEventListener(event, fn) {if (event === 'DOMContentLoaded') this.init = fn;}
};
let calls = [], offline = false;
const context = {document, window:{}, Option:function(label, value){Object.assign(this,{label,value});},
    apiFetch:async url => {
        calls.push(url);
        if (offline) throw new Error('Service unavailable');
        return Response.json({success:true, patients:[{id:12, name:'Fixture'}], labs:[],
            prescriptions:[{rx_uuid:'SYNTHETIC', status:'ACTIVE', hash_valid:false}]});
    }
};
vm.runInNewContext(code, context);
document.init();
async function check(role, allowed) {
    calls = [];
    document.body.dataset.role = role;
    await context.window.refreshClinicWorkspace();
    assert.deepEqual(calls, ['/api/clinical/summary', ...allowed.map(x => '/api/' + x)]);
    assert.deepEqual(buttons.filter(x => !x.hidden).map(x => x.getAttribute()), allowed);
    assert.equal(field('clinic-stat-apt').parentElement.hidden, !allowed.includes('appointments'));
}
async function run() {
    await check('pharmacist', ['prescriptions']);
    assert.match(field('clinic-rx-tbody').innerHTML, /TAMPERED/);
    assert.doesNotMatch(field('clinic-rx-tbody').innerHTML, /data-rx-act/);
    await check('lab_tech', ['labs']);
    await check('patient', ['appointments','prescriptions','labs']);
    await check('doctor', ['appointments','prescriptions','labs']);
    const select = field('rx-patient-id');
    assert.equal(select.option.value, '');
    assert.equal(select.value, '');
    select.value = '12';
    field('rx-allergy-override').checked = true;
    field('rx-override-reason').value = 'Earlier decision';
    select.input();
    assert.equal(field('rx-allergy-override').checked, false);
    assert.equal(field('rx-override-reason').value, '');
    offline = true;
    await context.window.refreshClinicWorkspace();
    assert.equal(select.value, '');
    assert.equal(field('clinic-rx-tbody').innerHTML, '');
    assert.equal(field('clinic-banner').textContent, 'Service unavailable');
    console.log('PASS role-specific tabs and requests, prescription integrity, patient selection and failed refresh');
}
run().catch(err => {console.error(err); process.exitCode=1;});
