// Exercise the portal's actual request, label and queue handlers without a service or browser.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const source = fs.readFileSync(path.join(__dirname, '../backend/static/workflows.js'), 'utf8');
const calls = [];
function element() {
    return {
        children: [], classList: {toggle(key, value) { this[key] = value; }},
        appendChild(child) {this.children.push(child);},
        replaceChildren(...children) {this.children = children;},
        addEventListener(event, cb) {this[event] = cb;}
    };
}
const panel = element(), site = element(), status = element(), list = element();
let result = {success: true}, lost = false, consent = false;
const context = {
    API_BASE: '', currentUser: null, Headers, crypto: require('node:crypto').webcrypto,
    document: {createElement: element},
    byId: id => ({'anchor-panel': panel, 'anchor-site': site, 'anchor-summary': status, 'anchor-jobs': list})[id],
    window: {
        confirm: () => consent,
        fetch: async (url, opts) => {
            assert.equal(opts.credentials, 'same-origin');
            calls.push({url, key: opts.headers.get('Idempotency-Key'), body: opts.body});
            if (lost) throw new Error('lost response');
            return Response.json(result);
        }
    }
};
function load(start, end) {
    const i = source.indexOf(start), j = source.indexOf(end, i);
    assert(i >= 0 && j > i);
    vm.runInNewContext(source.slice(i, j), context);
}
load('const unfinishedWrites', 'function togglePasswordVisibility');
load('function ehrAnchorLabel(', '// Fetch and render Blockchain Blocks');
load('let queueRequest', "document.addEventListener('DOMContentLoaded'");
async function run() {
    const send = (url, body) => context.apiFetch(url, {method: 'POST', body});
    for (const url of ['/api/ehr/create','/api/ehr/update','/api/fhir/import','/api/patient/reports/upload']) {
        lost = true;
        await assert.rejects(send(url, '{}'), /lost response/);
        const original = calls.at(-1).key;
        assert.match(original, /^[0-9a-f]{32}$/);
        lost = false;
        result = {success: false};
        await send(url, '{}');
        assert.equal(calls.at(-1).key, original);
        result = {success: true};
        assert.equal((await (await send(url, '{}')).json()).success, true);
        assert.equal(calls.at(-1).key, original);
        await send(url, '{}');
        assert.notEqual(calls.at(-1).key, original);
        lost = true;
        await assert.rejects(send(url, '{}'), /lost response/);
        lost = false;
        await send(url, '{"changed":true}');
        assert.notEqual(calls.at(-1).key, calls.at(-2).key);
    }
    await send('/api/auth/login', '{}');
    assert.equal(calls.at(-1).key, null);
    for (const anchor_state of ['queued', 'running']) {
        assert.match(context.ehrAnchorLabel({anchor_state}), /pending/);
    }
    assert.match(context.ehrAnchorLabel({anchor_state: 'review'}), /Review needed/);
    site.value = '';
    await context.loadAnchorQueue();
    assert.equal(panel.classList.hidden, true);
    site.value = 'SITE-A';
    const job = {record_uuid:'SYNTHETIC', version:2, state:'review', attempts:8, reason:'retry_limit'};
    result = {success:true, audit_valid:true, counts:{queued:4, running:1, review:2},
        jobs:[job, {...job, reason:'receipt_mismatch'}]};
    await context.loadAnchorQueue();
    assert.equal(panel.classList.hidden, false);
    assert.match(status.textContent, /5 pending.*2 need review.*intact/);
    assert.equal(list.children[1].children.length, 1);
    const button = list.children[0].children[1];
    const before = calls.length;
    button.click();
    assert.equal(calls.length, before);
    consent = true;
    button.click();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(calls.at(-1).url, '/api/admin/anchors/retry');
    assert.deepEqual(JSON.parse(calls.at(-1).body), {hospital_id:'SITE-A', record_uuid:'SYNTHETIC', version:2});
    result.audit_valid = false;
    await context.loadAnchorQueue();
    assert.match(status.textContent, /Audit mismatch/);
    assert.equal(list.children[0].children.length, 1);
    console.log('PASS clinical retry keys, pending states, operator review, retry confirmation and audit warning');
}
run().catch(error => { console.error(error); process.exitCode = 1; });
