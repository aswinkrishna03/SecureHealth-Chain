// Exercise the actual portal helpers without loading browser or network dependencies.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname, '../backend/static/workflows.js'), 'utf8');
const labels = {'bc-consensus': {}, 'fl-ledger-network': {}};
const context = {document: {getElementById: id => labels[id]}};
vm.runInNewContext(source.slice(source.indexOf('function showLedgerNetwork('),
    source.indexOf('// Fetch and render Blockchain Blocks')), context);
const {ehrAnchorLabel, showLedgerNetwork} = context;
const record = {record_hash: 'digest', blockchain_tx_hash: 'tx', on_chain: true};
assert.equal(ehrAnchorLabel(record), 'Anchored');
for (const fields of [{record_hash: ''}, {blockchain_tx_hash: null}, {on_chain: false}]) {
    assert.equal(ehrAnchorLabel({...record, ...fields}), 'Local only (unanchored)');
}
assert.equal(ehrAnchorLabel({...record, on_chain: null}), 'Anchor unconfirmed');
for (const live of [true, false]) {
    showLedgerNetwork({is_live_ganache: live});
    for (const label of Object.values(labels)) {
        assert.equal(label.textContent, live ? 'Local Dev Chain (Ganache)' : 'Local Fallback Ledger');
    }
}
showLedgerNetwork({consensus_protocol: 'Test network'});
assert.equal(labels['bc-consensus'].textContent, 'Test network');
console.log('PASS ledger labels and EHR confirmation states');
