'use strict';
const byId = id => document.getElementById(id);
const history = [];
let current = null;
const descriptions = {
  unacceptable: 'The original model loss fails the decision threshold; the correct result is rejection.',
  threshold_reject: 'A genuinely failing model lies close to the threshold and may require precision recovery.',
  healthy: 'All clients use the same healthy arithmetic path.',
  threshold: 'A close decision exercises interval-based precision upgrades.',
  runtime_fault: 'One fifth of clients report corrupted loss sums; witnesses can trigger re-execution.',
  low_evidence_majority: 'Tests how low-quality evidence affects the runtime-validity vote.'
};
function scenarioHelp() { byId('scenario-help').textContent = descriptions[byId('scenario').value]; }
byId('scenario').addEventListener('change', scenarioHelp);
scenarioHelp();
function show(result) {
  current = result;
  byId('empty').hidden = true;
  byId('result').hidden = false;
  byId('download').disabled = false;
  byId('decision').textContent = result.decision;
  byId('decision').dataset.decision = result.decision;
  byId('reason').textContent = `${result.scenario.replaceAll('_', ' ')} · ${result.reason.replaceAll('_', ' ')} · seed ${result.seed}`;
  byId('metric').textContent = result.metric_value === null ? 'Not available' : `${result.metric_value.toPrecision(10)} ± ${result.metric_error_bound.toExponential(2)}`;
  byId('coverage').textContent = `${(100 * result.coverage).toFixed(1)}%`;
  byId('bytes').textContent = result.total_bytes.toLocaleString();
  byId('precision').textContent = result.precision_actions;
  byId('reexecutions').textContent = result.reevaluation_actions;
  byId('budget-use').value = 100 * result.total_bytes / result.request.budget_bytes;
  byId('traffic').textContent = `${result.initial_bytes.toLocaleString()} initial + ${result.recovery_bytes.toLocaleString()} recovery / ${result.request.budget_bytes.toLocaleString()} bytes available`;
  byId('ledger').textContent = `Ledger: ${result.ledger_valid === null ? 'disabled' : result.ledger_valid ? 'verified' : 'failed'}`;
  byId('rollback').textContent = `Compensation: ${result.rollback_restored ? 'state restored' : 'not restored'}`;
  byId('oracle').textContent = `Synthetic oracle: ${result.abstained ? 'decision withheld' : result.wrong ? 'disagreement' : 'agreement'}`;
  const body = byId('actions'); body.replaceChildren();
  for (const action of result.action_trace) {
    const row = document.createElement('tr');
    for (const text of [action.kind, action.node, action.fields.join(', ')]) {
      const cell = document.createElement('td'); cell.textContent = text; row.append(cell);
    }
    body.append(row);
  }
  byId('no-actions').hidden = result.action_trace.length > 0;
  byId('raw').textContent = JSON.stringify(result, null, 2);
}
function renderHistory() {
  byId('no-history').hidden = history.length > 0;
  byId('history').replaceChildren();
  history.forEach((result, index) => {
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = `${index + 1}. ${result.scenario.replaceAll('_', ' ')} · ${result.ablation} · ${result.decision} · ${result.total_bytes.toLocaleString()} B`;
    button.addEventListener('click', () => show(result));
    byId('history').append(button);
  });
}
byId('trial-form').addEventListener('submit', async event => {
  event.preventDefault();
  byId('run').disabled = true; byId('error').hidden = true;
  byId('status').textContent = 'Running the protocol…';
  const request = {scenario: byId('scenario').value, clients: Number(byId('clients').value), seed: Number(byId('seed').value), budget_bytes: Number(byId('budget').value), ablation: byId('ablation').value || null};
  try {
    const response = await fetch('/api/trial', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(request)});
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || 'Trial failed.');
    history.unshift(result); if (history.length > 20) history.pop();
    show(result); renderHistory(); byId('status').textContent = 'Trial complete. Results are ready.';
  } catch (error) {
    byId('error').textContent = `Unable to run trial: ${error.message}`; byId('error').hidden = false;
    byId('status').textContent = 'Trial did not complete. Check the inputs or local server.';
  } finally { byId('run').disabled = false; }
});
byId('download').addEventListener('click', () => {
  if (!current) return;
  const url = URL.createObjectURL(new Blob([JSON.stringify(current, null, 2)+'\n'], {type:'application/json'}));
  const link = document.createElement('a'); link.href = url; link.download = `eqee-${current.scenario}-${current.ablation}-seed${current.seed}.json`;
  link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
});
fetch('/api/health').then(response => {if (!response.ok) throw new Error(); byId('connection').textContent = '● Local server ready';}).catch(() => {byId('connection').textContent = 'Server unavailable';});

byId('refresh-receipts').addEventListener('click', async () => {
  const button = byId('refresh-receipts'); button.disabled = true;
  const status = byId('receipt-status'); const target = byId('receipts'); target.replaceChildren();
  try {
    const response = await fetch('/api/receipts', {cache: 'no-store'});
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Unable to read ledger.');
    status.textContent = !data.configured ? 'No ledger selected. Start the console with --ledger followed by your database path.' : data.receipts.length ? 'Latest saved decisions (up to 20).' : 'No saved receipts found.';
    for (const receipt of data.receipts) {
      const row = document.createElement('p');
      const interval = receipt.interval ? `[${receipt.interval.lower.toPrecision(6)}, ${receipt.interval.upper.toPrecision(6)}]` : 'unavailable';
      const rounding = receipt.uncertainty && receipt.uncertainty.rounding ? `±${receipt.uncertainty.rounding.upper.toExponential(1)} rnd` : '';
      const actions = receipt.recovery_actions && receipt.recovery_actions.total
        ? ` · ${receipt.recovery_actions.completed}/${receipt.recovery_actions.total} actions (${receipt.recovery_actions.precision_upgrades} P, ${receipt.recovery_actions.reevaluations} R)`
        : '';
      const excluded = receipt.exclusion_count ? ` · ${receipt.exclusion_count} excluded` : '';
      row.textContent = `${receipt.decision.toUpperCase()} (${receipt.round_state || 'DECIDED'}) · ${receipt.tenant_id}/${receipt.round_id} e${receipt.coordinator_epoch} · ${receipt.population} population · ${receipt.admitted_support}/${receipt.expected_support} examples${excluded} · interval ${interval}${rounding ? ' ' + rounding : ''} · ${receipt.actual_bytes.toLocaleString()} B · ${receipt.cpu_seconds.toFixed(3)} s${actions} · ${receipt.reason} · ${receipt.contract_hash.slice(0,12)}`;
      target.append(row);
    }
  } catch (error) { status.textContent = error.message; }
  finally { button.disabled = false; }
});

const refreshAegis = byId('refresh-aegis');
if (refreshAegis) {
  refreshAegis.addEventListener('click', async () => {
    refreshAegis.disabled = true;
    const status = byId('aegis-status'); const target = byId('aegis-receipts'); target.replaceChildren();
    try {
      const response = await fetch('/api/aegis/receipts', {cache: 'no-store'});
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'Unable to read Aegis DB.');
      status.textContent = !data.configured ? 'No Aegis DB selected. Start the console with --aegis-db followed by your database path.' : data.receipts.length ? 'Latest Aegis receipts (up to 20).' : 'No saved Aegis receipts found.';
      for (const receipt of data.receipts) {
        const row = document.createElement('p');
        const tag = receipt.is_current_head ? 'CURRENT' : 'HISTORICAL';
        row.textContent = `${tag} gen ${receipt.generation} · robust ${receipt.robust_status} · nominal ${receipt.nominal_status} · k=${receipt.k_reserve} · bounds ${JSON.stringify(receipt.robust_bounds)} · ${receipt.trust_mode} · deploy=${receipt.deploy_authorized} · ${receipt.receipt_hash.slice(0,12)}`;
        target.append(row);
      }
    } catch (error) { status.textContent = error.message; }
    finally { refreshAegis.disabled = false; }
  });
}

const refreshAudits = byId('refresh-audits');
if (refreshAudits) {
  refreshAudits.addEventListener('click', async () => {
    refreshAudits.disabled = true;
    const status = byId('audit-status'); const target = byId('aegis-audits'); target.replaceChildren();
    try {
      const response = await fetch('/api/aegis/audits', {cache: 'no-store'});
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'Unable to read Aegis audit DB.');
      status.textContent = !data.configured ? 'No Aegis audit DB selected. Start the console with --aegis-audit-db followed by your database path.' : data.audits.length ? 'Latest Aegis audit receipts (up to 20).' : 'No saved Aegis audit receipts found.';
      for (const audit of data.audits) {
        const row = document.createElement('p');
        const spent = Array.isArray(audit.total_risk_spent) ? `${audit.total_risk_spent[0]}/${audit.total_risk_spent[1]}` : 'unknown';
        const lim = Array.isArray(audit.risk_limit) ? `${audit.risk_limit[0]}/${audit.risk_limit[1]}` : 'unknown';
        row.textContent = `${audit.decision} · ${audit.evidence_basis} · N=${audit.registered_denominator} · k=${audit.k_failures} · before ${JSON.stringify(audit.before_bounds)} · after ${JSON.stringify(audit.after_bounds)} · risk ${spent}/${lim} · ${audit.trust_mode} · deploy=${audit.deploy_authorized} · ${String(audit.receipt_hash || '').slice(0,12)}`;
        target.append(row);
      }
    } catch (error) { status.textContent = error.message; }
    finally { refreshAudits.disabled = false; }
  });
}

const refreshOverview = byId('refresh-overview');
if (refreshOverview) {
  refreshOverview.addEventListener('click', async () => {
    refreshOverview.disabled = true;
    const status = byId('overview-status'); const target = byId('aegis-overview');
    try {
      const response = await fetch('/api/aegis/overview', {cache: 'no-store'});
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'Unable to read overview.');
      status.textContent = `Loaded (${data.scope}); deploy_authorized_default=${data.deploy_authorized_default}.`;
      target.textContent = JSON.stringify(data, null, 2);
    } catch (error) { status.textContent = error.message; }
    finally { refreshOverview.disabled = false; }
  });
}
