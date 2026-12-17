const authToken = document.querySelector('meta[name="local-auth-token"]')?.content || '';
const input = document.querySelector('#accountInput');
const fileInput = document.querySelector('#csvFile');
const fileName = document.querySelector('#fileName');
const providerSelect = document.querySelector('#providerSelect');
const bulkSessionSelect = document.querySelector('#bulkSessionSelect');
const refreshBulkSessionsButton = document.querySelector('#refreshBulkSessionsButton');
const rotateBulkSessionButton = document.querySelector('#rotateBulkSessionButton');
const bulkSessionNote = document.querySelector('#bulkSessionNote');
const bulkSessionFeedback = document.querySelector('#bulkSessionFeedback');
const runButton = document.querySelector('#runButton');
const stopButton = document.querySelector('#stopButton');
const clearButton = document.querySelector('#clearButton');
const exportButton = document.querySelector('#exportButton');
const providerFilter = document.querySelector('#providerFilter');
const statusFilter = document.querySelector('#statusFilter');
const resetFiltersButton = document.querySelector('#resetFiltersButton');
const inputFeedback = document.querySelector('#inputFeedback');
const rowCount = document.querySelector('#rowCount');
const tableBody = document.querySelector('#accountRows');
const emptyState = document.querySelector('#emptyState');
const emptyTitle = document.querySelector('#emptyTitle');
const emptyDescription = document.querySelector('#emptyDescription');

const MAX_ACCOUNTS = 50;
const MAX_CONCURRENCY = 3;
const MAX_CREDENTIAL_LENGTH = 256;
const configuredProviders = [...providerSelect.options]
  .filter((option) => option.value && !option.disabled)
  .map((option) => option.value);
let selectedFile = null;
let accounts = [];
let checkRun = 0;
let importGeneration = 0;
let isRunning = false;
const activeControllers = new Set();
const sessionsById = new Map();
let isRotatingSession = false;

if (configuredProviders.length) providerSelect.value = configuredProviders[0];
runButton.disabled = configuredProviders.length === 0;
providerSelect.disabled = configuredProviders.length === 0;

async function apiFetch(path, options = {}) {
  const headers = new Headers(options.headers || {});
  headers.set('X-Local-Auth-Token', authToken);
  return fetch(path, { ...options, headers });
}

async function readApiResult(response) {
  let result = {};
  try {
    result = await response.json();
  } catch {
    throw new Error('The local agent returned an invalid response.');
  }
  if (!response.ok) throw new Error(result.detail || 'The login request failed.');
  return result;
}

function sessionOptionLabel(session) {
  const modeLabel = session.mode === 'auto_rotation'
    ? 'auto rotation'
    : session.mode === 'rotation' ? 'controlled rotation' : session.mode;
  return `${session.name} · ${modeLabel}${session.proxy_name ? ` · ${session.proxy_name}` : ''}`;
}

async function requestSessionRotation(sessionId) {
  const response = await apiFetch(`/api/sessions/${encodeURIComponent(sessionId)}/rotate`, {
    method: 'POST',
  });
  return readApiResult(response);
}

function applyRotatedSession(updated, feedbackText) {
  sessionsById.set(updated.id, updated);
  const option = [...bulkSessionSelect.options].find((item) => item.value === updated.id);
  if (option) option.textContent = sessionOptionLabel(updated);
  bulkSessionFeedback.textContent = feedbackText
    || `Rotated ${updated.name} to ${updated.proxy_name || 'the next healthy proxy'}.`;
}

function updateBulkSessionControls() {
  const session = sessionsById.get(bulkSessionSelect.value);
  const canRotate = ['rotation', 'auto_rotation'].includes(session?.mode);
  rotateBulkSessionButton.hidden = !canRotate;
  rotateBulkSessionButton.disabled = !canRotate || isRotatingSession || isRunning;

  if (!session) {
    bulkSessionNote.textContent = 'Direct connection. HTTP 429 never rotates or retries.';
  } else if (session.mode === 'auto_rotation') {
    bulkSessionNote.textContent = `Auto-rotation session currently uses ${session.proxy_name || 'its pinned proxy'}. Bulk logins run in rounds of up to ${MAX_CONCURRENCY} on the current proxy, then auto-rotate once. HTTP 429 stops later rounds without rotation or retry; requests already started in that round may finish.`;
  } else if (session.mode === 'rotation') {
    bulkSessionNote.textContent = `Controlled-rotation session currently uses ${session.proxy_name || 'its pinned proxy'}. Bulk logins do not auto-rotate; use Rotate when no run is active. HTTP 429 never rotates or retries.`;
  } else {
    const route = session.mode === 'direct' ? 'a direct connection' : (session.proxy_name || 'its pinned proxy');
    bulkSessionNote.textContent = `${session.mode} session uses ${route}. HTTP 429 never rotates or retries.`;
  }
}

async function loadBulkSessions(preferredSessionId = bulkSessionSelect.value) {
  try {
    const response = await apiFetch('/api/sessions?limit=100&active_only=true');
    const result = await readApiResult(response);
    const options = [new Option('Direct connection (no session)', '')];
    sessionsById.clear();
    for (const session of result.items) {
      sessionsById.set(session.id, session);
      const option = document.createElement('option');
      option.value = session.id;
      option.textContent = sessionOptionLabel(session);
      options.push(option);
    }
    bulkSessionSelect.replaceChildren(...options);
    bulkSessionSelect.value = sessionsById.has(preferredSessionId) ? preferredSessionId : '';
    bulkSessionFeedback.textContent = '';
  } catch (error) {
    bulkSessionFeedback.textContent = error instanceof Error ? error.message : 'Unable to load active sessions.';
  }
  updateBulkSessionControls();
}

async function rotateBulkSession() {
  const session = sessionsById.get(bulkSessionSelect.value);
  if (!session || !['rotation', 'auto_rotation'].includes(session.mode) || isRotatingSession || isRunning) return;

  isRotatingSession = true;
  updateBulkSessionControls();
  try {
    const updated = await requestSessionRotation(session.id);
    applyRotatedSession(updated);
  } catch (error) {
    bulkSessionFeedback.textContent = error instanceof Error ? error.message : 'Unable to rotate session.';
  } finally {
    isRotatingSession = false;
    updateBulkSessionControls();
  }
}

function normalizeAccount(usernameValue, passwordValue, providerValue, fallbackProvider) {
  const username = String(usernameValue ?? '').trim();
  const password = String(passwordValue ?? '');
  const provider = String(providerValue || fallbackProvider || '').trim().toLowerCase();
  if (
    !username
    || !password
    || username.length > MAX_CREDENTIAL_LENGTH
    || password.length > MAX_CREDENTIAL_LENGTH
    || !configuredProviders.includes(provider)
  ) return null;
  return { username, password, provider };
}

function parsePastedList(text, fallbackProvider) {
  const records = [];
  let skipped = 0;
  for (const line of text.split(/\r\n?|\n/)) {
    if (!line.trim()) continue;
    const firstSeparator = line.indexOf('|');
    if (firstSeparator < 0) {
      skipped += 1;
      continue;
    }
    const lastSeparator = line.lastIndexOf('|');
    const hasProvider = lastSeparator > firstSeparator;
    const account = normalizeAccount(
      line.slice(0, firstSeparator),
      line.slice(firstSeparator + 1, hasProvider ? lastSeparator : undefined),
      hasProvider ? line.slice(lastSeparator + 1) : '',
      fallbackProvider,
    );
    if (!account) {
      skipped += 1;
      continue;
    }
    records.push(account);
  }
  return { records, skipped };
}

function parseCsvRows(text) {
  const rows = [];
  let row = [];
  let cell = '';
  let quoted = false;
  for (let index = 0; index < text.length; index += 1) {
    const character = text[index];
    if (quoted) {
      if (character === '"' && text[index + 1] === '"') {
        cell += '"';
        index += 1;
      } else if (character === '"') {
        quoted = false;
      } else {
        cell += character;
      }
    } else if (character === '"' && cell.length === 0) {
      quoted = true;
    } else if (character === ',') {
      row.push(cell);
      cell = '';
    } else if (character === '\n' || character === '\r') {
      row.push(cell);
      if (row.some((value) => value.trim())) rows.push(row);
      row = [];
      cell = '';
      if (character === '\r' && text[index + 1] === '\n') index += 1;
    } else {
      cell += character;
    }
  }
  if (quoted) throw new Error('CSV has an unclosed quoted value.');
  row.push(cell);
  if (row.some((value) => value.trim())) rows.push(row);
  return rows;
}

function parseCsv(text, fallbackProvider) {
  const rows = parseCsvRows(text);
  if (!rows.length) return { records: [], skipped: 0 };
  const header = rows[0].map((value) => value.trim().replace(/^\uFEFF/, '').toLowerCase());
  const usernameHeaders = ['username', 'user', 'login', 'account'];
  const passwordHeaders = ['password', 'pass'];
  const providerHeaders = ['provider'];
  const usernameColumn = header.findIndex((value) => usernameHeaders.includes(value));
  const passwordColumn = header.findIndex((value) => passwordHeaders.includes(value));
  const providerColumn = header.findIndex((value) => providerHeaders.includes(value));
  const hasHeader = usernameColumn >= 0 && passwordColumn >= 0;
  const start = hasHeader ? 1 : 0;
  const records = [];
  let skipped = 0;
  for (let index = start; index < rows.length; index += 1) {
    const values = rows[index];
    const account = normalizeAccount(
      values[hasHeader ? usernameColumn : 0] || '',
      values[hasHeader ? passwordColumn : 1] || '',
      hasHeader && providerColumn >= 0 ? values[providerColumn] || '' : values[2] || '',
      fallbackProvider,
    );
    if (!account) {
      skipped += 1;
      continue;
    }
    records.push(account);
  }
  return { records, skipped };
}

function setRunning(running) {
  isRunning = running;
  runButton.disabled = running || configuredProviders.length === 0;
  stopButton.disabled = !running;
  input.disabled = running;
  fileInput.disabled = running;
  providerSelect.disabled = running || configuredProviders.length === 0;
  bulkSessionSelect.disabled = running;
  refreshBulkSessionsButton.disabled = running;
  updateBulkSessionControls();
}

function renderStatus(account) {
  const labels = {
    queued: 'Queued',
    checking: 'Checking',
    success: 'Success',
    failure: 'Failure',
    error: 'Request error',
    stopped: 'Stopped',
  };
  const pill = document.createElement('span');
  pill.className = `status-pill status-${account.status}`;
  const dot = document.createElement('span');
  if (account.status === 'checking') {
    dot.className = 'status-spinner';
  } else {
    dot.className = 'status-dot';
  }
  dot.setAttribute('aria-hidden', 'true');
  const label = document.createElement('span');
  label.textContent = labels[account.status] || 'Unknown';
  pill.append(dot, label);
  account.statusCell.replaceChildren(pill);
}

function getVisibleAccounts() {
  return accounts.filter((account) =>
    (!providerFilter.value || account.provider === providerFilter.value)
    && (!statusFilter.value || account.status === statusFilter.value));
}

function refreshVisibleRows() {
  let visibleCount = 0;
  for (const account of accounts) {
    const visible = (!providerFilter.value || account.provider === providerFilter.value)
      && (!statusFilter.value || account.status === statusFilter.value);
    account.row.hidden = !visible;
    if (visible) visibleCount += 1;
  }
  rowCount.textContent = visibleCount === accounts.length
    ? String(visibleCount)
    : `${visibleCount}/${accounts.length}`;
  if (accounts.length === 0) {
    emptyTitle.textContent = 'No accounts yet';
    emptyDescription.textContent = 'Paste test accounts or choose a CSV to start.';
  } else if (visibleCount === 0) {
    emptyTitle.textContent = 'No matching results';
    emptyDescription.textContent = 'Change or reset the filters to show accounts.';
  }
  emptyState.hidden = visibleCount > 0;
  exportButton.disabled = visibleCount === 0;
  resetFiltersButton.disabled = !providerFilter.value && !statusFilter.value;
}

function renderAccounts() {
  const fragment = document.createDocumentFragment();
  accounts.forEach((account, index) => {
    const row = document.createElement('tr');
    const numberCell = document.createElement('td');
    numberCell.className = 'number-column';
    numberCell.textContent = String(index + 1).padStart(2, '0');
    const usernameCell = document.createElement('td');
    usernameCell.textContent = account.username;
    const passwordCell = document.createElement('td');
    passwordCell.className = 'password-cell';
    passwordCell.textContent = account.password;
    account.passwordCell = passwordCell;
    const providerCell = document.createElement('td');
    providerCell.textContent = account.provider;
    const balanceCell = document.createElement('td');
    balanceCell.className = 'amount-column';
    balanceCell.textContent = '—';
    account.balanceCell = balanceCell;
    const statusCell = document.createElement('td');
    statusCell.setAttribute('aria-live', 'polite');
    account.statusCell = statusCell;
    renderStatus(account);
    const httpCell = document.createElement('td');
    httpCell.textContent = '—';
    account.httpCell = httpCell;
    row.append(numberCell, usernameCell, passwordCell, providerCell, balanceCell, statusCell, httpCell);
    account.row = row;
    fragment.append(row);
  });
  tableBody.replaceChildren(fragment);
  refreshVisibleRows();
}

async function checkAccount(account, runId, sessionId) {
  const controller = new AbortController();
  activeControllers.add(controller);
  let accepted = false;
  let apiStatus = null;
  let upstreamStatus = null;
  try {
    const response = await apiFetch('/api/bulk-login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        provider: account.provider,
        username: account.username,
        password: account.password,
        session_id: sessionId,
        defer_auto_rotation: sessionsById.get(sessionId)?.mode === 'auto_rotation',
      }),
      signal: controller.signal,
    });
    apiStatus = response.status;
    const result = await readApiResult(response);
    accepted = true;
    upstreamStatus = result.http_status ?? null;
    account.status = result.status;
    account.httpCell.textContent = result.http_status == null ? '—' : String(result.http_status);
    account.balanceCell.textContent = result.balance ?? '—';
  } catch (error) {
    account.status = 'error';
    account.httpCell.textContent = '—';
  } finally {
    activeControllers.delete(controller);
  }
  if (runId === checkRun) {
    renderStatus(account);
    refreshVisibleRows();
  }
  return { accepted, apiStatus, upstreamStatus };
}

async function runChecks() {
  const runId = checkRun;
  const sessionId = bulkSessionSelect.value || null;
  const autoRotate = sessionsById.get(sessionId)?.mode === 'auto_rotation';
  let nextIndex = 0;
  setRunning(true);

  const startAccount = (account) => {
    account.status = 'checking';
    renderStatus(account);
    refreshVisibleRows();
    return checkAccount(account, runId, sessionId);
  };

  if (autoRotate) {
    while (runId === checkRun && nextIndex < accounts.length) {
      const round = accounts.slice(nextIndex, nextIndex + MAX_CONCURRENCY);
      nextIndex += round.length;
      const outcomes = await Promise.all(round.map(startAccount));
      if (runId !== checkRun) return;

      if (outcomes.some((login) => login.apiStatus === 429 || (login.accepted && login.upstreamStatus === 429))) {
        inputFeedback.textContent = 'HTTP 429 received in this round. Later rounds stopped; the session was not rotated or retried.';
        stopChecks();
        return;
      }
      if (outcomes.some((login) => !login.accepted)) {
        inputFeedback.textContent = 'A login request failed before completing this round. Later rounds stopped without rotation or retry.';
        stopChecks();
        return;
      }

      isRotatingSession = true;
      updateBulkSessionControls();
      try {
        const updated = await requestSessionRotation(sessionId);
        applyRotatedSession(updated, `Auto-rotated ${updated.name} after ${round.length} logins to ${updated.proxy_name || 'the next healthy proxy'}.`);
      } catch (error) {
        inputFeedback.textContent = `Automatic rotation failed; later rounds stopped. ${error instanceof Error ? error.message : ''}`.trim();
        stopChecks();
        return;
      } finally {
        isRotatingSession = false;
        updateBulkSessionControls();
      }
    }
  } else {
    const workerCount = Math.min(MAX_CONCURRENCY, accounts.length);
    const workers = Array.from({ length: workerCount }, async () => {
      while (runId === checkRun) {
        const account = accounts[nextIndex];
        nextIndex += 1;
        if (!account) return;
        await startAccount(account);
      }
    });
    await Promise.all(workers);
  }

  if (runId !== checkRun) return;
  setRunning(false);
  const successful = accounts.filter((account) => account.status === 'success').length;
  inputFeedback.textContent = `Finished: ${successful} of ${accounts.length} successful. ${accounts.length - successful} failed or had request errors.`;
}

function csvCell(value) {
  let text = String(value ?? '');
  if (/^[\t\r\n ]*[=+@-]/.test(text)) text = `'${text}`;
  return `"${text.replace(/"/g, '""')}"`;
}

function exportResults() {
  const visible = getVisibleAccounts();
  if (!visible.length) return;
  const labels = { queued: 'Queued', checking: 'Checking', success: 'Success', failure: 'Failure', error: 'Request error', stopped: 'Stopped' };
  const rows = [
    ['Username', 'Provider', 'Balance', 'Status', 'HTTP status'],
    ...visible.map((account) => [
      account.username,
      account.provider,
      account.balanceCell.textContent === '—' ? '' : account.balanceCell.textContent,
      labels[account.status] || 'Unknown',
      account.httpCell.textContent === '—' ? '' : account.httpCell.textContent,
    ]),
  ];
  const blob = new Blob([`\uFEFF${rows.map((row) => row.map(csvCell).join(',')).join('\r\n')}`], { type: 'text/csv;charset=utf-8' });
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = objectUrl;
  link.download = `bulk-login-results-${new Date().toISOString().replace(/[:.]/g, '-')}.csv`;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
}

async function importList() {
  if (isRunning) return;
  inputFeedback.textContent = '';
  const generation = ++importGeneration;
  const fallbackProvider = providerSelect.value;
  let parsed;
  try {
    parsed = selectedFile
      ? parseCsv(await selectedFile.text(), fallbackProvider)
      : parsePastedList(input.value, fallbackProvider);
  } catch (error) {
    if (generation === importGeneration) inputFeedback.textContent = error.message || 'Could not read this CSV file.';
    return;
  }
  if (generation !== importGeneration) return;
  if (parsed.records.length > MAX_ACCOUNTS) {
    inputFeedback.textContent = `Limit each run to ${MAX_ACCOUNTS} accounts; ${parsed.records.length} valid rows were found.`;
    return;
  }

  checkRun += 1;
  for (const account of accounts) {
    account.password = '';
    if (account.passwordField) account.passwordField.value = '';
  }
  accounts = parsed.records.map((account) => ({
    ...account,
    status: 'queued',
    amount: null,
    statusCell: null,
    balanceCell: null,
    httpCell: null,
  }));
  input.value = '';
  fileInput.value = '';
  selectedFile = null;
  fileName.textContent = '';
  renderAccounts();
  inputFeedback.textContent = accounts.length
    ? `Loaded ${accounts.length} test accounts${parsed.skipped ? ` · skipped ${parsed.skipped} invalid rows` : ''}.`
    : `No valid rows found${parsed.skipped ? ` · skipped ${parsed.skipped} invalid rows` : ''}.`;
  if (accounts.length) await runChecks();
}

function stopChecks() {
  checkRun += 1;
  for (const controller of activeControllers) controller.abort();
  activeControllers.clear();
  for (const account of accounts) {
    if (account.status === 'queued' || account.status === 'checking') {
      account.status = 'stopped';
      account.password = '';
      if (account.passwordCell) account.passwordCell.textContent = '';
      if (account.statusCell) renderStatus(account);
    }
  }
  setRunning(false);
  refreshVisibleRows();
}

fileInput.addEventListener('change', () => {
  importGeneration += 1;
  selectedFile = fileInput.files && fileInput.files[0] ? fileInput.files[0] : null;
  fileName.textContent = selectedFile ? `Selected file: ${selectedFile.name}` : '';
  inputFeedback.textContent = '';
});
input.addEventListener('input', () => {
  importGeneration += 1;
  if (selectedFile) {
    selectedFile = null;
    fileInput.value = '';
    fileName.textContent = '';
  }
});
runButton.addEventListener('click', () => { void importList(); });
stopButton.addEventListener('click', () => {
  stopChecks();
  inputFeedback.textContent = 'Queued requests stopped. Requests already sent may still finish upstream.';
});
clearButton.addEventListener('click', () => {
  importGeneration += 1;
  stopChecks();
  for (const account of accounts) {
    account.password = '';
    if (account.passwordCell) account.passwordCell.textContent = '';
  }
  accounts = [];
  input.value = '';
  fileInput.value = '';
  selectedFile = null;
  fileName.textContent = '';
  inputFeedback.textContent = '';
  providerFilter.value = '';
  statusFilter.value = '';
  renderAccounts();
});
exportButton.addEventListener('click', exportResults);
bulkSessionSelect.addEventListener('change', updateBulkSessionControls);
refreshBulkSessionsButton.addEventListener('click', () => { void loadBulkSessions(); });
rotateBulkSessionButton.addEventListener('click', () => { void rotateBulkSession(); });
providerFilter.addEventListener('change', refreshVisibleRows);
statusFilter.addEventListener('change', refreshVisibleRows);
resetFiltersButton.addEventListener('click', () => {
  providerFilter.value = '';
  statusFilter.value = '';
  refreshVisibleRows();
});

renderAccounts();
void loadBulkSessions();
