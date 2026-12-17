const authToken = document.querySelector('meta[name="local-auth-token"]')?.content || '';
const requestForm = document.querySelector('#requestForm');
const methodInput = document.querySelector('#method');
const urlInput = document.querySelector('#url');
const proxySelect = document.querySelector('#proxySelect');
const sessionSelect = document.querySelector('#sessionSelect');
const sessionForm = document.querySelector('#sessionForm');
const sessionNameInput = document.querySelector('#sessionName');
const sessionModeInput = document.querySelector('#sessionMode');
const sessionProxyField = document.querySelector('#sessionProxyField');
const sessionProxyLabel = document.querySelector('#sessionProxyLabel');
const sessionProxySelect = document.querySelector('#sessionProxySelect');
const sessionModeHelp = document.querySelector('#sessionModeHelp');
const rotationSelectionOrder = [];
const sessionRows = document.querySelector('#sessionRows');
const sessionCount = document.querySelector('#sessionCount');
const sessionEmpty = document.querySelector('#sessionEmpty');
const sessionFeedback = document.querySelector('#sessionFeedback');
const sessionSelectionNote = document.querySelector('#sessionSelectionNote');
const rateLimitWindow = document.querySelector('#rateLimitWindow');
const rateRequests = document.querySelector('#rateRequests');
const rate429 = document.querySelector('#rate429');
const rate403 = document.querySelector('#rate403');
const rateErrorRate = document.querySelector('#rateErrorRate');
const rateFrequency = document.querySelector('#rateFrequency');
const rateRetries = document.querySelector('#rateRetries');
const rateLatency = document.querySelector('#rateLatency');
const rateRetryAfter = document.querySelector('#rateRetryAfter');
const rateLimitRows = document.querySelector('#rateLimitRows');
const rateLimitEmpty = document.querySelector('#rateLimitEmpty');
const rateLimitFeedback = document.querySelector('#rateLimitFeedback');
const paramsInput = document.querySelector('#paramsInput');
const headersInput = document.querySelector('#headersInput');
const bodyTypeInput = document.querySelector('#bodyType');
const bodyInput = document.querySelector('#bodyInput');
const timeoutInput = document.querySelector('#timeoutInput');
const maxRetriesInput = document.querySelector('#maxRetries');
const sendButton = document.querySelector('#sendButton');
const requestFeedback = document.querySelector('#requestFeedback');
const responseMeta = document.querySelector('#responseMeta');
const responseHeaders = document.querySelector('#responseHeaders');
const responseBody = document.querySelector('#responseBody');
const historyRows = document.querySelector('#historyRows');
const historyCount = document.querySelector('#historyCount');
const historyEmpty = document.querySelector('#historyEmpty');
const historyFeedback = document.querySelector('#historyFeedback');
const historyDetail = document.querySelector('#historyDetail');
const proxyForm = document.querySelector('#proxyForm');
const proxyRows = document.querySelector('#proxyRows');
const proxyCount = document.querySelector('#proxyCount');
const proxyEmpty = document.querySelector('#proxyEmpty');
const proxyFeedback = document.querySelector('#proxyFeedback');
const proxyFormTitle = document.querySelector('#proxyFormTitle');
const saveProxyButton = document.querySelector('#saveProxyButton');
const cancelProxyEditButton = document.querySelector('#cancelProxyEditButton');
const removeCredentialsField = document.querySelector('#removeCredentialsField');
const healthText = document.querySelector('#healthText');
const healthDot = document.querySelector('#healthDot');


async function apiFetch(path, options = {}) {
  const headers = new Headers(options.headers || {});
  headers.set('X-Local-Auth-Token', authToken);
  return fetch(path, { ...options, headers });
}

async function readApiResult(response, fallback) {
  const result = await response.json();
  if (!response.ok) throw new Error(result.detail || fallback);
  return result;
}

function parseJson(text, label) {
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(`${label} must be valid JSON.`);
  }
}

function parseObject(text, label) {
  const value = parseJson(text || '{}', label);
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`${label} must be a JSON object.`);
  }
  return value;
}

function buildBody() {
  const text = bodyInput.value;
  if (!text.trim()) return null;
  if (bodyTypeInput.value === 'text') return text;
  const value = parseJson(text, 'Request body');
  if (bodyTypeInput.value === 'form' && (!value || typeof value !== 'object' || Array.isArray(value))) {
    throw new Error('Form body must be a JSON object.');
  }
  if (bodyTypeInput.value === 'form' && Object.values(value).some((item) => item !== null && !['string', 'number', 'boolean'].includes(typeof item))) {
    throw new Error('Form body values must be strings, numbers, booleans, or null.');
  }
  return value;
}

function showResponse(result) {
  const status = result.status_code == null ? 'No upstream status' : `HTTP ${result.status_code}`;
  const session = result.session_id ? ` · session ${result.session_id.slice(0, 10)}` : '';
  const retryAfter = result.retry_after_seconds == null ? '' : ` · Retry-After ${result.retry_after_seconds}s`;
  const retryCount = result.retry_count ? ` · ${result.retry_count} retr${result.retry_count === 1 ? 'y' : 'ies'}` : '';
  const sawRateLimit = result.status_code === 429 || result.session_rotation_skipped === 'http_429';
  const rotationNotice = sawRateLimit ? ' · HTTP 429 seen; no automatic proxy rotation' : '';
  const rotatedTo = result.session_rotated_to ? ` · auto-rotated to ${result.session_rotated_to}` : '';
  const rotationError = result.session_rotation_error ? ` · auto-rotation failed: ${result.session_rotation_error}` : '';
  responseMeta.textContent = `${status} · ${result.latency_ms ?? 0} ms · ${result.proxy_mode || 'direct'}${session}${retryAfter}${retryCount}${rotationNotice}${rotatedTo}${rotationError}${result.error ? ` · ${result.error}` : ''}`;
  responseHeaders.textContent = JSON.stringify(result.headers || {}, null, 2);
  const body = result.body || '';
  responseBody.textContent = result.body_encoding === 'base64' ? `Base64 encoded response:\n${body}` : body || '(empty response body)';
}

async function submitRequest(event) {
  event.preventDefault();
  requestFeedback.textContent = '';
  sendButton.disabled = true;
  try {
    const selection = proxySelect.value;
    const sessionId = sessionSelect.value || null;
    const payload = {
      url: urlInput.value.trim(),
      method: methodInput.value,
      params: parseObject(paramsInput.value, 'Query parameters'),
      headers: parseObject(headersInput.value, 'Headers'),
      body_type: bodyTypeInput.value,
      body: buildBody(),
      timeout: Number(timeoutInput.value),
      max_retries: Number(maxRetriesInput.value),
      proxy_id: sessionId || selection === 'direct' ? null : selection,
      direct: !sessionId && selection === 'direct',
      session_id: sessionId,
    };
    const response = await apiFetch('/api/request', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const result = await readApiResult(response, `Agent request failed (${response.status}).`);
    showResponse(result);
    requestFeedback.textContent = `Saved request ${result.request_id.slice(0, 12)} to local history${result.retry_count ? ` after ${result.retry_count === 1 ? '1 retry' : `${result.retry_count} retries`}` : ''}.`;
    const refreshes = [loadHistory(), loadRateLimits()];
    if (result.session_rotated_to) refreshes.push(loadSessions(sessionId));
    await Promise.all(refreshes);
  } catch (error) {
    requestFeedback.textContent = error instanceof Error ? error.message : 'Request failed.';
  } finally {
    sendButton.disabled = false;
  }
}

function appendCell(row, value) {
  const cell = document.createElement('td');
  cell.textContent = value == null || value === '' ? '—' : String(value);
  row.append(cell);
  return cell;
}

function makeButton(label, className, action) {
  const button = document.createElement('button');
  button.type = 'button';
  button.className = `button button-quiet ${className || ''}`.trim();
  button.textContent = label;
  button.addEventListener('click', action);
  return button;
}

function displayProxyHealth(proxy) {
  if (!proxy.health_status) return 'Not checked';
  const details = [proxy.health_status];
  if (proxy.health_status_code != null) details.push(`HTTP ${proxy.health_status_code}`);
  if (proxy.health_latency_ms != null) details.push(`${proxy.health_latency_ms} ms`);
  if (proxy.health_error) details.push(proxy.health_error);
  return details.join(' · ');
}

function resetProxyForm() {
  proxyForm.reset();
  proxyForm.action = '/api/proxies';
  proxyFormTitle.textContent = 'ADD PROXY';
  saveProxyButton.textContent = 'Save proxy';
  cancelProxyEditButton.hidden = true;
  removeCredentialsField.hidden = true;
  proxyFeedback.textContent = '';
}

function editProxy(proxy) {
  proxyForm.elements.namedItem('name').value = proxy.name;
  proxyForm.elements.namedItem('protocol').value = proxy.protocol;
  proxyForm.elements.namedItem('host').value = proxy.host;
  proxyForm.elements.namedItem('port').value = proxy.port;
  proxyForm.elements.namedItem('enabled').checked = proxy.enabled;
  proxyForm.elements.namedItem('proxy_id').value = proxy.id;
  proxyForm.action = `/api/proxies/${encodeURIComponent(proxy.id)}/edit`;
  proxyFormTitle.textContent = 'EDIT PROXY';
  saveProxyButton.textContent = 'Save changes';
  cancelProxyEditButton.hidden = false;
  removeCredentialsField.hidden = !proxy.has_credentials;
  proxyForm.scrollIntoView({ behavior: 'smooth', block: 'center' });
}

async function updateProxy(proxy, enabled) {
  const response = await apiFetch(`/api/proxies/${encodeURIComponent(proxy.id)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      name: proxy.name,
      protocol: proxy.protocol,
      host: proxy.host,
      port: proxy.port,
      enabled,
    }),
  });
  await readApiResult(response, 'Unable to update proxy.');
  await loadProxies();
}

async function testProxy(proxy) {
  proxyFeedback.textContent = `Checking ${proxy.name}…`;
  try {
    const provider = document.querySelector('#healthProvider').value;
    const response = await apiFetch(`/api/proxies/${encodeURIComponent(proxy.id)}/health-check?provider=${encodeURIComponent(provider)}`, { method: 'POST' });
    const result = await readApiResult(response, 'Health check failed.');
    proxyFeedback.textContent = `${proxy.name}: ${displayProxyHealth({
      health_status: result.status,
      health_status_code: result.status_code,
      health_latency_ms: result.latency_ms,
      health_error: result.error,
    })}`;
    await loadProxies();
  } catch (error) {
    proxyFeedback.textContent = error instanceof Error ? error.message : 'Health check failed.';
  }
}

async function deleteProxy(proxy) {
  if (!window.confirm(`Delete proxy “${proxy.name}” and its health history?`)) return;
  try {
    const response = await apiFetch(`/api/proxies/${encodeURIComponent(proxy.id)}`, { method: 'DELETE' });
    await readApiResult(response, 'Unable to delete proxy.');
    if (proxyForm.elements.namedItem('proxy_id').value === proxy.id) resetProxyForm();
    proxyFeedback.textContent = `Deleted ${proxy.name}.`;
    await loadProxies();
  } catch (error) {
    proxyFeedback.textContent = error instanceof Error ? error.message : 'Unable to delete proxy.';
  }
}

function renderProxyRows(items) {
  const fragment = document.createDocumentFragment();
  for (const proxy of items) {
    const row = document.createElement('tr');
    const nameCell = appendCell(row, proxy.name);
    const state = document.createElement('span');
    state.className = `proxy-state ${proxy.enabled ? 'enabled' : 'disabled'}`;
    state.textContent = proxy.enabled ? 'Enabled' : 'Disabled';
    nameCell.append(document.createElement('br'), state);
    appendCell(row, `${proxy.protocol.toUpperCase()} · ${proxy.host}:${proxy.port}`);
    appendCell(row, proxy.has_credentials ? 'Stored in OS vault' : 'None');
    const healthCell = appendCell(row, displayProxyHealth(proxy));
    if (proxy.health_status) {
      const health = document.createElement('span');
      health.className = `health-pill health-${proxy.health_status}`;
      health.textContent = proxy.health_status;
      healthCell.prepend(health, document.createElement('br'));
    }
    const actions = appendCell(row, '');
    actions.className = 'proxy-actions-cell';
    actions.append(
      makeButton('Test', 'small-button', () => testProxy(proxy)),
      makeButton(proxy.enabled ? 'Disable' : 'Enable', 'small-button', () => updateProxy(proxy, !proxy.enabled).catch((error) => {
        proxyFeedback.textContent = error instanceof Error ? error.message : 'Unable to update proxy.';
      })),
      makeButton('Edit', 'small-button', () => editProxy(proxy)),
      makeButton('Delete', 'small-button button-danger', () => deleteProxy(proxy)),
    );
    row.classList.toggle('proxy-disabled-row', !proxy.enabled);
    fragment.append(row);
  }
  proxyRows.replaceChildren(fragment);
  proxyCount.textContent = String(items.length);
  proxyEmpty.hidden = items.length > 0;
}

async function loadProxies() {
  try {
    const selectedProxy = proxySelect.value;
    const selectedSessionProxies = new Set(
      Array.from(sessionProxySelect.selectedOptions, (option) => option.value).filter(Boolean),
    );
    const response = await apiFetch('/api/proxies');
    const result = await readApiResult(response, 'Unable to load proxies.');
    const directOption = proxySelect.querySelector('option[value="direct"]');
    const proxyOptions = [directOption];
    const autoOption = sessionProxySelect.querySelector('option[value=""]');
    const sessionOptions = [autoOption];
    for (const proxy of result.items) {
      if (!proxy.enabled) continue;
      const requestOption = document.createElement('option');
      requestOption.value = proxy.id;
      requestOption.textContent = `${proxy.name} · ${proxy.protocol.toUpperCase()}`;
      proxyOptions.push(requestOption);

      const sessionOption = document.createElement('option');
      sessionOption.value = proxy.id;
      sessionOption.textContent = `${proxy.name} · ${proxy.protocol.toUpperCase()}`;
      sessionOption.selected = selectedSessionProxies.has(proxy.id);
      sessionOptions.push(sessionOption);
    }
    proxySelect.replaceChildren(...proxyOptions);
    proxySelect.value = proxyOptions.some((option) => option.value === selectedProxy) ? selectedProxy : 'direct';
    sessionProxySelect.replaceChildren(...sessionOptions);
    if (!['rotation', 'auto_rotation'].includes(sessionModeInput.value)) {
      sessionProxySelect.value = Array.from(selectedSessionProxies)[0] || '';
    }
    updateSessionModeControls();
    renderProxyRows(result.items);
  } catch (error) {
    proxyFeedback.textContent = error instanceof Error ? error.message : 'Unable to load proxies.';
  }
}

function updateSessionModeControls() {
  const mode = sessionModeInput.value;
  const direct = mode === 'direct';
  const rotation = mode === 'rotation';
  const proxyPool = rotation || mode === 'auto_rotation';
  const selectedIds = Array.from(sessionProxySelect.selectedOptions, (option) => option.value).filter(Boolean);
  const autoOption = sessionProxySelect.querySelector('option[value=""]');
  sessionProxyField.hidden = direct;
  sessionProxySelect.disabled = direct;
  sessionProxySelect.multiple = proxyPool;
  sessionProxySelect.size = proxyPool ? 5 : 1;
  sessionProxySelect.required = mode === 'fixed';
  sessionProxyLabel.textContent = proxyPool ? 'Proxy pool (select 2+)' : 'Proxy';
  if (autoOption) {
    autoOption.hidden = mode === 'fixed' || proxyPool;
    autoOption.disabled = mode === 'fixed' || proxyPool;
    autoOption.textContent = mode === 'fixed' ? 'Select a proxy' : 'Auto-select healthy proxy';
    if (proxyPool) autoOption.selected = false;
  }
  if (proxyPool) {
    for (const option of sessionProxySelect.options) {
      if (selectedIds.includes(option.value)) option.selected = true;
    }
  } else {
    sessionProxySelect.value = direct
      ? ''
      : rotationSelectionOrder.find((id) => selectedIds.includes(id)) || selectedIds[0] || '';
  }
  syncRotationSelectionOrder();
  sessionModeHelp.textContent = {
    direct: 'Direct connects without an upstream proxy.',
    fixed: 'Fixed sessions pin one selected enabled proxy.',
    sticky: 'Sticky pins your selection, or chooses the lowest-latency healthy enabled proxy once.',
    rotation: 'Select at least two enabled, healthy proxies in order. Rotate advances the pool only when requested; 429 never rotates.',
    auto_rotation: 'Select at least two enabled, healthy proxies in order. Auto rotation advances after non-429 requests; bulk login rotates once after each round of up to three accounts.',
  }[mode];
}

function syncRotationSelectionOrder() {
  const selected = new Set(
    Array.from(sessionProxySelect.selectedOptions, (option) => option.value).filter(Boolean),
  );
  for (let index = rotationSelectionOrder.length - 1; index >= 0; index -= 1) {
    if (!selected.has(rotationSelectionOrder[index])) rotationSelectionOrder.splice(index, 1);
  }
  for (const option of sessionProxySelect.selectedOptions) {
    if (option.value && !rotationSelectionOrder.includes(option.value)) {
      rotationSelectionOrder.push(option.value);
    }
  }
}

async function submitSession(event) {
  event.preventDefault();
  sessionFeedback.textContent = '';
  const mode = sessionModeInput.value;
  syncRotationSelectionOrder();
  const selectedProxyIds = Array.from(sessionProxySelect.selectedOptions, (option) => option.value).filter(Boolean);
  const orderedProxyIds = rotationSelectionOrder.filter((id) => selectedProxyIds.includes(id));
  for (const id of selectedProxyIds) {
    if (!orderedProxyIds.includes(id)) orderedProxyIds.push(id);
  }
  const payload = { name: sessionNameInput.value.trim(), mode };
  if (mode === 'rotation' || mode === 'auto_rotation') {
    payload.proxy_ids = orderedProxyIds;
  } else if (mode !== 'direct') {
    payload.proxy_id = selectedProxyIds[0] || null;
  }
  try {
    const response = await apiFetch('/api/sessions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const result = await readApiResult(response, 'Unable to create session.');
    sessionFeedback.textContent = `Created ${result.name} (${result.mode})${result.proxy_name ? ` · ${result.proxy_name}` : ''}.`;
    await loadSessions(result.id);
  } catch (error) {
    sessionFeedback.textContent = error instanceof Error ? error.message : 'Unable to create session.';
  }
}

function sessionModeLabel(mode) {
  return {
    rotation: 'controlled rotation',
    auto_rotation: 'auto rotation',
  }[mode] || mode;
}

function renderSessions(items) {
  const fragment = document.createDocumentFragment();
  for (const session of items) {
    const row = document.createElement('tr');
    appendCell(row, session.name);
    const rotatingMode = ['rotation', 'auto_rotation'].includes(session.mode);
    appendCell(row, rotatingMode
      ? `${sessionModeLabel(session.mode)} · ${session.rotation_count} rotations`
      : sessionModeLabel(session.mode));
    appendCell(row, session.proxy_name || 'Direct');
    const statusCell = appendCell(row, '');
    const status = document.createElement('span');
    status.className = `session-state ${session.ended_at ? 'closed' : ''}`;
    status.textContent = session.ended_at ? 'Closed' : 'Active';
    statusCell.append(status);
    appendCell(row, session.started_at);
    const actions = appendCell(row, '');
    actions.className = 'proxy-actions-cell';
    if (!session.ended_at) {
      if (['rotation', 'auto_rotation'].includes(session.mode)) {
        actions.append(makeButton('Rotate', 'small-button', () => rotateSession(session)));
      }
      actions.append(makeButton('Close', 'small-button', () => closeSession(session)));
    }
    fragment.append(row);
  }
  sessionRows.replaceChildren(fragment);
  sessionCount.textContent = String(items.length);
  sessionEmpty.hidden = items.length > 0;
}

async function loadSessions(preferredSessionId = null) {
  try {
    const selectedSessionId = preferredSessionId || sessionSelect.value;
    const response = await apiFetch('/api/sessions?limit=50');
    const result = await readApiResult(response, 'Unable to load sessions.');
    const activeSessions = result.items.filter((session) => !session.ended_at);
    const emptyOption = sessionSelect.querySelector('option[value=""]');
    const options = [emptyOption];
    for (const session of activeSessions) {
      const option = document.createElement('option');
      option.value = session.id;
      option.dataset.mode = session.mode;
      option.textContent = `${session.name} · ${sessionModeLabel(session.mode)}${session.proxy_name ? ` · ${session.proxy_name}` : ''}`;
      options.push(option);
    }
    sessionSelect.replaceChildren(...options);
    sessionSelect.value = options.some((option) => option.value === selectedSessionId)
      ? selectedSessionId
      : '';
    renderSessions(result.items);
    updateRequestSessionState();
  } catch (error) {
    sessionFeedback.textContent = error instanceof Error ? error.message : 'Unable to load sessions.';
  }
}

function updateRequestSessionState() {
  const sessionOption = sessionSelect.selectedOptions[0];
  const hasSession = Boolean(sessionSelect.value);
  proxySelect.disabled = hasSession;
  sessionSelectionNote.textContent = hasSession
    ? sessionOption?.dataset.mode === 'auto_rotation'
      ? `Requests use the current proxy in ${sessionOption.textContent}; auto-rotation advances after each completed non-429 request.`
      : `Requests use the pinned route: ${sessionOption?.textContent || 'selected session'}.`
    : 'Select a session to keep its pinned connection for each request.';
}

async function closeSession(session) {
  try {
    const response = await apiFetch(`/api/sessions/${encodeURIComponent(session.id)}`, { method: 'DELETE' });
    await readApiResult(response, 'Unable to close session.');
    sessionFeedback.textContent = `Closed ${session.name}.`;
    await loadSessions();
  } catch (error) {
    sessionFeedback.textContent = error instanceof Error ? error.message : 'Unable to close session.';
  }
}

async function rotateSession(session) {
  try {
    const response = await apiFetch(`/api/sessions/${encodeURIComponent(session.id)}/rotate`, { method: 'POST' });
    const result = await readApiResult(response, 'Unable to rotate session.');
    sessionFeedback.textContent = `Rotated ${session.name} to ${result.proxy_name || 'the next healthy proxy'}.`;
    await loadSessions(result.id);
  } catch (error) {
    sessionFeedback.textContent = error instanceof Error ? error.message : 'Unable to rotate session.';
  }
}

async function showHistoryDetail(requestId) {
  try {
    const response = await apiFetch(`/api/history/${encodeURIComponent(requestId)}`);
    const result = await readApiResult(response, 'Unable to read history entry.');
    historyDetail.textContent = JSON.stringify(result, null, 2);
    historyDetail.hidden = false;
    historyFeedback.textContent = 'History contains metadata only; request and response contents are not persisted.';
  } catch (error) {
    historyFeedback.textContent = error instanceof Error ? error.message : 'Unable to read history entry.';
  }
}

async function loadHistory() {
  try {
    const response = await apiFetch('/api/history?limit=50');
    const result = await readApiResult(response, 'Unable to load history.');
    const fragment = document.createDocumentFragment();
    for (const item of result.items) {
      const row = document.createElement('tr');
      row.className = 'history-row';
      appendCell(row, item.request_id.slice(0, 12));
      appendCell(row, item.method);
      appendCell(row, item.target_host);
      appendCell(row, item.proxy_id ? item.proxy_id.slice(0, 10) : item.proxy_mode);
      appendCell(row, item.session_id ? item.session_id.slice(0, 10) : '—');
      appendCell(row, item.status_code);
      appendCell(row, `${item.latency_ms} ms`);
      appendCell(row, item.created_at);
      appendCell(row, item.error);
      row.addEventListener('click', () => showHistoryDetail(item.request_id));
      row.tabIndex = 0;
      row.setAttribute('aria-label', `Show details for request ${item.request_id}`);
      row.addEventListener('keydown', (event) => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          showHistoryDetail(item.request_id);
        }
      });
      fragment.append(row);
    }
    historyRows.replaceChildren(fragment);
    historyCount.textContent = String(result.items.length);
    historyEmpty.hidden = result.items.length > 0;
    historyFeedback.textContent = 'History stores request metadata, retry count, parsed Retry-After seconds, and recognized rate-limit scope; raw headers and bodies are excluded.';
  } catch (error) {
    historyFeedback.textContent = error instanceof Error ? error.message : 'Unable to load history.';
  }
}

async function loadRateLimits() {
  try {
    const windowSeconds = Number(rateLimitWindow.value);
    const response = await apiFetch(`/api/rate-limits?window_seconds=${windowSeconds}`);
    const result = await readApiResult(response, 'Unable to load rate-limit activity.');
    rateRequests.textContent = String(result.requests);
    rate429.textContent = String(result.http_429);
    rate403.textContent = String(result.http_403);
    rateErrorRate.textContent = `${result.error_rate_percent}%`;
    rateFrequency.textContent = `${result.requests_per_minute}/min`;
    rateRetries.textContent = String(result.retries);
    rateLatency.textContent = result.average_latency_ms == null ? '—' : `${result.average_latency_ms} ms`;
    rateRetryAfter.textContent = result.latest_retry_after_seconds == null
      ? '—'
      : `${result.latest_retry_after_seconds}s`;

    const fragment = document.createDocumentFragment();
    for (const item of result.events) {
      const row = document.createElement('tr');
      appendCell(row, item.request_id.slice(0, 12));
      appendCell(row, item.attempt_number);
      const status = appendCell(row, item.status_code);
      status.className = `rate-status status-${item.status_code}`;
      appendCell(row, item.target_host);
      appendCell(row, item.proxy_id ? item.proxy_id.slice(0, 10) : item.proxy_mode);
      appendCell(row, item.session_id ? item.session_id.slice(0, 10) : '—');
      appendCell(row, item.rate_limit_scope || 'Unknown');
      appendCell(row, item.retry_after_seconds == null ? '—' : `${item.retry_after_seconds}s`);
      appendCell(row, `${item.latency_ms} ms`);
      appendCell(row, item.created_at);
      fragment.append(row);
    }
    rateLimitRows.replaceChildren(fragment);
    rateLimitEmpty.hidden = result.events.length > 0;
    rateLimitFeedback.textContent = `Monitoring ${result.requests} requests in the selected window.`;
  } catch (error) {
    rateLimitFeedback.textContent = error instanceof Error ? error.message : 'Unable to load rate-limit activity.';
  }
}

async function clearHistory() {
  if (!window.confirm('Delete all local request history?')) return;
  try {
    const response = await apiFetch('/api/history', { method: 'DELETE' });
    const result = await readApiResult(response, 'Unable to clear history.');
    historyDetail.hidden = true;
    historyDetail.textContent = '';
    historyFeedback.textContent = `Deleted ${result.deleted} history entries.`;
    await Promise.all([loadHistory(), loadRateLimits()]);
  } catch (error) {
    historyFeedback.textContent = error instanceof Error ? error.message : 'Unable to clear history.';
  }
}

async function checkHealth() {
  try {
    const response = await apiFetch('/api/health');
    if (!response.ok) throw new Error('Agent unavailable');
    const result = await response.json();
    healthText.textContent = `AGENT ${result.version}`;
    healthDot.classList.add('healthy');
  } catch {
    healthText.textContent = 'AGENT OFFLINE';
    healthDot.classList.remove('healthy');
  }
}

const proxyMessages = {
  created: 'Proxy saved.',
  updated: 'Proxy updated.',
  credential_cleanup_failed: 'Proxy updated, but the OS credential store could not remove the previous credential.',
};
const proxyResult = new URLSearchParams(window.location.search).get('proxy_result');
if (proxyResult && proxyMessages[proxyResult]) proxyFeedback.textContent = proxyMessages[proxyResult];

requestForm.addEventListener('submit', submitRequest);
sessionForm.addEventListener('submit', submitSession);
sessionModeInput.addEventListener('change', updateSessionModeControls);
sessionProxySelect.addEventListener('change', syncRotationSelectionOrder);
sessionSelect.addEventListener('change', updateRequestSessionState);
rateLimitWindow.addEventListener('change', loadRateLimits);
document.querySelector('#refreshRateLimitsButton').addEventListener('click', loadRateLimits);
document.querySelector('#refreshHistoryButton').addEventListener('click', loadHistory);
document.querySelector('#clearHistoryButton').addEventListener('click', clearHistory);
document.querySelector('#refreshProxiesButton').addEventListener('click', loadProxies);
document.querySelector('#refreshSessionsButton').addEventListener('click', loadSessions);
cancelProxyEditButton.addEventListener('click', resetProxyForm);
function updateRequestMethodControls() {
  const bodyDisabled = methodInput.value === 'GET' || methodInput.value === 'HEAD';
  bodyInput.disabled = bodyDisabled;
  bodyTypeInput.disabled = bodyDisabled;
  const retryAllowed = ['GET', 'HEAD', 'OPTIONS'].includes(methodInput.value);
  maxRetriesInput.disabled = !retryAllowed;
  if (!retryAllowed) maxRetriesInput.value = '0';
}

methodInput.addEventListener('change', updateRequestMethodControls);

updateSessionModeControls();
updateRequestMethodControls();
void checkHealth();
void loadHistory();
void loadProxies();
void loadSessions();
void loadRateLimits();
