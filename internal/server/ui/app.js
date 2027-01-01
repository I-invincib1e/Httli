"use strict";

(function () {
  const WS_KEY = "httli_active_ws";
  const ENV_KEY = "httli_active_env";

  const ROLE_RANK = {
    viewer: 1,
    runner: 2,
    editor: 3,
    admin: 4,
    owner: 5,
  };

  const state = {
    memToken: "", // Memory-only override when user explicitly connects with a PAT
    me: null,
    workspace: sessionStorage.getItem(WS_KEY) || "",
    env: sessionStorage.getItem(ENV_KEY) || "dev",
    collections: [],
    selected: null,
    selectedDetail: null,
    parsedBodyText: "",
    rawSSEText: "",
    streamViewMode: "parsed",
    streamEventCount: 0,
    activeAbort: null,
    liveTimerID: null,
    rafPending: false,
    lastMintedPAT: null,
    activeTab: "explorer",
  };

  function el(id) {
    return document.getElementById(id);
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function setError(boxId, msg) {
    const node = el(boxId);
    if (!msg) {
      node.hidden = true;
      node.textContent = "";
      return;
    }
    node.textContent = msg;
    node.hidden = false;
  }

  function roleRank(role) {
    return ROLE_RANK[String(role || "").toLowerCase()] || 0;
  }

  function minRole(a, b) {
    return roleRank(a) <= roleRank(b) ? String(a).toLowerCase() : String(b).toLowerCase();
  }

  function resolveActiveEnvRole() {
    const me = state.me;
    if (!me) {
      return "";
    }
    const envName = (state.env || "dev").trim();
    const user = me.user || {};
    const sysRole = String(user.system_role || "").toLowerCase();
    let baseRole = "";
    if (sysRole === "owner" || sysRole === "admin") {
      baseRole = sysRole;
    }
    const memberships = Array.isArray(me.memberships) ? me.memberships : [];
    for (let i = 0; i < memberships.length; i++) {
      const m = memberships[i];
      if (!m || m.workspace_id !== state.workspace) {
        continue;
      }
      if (m.env_name === envName || m.env_name === "*") {
        const mr = String(m.role || "").toLowerCase();
        if (roleRank(mr) > roleRank(baseRole)) {
          baseRole = mr;
        }
      }
    }
    if (me.auth_type === "pat" && me.token_env_roles) {
      if (me.token_workspace_id && me.token_workspace_id !== state.workspace) {
        return "";
      }
      const cap = me.token_env_roles[envName] || me.token_env_roles["*"] || "";
      if (!cap) {
        return "";
      }
      return minRole(baseRole, cap);
    }
    return baseRole || sysRole || "viewer";
  }

  function applyRolePermissionsUI() {
    const role = resolveActiveEnvRole() || "viewer";
    const badge = el("role-badge");
    badge.textContent = "role: " + role + " (" + (state.env || "dev") + ")";
    badge.className = "role-badge" + (role ? " role-" + role : "");

    const rank = roleRank(role);
    const isEditor = rank >= ROLE_RANK.editor;
    const isRunner = rank >= ROLE_RANK.runner;
    const isAdmin = rank >= ROLE_RANK.admin;

    el("secret-setter-form").hidden = !isEditor;
    el("vars-actions-col").hidden = !isEditor;
    el("sec-admin-only-wrap").hidden = !isAdmin;
    el("pat-mint-btn").hidden = !isRunner || !state.workspace;
  }

  function getEnvName() {
    const val = (el("env-input").value || "").trim() || "dev";
    state.env = val;
    sessionStorage.setItem(ENV_KEY, val);
    return val;
  }

  async function apiFetch(path, opts) {
    const options = Object.assign({ method: "GET", credentials: "same-origin", headers: {} }, opts || {});
    if (state.memToken) {
      options.headers["Authorization"] = "Bearer " + state.memToken;
    }
    const resp = await fetch(path, options);
    const text = await resp.text();
    let jsonBody = null;
    try {
      jsonBody = text ? JSON.parse(text) : null;
    } catch (_e) {
      jsonBody = null;
    }
    if (!resp.ok) {
      const msg = (jsonBody && jsonBody.error) ? jsonBody.error : ("HTTP " + resp.status);
      const err = new Error(msg);
      err.status = resp.status;
      throw err;
    }
    return jsonBody;
  }

  function decodeBodyBytes(b64OrRaw) {
    if (!b64OrRaw) {
      return "";
    }
    try {
      const bin = atob(b64OrRaw);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) {
        bytes[i] = bin.charCodeAt(i);
      }
      return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    } catch (_e) {
      return String(b64OrRaw);
    }
  }

  function formatBodyPretty(raw) {
    if (!raw) {
      return "(empty body)";
    }
    try {
      return JSON.stringify(JSON.parse(raw), null, 2);
    } catch (_e) {
      return raw;
    }
  }

  function methodClassName(method) {
    const m = String(method || "GET").trim().toLowerCase();
    return "method-badge method-" + m;
  }

  function shellSingleQuote(str) {
    return "'" + String(str).replace(/'/g, "'\\''") + "'";
  }

  function isTemplateSafe(val) {
    const s = String(val || "").trim();
    return s === "" || /^\{\{[A-Za-z0-9_]+\}\}$/.test(s);
  }

  function isSensitiveHeaderName(name) {
    const low = String(name || "").trim().toLowerCase();
    return low === "authorization" || low === "proxy-authorization" ||
      low === "x-api-key" || low === "api-key" || low === "x-auth-token" ||
      low === "x-amz-signature" || low === "cookie" || low === "set-cookie";
  }

  function buildHttliSnippet() {
    if (!state.selected) {
      return "";
    }
    const envName = getEnvName();
    const parts = ["httli", "col", "run", state.selected.col + "/" + state.selected.req, "-e", envName];
    if (state.selectedDetail && state.selectedDetail.connection) {
      parts.push("--conn", state.selectedDetail.connection);
    }
    if (state.selectedDetail && state.selectedDetail.stream) {
      parts.push("--stream");
    }
    return parts.join(" ");
  }

  function buildCurlSnippet() {
    const d = state.selectedDetail;
    if (!d) {
      return "";
    }
    const parts = ["curl", "-X", (d.method || "GET"), shellSingleQuote(d.url || "")];
    const headers = d.headers || {};
    Object.keys(headers).sort().forEach(function (k) {
      let v = headers[k];
      if (isSensitiveHeaderName(k) && !isTemplateSafe(v)) {
        v = "{{API_SECRET}}";
      }
      parts.push("-H", shellSingleQuote(k + ": " + v));
    });
    if (d.bearer_token) {
      const tok = isTemplateSafe(d.bearer_token) ? d.bearer_token : "{{API_TOKEN}}";
      parts.push("-H", shellSingleQuote("Authorization: Bearer " + tok));
    }
    if (d.body) {
      parts.push("--data-raw", shellSingleQuote(d.body));
    }
    return parts.join(" ");
  }

  async function checkHealth() {
    try {
      const health = await apiFetch("/v1/health");
      if (health && health.oidc_enabled) {
        el("oidc-panel").hidden = false;
      }
    } catch (_e) {
      // ignore health probe error on cold load
    }
  }

  function showAuth(msg) {
    el("auth-view").hidden = false;
    el("workbench-view").hidden = true;
    el("session-controls").hidden = true;
    setError("auth-error", msg || "");
  }

  function showWorkbench() {
    el("auth-view").hidden = true;
    el("workbench-view").hidden = false;
    el("session-controls").hidden = false;
  }

  async function bootstrapSession(showErrOnUnauthorized) {
    try {
      const me = await apiFetch("/v1/auth/me");
      state.me = me;
      renderIdentityAndWorkspaces(me);
      showWorkbench();
      await loadActiveWorkspaceData();
    } catch (err) {
      state.memToken = "";
      state.me = null;
      showAuth(showErrOnUnauthorized ? ("Session expired or unauthorized: " + err.message) : "");
    }
  }

  function renderIdentityAndWorkspaces(me) {
    const user = me && me.user ? me.user : {};
    const authLabel = me && me.auth_type === "pat" ? "PAT" : "BFF";
    el("identity-pill").textContent = (user.username || "user") + " (" + authLabel + ")";

    const wsSel = el("workspace-select");
    clearNode(wsSel);
    const list = (me && Array.isArray(me.workspaces)) ? me.workspaces : [];
    for (let i = 0; i < list.length; i++) {
      const opt = document.createElement("option");
      opt.value = list[i].id;
      opt.textContent = (list[i].slug || list[i].name || list[i].id);
      wsSel.appendChild(opt);
    }
    if (list.length > 0) {
      const hasPrev = list.some(function (w) { return w.id === state.workspace || w.slug === state.workspace; });
      if (!hasPrev) {
        state.workspace = list[0].id;
      }
      wsSel.value = state.workspace;
      sessionStorage.setItem(WS_KEY, state.workspace);
    } else {
      state.workspace = "";
    }

    syncEnvSuggestions();
    applyRolePermissionsUI();
  }

  function syncEnvSuggestions() {
    const dl = el("env-suggestions");
    clearNode(dl);
    const defaults = ["dev", "staging", "prod"];
    const envMap = (state.me && state.me.env_names_by_workspace) ? state.me.env_names_by_workspace : {};
    const wsEnvs = Array.isArray(envMap[state.workspace]) ? envMap[state.workspace] : [];
    const seen = {};
    wsEnvs.concat(defaults).forEach(function (name) {
      if (!name || seen[name]) {
        return;
      }
      seen[name] = true;
      const opt = document.createElement("option");
      opt.value = name;
      dl.appendChild(opt);
    });
    if (wsEnvs.length > 0 && !wsEnvs.includes(state.env)) {
      state.env = wsEnvs[0];
      sessionStorage.setItem(ENV_KEY, state.env);
    }
    el("env-input").value = state.env;
  }

  async function loadActiveWorkspaceData() {
    if (!state.workspace) {
      clearNode(el("collections-tree"));
      return;
    }
    await Promise.all([
      loadCollections(),
      state.activeTab === "connections" ? loadConnectionsAndVars() : Promise.resolve(),
      state.activeTab === "audit" ? loadAudit() : Promise.resolve(),
    ]);
  }

  async function loadCollections() {
    const ws = encodeURIComponent(state.workspace);
    const res = await apiFetch("/v1/workspaces/" + ws + "/collections");
    state.collections = (res && Array.isArray(res.collections)) ? res.collections : [];
    renderCollectionTree();
  }

  function visibleFlatRequests() {
    const filter = (el("collection-filter").value || "").trim().toLowerCase();
    const out = [];
    state.collections.forEach(function (col) {
      const reqs = Array.isArray(col.requests) ? col.requests : [];
      reqs.forEach(function (r) {
        if (!filter) {
          out.push({ col: col.id, req: r.request_id, item: r });
          return;
        }
        const full = (col.id + "/" + r.request_id).toLowerCase();
        if (full.includes(filter) || (r.url_template || "").toLowerCase().includes(filter)) {
          out.push({ col: col.id, req: r.request_id, item: r });
        }
      });
    });
    return out;
  }

  function renderCollectionTree() {
    const tree = el("collections-tree");
    clearNode(tree);
    const filter = (el("collection-filter").value || "").trim().toLowerCase();

    let count = 0;
    state.collections.forEach(function (col) {
      const reqs = Array.isArray(col.requests) ? col.requests : [];
      const matching = reqs.filter(function (r) {
        if (!filter) {
          return true;
        }
        const full = (col.id + "/" + r.request_id).toLowerCase();
        return full.includes(filter) || (r.url_template || "").toLowerCase().includes(filter);
      });
      if (matching.length === 0) {
        return;
      }
      const title = document.createElement("div");
      title.className = "tree-group-title";
      title.textContent = col.id;
      tree.appendChild(title);

      matching.forEach(function (r) {
        count++;
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "tree-item";
        if (state.selected && state.selected.col === col.id && state.selected.req === r.request_id) {
          btn.classList.add("active");
        }
        const badge = document.createElement("span");
        badge.className = methodClassName(r.method || "GET");
        badge.textContent = r.method || "GET";
        const label = document.createElement("span");
        label.className = "mono";
        label.textContent = r.request_id;
        btn.appendChild(badge);
        btn.appendChild(label);
        btn.addEventListener("click", function () {
          selectRequest(col.id, r.request_id);
        });
        tree.appendChild(btn);
      });
    });

    if (count === 0) {
      const empty = document.createElement("p");
      empty.className = "muted small";
      empty.textContent = filter ? "No saved requests match this filter." : "No saved requests in this workspace yet.";
      tree.appendChild(empty);
    }
  }

  async function selectRequest(colId, reqId) {
    state.selected = { col: colId, req: reqId };
    renderCollectionTree();
    setError("run-error-banner", "");

    const ws = encodeURIComponent(state.workspace);
    const url = "/v1/workspaces/" + ws + "/collections/" + encodeURIComponent(colId) + "/" + encodeURIComponent(reqId);
    try {
      const detail = await apiFetch(url);
      state.selectedDetail = detail;
      const m = detail.method || "GET";
      el("req-method-badge").className = methodClassName(m);
      el("req-method-badge").textContent = m;
      el("req-name-label").textContent = colId + "/" + reqId;
      el("req-url-bar").textContent = detail.url || "";
      if (detail.description) {
        el("req-desc").textContent = detail.description;
        el("req-desc").hidden = false;
      } else {
        el("req-desc").hidden = true;
      }
      el("req-headers-view").textContent = JSON.stringify(detail.headers || {}, null, 2);
      const extraMeta = {
        connection: detail.connection || undefined,
        bearer_token: detail.bearer_token || undefined,
        basic_auth: detail.basic_auth || undefined,
        stream: detail.stream || undefined,
        usage: detail.usage || undefined,
        assert: detail.assert || undefined,
        capture: detail.capture || undefined,
        body: detail.body || undefined,
      };
      el("req-body-view").textContent = JSON.stringify(extraMeta, null, 2);
      const canRun = roleRank(resolveActiveEnvRole()) >= ROLE_RANK.runner;
      el("run-buffered-btn").disabled = !canRun;
      el("run-stream-btn").disabled = !canRun;
      el("copy-httli-btn").disabled = false;
      el("copy-curl-btn").disabled = false;
    } catch (err) {
      setError("run-error-banner", "Failed to load request details: " + err.message);
    }
  }

  function renderMetrics(metrics) {
    const strip = el("telemetry-strip");
    clearNode(strip);
    if (!metrics) {
      strip.hidden = true;
      return;
    }
    const items = [
      ["Total", (metrics.duration_ms != null ? metrics.duration_ms + " ms" : "—")],
      ["TTFB", (metrics.ttfb_ms != null ? metrics.ttfb_ms + " ms" : "—")],
      ["TTFE", (metrics.ttfe_ms != null ? metrics.ttfe_ms + " ms" : "—")],
      ["TTFT", (metrics.ttft_ms != null ? metrics.ttft_ms + " ms" : "—")],
      ["Connect", (metrics.connect_ms != null ? metrics.connect_ms + " ms" : (metrics.reused_conn ? "reused" : "—"))],
      ["Events", (metrics.events != null ? String(metrics.events) : "0")],
      ["Stall max", (metrics.longest_stall_ms != null ? metrics.longest_stall_ms + " ms" : "0 ms")],
      ["Tokens/s", (metrics.tokens_per_sec ? metrics.tokens_per_sec.toFixed(1) : "—")],
    ];
    items.forEach(function (pair) {
      const cell = document.createElement("div");
      cell.className = "metric-cell";
      const lbl = document.createElement("span");
      lbl.className = "metric-label";
      lbl.textContent = pair[0];
      const val = document.createElement("span");
      val.className = "metric-val";
      val.textContent = pair[1];
      cell.appendChild(lbl);
      cell.appendChild(val);
      strip.appendChild(cell);
    });
    strip.hidden = false;
  }

  function activeDisplayedBody() {
    return state.streamViewMode === "raw" ? state.rawSSEText : state.parsedBodyText;
  }

  function scheduleStreamRender() {
    if (state.rafPending) {
      return;
    }
    state.rafPending = true;
    const raf = window.requestAnimationFrame || function (cb) { return setTimeout(cb, 16); };
    raf(function () {
      state.rafPending = false;
      el("resp-body-view").textContent = activeDisplayedBody();
    });
  }

  function setStreamViewMode(mode) {
    state.streamViewMode = mode === "raw" ? "raw" : "parsed";
    el("mode-parsed-btn").classList.toggle("active", state.streamViewMode === "parsed");
    el("mode-raw-btn").classList.toggle("active", state.streamViewMode === "raw");
    el("resp-body-view").textContent = activeDisplayedBody();
  }

  function renderSingleResult(result) {
    el("batch-summary-wrap").hidden = true;
    el("single-result-wrap").hidden = false;
    el("stream-view-toggle").hidden = true;

    const pill = el("resp-status-badge");
    pill.textContent = result.status || String(result.status_code || "");
    pill.className = "status-pill" + (result.status_code >= 400 ? " err" : "");
    pill.hidden = !result.status_code;

    el("resp-truncated-badge").hidden = !result.truncated;
    renderMetrics(result.metrics);

    const decoded = decodeBodyBytes(result.body);
    const pretty = formatBodyPretty(decoded);
    state.parsedBodyText = pretty;
    state.rawSSEText = pretty;
    state.streamViewMode = "parsed";
    el("resp-body-view").textContent = pretty;
    el("resp-headers-view").textContent = JSON.stringify(result.headers || {}, null, 2);
  }

  function stopLiveStatusTimer() {
    if (state.liveTimerID !== null) {
      clearInterval(state.liveTimerID);
      state.liveTimerID = null;
    }
  }

  function extractDeltaText(decoded) {
    const trimmed = String(decoded || "").trim();
    if (!trimmed) {
      return "";
    }
    try {
      const obj = JSON.parse(trimmed);
      if (obj && Array.isArray(obj.choices) && obj.choices[0] && obj.choices[0].delta && typeof obj.choices[0].delta.content === "string") {
        return obj.choices[0].delta.content;
      }
      if (obj && obj.delta && typeof obj.delta.text === "string") {
        return obj.delta.text;
      }
    } catch (_e) {}
    return decoded + "\n";
  }

  async function runSingle(streamMode) {
    if (!state.selected || !state.workspace) {
      return;
    }
    if (state.activeAbort) {
      state.activeAbort.abort();
    }
    const abortCtrl = new AbortController();
    state.activeAbort = abortCtrl;

    setError("run-error-banner", "");
    el("batch-summary-wrap").hidden = true;
    el("single-result-wrap").hidden = true;
    el("resp-status-badge").hidden = true;
    el("resp-truncated-badge").hidden = true;
    el("telemetry-strip").hidden = true;
    el("stream-view-toggle").hidden = !streamMode;

    const envName = getEnvName();
    const maxBytes = parseInt(el("max-bytes-input").value, 10) || 262144;
    const payload = {
      collection_id: state.selected.col,
      request_id: state.selected.req,
      env_name: envName,
      stream: Boolean(streamMode),
      overrides: { max_bytes: maxBytes },
    };

    const endpoint = "/v1/workspaces/" + encodeURIComponent(state.workspace) + "/run";
    el("run-buffered-btn").disabled = true;
    el("run-stream-btn").disabled = true;
    el("cancel-run-btn").hidden = false;

    const startMS = Date.now();
    state.streamEventCount = 0;
    const liveStatus = el("run-live-status");
    liveStatus.hidden = false;
    const updateLiveStatus = function () {
      const secs = ((Date.now() - startMS) / 1000).toFixed(1);
      liveStatus.textContent = streamMode
        ? ("Streaming... " + state.streamEventCount + " events · " + secs + "s")
        : ("Running... " + secs + "s");
    };
    updateLiveStatus();
    state.liveTimerID = setInterval(updateLiveStatus, 100);

    try {
      if (!streamMode) {
        const result = await apiFetch(endpoint, {
          method: "POST",
          signal: abortCtrl.signal,
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        renderSingleResult(result);
        liveStatus.textContent = "Completed in " + ((Date.now() - startMS) / 1000).toFixed(2) + "s";
        return;
      }

      const hdrs = {
        "Content-Type": "application/json",
        "Accept": "text/event-stream",
      };
      if (state.memToken) {
        hdrs["Authorization"] = "Bearer " + state.memToken;
      }
      const resp = await fetch(endpoint, {
        method: "POST",
        credentials: "same-origin",
        signal: abortCtrl.signal,
        headers: hdrs,
        body: JSON.stringify(payload),
      });
      if (!resp.ok) {
        const errText = await resp.text();
        let msg = "HTTP " + resp.status;
        try {
          const parsedErr = JSON.parse(errText);
          if (parsedErr && parsedErr.error) {
            msg = parsedErr.error;
          }
        } catch (_e) {}
        throw new Error(msg);
      }

      el("single-result-wrap").hidden = false;
      el("resp-headers-view").textContent = "(streaming SSE chunks...)";
      el("resp-body-view").textContent = "";
      state.parsedBodyText = "";
      state.rawSSEText = "";
      setStreamViewMode("parsed");

      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";
      while (true) {
        const next = await reader.read();
        if (next.done) {
          break;
        }
        buf += decoder.decode(next.value, { stream: true });
        const lines = buf.split("\n");
        buf = lines.pop() || "";
        let updated = false;
        for (let i = 0; i < lines.length; i++) {
          const rawLine = lines[i];
          const trimmed = rawLine.trim();
          if (trimmed.length > 0) {
            state.rawSSEText += rawLine + "\n";
          }
          if (!trimmed.startsWith("data:")) {
            continue;
          }
          const rawData = trimmed.slice(5).trim();
          try {
            const chunk = JSON.parse(rawData);
            if (chunk.type === "event") {
              state.streamEventCount++;
              const eventText = decodeBodyBytes(chunk.data);
              state.parsedBodyText += extractDeltaText(eventText);
              updated = true;
            } else if (chunk.type === "summary" && chunk.summary) {
              const pill = el("resp-status-badge");
              pill.textContent = chunk.summary.status || String(chunk.summary.status_code || 200);
              pill.className = "status-pill" + (chunk.summary.status_code >= 400 ? " err" : "");
              pill.hidden = false;
              renderMetrics(chunk.summary.metrics);
              el("resp-headers-view").textContent = JSON.stringify(chunk.summary.headers || {}, null, 2);
            } else if (chunk.type === "error") {
              setError("run-error-banner", chunk.err || "Stream failed");
            }
          } catch (_e) {
            state.streamEventCount++;
            state.parsedBodyText += rawData + "\n";
            updated = true;
          }
        }
        if (updated) {
          scheduleStreamRender();
        }
      }
      el("resp-body-view").textContent = activeDisplayedBody();
      liveStatus.textContent = "Streamed " + state.streamEventCount + " events · " + ((Date.now() - startMS) / 1000).toFixed(2) + "s";
    } catch (err) {
      if (err && err.name === "AbortError") {
        liveStatus.textContent = "Cancelled after " + ((Date.now() - startMS) / 1000).toFixed(1) + "s";
      } else {
        liveStatus.hidden = true;
        setError("run-error-banner", err.message);
      }
    } finally {
      stopLiveStatusTimer();
      state.activeAbort = null;
      el("cancel-run-btn").hidden = true;
      if (state.selected && roleRank(resolveActiveEnvRole()) >= ROLE_RANK.runner) {
        el("run-buffered-btn").disabled = false;
        el("run-stream-btn").disabled = false;
      }
    }
  }

  async function runBatch() {
    if (!state.workspace) {
      return;
    }
    setError("run-error-banner", "");
    el("single-result-wrap").hidden = true;
    el("resp-status-badge").hidden = true;
    el("telemetry-strip").hidden = true;

    const btn = el("run-all-btn");
    btn.disabled = true;
    try {
      const payload = {
        prefix: (el("collection-filter").value || "").trim(),
        env_name: getEnvName(),
        fail_fast: el("batch-fail-fast").checked,
      };
      const batch = await apiFetch("/v1/workspaces/" + encodeURIComponent(state.workspace) + "/run-all", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      renderBatchResult(batch);
    } catch (err) {
      setError("run-error-banner", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  function renderBatchResult(batch) {
    const wrap = el("batch-summary-wrap");
    clearNode(wrap);
    wrap.hidden = false;

    const summary = document.createElement("p");
    summary.className = "mono small";
    summary.textContent = "Batch on " + batch.env_name + ": " + batch.passed + " passed, " + batch.failed + " failed, total " + batch.duration_ms + " ms";
    wrap.appendChild(summary);

    const table = document.createElement("table");
    table.className = "data-table";
    const thead = document.createElement("thead");
    const hr = document.createElement("tr");
    ["Request", "Method", "Status", "Duration", "URL", "Error"].forEach(function (h) {
      const th = document.createElement("th");
      th.textContent = h;
      hr.appendChild(th);
    });
    thead.appendChild(hr);
    table.appendChild(thead);

    const tbody = document.createElement("tbody");
    (batch.results || []).forEach(function (step) {
      const tr = document.createElement("tr");
      const cells = [
        step.name,
        step.method,
        step.status_code ? String(step.status_code) : "ERR",
        step.duration_ms + " ms",
        step.url || "",
        step.error || "",
      ];
      cells.forEach(function (val, idx) {
        const td = document.createElement("td");
        if (idx === 0 || idx === 2 || idx === 3 || idx === 4) {
          td.className = "mono";
        }
        td.textContent = val;
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    wrap.appendChild(table);
  }

  async function loadConnectionsAndVars() {
    if (!state.workspace) {
      return;
    }
    const ws = encodeURIComponent(state.workspace);
    const envName = getEnvName();
    el("vars-env-label").textContent = envName;
    applyRolePermissionsUI();

    try {
      const connRes = await apiFetch("/v1/workspaces/" + ws + "/connections");
      const list = el("connections-list");
      clearNode(list);
      const detailBox = el("connection-detail-view");
      detailBox.hidden = true;
      const conns = (connRes && Array.isArray(connRes.connections)) ? connRes.connections : [];
      if (conns.length === 0) {
        const p = document.createElement("p");
        p.className = "muted small";
        p.textContent = "No connections defined in this workspace.";
        list.appendChild(p);
      } else {
        conns.forEach(function (c) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "tree-item";
          const nameSpan = document.createElement("span");
          nameSpan.className = "mono";
          nameSpan.textContent = c.name + " -> " + (c.origin || c.base_url || "");
          btn.appendChild(nameSpan);
          btn.addEventListener("click", async function () {
            try {
              const full = await apiFetch("/v1/workspaces/" + ws + "/connections/" + encodeURIComponent(c.name));
              detailBox.textContent = JSON.stringify(full, null, 2);
              detailBox.hidden = false;
            } catch (err) {
              detailBox.textContent = "Error: " + err.message;
              detailBox.hidden = false;
            }
          });
          list.appendChild(btn);
        });
      }
    } catch (err) {
      const list = el("connections-list");
      clearNode(list);
      const p = document.createElement("p");
      p.className = "muted small";
      p.textContent = "Unable to load connections: " + err.message;
      list.appendChild(p);
    }

    const canWriteSecrets = roleRank(resolveActiveEnvRole()) >= ROLE_RANK.editor;
    const tbody = el("vars-table-body");
    clearNode(tbody);
    try {
      const secRes = await apiFetch("/v1/workspaces/" + ws + "/secrets/" + encodeURIComponent(envName));
      const vars = (secRes && Array.isArray(secRes.vars)) ? secRes.vars : [];
      vars.forEach(function (v) {
        const tr = document.createElement("tr");
        [v.key, v.scope, v.is_secret ? "yes" : "no", v.masked_value, "v" + v.version].forEach(function (txt, idx) {
          const td = document.createElement("td");
          if (idx === 0 || idx === 3 || idx === 4) {
            td.className = "mono";
          }
          td.textContent = txt || "";
          tr.appendChild(td);
        });
        if (canWriteSecrets) {
          const actTD = document.createElement("td");
          const delBtn = document.createElement("button");
          delBtn.type = "button";
          delBtn.className = "btn btn-danger btn-sm";
          delBtn.textContent = "Delete";
          delBtn.addEventListener("click", async function () {
            await deleteSecretVar(v);
          });
          actTD.appendChild(delBtn);
          tr.appendChild(actTD);
        }
        tbody.appendChild(tr);
      });
    } catch (err) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = canWriteSecrets ? 6 : 5;
      td.className = "muted";
      td.textContent = "Masked variable view unavailable for " + envName + ": " + err.message;
      tr.appendChild(td);
      tbody.appendChild(tr);
    }
  }

  async function saveSecretVar(e) {
    e.preventDefault();
    if (!state.workspace) {
      return;
    }
    const status = el("secret-form-status");
    status.hidden = true;
    const ws = encodeURIComponent(state.workspace);
    const envName = encodeURIComponent(getEnvName());
    const key = el("sec-key-input").value.trim();
    const value = el("sec-val-input").value;
    const scope = el("sec-scope-select").value || "shared";
    const isSecret = el("sec-is-secret").checked;
    const adminOnly = el("sec-admin-only").checked && roleRank(resolveActiveEnvRole()) >= ROLE_RANK.admin;

    try {
      await apiFetch("/v1/workspaces/" + ws + "/secrets/" + envName, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          key: key,
          value: value,
          is_secret: isSecret,
          scope: scope,
          admin_only: adminOnly,
        }),
      });
      el("sec-key-input").value = "";
      el("sec-val-input").value = "";
      status.textContent = "Saved encrypted variable " + key + ".";
      status.hidden = false;
      await loadConnectionsAndVars();
    } catch (err) {
      status.textContent = "Save failed: " + err.message;
      status.hidden = false;
    }
  }

  async function deleteSecretVar(v) {
    if (!state.workspace || !v || !v.key) {
      return;
    }
    const status = el("secret-form-status");
    const ws = encodeURIComponent(state.workspace);
    const envName = encodeURIComponent(getEnvName());
    const key = encodeURIComponent(v.key);
    const qs = "?scope=" + encodeURIComponent(v.scope || "shared") + "&version=" + encodeURIComponent(String(v.version || 0));
    try {
      await apiFetch("/v1/workspaces/" + ws + "/secrets/" + envName + "/" + key + qs, {
        method: "DELETE",
      });
      status.textContent = "Deleted " + v.key + ".";
      status.hidden = false;
      await loadConnectionsAndVars();
    } catch (err) {
      status.textContent = "Delete failed: " + err.message;
      status.hidden = false;
    }
  }

  function openPATModal() {
    setError("pat-modal-error", "");
    el("pat-minted-result").hidden = true;
    el("pat-minted-value").textContent = "";
    state.lastMintedPAT = null;

    const envName = getEnvName();
    el("pat-env-input").value = envName;
    el("pat-name-input").value = "cli-" + envName;

    const sel = el("pat-role-select");
    clearNode(sel);
    const activeRole = resolveActiveEnvRole() || "runner";
    const activeRank = roleRank(activeRole);
    ["viewer", "runner", "editor", "admin", "owner"].forEach(function (r) {
      if (roleRank(r) <= activeRank) {
        const opt = document.createElement("option");
        opt.value = r;
        opt.textContent = r;
        if (r === minRole(activeRole, "runner") && r === "runner") {
          opt.selected = true;
        }
        sel.appendChild(opt);
      }
    });
    if (activeRole === "runner") {
      sel.value = "runner";
    }
    el("pat-modal").hidden = false;
  }

  function closePATModal() {
    el("pat-modal").hidden = true;
    el("pat-minted-value").textContent = "";
    state.lastMintedPAT = null;
  }

  async function mintPAT(e) {
    e.preventDefault();
    setError("pat-modal-error", "");
    if (!state.workspace) {
      return;
    }
    const envName = el("pat-env-input").value.trim() || getEnvName();
    const role = el("pat-role-select").value || "runner";
    const expiresIn = el("pat-expiry-select").value || "168h";
    const name = el("pat-name-input").value.trim();
    const envRoles = {};
    envRoles[envName] = role;

    try {
      const res = await apiFetch("/v1/tokens", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          workspace_id: state.workspace,
          name: name,
          env_roles: envRoles,
          expires_in: expiresIn,
        }),
      });
      if (!res || !res.token) {
        throw new Error("Server returned no token");
      }
      state.lastMintedPAT = {
        id: res.record ? res.record.id : "",
        token: res.token,
      };
      el("pat-minted-value").textContent = res.token;
      el("pat-revoke-btn").disabled = !state.lastMintedPAT.id;
      el("pat-minted-result").hidden = false;
    } catch (err) {
      setError("pat-modal-error", err.message);
    }
  }

  async function revokeLastMintedPAT() {
    if (!state.lastMintedPAT || !state.lastMintedPAT.id) {
      return;
    }
    setError("pat-modal-error", "");
    try {
      await apiFetch("/v1/tokens/" + encodeURIComponent(state.lastMintedPAT.id), {
        method: "DELETE",
      });
      el("pat-minted-value").textContent = "(revoked)";
      el("pat-revoke-btn").disabled = true;
      state.lastMintedPAT = null;
    } catch (err) {
      setError("pat-modal-error", err.message);
    }
  }

  async function loadAudit() {
    if (!state.workspace) {
      return;
    }
    const ws = encodeURIComponent(state.workspace);
    const envFilter = (el("audit-env-filter").value || "").trim();
    const qs = "?limit=100" + (envFilter ? "&env=" + encodeURIComponent(envFilter) : "");
    const tbody = el("audit-table-body");
    clearNode(tbody);
    const notice = el("audit-notice");
    notice.hidden = true;

    try {
      const res = await apiFetch("/v1/workspaces/" + ws + "/audit" + qs);
      const events = (res && Array.isArray(res.events)) ? res.events : [];
      events.forEach(function (ev) {
        const tr = document.createElement("tr");
        [
          ev.timestamp || "",
          ev.action || "",
          ev.env_name || "*",
          ev.actor_user_id || "",
          ev.target_id || "",
          ev.status_code ? String(ev.status_code) : "",
          ev.outcome || "",
          ev.remote_ip || "",
        ].forEach(function (val, idx) {
          const td = document.createElement("td");
          if (idx === 0 || idx === 1 || idx === 5 || idx === 7) {
            td.className = "mono";
          }
          td.textContent = val;
          tr.appendChild(td);
        });
        tbody.appendChild(tr);
      });
    } catch (err) {
      notice.textContent = err.status === 403 ? "Admin or Owner permission required to view workspace audit logs." : ("Failed to load audit log: " + err.message);
      notice.hidden = false;
    }
  }

  function stepRequestSelection(delta) {
    const items = visibleFlatRequests();
    if (items.length === 0) {
      return;
    }
    let idx = -1;
    if (state.selected) {
      idx = items.findIndex(function (it) { return it.col === state.selected.col && it.req === state.selected.req; });
    }
    let nextIdx = idx + delta;
    if (nextIdx < 0) {
      nextIdx = 0;
    }
    if (nextIdx >= items.length) {
      nextIdx = items.length - 1;
    }
    const chosen = items[nextIdx];
    selectRequest(chosen.col, chosen.req);
  }

  function isEditableTarget(target) {
    if (!target || !target.tagName) {
      return false;
    }
    const tag = target.tagName.toLowerCase();
    return tag === "input" || tag === "textarea" || tag === "select" || target.isContentEditable;
  }

  function copyText(text) {
    if (navigator.clipboard && text) {
      navigator.clipboard.writeText(text).catch(function () {});
    }
  }

  function wireEvents() {
    el("tab-password-btn").addEventListener("click", function () {
      el("tab-password-btn").classList.add("active");
      el("tab-pat-btn").classList.remove("active");
      el("password-login-form").hidden = false;
      el("pat-login-form").hidden = true;
    });
    el("tab-pat-btn").addEventListener("click", function () {
      el("tab-pat-btn").classList.add("active");
      el("tab-password-btn").classList.remove("active");
      el("password-login-form").hidden = true;
      el("pat-login-form").hidden = false;
    });

    el("password-login-form").addEventListener("submit", async function (e) {
      e.preventDefault();
      setError("auth-error", "");
      try {
        await apiFetch("/v1/auth/session", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            username: el("login-username").value.trim(),
            password: el("login-password").value,
          }),
        });
        state.memToken = "";
        el("login-password").value = "";
        await bootstrapSession(true);
      } catch (err) {
        setError("auth-error", err.message);
      }
    });

    el("pat-login-form").addEventListener("submit", async function (e) {
      e.preventDefault();
      setError("auth-error", "");
      const pat = el("login-pat").value.trim();
      if (!pat) {
        return;
      }
      state.memToken = pat;
      el("login-pat").value = "";
      await bootstrapSession(true);
    });

    el("oidc-login-btn").addEventListener("click", function () {
      window.location.assign("/v1/auth/oidc/login?flow=browser");
    });

    el("signout-btn").addEventListener("click", async function () {
      try {
        await apiFetch("/v1/auth/logout", { method: "POST" });
      } catch (_e) {}
      state.memToken = "";
      state.me = null;
      state.selected = null;
      state.selectedDetail = null;
      closePATModal();
      showAuth("");
    });

    el("workspace-select").addEventListener("change", async function () {
      state.workspace = el("workspace-select").value;
      sessionStorage.setItem(WS_KEY, state.workspace);
      state.selected = null;
      syncEnvSuggestions();
      applyRolePermissionsUI();
      await loadActiveWorkspaceData();
    });

    el("env-input").addEventListener("change", function () {
      getEnvName();
      applyRolePermissionsUI();
      if (state.activeTab === "connections") {
        loadConnectionsAndVars();
      }
    });

    document.querySelectorAll(".nav-tab").forEach(function (btn) {
      btn.addEventListener("click", function () {
        const tab = btn.getAttribute("data-tab");
        state.activeTab = tab;
        document.querySelectorAll(".nav-tab").forEach(function (b) {
          b.classList.toggle("active", b === btn);
        });
        el("panel-explorer").hidden = tab !== "explorer";
        el("panel-connections").hidden = tab !== "connections";
        el("panel-audit").hidden = tab !== "audit";
        if (tab === "connections") {
          loadConnectionsAndVars();
        } else if (tab === "audit") {
          loadAudit();
        }
      });
    });

    el("collection-filter").addEventListener("input", renderCollectionTree);
    el("refresh-collections-btn").addEventListener("click", loadCollections);
    el("run-buffered-btn").addEventListener("click", function () { runSingle(false); });
    el("run-stream-btn").addEventListener("click", function () { runSingle(true); });
    el("cancel-run-btn").addEventListener("click", function () {
      if (state.activeAbort) {
        state.activeAbort.abort();
      }
    });
    el("mode-parsed-btn").addEventListener("click", function () { setStreamViewMode("parsed"); });
    el("mode-raw-btn").addEventListener("click", function () { setStreamViewMode("raw"); });
    el("run-all-btn").addEventListener("click", runBatch);
    el("refresh-conns-btn").addEventListener("click", loadConnectionsAndVars);
    el("refresh-vars-btn").addEventListener("click", loadConnectionsAndVars);
    el("secret-setter-form").addEventListener("submit", saveSecretVar);
    el("refresh-audit-btn").addEventListener("click", loadAudit);
    el("pat-mint-btn").addEventListener("click", openPATModal);
    el("pat-modal-close").addEventListener("click", closePATModal);
    el("pat-mint-form").addEventListener("submit", mintPAT);
    el("pat-revoke-btn").addEventListener("click", revokeLastMintedPAT);
    el("pat-copy-btn").addEventListener("click", function () {
      if (state.lastMintedPAT && state.lastMintedPAT.token) {
        copyText(state.lastMintedPAT.token);
      }
    });
    el("pat-copy-cli-btn").addEventListener("click", function () {
      if (state.lastMintedPAT && state.lastMintedPAT.token) {
        copyText("httli login --token " + state.lastMintedPAT.token);
      }
    });
    el("copy-body-btn").addEventListener("click", function () {
      copyText(activeDisplayedBody());
    });
    el("copy-httli-btn").addEventListener("click", function () {
      copyText(buildHttliSnippet());
    });
    el("copy-curl-btn").addEventListener("click", function () {
      copyText(buildCurlSnippet());
    });

    document.addEventListener("keydown", function (e) {
      if (!state.me || el("workbench-view").hidden) {
        return;
      }
      if (e.key === "Escape") {
        if (!el("pat-modal").hidden) {
          closePATModal();
          return;
        }
        if (state.activeAbort) {
          state.activeAbort.abort();
        }
        return;
      }
      if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
        if (state.selected) {
          e.preventDefault();
          runSingle(Boolean(state.selectedDetail && state.selectedDetail.stream));
        }
        return;
      }
      if (isEditableTarget(e.target)) {
        return;
      }
      if (e.key === "/") {
        e.preventDefault();
        el("collection-filter").focus();
      } else if (e.key === "j" || e.key === "ArrowDown") {
        e.preventDefault();
        stepRequestSelection(1);
      } else if (e.key === "k" || e.key === "ArrowUp") {
        e.preventDefault();
        stepRequestSelection(-1);
      }
    });
  }

  wireEvents();
  checkHealth();
  bootstrapSession(false);
})();
