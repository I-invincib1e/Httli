"use strict";

(function () {
  const TOKEN_KEY = "httli_session_token";
  const WS_KEY = "httli_active_ws";
  const ENV_KEY = "httli_active_env";

  const state = {
    token: sessionStorage.getItem(TOKEN_KEY) || "",
    me: null,
    workspace: sessionStorage.getItem(WS_KEY) || "",
    env: sessionStorage.getItem(ENV_KEY) || "dev",
    collections: [],
    selected: null,
    selectedDetail: null,
    lastBodyText: "",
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

  function getEnvName() {
    const val = (el("env-input").value || "").trim() || "dev";
    state.env = val;
    sessionStorage.setItem(ENV_KEY, val);
    return val;
  }

  async function apiFetch(path, opts) {
    const options = Object.assign({ method: "GET", headers: {} }, opts || {});
    if (state.token) {
      options.headers["Authorization"] = "Bearer " + state.token;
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

  async function bootstrapSession() {
    if (!state.token) {
      showAuth("");
      return;
    }
    try {
      const me = await apiFetch("/v1/auth/me");
      state.me = me;
      renderIdentityAndWorkspaces(me);
      showWorkbench();
      await loadActiveWorkspaceData();
    } catch (err) {
      sessionStorage.removeItem(TOKEN_KEY);
      state.token = "";
      showAuth("Session expired or invalid: " + err.message);
    }
  }

  function renderIdentityAndWorkspaces(me) {
    const user = me && me.user ? me.user : {};
    const authLabel = me && me.auth_type === "pat" ? "PAT" : "JWT";
    el("identity-pill").textContent = (user.username || "user") + " · " + (user.system_role || "member") + " (" + authLabel + ")";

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
        badge.className = "method-badge";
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
      el("req-method-badge").textContent = detail.method || "GET";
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
      el("run-buffered-btn").disabled = false;
      el("run-stream-btn").disabled = false;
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

  function renderSingleResult(result) {
    el("batch-summary-wrap").hidden = true;
    el("single-result-wrap").hidden = false;

    const pill = el("resp-status-badge");
    pill.textContent = result.status || String(result.status_code || "");
    pill.className = "status-pill" + (result.status_code >= 400 ? " err" : "");
    pill.hidden = !result.status_code;

    el("resp-truncated-badge").hidden = !result.truncated;
    renderMetrics(result.metrics);

    const decoded = decodeBodyBytes(result.body);
    const pretty = formatBodyPretty(decoded);
    state.lastBodyText = pretty;
    el("resp-body-view").textContent = pretty;
    el("resp-headers-view").textContent = JSON.stringify(result.headers || {}, null, 2);
  }

  async function runSingle(streamMode) {
    if (!state.selected || !state.workspace) {
      return;
    }
    setError("run-error-banner", "");
    el("batch-summary-wrap").hidden = true;
    el("single-result-wrap").hidden = true;
    el("resp-status-badge").hidden = true;
    el("telemetry-strip").hidden = true;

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

    try {
      if (!streamMode) {
        const result = await apiFetch(endpoint, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        renderSingleResult(result);
        return;
      }

      const resp = await fetch(endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Accept": "text/event-stream",
          "Authorization": "Bearer " + state.token,
        },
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
      const bodyView = el("resp-body-view");
      bodyView.textContent = "";
      state.lastBodyText = "";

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
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i].trim();
          if (!line.startsWith("data:")) {
            continue;
          }
          const rawData = line.slice(5).trim();
          try {
            const chunk = JSON.parse(rawData);
            if (chunk.type === "event") {
              const eventText = decodeBodyBytes(chunk.data);
              state.lastBodyText += eventText + "\n";
              bodyView.textContent = state.lastBodyText;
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
            state.lastBodyText += rawData + "\n";
            bodyView.textContent = state.lastBodyText;
          }
        }
      }
    } catch (err) {
      setError("run-error-banner", err.message);
    } finally {
      if (state.selected) {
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
        tbody.appendChild(tr);
      });
    } catch (err) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.className = "muted";
      td.textContent = "Masked variable view unavailable for " + envName + ": " + err.message;
      tr.appendChild(td);
      tbody.appendChild(tr);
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
        const res = await apiFetch("/v1/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            username: el("login-username").value.trim(),
            password: el("login-password").value,
          }),
        });
        if (!res || !res.access_token) {
          throw new Error("Server returned no access token");
        }
        state.token = res.access_token;
        sessionStorage.setItem(TOKEN_KEY, state.token);
        el("login-password").value = "";
        await bootstrapSession();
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
      state.token = pat;
      sessionStorage.setItem(TOKEN_KEY, state.token);
      el("login-pat").value = "";
      await bootstrapSession();
    });

    el("oidc-login-btn").addEventListener("click", async function () {
      try {
        const res = await apiFetch("/v1/auth/oidc/login?mode=json", {
          headers: { "Accept": "application/json" },
        });
        const hint = el("oidc-hint");
        clearNode(hint);
        if (res && res.authorization_url) {
          const link = document.createElement("a");
          link.href = res.authorization_url;
          link.target = "_blank";
          link.rel = "noopener noreferrer";
          link.textContent = "Open IdP login -> paste returned access_token into Personal Access Token tab";
          hint.appendChild(link);
          hint.hidden = false;
        }
      } catch (err) {
        setError("auth-error", err.message);
      }
    });

    el("signout-btn").addEventListener("click", function () {
      sessionStorage.removeItem(TOKEN_KEY);
      state.token = "";
      state.me = null;
      state.selected = null;
      showAuth("");
    });

    el("workspace-select").addEventListener("change", async function () {
      state.workspace = el("workspace-select").value;
      sessionStorage.setItem(WS_KEY, state.workspace);
      state.selected = null;
      syncEnvSuggestions();
      await loadActiveWorkspaceData();
    });

    el("env-input").addEventListener("change", function () {
      getEnvName();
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
    el("run-all-btn").addEventListener("click", runBatch);
    el("refresh-conns-btn").addEventListener("click", loadConnectionsAndVars);
    el("refresh-vars-btn").addEventListener("click", loadConnectionsAndVars);
    el("refresh-audit-btn").addEventListener("click", loadAudit);
    el("copy-body-btn").addEventListener("click", function () {
      if (navigator.clipboard && state.lastBodyText) {
        navigator.clipboard.writeText(state.lastBodyText).catch(function () {});
      }
    });
  }

  wireEvents();
  checkHealth();
  bootstrapSession();
})();
