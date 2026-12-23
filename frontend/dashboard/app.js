const { useEffect, useMemo, useState } = React;

const API_BASE_URL = window.location.hostname === "localhost" && window.location.port === "8000"
  ? "http://localhost:8080/api"
  : `${window.location.origin}/api`;

const analysisPresets = [
  {
    name: "Basic Analysis",
    description: "Run without blocking rules using the default 2 x 2 thread layout.",
    request: { blockApps: [], blockIps: [], blockDomains: [], lbs: 2, fps: 2 },
  },
  {
    name: "Block YouTube",
    description: "Block YouTube traffic and refresh the report.",
    request: { blockApps: ["YouTube"], blockIps: [], blockDomains: [], lbs: 2, fps: 2 },
  },
  {
    name: "Block YouTube + TikTok",
    description: "Apply two app blocking rules for a stronger filtering demo.",
    request: { blockApps: ["YouTube", "TikTok"], blockIps: [], blockDomains: [], lbs: 2, fps: 2 },
  },
  {
    name: "Strict Security Mode",
    description: "Block apps, a sample IP, and a domain in one run.",
    request: {
      blockApps: ["YouTube", "TikTok"],
      blockIps: ["192.168.1.50"],
      blockDomains: ["*.facebook.com"],
      lbs: 2,
      fps: 2,
    },
  },
  {
    name: "High Throughput Mode",
    description: "Increase load balancers and fast-path workers to show scaling knobs.",
    request: { blockApps: ["YouTube"], blockIps: [], blockDomains: [], lbs: 4, fps: 4 },
  },
];

const sampleReport = {
  project: "DPI Engine",
  version: "1.0",
  input_file: "test_dpi.pcap",
  output_file: "output.pcap",
  configuration: {
    load_balancers: 2,
    fast_paths_per_load_balancer: 2,
    total_fast_path_threads: 4,
  },
  packet_statistics: {
    total_packets: 77,
    total_bytes: 5738,
    tcp_packets: 73,
    udp_packets: 4,
    other_packets: 0,
  },
  filtering_statistics: {
    forwarded_packets: 76,
    dropped_packets: 1,
    drop_rate_percent: 1.3,
  },
  thread_statistics: {
    load_balancer_received: 77,
    load_balancer_dispatched: 77,
    fast_path_processed: 77,
    fast_path_forwarded: 76,
    fast_path_dropped: 1,
    active_connections: 43,
  },
  classification: {
    total_connections: 43,
    classified_connections: 22,
    unidentified_connections: 21,
    app_distribution: [
      { app: "Unknown", count: 21, percentage: 48.8 },
      { app: "DNS", count: 4, percentage: 9.3 },
      { app: "Twitter/X", count: 3, percentage: 7.0 },
      { app: "HTTPS", count: 2, percentage: 4.7 },
      { app: "YouTube", count: 1, percentage: 2.3 },
    ],
  },
  blocking_rules: {
    counts: {
      blocked_ips: 1,
      blocked_apps: 2,
      blocked_domains: 1,
      blocked_ports: 0,
    },
    ips: ["192.168.1.50"],
    apps: ["YouTube", "TikTok"],
    domains: ["*.facebook.com"],
    ports: [],
  },
};

function formatNumber(value) {
  return new Intl.NumberFormat().format(value ?? 0);
}

function formatPercent(value) {
  return `${Number(value ?? 0).toFixed(2)}%`;
}

function StatCard({ title, value, sub }) {
  return React.createElement(
    "article",
    { className: "card" },
    React.createElement("div", { className: "stat-title" }, title),
    React.createElement("div", { className: "stat-value" }, value),
    sub ? React.createElement("div", { className: "stat-sub" }, sub) : null
  );
}

function MiniList({ items }) {
  return React.createElement(
    "ul",
    { className: "mini-list" },
    items.map(([label, value]) =>
      React.createElement(
        "li",
        { key: label },
        React.createElement("span", null, label),
        React.createElement("strong", null, value)
      )
    )
  );
}

function Chips({ values }) {
  if (!values || values.length === 0) {
    return React.createElement("p", { className: "empty" }, "No rules configured");
  }

  return React.createElement(
    "div",
    { className: "chips" },
    values.map((value) => React.createElement("span", { className: "chip", key: value }, value))
  );
}

function joinOrNone(values) {
  return values && values.length > 0 ? values.join(", ") : "None";
}

function PresetButton({ preset, isRunning, isActive, onRun }) {
  return React.createElement(
    "button",
    {
      className: isActive ? "preset-button active" : "preset-button",
      disabled: isRunning,
      onClick: () => onRun(preset),
      type: "button",
    },
    React.createElement("span", { className: "preset-title" }, preset.name),
    React.createElement("span", { className: "preset-description" }, preset.description)
  );
}

const h = React.createElement;
const splitRules = text => [...new Set(text.split(/[,\n]/).map(v => v.trim()).filter(Boolean))];

function RuleEditor({ api, busy, initial, onRun }) {
  const [apps, setApps] = useState([]);
  const [selected, setSelected] = useState(initial.blockApps);
  const [ips, setIps] = useState(initial.blockIps.join(", "));
  const [domains, setDomains] = useState(initial.blockDomains.join(", "));
  const [error, setError] = useState("");
  const [retry, setRetry] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    api("/rules/apps", { signal: controller.signal }).then(async response => {
      if (!response.ok) throw new Error("Unable to load supported apps.");
      const names = await response.json();
      if (!controller.signal.aborted) setApps(names);
    }).catch(err => { if (!controller.signal.aborted) setError(err.message); });
    return () => controller.abort();
  }, [retry]);

  function submit(event) {
    event.preventDefault();
    const blockIps = splitRules(ips);
    const blockDomains = splitRules(domains.toLowerCase());
    if (blockIps.length > 32 || blockDomains.length > 32) return setError("Use up to 32 IPs and 32 domains.");
    for (const domain of blockDomains) {
      const host = domain.replace(/^\*\./, "");
      if (host.length > 253 || !host.includes(".") || /^[0-9.]+$/.test(host) ||
          host.split(".").some(label => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
        return setError("Enter domains such as example.com or *.example.com without URLs, ports or paths.");
      }
    }
    if (blockIps.some(ip => ip.split(".").length !== 4 ||
        ip.split(".").some(v => !/^(0|[1-9]\d{0,2})$/.test(v) || Number(v) > 255))) {
      return setError("Use IPv4 addresses such as 192.168.1.50 without leading zeros or CIDR prefixes.");
    }
    setError("");
    onRun({
      name: "Custom rules", description: "Your application, source IP and domain filters.",
      request: { blockApps: selected, blockIps, blockDomains, lbs: initial.lbs, fps: initial.fps },
    });
  }

  return h("form", { className: "rule-editor", onSubmit: submit },
    h("fieldset", { disabled: busy },
      h("legend", null, "Block applications"),
      h("div", { className: "rule-options" }, apps.map(app =>
        h("label", { key: app },
          h("input", { type: "checkbox", checked: selected.includes(app),
            onChange: e => setSelected(e.target.checked ? [...selected, app] : selected.filter(v => v !== app)) }), app))),
      !apps.length && (error
        ? h("button", { type: "button", className: "ghost-button", onClick: () => { setError(""); setRetry(retry + 1); } }, "Retry")
        : h("span", { className: "status" }, "Loading applications…")),
      h("div", { className: "rule-fields" },
        h("label", null, "Source IPv4 addresses",
          h("textarea", { rows: 2, value: ips, placeholder: "192.168.1.50, 192.168.1.51", onChange: e => setIps(e.target.value) })),
        h("label", null, "Domains",
          h("textarea", { rows: 2, value: domains, placeholder: "example.org, *.facebook.com", onChange: e => setDomains(e.target.value) }))),
      h("p", { className: "status" }, "Separate entries with commas or new lines. *.example.com includes the base domain and its subdomains."),
      error && h("p", { className: "rule-error", role: "alert" }, error),
      h("div", { className: "run-tools" },
        h("button", { className: "ghost-button primary-run", type: "submit", disabled: !apps.length }, "Run custom analysis"),
        h("button", { className: "ghost-button", type: "button", onClick: () => {
          setSelected([]); setIps(""); setDomains(""); setError("");
        } }, "Clear rules"),
        h("span", { className: "status" }, initial.lbs + " LB × " + initial.fps + " FP"))));
}

function WorkerChart({ title, prefix, rows, elapsed, mode }) {
  const total = rows.reduce((sum, worker) => sum + worker.packets, 0);
  const active = rows.filter(worker => worker.packets > 0).length;
  return h("section", { className: "worker-group" },
    h("div", { className: "monitor-heading" }, h("h3", null, title),
      h("span", null, active + " / " + rows.length + " handled traffic")),
    h("div", { className: "worker-rows" }, rows.map(worker => {
      const name = prefix + worker.id;
      const fraction = mode === "share" ? (total ? worker.packets / total : 0) : worker.busy_ns / elapsed;
      const percent = Math.min(100, 100 * fraction);
      return h("div", { className: "worker-line", key: name },
        h("strong", null, name),
        h("div", { className: "worker-track", role: "meter", "aria-label": name + " " + mode,
          "aria-valuenow": percent, "aria-valuemin": 0, "aria-valuemax": 100 },
          h("div", { style: { width: percent + "%" } })),
        h("span", null, formatPercent(percent)),
        h("span", { title: "Packets handled" }, formatNumber(worker.packets)));
    })),
    h("div", { className: "worker-total" }, formatNumber(total) + " packets " + (prefix === "LB" ? "dispatched" : "handled")));
}

function WorkerMonitor({ job, report }) {
  const [mode, setMode] = useState("busy");
  const live = job && ["QUEUED", "RUNNING"].includes(job.status);
  const failed = job?.status === "FAILED";
  const sample = job?.telemetry;
  const workers = live || failed ? sample?.workers : report.thread_statistics?.workers;
  const valid = Number.isFinite(workers?.elapsed_ns) && workers.elapsed_ns > 0 &&
    [workers.load_balancers, workers.fast_paths].every(rows => Array.isArray(rows) && rows.length &&
      rows.every(w => Number.isInteger(w?.id) && Number.isFinite(w.packets) && w.packets >= 0 &&
        Number.isFinite(w.busy_ns) && w.busy_ns >= 0));
  if (!job && !valid) return null;
  return h("section", { className: "worker-monitor", "aria-label": "Analysis monitor" },
    h("div", { className: "monitor-heading" },
      h("h2", null, "Worker utilization"),
      h("span", { className: failed ? "rule-error" : "active-label" },
        live ? job.stage : failed ? "Failed · last snapshot" : "Final measurements")),
    job && h("div", { className: "job-progress" },
      h("div", { className: "monitor-heading", role: "status" },
        h("span", null, sample
          ? formatNumber(sample.done) + " / " + formatNumber(sample.total) + " records · " + formatNumber(sample.skipped) + " skipped"
          : job.inputFilename),
        h("strong", null, job.progress + "%")),
      h("progress", { value: job.progress, max: 100, "aria-label": "Capture processing" })),
    valid ? h(React.Fragment, null,
      h("div", { className: "run-tools" },
        [["busy", "Busy time"], ["share", "Packet share"]].map(([value, label]) =>
          h("button", { key: value, type: "button", className: "ghost-button", "aria-pressed": mode === value,
            onClick: () => setMode(value) }, label)),
        h("span", { className: "status" }, (workers.elapsed_ns / 1e6).toLocaleString(undefined, { maximumFractionDigits: 2 }) + " ms elapsed")),
      h("div", { className: "worker-grid" },
        h(WorkerChart, { title: "Load balancers", prefix: "LB", rows: workers.load_balancers, elapsed: workers.elapsed_ns, mode }),
        h(WorkerChart, { title: "Fast-path workers", prefix: "FP", rows: workers.fast_paths, elapsed: workers.elapsed_ns, mode })),
      h("p", { className: "status" }, mode === "busy"
        ? "Time handling packets as a share of elapsed processing time. Includes waiting for downstream queues. This is not CPU usage."
        : "Each worker’s share of packets handled in its stage. Skipped records do not enter the worker queues."))
      : h("p", { className: "status" }, live ? "Waiting for the first worker snapshot…" : "No worker measurements available for this job."));
}

function History({ api, version, canRun, busy, onOpen, onReuse, watched }) {
  const [filters, setFilters] = useState({ q: "", status: "", page: 0 });
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [refresh, setRefresh] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    setData(null);
    setError("");
    const query = new URLSearchParams({ ...filters, size: 5 });
    api("/jobs?" + query, { signal: controller.signal }).then(async response => {
      if (!response.ok) throw new Error("Unable to load history.");
      const page = await response.json();
      if (!controller.signal.aborted) setData(page);
    }).catch(err => { if (!controller.signal.aborted) setError(err.message); });
    return () => controller.abort();
  }, [version, filters, refresh]);

  function search(event) {
    event.preventDefault();
    const fields = event.currentTarget.elements;
    setFilters({ q: fields.query.value.trim(), status: fields.state.value, page: 0 });
  }

  function row(job) {
    if (watched?.id === job.id && ["RUNNING", "QUEUED"].includes(watched.status)) job = { ...job, ...watched };
    const rules = job.rules;
    const labels = [...rules.blockApps, ...rules.blockIps, ...rules.blockDomains];
    return h("tr", { key: job.id },
      h("td", null, h("strong", null, job.inputFilename),
        h("small", null, job.uploaded ? "Upload" : "Sample", " · ", new Date(job.createdAt).toLocaleString()),
        h("code", null, job.id)),
      h("td", null, h("span", { className: "state " + job.status },
        job.status === "RUNNING" ? "RUNNING · " + job.progress + "%" : job.status),
        job.error && h("small", { className: "rule-error" }, job.error)),
      h("td", null, formatNumber(job.packetsProcessed)),
      h("td", null, labels.length ? h("details", null,
        h("summary", null, labels.length + (labels.length === 1 ? " rule" : " rules")),
        h("small", null, labels.join(", "))) : "None"),
      h("td", null, h("div", { className: "run-tools" },
        job.status !== "FAILED" && h("button", { type: "button", className: "ghost-button", disabled: busy,
          onClick: () => onOpen(job.id, rules) }, job.status === "COMPLETED" ? "Open" : "Watch"),
        canRun && h("button", { type: "button", className: "ghost-button", disabled: busy,
          onClick: () => onReuse(rules) }, "Reuse rules"))));
  }

  return h("section", { className: "card history", id: "history" },
    h("div", { className: "panel-heading" },
      h("div", null, h("p", { className: "eyebrow" }, "Saved runs"), h("h2", { className: "section-title" }, "Analysis history")),
      h("button", { className: "ghost-button", type: "button", onClick: () => setRefresh(refresh + 1) }, "Refresh")),
    h("form", { className: "run-tools", onSubmit: search },
      h("input", { type: "search", name: "query", maxLength: 255, "aria-label": "Search by filename or job ID", placeholder: "Filename or job ID" }),
      h("select", { name: "state", "aria-label": "Filter by status" },
        h("option", { value: "" }, "All statuses"),
        ["Queued", "Running", "Completed", "Failed"].map(state => h("option", { key: state, value: state.toUpperCase() }, state))),
      h("button", { className: "ghost-button" }, "Search")),
    error ? h("p", { role: "alert", className: "rule-error" }, error) :
      !data ? h("p", { role: "status" }, "Loading jobs…") :
      !data.items.length ? h("p", { role: "status" }, "No jobs found for this page.") :
      h("div", { className: "table-scroll" }, h("table", null,
        h("thead", null, h("tr", null, ["Capture", "Status", "Packets", "Blocking", "Actions"].map(name => h("th", { key: name }, name)))),
        h("tbody", null, data.items.map(row)))),
    h("div", { className: "run-tools" },
      h("button", { className: "ghost-button", disabled: !filters.page, onClick: () => setFilters({ ...filters, page: filters.page - 1 }) }, "Previous"),
      h("span", { className: "status" }, "Page " + (filters.page + 1)),
      h("button", { className: "ghost-button", disabled: !data?.hasMore, onClick: () => setFilters({ ...filters, page: filters.page + 1 }) }, "Next")));
}

function App() {
  const [report, setReport] = useState(sampleReport);
  const [status, setStatus] = useState("Showing sample data. Generate report.json or upload a JSON report.");
  const [isRunning, setIsRunning] = useState(false);
  const [lastCommand, setLastCommand] = useState([]);
  const [activePreset, setActivePreset] = useState(null);
  const [lastUpdated, setLastUpdated] = useState(null);
  const [activeJobId, setActiveJobId] = useState(null);
  const [watched, setWatched] = useState(null);
  const initialLoad = React.useRef(true);
  const [access, setAccess] = useState(null);
  const token = React.useRef("");
  const canRun = Boolean(access?.canRun);
  const [capture, setCapture] = useState(null);
  const [historyVersion, setHistoryVersion] = useState(0);
  const [draft, setDraft] = useState({ rules: analysisPresets[0].request, version: 0 });
  const editor = React.useRef(null);

  function reuseRules(rules) {
    setDraft({ rules, version: draft.version + 1 });
    editor.current.open = true;
    editor.current.scrollIntoView({ block: "start" });
  }

  function disconnect() {
    token.current = "";
    setWatched(null);
    setCapture(null);
    setDraft({ rules: analysisPresets[0].request, version: 0 });
    setAccess(null);
    setActiveJobId(null);
    setReport(sampleReport);
    setLastCommand([]);
    setLastUpdated(null);
    setActivePreset(null);
    setStatus("Disconnected. Showing sample data.");
  }

  async function api(path, options = {}, key = token.current) {
    const response = await fetch(API_BASE_URL + path, {
      ...options, cache: "no-store", credentials: "omit", redirect: "error",
      headers: { Authorization: "Bearer " + key },
    });
    if (response.status === 401) {
      disconnect();
      throw new Error("Check your API key and reconnect.");
    }
    if (response.status === 403) throw new Error("This operation is not permitted.");
    if (response.status === 429) {
      const seconds = response.headers.get("Retry-After");
      throw new Error(seconds ? "Rate limit reached. Retry in " + seconds + " seconds." : "Queue full. Try again shortly.");
    }
    return response;
  }

  async function connect(event) {
    event.preventDefault();
    const input = event.currentTarget.elements.apiKey;
    const key = input.value.trim();
    initialLoad.current = false;
    input.value = "";
    setIsRunning(true);
    try {
      const response = await api("/me", {}, key);
      if (!response.ok) throw new Error("Unable to verify access.");
      const account = await response.json();
      token.current = key;
      setAccess(account);
      setStatus(account.canRun ? "Connected. Choose an analysis mode." : "Read-only access. Open a completed job from history.");
    } catch (error) {
      setStatus(error.message);
    } finally {
      setIsRunning(false);
    }
  }

  async function download(kind) {
    setIsRunning(true);
    try {
      const response = await api("/jobs/" + activeJobId + "/" + kind);
      if (!response.ok) throw new Error("Download unavailable. The job may have expired.");
      const url = URL.createObjectURL(await response.blob());
      const link = document.createElement("a");
      link.href = url;
      link.download = kind === "report" ? "analysis-" + activeJobId + ".json" : "filtered-" + activeJobId + ".pcap";
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 30000);
    } catch (error) {
      setStatus(error.message);
    } finally {
      setIsRunning(false);
    }
  }

  async function followJob(job) {
    const deadline = Date.now() + 10 * 60 * 1000;
    while (job.status === "QUEUED" || job.status === "RUNNING") {
      setWatched(job);
      setStatus(job.stage + " · " + job.progress + "%");
      if (Date.now() >= deadline) throw new Error("Monitoring timed out. Reconnect from analysis history.");
      await new Promise(resolve => window.setTimeout(resolve, 750));
      job = await readJob(await api("/jobs/" + job.id, { signal: AbortSignal.timeout(15000) }));
    }
    setWatched(job);
    if (job.status !== "COMPLETED") throw new Error(job.error || "Analysis failed.");
    const result = JSON.parse(job.responseJson);
    setReport(result.report);
    setLastCommand(result.command || []);
    setLastUpdated(new Date(job.completedAt));
    setActiveJobId(job.id);
    return result.report.packet_statistics;
  }

  async function openJob(id, rules) {
    if (!/^[0-9a-f-]{36}$/i.test(id)) return setStatus("Enter a valid job ID.");
    initialLoad.current = false;
    setIsRunning(true);
    try {
      const response = await api("/jobs/" + id);
      if (response.status === 404) throw new Error("No matching job for this account.");
      const job = await readJob(response);
      setActiveJobId(null);
      setLastCommand([]);
      setActivePreset(rules ? { name: "Saved analysis", description: job.inputFilename, request: rules } : null);
      document.getElementById("results").scrollIntoView({ block: "start" });
      await followJob(job);
      setStatus("Loaded saved analysis: " + job.inputFilename);
    } catch (error) {
      setWatched(current => current?.status === "FAILED" ? current : null);
      setStatus(error.message);
    } finally {
      setHistoryVersion(v => v + 1);
      setIsRunning(false);
    }
  }

  useEffect(() => {
    // Only the standalone static dashboard ships a local report.json.
    if (window.location.port !== "8000") {
      setStatus("Showing sample data. Connect with an API key to run an analysis.");
      return;
    }
    fetch("report.json", { cache: "no-store" })
      .then((response) => {
        if (!response.ok) {
          throw new Error("report.json not found");
        }
        return response.json();
      })
      .then((data) => {
        if (!initialLoad.current) return;
        setReport(data);
        setStatus("Loaded report.json from the dashboard folder.");
        setLastUpdated(new Date());
      })
      .catch(() => {
        if (!initialLoad.current) return;
        setStatus("Showing sample data. Connect with an API key to run an analysis.");
      });
  }, []);

  const appDistribution = useMemo(
    () => report.classification?.app_distribution ?? [],
    [report]
  );

  const blockedRuleValues = [
    ...(report.blocking_rules?.apps ?? []).map((value) => `App: ${value}`),
    ...(report.blocking_rules?.ips ?? []).map((value) => `IP: ${value}`),
    ...(report.blocking_rules?.domains ?? []).map((value) => `Domain: ${value}`),
    ...(report.blocking_rules?.ports ?? []).map((value) => `Port: ${value}`),
  ];

  function handleFile(event) {
    const file = event.target.files?.[0];
    if (!file) return;
    initialLoad.current = false;
    setActiveJobId(null);
    setIsRunning(true);
    setStatus("Loading JSON report...");
    setWatched(null);
    file.text().then((text) => {
      const data = JSON.parse(text);
      if (!data?.packet_statistics || !data?.filtering_statistics) throw new Error("Invalid DPI report");
      setReport(data);
      setActivePreset(null);
      setLastCommand([]);
      setLastUpdated(new Date());
      setStatus(`Loaded ${file.name}.`);
    }).catch((error) => {
      setStatus(`Could not load ${file.name}: ${error.message}`);
    }).finally(() => setIsRunning(false));
    event.target.value = "";
  }

  async function readJob(response) {
    if (response.status === 413) throw new Error("PCAP exceeds the server upload limit.");
    const data = await response.json().catch(() => null);
    if (!response.ok || !data?.id) {
      throw new Error(data?.error || `Unable to read job (HTTP ${response.status}).`);
    }
    return data;
  }

  async function runPreset(preset) {
    const file = capture;
    initialLoad.current = false;
    setActiveJobId(null);
    setActivePreset(preset);
    setWatched(null);
    setIsRunning(true);
    setLastCommand([]);
    setStatus(file ? `Uploading ${file.name}...` : `Starting ${preset.name}...`);
    try {
      if (file && (!file.size || !/\.pcap$/i.test(file.name))) {
        throw new Error("Choose a nonempty classic .pcap file.");
      }
      if (file && file.size > 50 * 1024 * 1024) throw new Error("PCAP must be 50 MB or smaller.");
      const form = new FormData();
      form.append("request", new Blob([JSON.stringify(preset.request)], { type: "application/json" }));
      if (file) form.append("file", file);
      const job = await readJob(await api("/jobs", { method: "POST", body: form }));
      setHistoryVersion(v => v + 1);
      document.getElementById("results").scrollIntoView({ block: "start" });
      const packets = await followJob(job);
      setStatus(`${file?.name || preset.name} completed. ${formatNumber(packets.total_packets)} read, ${formatNumber(packets.skipped_packets)} skipped.`);
    } catch (error) {
      setWatched(current => current?.status === "FAILED" ? current : null);
      setStatus(error.message);
    } finally {
      setHistoryVersion(v => v + 1);
      setIsRunning(false);
    }
  }

  function uploadPcap(event) {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    if (!file.size || file.size > 50 * 1024 * 1024 || !/\.pcap$/i.test(file.name)) {
      setStatus("Choose a nonempty classic .pcap file up to 50 MB. Capture selection unchanged.");
      return;
    }
    setCapture(file);
    setStatus("Capture selected. Choose a preset or run custom rules.");
  }

  return React.createElement(
    "main",
    { className: "app" },
    React.createElement(
      "section",
      { className: "hero" },
      React.createElement(
        "div",
        null,
        React.createElement("p", { className: "eyebrow" }, "Packet Analyzer Dashboard"),
        React.createElement("h1", null, report.project || "DPI Engine"),
        React.createElement(
          "p",
          { className: "hero-copy" },
          "A browser-based view of packet filtering, application classification, thread activity, and configured blocking rules."
        )
      ),
      React.createElement(
        "div",
        { className: "actions" },
        access
          ? React.createElement(React.Fragment, null,
              React.createElement("button", { className: "ghost-button", type: "button", disabled: isRunning, onClick: disconnect },
                access.owner + (canRun ? " · Run" : " · Read only") + " · Disconnect"),
              React.createElement("form", { className: "access-row", onSubmit: e => {
                e.preventDefault();
                openJob(e.currentTarget.elements.jobId.value.trim());
              } },
                React.createElement("input", { name: "jobId", placeholder: "Saved job ID", "aria-label": "Saved job ID", required: true }),
                React.createElement("button", { className: "ghost-button", disabled: isRunning }, "Open job")))
          : React.createElement("form", { className: "access-row", onSubmit: connect, autoComplete: "off" },
              React.createElement("input", { name: "apiKey", type: "password", placeholder: "API key", "aria-label": "API key",
                autoComplete: "off", required: true, maxLength: 128, disabled: isRunning }),
              React.createElement("button", { className: "ghost-button", disabled: isRunning }, "Connect")),
        React.createElement(
          "label",
          { className: "file-label" },
          "Upload JSON Report",
          React.createElement("input", { type: "file", accept: ".json,application/json", onChange: handleFile, disabled: isRunning })
        ),
        React.createElement(
          "button",
          {
            className: "ghost-button",
            disabled: isRunning || !canRun,
            onClick: () => runPreset(analysisPresets[3]),
            type: "button",
          },
          capture ? "Run strict rules on selected PCAP" : "Run Strict Demo"
        ),
        access && h("a", { className: "ghost-button", href: "#history" }, "View analysis history"),
        React.createElement("div", { className: "status", role: "status" }, status)
        ,
        lastUpdated
          ? React.createElement("div", { className: "status timestamp" }, `Last update: ${lastUpdated.toLocaleTimeString()}`)
          : null
        , activeJobId && !isRunning ? React.createElement("div", { className: "job-downloads" },
            React.createElement("code", null, activeJobId),
            React.createElement("button", { className: "ghost-button", onClick: () => download("report") }, "Download JSON report"),
            React.createElement("button", { className: "ghost-button", onClick: () => download("pcap") }, "Download filtered PCAP")) : null
      )
    ),

    React.createElement(
      "section",
      { className: "card preset-panel" },
      React.createElement("div", { className: "panel-heading" },
        React.createElement("div", null,
          React.createElement("p", { className: "eyebrow" }, "REST API Controls"),
          React.createElement("h2", { className: "section-title" }, "Run an analysis")
        ),
        React.createElement("span", { className: isRunning ? "api-pill running" : "api-pill" },
          isRunning ? "Working..." : canRun ? "Spring Boot API" : access ? "Read only" : "Connect to run"
        )
      ),
      canRun && h("div", { className: "run-tools capture-picker" },
        h("label", { className: "file-label" }, "Choose PCAP",
          h("input", { type: "file", accept: ".pcap", onChange: uploadPcap, disabled: isRunning })),
        h("strong", null, capture ? capture.name : "Sample · test_dpi.pcap"),
        capture && h("button", { className: "ghost-button", disabled: isRunning, onClick: () => setCapture(null) }, "Use sample")),
      React.createElement(
        "div",
        { className: "preset-grid" },
        analysisPresets.map((preset) =>
          React.createElement(PresetButton, {
            key: preset.name,
            preset,
            isRunning: isRunning || !canRun,
            isActive: activePreset?.name === preset.name,
            onRun: runPreset,
          })
        )
      ),
      canRun && h("details", { ref: editor, className: "custom-rules" },
        h("summary", null, "Custom blocking rules"),
        h(RuleEditor, { key: draft.version, api, busy: isRunning, initial: draft.rules, onRun: runPreset })),
      activePreset
        ? React.createElement(
            "div",
            { className: "active-run" },
            React.createElement(
              "div",
              null,
              React.createElement("span", { className: "active-label" }, "Selected mode"),
              React.createElement("strong", null, activePreset.name),
              React.createElement("p", null, activePreset.description)
            ),
            React.createElement(
              "div",
              { className: "active-metrics" },
              React.createElement("span", null, `Apps: ${joinOrNone(activePreset.request.blockApps)}`),
              React.createElement("span", null, `IPs: ${joinOrNone(activePreset.request.blockIps)}`),
              React.createElement("span", null, `Domains: ${joinOrNone(activePreset.request.blockDomains)}`),
              React.createElement("span", null, `Threads: ${activePreset.request.lbs} LB x ${activePreset.request.fps} FP`)
            )
          )
        : React.createElement(
            "div",
            { className: "active-run muted-run" },
            React.createElement("span", { className: "active-label" }, "Selected mode"),
            React.createElement("strong", null, "No active mode"),
            React.createElement("p", null, "Select a preset, customize rules or open a saved analysis.")
          ),
      h("div", { id: "results" }, h(WorkerMonitor, { job: watched, report })),
      h("p", { className: "status report-source" },
        activeJobId ? "Displayed results · " + activeJobId : report === sampleReport ? "Displayed results · Sample data" : "Displayed results · Local or previous report"),
      React.createElement(
        "div",
        { className: "result-strip" },
        React.createElement("span", null, `Blocked packets: ${formatNumber(report.filtering_statistics?.dropped_packets)}`),
        React.createElement("span", null, `Drop rate: ${formatPercent(report.filtering_statistics?.drop_rate_percent)}`),
        React.createElement("span", null, `Load balancing: ${formatNumber(report.configuration?.load_balancers)} x ${formatNumber(report.configuration?.fast_paths_per_load_balancer)}`),
        React.createElement("span", null, `Rules active: ${blockedRuleValues.length}`)
      ),
      lastCommand.length > 0
        ? React.createElement(
            "div",
            { className: "command-box" },
            React.createElement("span", null, "Last command"),
            React.createElement("code", null, lastCommand.join(" "))
          )
        : null
    ),

    React.createElement(
      "section",
      { className: "grid stats-grid" },
      React.createElement(StatCard, {
        title: "Total Packets",
        value: formatNumber(report.packet_statistics?.total_packets),
        sub: `${formatNumber(report.packet_statistics?.total_bytes)} bytes`,
      }),
      React.createElement(StatCard, {
        title: "Forwarded",
        value: formatNumber(report.filtering_statistics?.forwarded_packets),
        sub: "Allowed traffic",
      }),
      React.createElement(StatCard, {
        title: "Blocked",
        value: formatNumber(report.filtering_statistics?.dropped_packets),
        sub: `${formatPercent(report.filtering_statistics?.drop_rate_percent)} of processed packets`,
      }),
      React.createElement(StatCard, {
        title: "Connections",
        value: formatNumber(report.classification?.total_connections),
        sub: `${formatNumber(report.classification?.classified_connections)} classified`,
      })
    ),

    access && h(History, { api, version: historyVersion, canRun, busy: isRunning, onOpen: openJob, onReuse: reuseRules, watched }),
    React.createElement(
      "section",
      { className: "grid content-grid" },
      React.createElement(
        "article",
        { className: "card" },
        React.createElement("h2", { className: "section-title" }, "Application Distribution"),
        React.createElement(
          "div",
          { className: "bars" },
          appDistribution.map((entry) =>
            React.createElement(
              "div",
              { className: "bar-row", key: entry.app },
              React.createElement("div", { className: "app-name" }, entry.app),
              React.createElement(
                "div",
                { className: "bar-track" },
                React.createElement("div", {
                  className: "bar-fill",
                  style: { width: `${Math.min(Number(entry.percentage ?? 0), 100)}%` },
                })
              ),
              React.createElement(
                "div",
                { className: "bar-meta" },
                `${formatNumber(entry.count)} | ${Number(entry.percentage ?? 0).toFixed(1)}%`
              )
            )
          )
        )
      ),
      React.createElement(
        "article",
        { className: "card" },
        React.createElement("h2", { className: "section-title" }, "Blocking Rules"),
        React.createElement(Chips, { values: blockedRuleValues })
      )
    ),

    React.createElement(
      "section",
      { className: "two-column" },
      React.createElement(
        "article",
        { className: "card" },
        React.createElement("h2", { className: "section-title" }, "Thread Pipeline"),
        React.createElement(MiniList, {
          items: [
            ["Load balancers", formatNumber(report.configuration?.load_balancers)],
            ["FPs per LB", formatNumber(report.configuration?.fast_paths_per_load_balancer)],
            ["Total FP threads", formatNumber(report.configuration?.total_fast_path_threads)],
            ["LB received", formatNumber(report.thread_statistics?.load_balancer_received)],
            ["FP processed", formatNumber(report.thread_statistics?.fast_path_processed)],
          ],
        })
      ),
      React.createElement(
        "article",
        { className: "card" },
        React.createElement("h2", { className: "section-title" }, "Capture Details"),
        React.createElement(MiniList, {
          items: [
            ["Input PCAP", report.input_file || "-"],
            ["Output PCAP", report.output_file || "-"],
            ["TCP packets", formatNumber(report.packet_statistics?.tcp_packets)],
            ["UDP packets", formatNumber(report.packet_statistics?.udp_packets)],
            ["Processed", formatNumber(report.packet_statistics?.processed_packets ?? report.thread_statistics?.fast_path_processed)],
            ["Skipped", report.packet_statistics?.skipped_packets == null ? "—" : formatNumber(report.packet_statistics.skipped_packets)],
            ["Unsupported", formatNumber(report.packet_statistics?.other_packets)],
            ["Malformed or incomplete", report.packet_statistics?.malformed_packets == null ? "—" : formatNumber(report.packet_statistics.malformed_packets)],
            ["Unidentified connections", formatNumber(report.classification?.unidentified_connections)],
          ],
        })
      )
    )
  );
}

ReactDOM.createRoot(document.getElementById("root")).render(React.createElement(App));
