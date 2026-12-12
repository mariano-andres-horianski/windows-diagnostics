(function () {
  "use strict";

  const ACK_STORAGE_KEY = "eventlog_triage_ack_v1";
  const THEME_STORAGE_KEY = "eventlog_triage_theme_v1";

  const state = {
    report: null,
    activeTab: "actionable", // actionable | noise | acknowledged
    severityFilter: "all",   // all | critical | high | medium | low | critical_high | medium_low
    categoryFilter: "all",
    timeframePreset: "all",  // all | 15m | 1h | 24h | 7d | custom
    customStart: "",
    customEnd: "",
    searchQuery: "",
    sortBy: "priority",      // priority | recent | frequent
    includeNoiseInChart: false,
    selectedIssueId: null,
    acknowledgedIds: new Set(),
  };

  // --- Safe Storage Helpers ---
  function loadStorage(key, fallback) {
    try {
      const val = window.localStorage.getItem(key);
      return val !== null ? val : fallback;
    } catch (_) {
      return fallback;
    }
  }

  function saveStorage(key, value) {
    try {
      window.localStorage.setItem(key, value);
    } catch (_) {
      // Ignore storage restrictions under strict file:// policies
    }
  }

  function loadAckSet() {
    const raw = loadStorage(ACK_STORAGE_KEY, "[]");
    try {
      const arr = JSON.parse(raw);
      return new Set(Array.isArray(arr) ? arr : []);
    } catch (_) {
      return new Set();
    }
  }

  function persistAckSet() {
    saveStorage(ACK_STORAGE_KEY, JSON.stringify(Array.from(state.acknowledgedIds)));
  }

  // --- DOM Cache ---
  const el = {
    html: document.documentElement,
    hostMeta: document.getElementById("hostMeta"),
    computerBadge: document.getElementById("computerBadge"),
    osBadge: document.getElementById("osBadge"),
    windowBadge: document.getElementById("windowBadge"),
    generatedBadge: document.getElementById("generatedBadge"),
    jsonFileInput: document.getElementById("jsonFileInput"),
    loadJsonBtn: document.getElementById("loadJsonBtn"),
    themeToggle: document.getElementById("themeToggle"),
    themeIconSun: document.getElementById("themeIconSun"),
    themeIconMoon: document.getElementById("themeIconMoon"),
    errorBanner: document.getElementById("errorBanner"),
    errorBannerText: document.getElementById("errorBannerText"),
    dismissErrorBtn: document.getElementById("dismissErrorBtn"),
    emptyState: document.getElementById("emptyState"),
    dropZoneEmpty: document.getElementById("dropZoneEmpty"),
    emptyUploadBtn: document.getElementById("emptyUploadBtn"),
    dashboard: document.getElementById("dashboard"),
    healthRingFill: document.getElementById("healthRingFill"),
    healthScoreValue: document.getElementById("healthScoreValue"),
    healthStatusLabel: document.getElementById("healthStatusLabel"),
    healthSummaryText: document.getElementById("healthSummaryText"),
    logsScannedBadges: document.getElementById("logsScannedBadges"),
    kpiCriticalHigh: document.getElementById("kpiCriticalHigh"),
    kpiCriticalHighVal: document.getElementById("kpiCriticalHighVal"),
    kpiCriticalHighSub: document.getElementById("kpiCriticalHighSub"),
    kpiWarnings: document.getElementById("kpiWarnings"),
    kpiWarningsVal: document.getElementById("kpiWarningsVal"),
    kpiWarningsSub: document.getElementById("kpiWarningsSub"),
    kpiNoise: document.getElementById("kpiNoise"),
    kpiNoiseVal: document.getElementById("kpiNoiseVal"),
    kpiNoiseSub: document.getElementById("kpiNoiseSub"),
    timelineEyebrow: document.getElementById("timelineEyebrow"),
    toggleIncludeNoise: document.getElementById("toggleIncludeNoise"),
    timelineChart: document.getElementById("timelineChart"),
    timelineTooltip: document.getElementById("timelineTooltip"),
    legendNoiseItem: document.getElementById("legendNoiseItem"),
    categoryBar: document.getElementById("categoryBar"),
    tabActionable: document.getElementById("tabActionable"),
    tabNoise: document.getElementById("tabNoise"),
    tabAcknowledged: document.getElementById("tabAcknowledged"),
    tabActionableCount: document.getElementById("tabActionableCount"),
    tabNoiseCount: document.getElementById("tabNoiseCount"),
    tabAcknowledgedCount: document.getElementById("tabAcknowledgedCount"),
    severityPills: document.getElementById("severityPills"),
    timeframePills: document.getElementById("timeframePills"),
    customTimeframePanel: document.getElementById("customTimeframePanel"),
    tfStartInput: document.getElementById("tfStartInput"),
    tfEndInput: document.getElementById("tfEndInput"),
    tfDurationBtns: document.getElementById("tfDurationBtns"),
    tfClearBtn: document.getElementById("tfClearBtn"),
    tfRangeHint: document.getElementById("tfRangeHint"),
    searchInput: document.getElementById("searchInput"),
    sortSelect: document.getElementById("sortSelect"),
    clearFiltersBtn: document.getElementById("clearFiltersBtn"),
    resultsSummary: document.getElementById("resultsSummary"),
    issueList: document.getElementById("issueList"),
    noMatchesState: document.getElementById("noMatchesState"),
    noMatchesResetBtn: document.getElementById("noMatchesResetBtn"),
    drawerBackdrop: document.getElementById("drawerBackdrop"),
    detailDrawer: document.getElementById("detailDrawer"),
    drawerSeverityBadge: document.getElementById("drawerSeverityBadge"),
    drawerScoreBadge: document.getElementById("drawerScoreBadge"),
    drawerCategoryBadge: document.getElementById("drawerCategoryBadge"),
    drawerAckBtn: document.getElementById("drawerAckBtn"),
    closeDrawerBtn: document.getElementById("closeDrawerBtn"),
    drawerTitle: document.getElementById("drawerTitle"),
    drawerSubMeta: document.getElementById("drawerSubMeta"),
    drawerSummary: document.getElementById("drawerSummary"),
    drawerGuidanceBox: document.getElementById("drawerGuidanceBox"),
    drawerGuidanceList: document.getElementById("drawerGuidanceList"),
    drawerNoiseBox: document.getElementById("drawerNoiseBox"),
    drawerNoiseReason: document.getElementById("drawerNoiseReason"),
    drawerReasons: document.getElementById("drawerReasons"),
    drawerStatsGrid: document.getElementById("drawerStatsGrid"),
    drawerSparkChart: document.getElementById("drawerSparkChart"),
    copyDiagnosticBtn: document.getElementById("copyDiagnosticBtn"),
    drawerSampleMessage: document.getElementById("drawerSampleMessage"),
    drawerOccCount: document.getElementById("drawerOccCount"),
    drawerOccurrences: document.getElementById("drawerOccurrences"),
    dragOverlay: document.getElementById("dragOverlay"),
  };

  // --- Utilities ---
  function escapeHtml(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatDateTime(isoStr) {
    if (!isoStr) return "Unknown";
    const d = new Date(isoStr);
    if (Number.isNaN(d.getTime())) return String(isoStr);
    return d.toLocaleString(undefined, {
      year: "numeric",
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  function formatRelativeTime(isoStr) {
    if (!isoStr) return "Unknown";
    const d = new Date(isoStr);
    if (Number.isNaN(d.getTime())) return String(isoStr);
    const diffSec = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
    if (diffSec < 60) return "just now";
    const diffMin = Math.floor(diffSec / 60);
    if (diffMin < 60) return `${diffMin}m ago`;
    const diffHr = Math.floor(diffMin / 60);
    if (diffHr < 24) return `${diffHr}h ago`;
    const diffDays = Math.floor(diffHr / 24);
    if (diffDays < 30) return `${diffDays}d ago`;
    return d.toLocaleDateString();
  }

  function toDateTimeLocalValue(date) {
    const d = date instanceof Date ? date : new Date(date);
    const pad = (n) => String(n).padStart(2, "0");
    return (
      `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}` +
      `T${pad(d.getHours())}:${pad(d.getMinutes())}`
    );
  }

  function parseDateTimeLocal(str, isEnd) {
    if (!str) return null;
    const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})$/.exec(str.trim());
    if (!m) return null;
    const dt = new Date(
      Number(m[1]),
      Number(m[2]) - 1,
      Number(m[3]),
      Number(m[4]),
      Number(m[5]),
      isEnd ? 59 : 0,
      isEnd ? 999 : 0
    );
    const ms = dt.getTime();
    return Number.isNaN(ms) ? null : ms;
  }

  function formatDurationHuman(ms) {
    const totalMinutes = Math.max(1, Math.round(ms / 60000));
    if (totalMinutes < 60) return `${totalMinutes} min`;
    const totalHours = Math.floor(totalMinutes / 60);
    const remMins = totalMinutes % 60;
    if (totalHours < 24) {
      return remMins ? `${totalHours}h ${remMins}m` : `${totalHours}h`;
    }
    const days = Math.floor(totalHours / 24);
    const remHours = totalHours % 24;
    if (remHours) return `${days}d ${remHours}h`;
    return days === 1 ? "1 day" : `${days} days`;
  }

  function getReportAnchorMs() {
    if (state.report && state.report.meta && state.report.meta.generated_at) {
      const parsed = Date.parse(state.report.meta.generated_at);
      if (!Number.isNaN(parsed)) return parsed;
    }
    return Date.now();
  }

  function formatIssueTitleHtml(issue) {
    const title = escapeHtml(issue.title || "");
    if (!issue.target) return title;
    const escapedTarget = escapeHtml(issue.target);
    const idx = title.lastIndexOf(escapedTarget);
    if (idx === -1) return title;
    return (
      title.slice(0, idx) +
      `<span class="target-highlight">${escapedTarget}</span>` +
      title.slice(idx + escapedTarget.length)
    );
  }

  function showError(msg) {
    el.errorBannerText.textContent = msg;
    el.errorBanner.classList.remove("hidden");
  }

  function hideError() {
    el.errorBanner.classList.add("hidden");
  }

  function validateReport(data) {
    if (!data || typeof data !== "object") return false;
    if (!data.meta || !data.stats) return false;
    if (!Array.isArray(data.issues) || !Array.isArray(data.noise_issues)) return false;
    return true;
  }

  // --- Theme ---
  function applyTheme(theme) {
    const mode = theme === "light" ? "light" : "dark";
    el.html.setAttribute("data-theme", mode);
    if (mode === "light") {
      el.themeIconSun.classList.add("hidden");
      el.themeIconMoon.classList.remove("hidden");
    } else {
      el.themeIconSun.classList.remove("hidden");
      el.themeIconMoon.classList.add("hidden");
    }
    saveStorage(THEME_STORAGE_KEY, mode);
  }

  // --- Data Retrieval ---
  function loadReport(data) {
    if (!validateReport(data)) {
      showError("Invalid report JSON: expected meta, stats, issues, and noise_issues fields.");
      return;
    }
    hideError();
    state.report = data;
    state.selectedIssueId = null;
    closeDrawer();
    el.emptyState.classList.add("hidden");
    el.dashboard.classList.remove("hidden");
    renderAll();
  }

  function handleFileObject(file) {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = function () {
      try {
        const parsed = JSON.parse(String(reader.result || ""));
        loadReport(parsed);
      } catch (err) {
        showError(`Could not parse JSON file (${file.name}): ${err.message}`);
      }
    };
    reader.onerror = function () {
      showError(`Failed to read file ${file.name}.`);
    };
    reader.readAsText(file, "utf-8");
  }

  async function initData() {
    if (window.__EVENTLOG_DATA__ && validateReport(window.__EVENTLOG_DATA__)) {
      loadReport(window.__EVENTLOG_DATA__);
      return;
    }
    if (window.location.protocol !== "file:") {
      for (const candidate of ["./eventlog_report.json", "./examples/sample_report.json"]) {
        try {
          const resp = await fetch(candidate, { cache: "no-store" });
          if (resp.ok) {
            const parsed = await resp.json();
            loadReport(parsed);
            return;
          }
        } catch (_) {
          // Try next candidate
        }
      }
    }
    el.emptyState.classList.remove("hidden");
    el.dashboard.classList.add("hidden");
  }

  // --- Timeframe & Filtering ---
  function getActiveTimeRange() {
    const preset = state.timeframePreset;
    if (preset === "all") return null;

    const anchorMs = getReportAnchorMs();
    const presetMinutes = {
      "15m": 15,
      "1h": 60,
      "24h": 24 * 60,
      "7d": 7 * 24 * 60,
    };

    if (Object.prototype.hasOwnProperty.call(presetMinutes, preset)) {
      const durMs = presetMinutes[preset] * 60 * 1000;
      return {
        startMs: anchorMs - durMs,
        endMs: anchorMs,
        label: `Last ${preset}`,
        invalid: false,
      };
    }

    if (preset === "custom") {
      const startMs = parseDateTimeLocal(state.customStart, false);
      const endMs = parseDateTimeLocal(state.customEnd, true);
      if (startMs === null && endMs === null) return null;
      if (startMs !== null && endMs !== null && startMs > endMs) {
        return {
          startMs,
          endMs,
          label: "Invalid range",
          invalid: true,
        };
      }
      let label;
      if (startMs !== null && endMs !== null) {
        label = `${formatDateTime(new Date(startMs).toISOString())} – ${formatDateTime(new Date(endMs).toISOString())}`;
      } else if (startMs !== null) {
        label = `Since ${formatDateTime(new Date(startMs).toISOString())}`;
      } else {
        label = `Until ${formatDateTime(new Date(endMs).toISOString())}`;
      }
      return {
        startMs,
        endMs,
        label,
        invalid: false,
      };
    }
    return null;
  }

  function getIssueRangeMatch(item, range) {
    if (!range) {
      return {
        matched: true,
        count: Number(item.count || 0),
        lastSeenMs: Date.parse(item.last_seen) || 0,
        matchingTimestamps: null,
      };
    }
    if (range.invalid) {
      return {
        matched: false,
        count: 0,
        lastSeenMs: 0,
        matchingTimestamps: [],
      };
    }

    const startBound = range.startMs !== null ? range.startMs : -Infinity;
    const endBound = range.endMs !== null ? range.endMs : Infinity;

    if (Array.isArray(item.occurrence_timestamps)) {
      const matches = item.occurrence_timestamps.filter((ts) => {
        const ms = ts * 1000;
        return ms >= startBound && ms <= endBound;
      });
      return {
        matched: matches.length > 0,
        count: matches.length,
        lastSeenMs: matches.length > 0 ? matches[0] * 1000 : 0,
        matchingTimestamps: matches,
      };
    }

    // Backwards-compatible fallback for older JSON snapshots without occurrence_timestamps
    const occs = Array.isArray(item.recent_occurrences) ? item.recent_occurrences : [];
    const matchedOccs = occs.filter((occ) => {
      const ms = Date.parse(occ.timestamp);
      return !Number.isNaN(ms) && ms >= startBound && ms <= endBound;
    });
    if (matchedOccs.length > 0) {
      const latestMs = Date.parse(matchedOccs[0].timestamp) || 0;
      return {
        matched: true,
        count: matchedOccs.length,
        lastSeenMs: latestMs,
        matchingTimestamps: matchedOccs.map((o) => Math.floor(Date.parse(o.timestamp) / 1000)),
      };
    }

    if (Number(item.count || 0) > occs.length) {
      const firstMs = Date.parse(item.first_seen);
      const lastMs = Date.parse(item.last_seen);
      if (!Number.isNaN(firstMs) && !Number.isNaN(lastMs) && lastMs >= startBound && firstMs <= endBound) {
        return {
          matched: true,
          count: Number(item.count || 0),
          lastSeenMs: lastMs,
          matchingTimestamps: null,
        };
      }
    }

    return {
      matched: false,
      count: 0,
      lastSeenMs: 0,
      matchingTimestamps: [],
    };
  }

  function getBucketLists(range) {
    const report = state.report;
    const allActionable = [];
    const allAcknowledged = [];
    for (const item of report.issues) {
      if (state.acknowledgedIds.has(item.id)) {
        allAcknowledged.push(item);
      } else {
        allActionable.push(item);
      }
    }
    const allNoise = report.noise_issues || [];

    if (!range) {
      return {
        allActionable,
        allNoise,
        allAcknowledged,
        actionable: allActionable,
        noise: allNoise,
        acknowledged: allAcknowledged,
      };
    }

    return {
      allActionable,
      allNoise,
      allAcknowledged,
      actionable: allActionable.filter((i) => getIssueRangeMatch(i, range).matched),
      noise: allNoise.filter((i) => getIssueRangeMatch(i, range).matched),
      acknowledged: allAcknowledged.filter((i) => getIssueRangeMatch(i, range).matched),
    };
  }

  function filterAndSortIssues(items, range) {
    const q = state.searchQuery.trim().toLowerCase();
    const wrapped = [];

    for (const item of items) {
      if (state.activeTab !== "noise") {
        if (state.severityFilter === "critical_high") {
          if (item.severity !== "critical" && item.severity !== "high") continue;
        } else if (state.severityFilter === "medium_low") {
          if (item.severity !== "medium" && item.severity !== "low") continue;
        } else if (state.severityFilter !== "all" && item.severity !== state.severityFilter) {
          continue;
        }
      }

      if (state.categoryFilter !== "all" && item.category !== state.categoryFilter) {
        continue;
      }

      const rangeMatch = getIssueRangeMatch(item, range);
      if (!rangeMatch.matched) {
        continue;
      }

      if (q) {
        const haystack = [
          item.title,
          item.provider,
          String(item.event_id),
          item.target || "",
          item.category,
          item.log_name,
          item.summary,
          item.sample_message,
        ]
          .join(" ")
          .toLowerCase();
        if (!haystack.includes(q)) continue;
      }

      wrapped.push({ item, rangeMatch });
    }

    wrapped.sort((a, b) => {
      if (state.sortBy === "recent") {
        return b.rangeMatch.lastSeenMs - a.rangeMatch.lastSeenMs;
      }
      if (state.sortBy === "frequent") {
        if (b.rangeMatch.count !== a.rangeMatch.count) {
          return b.rangeMatch.count - a.rangeMatch.count;
        }
        return b.item.priority_score - a.item.priority_score;
      }
      if (b.item.priority_score !== a.item.priority_score) {
        return b.item.priority_score - a.item.priority_score;
      }
      return b.rangeMatch.lastSeenMs - a.rangeMatch.lastSeenMs;
    });

    return wrapped;
  }

  function hasActiveFilters() {
    return (
      state.severityFilter !== "all" ||
      state.categoryFilter !== "all" ||
      state.timeframePreset !== "all" ||
      state.searchQuery.trim() !== ""
    );
  }

  function resetFilters() {
    state.severityFilter = "all";
    state.categoryFilter = "all";
    state.timeframePreset = "all";
    state.customStart = "";
    state.customEnd = "";
    el.tfStartInput.value = "";
    el.tfEndInput.value = "";
    state.searchQuery = "";
    el.searchInput.value = "";
    renderAll();
  }

  // --- Rendering ---
  function renderTopMeta() {
    const meta = state.report.meta;
    el.hostMeta.classList.remove("hidden");
    el.computerBadge.textContent = meta.computer_name || "Windows PC";
    el.osBadge.textContent = meta.os_version || "Windows";
    el.windowBadge.textContent = `Last ${meta.window_days} days`;
    el.generatedBadge.textContent = `Scanned ${formatDateTime(meta.generated_at)}`;
    el.generatedBadge.title = meta.generated_at || "";
  }

  function renderHealthAndKpis(buckets) {
    const stats = state.report.stats;
    const meta = state.report.meta;
    const score = Number(stats.health_score || 0);
    const radius = 50;
    const circumference = 2 * Math.PI * radius;
    const offset = circumference * (1 - Math.max(0, Math.min(100, score)) / 100);

    let ringColor = "var(--healthy)";
    if (score < 40) ringColor = "var(--critical)";
    else if (score < 65) ringColor = "var(--high)";
    else if (score < 85) ringColor = "var(--medium)";

    el.healthRingFill.style.strokeDasharray = `${circumference}`;
    el.healthRingFill.style.strokeDashoffset = `${offset}`;
    el.healthRingFill.style.stroke = ringColor;

    el.healthScoreValue.textContent = String(score);
    el.healthStatusLabel.textContent = stats.health_status || "Unknown";

    const activeCritHigh = buckets.allActionable.filter(
      (i) => i.severity === "critical" || i.severity === "high"
    ).length;
    const activeMedLow = buckets.allActionable.filter(
      (i) => i.severity === "medium" || i.severity === "low"
    ).length;

    el.healthSummaryText.textContent =
      buckets.allActionable.length === 0
        ? "No unacknowledged errors or warnings require attention in this window."
        : `${buckets.allActionable.length} actionable issue group(s) distilled from ${stats.total_raw_events.toLocaleString()} raw log events.`;

    el.logsScannedBadges.innerHTML = (meta.logs_scanned || [])
      .map((log) => {
        let cls = "log-badge";
        let label = `${log.name}: ${log.raw_count}`;
        if (log.status === "ok" || log.status === "empty") {
          cls += " log-badge-ok";
        } else if (log.status === "access_denied") {
          cls += " log-badge-denied";
          label = `${log.name}: access denied`;
        } else {
          label = `${log.name}: ${log.status}`;
        }
        if (log.truncated) label += " (capped)";
        const title = log.error_message ? escapeHtml(log.error_message) : `${log.name} log (${log.status})`;
        return `<span class="${cls}" title="${title}">${escapeHtml(label)}</span>`;
      })
      .join("");

    el.kpiCriticalHighVal.textContent = String(activeCritHigh);
    el.kpiCriticalHighSub.textContent =
      activeCritHigh === 0
        ? "No high-severity errors detected"
        : `${buckets.allActionable.filter((i) => i.severity === "critical").length} critical, ${buckets.allActionable.filter((i) => i.severity === "high").length} high`;

    el.kpiWarningsVal.textContent = String(activeMedLow);
    el.kpiWarningsSub.textContent = `${buckets.allActionable.filter((i) => i.severity === "medium").length} medium, ${buckets.allActionable.filter((i) => i.severity === "low").length} low`;

    el.kpiNoiseVal.textContent = stats.suppressed_noise_events.toLocaleString();
    el.kpiNoiseSub.textContent = `${stats.noise_reduction_pct}% of raw events suppressed (${buckets.allNoise.length} groups)`;
  }

  function isTimelineDateInRange(dateStr, range) {
    if (!range) return true;
    if (range.invalid) return false;
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(dateStr);
    if (!m) return true;
    const dayStart = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), 0, 0, 0, 0).getTime();
    const dayEnd = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), 23, 59, 59, 999).getTime();
    const startBound = range.startMs !== null ? range.startMs : -Infinity;
    const endBound = range.endMs !== null ? range.endMs : Infinity;
    return dayEnd >= startBound && dayStart <= endBound;
  }

  function renderTimelineChart(range) {
    const timeline = state.report.stats.daily_timeline || [];
    el.timelineEyebrow.textContent = `${state.report.meta.window_days || timeline.length}-Day Activity`;
    el.legendNoiseItem.classList.toggle("legend-muted", !state.includeNoiseInChart);

    if (timeline.length === 0) {
      el.timelineChart.innerHTML = "";
      return;
    }

    const width = 520;
    const height = 116;
    const padTop = 8;
    const padBottom = 18;
    const plotHeight = height - padTop - padBottom;
    const slotW = width / timeline.length;
    const barW = Math.max(4, Math.min(14, slotW * 0.68));

    const totals = timeline.map((d) => {
      const base = (d.critical || 0) + (d.error || 0) + (d.warning || 0);
      return state.includeNoiseInChart ? base + (d.noise || 0) : base;
    });
    const maxVal = Math.max(1, ...totals);

    const bars = timeline
      .map((d, idx) => {
        const x = idx * slotW + (slotW - barW) / 2;
        let currentY = padTop + plotHeight;
        const segments = [
          { key: "warning", val: d.warning || 0, color: "var(--medium)" },
          { key: "error", val: d.error || 0, color: "var(--high)" },
          { key: "critical", val: d.critical || 0, color: "var(--critical)" },
        ];
        if (state.includeNoiseInChart) {
          segments.unshift({ key: "noise", val: d.noise || 0, color: "var(--noise)" });
        }

        const rects = segments
          .map((seg) => {
            if (!seg.val) return "";
            const segH = Math.max(2, (seg.val / maxVal) * plotHeight);
            currentY -= segH;
            return `<rect x="${x.toFixed(1)}" y="${currentY.toFixed(1)}" width="${barW.toFixed(1)}" height="${segH.toFixed(1)}" rx="1.5" fill="${seg.color}"></rect>`;
          })
          .join("");

        const dimmedClass = isTimelineDateInRange(d.date, range) ? "" : " dimmed";
        return `<g class="timeline-bar-slot${dimmedClass}" data-idx="${idx}">
          <rect x="${(idx * slotW).toFixed(1)}" y="0" width="${slotW.toFixed(1)}" height="${height}" fill="transparent"></rect>
          ${rects}
        </g>`;
      })
      .join("");

    const firstDate = timeline[0].date.slice(5);
    const midDate = timeline[Math.floor(timeline.length / 2)].date.slice(5);
    const lastDate = timeline[timeline.length - 1].date.slice(5);

    el.timelineChart.innerHTML = `
      <svg viewBox="0 0 ${width} ${height}" preserveAspectRatio="none" role="img" aria-label="Daily event log activity chart">
        <line x1="0" y1="${padTop + plotHeight}" x2="${width}" y2="${padTop + plotHeight}" stroke="var(--border)" stroke-width="1"/>
        ${bars}
        <text x="2" y="${height - 3}" font-size="10" fill="var(--text-muted)">${escapeHtml(firstDate)}</text>
        <text x="${width / 2}" y="${height - 3}" font-size="10" text-anchor="middle" fill="var(--text-muted)">${escapeHtml(midDate)}</text>
        <text x="${width - 2}" y="${height - 3}" font-size="10" text-anchor="end" fill="var(--text-muted)">${escapeHtml(lastDate)}</text>
      </svg>
    `;

    const slots = el.timelineChart.querySelectorAll(".timeline-bar-slot");
    slots.forEach((slot) => {
      slot.addEventListener("mouseenter", (evt) => {
        const idx = Number(slot.getAttribute("data-idx"));
        const d = timeline[idx];
        if (!d) return;
        const lines = [
          `<strong>${escapeHtml(d.date)}</strong> (click bar to filter this day)`,
          `Critical: ${d.critical || 0} | Error: ${d.error || 0} | Warning: ${d.warning || 0}`,
        ];
        if (state.includeNoiseInChart || (d.noise || 0) > 0) {
          lines.push(`Noise filtered: ${d.noise || 0}`);
        }
        el.timelineTooltip.innerHTML = lines.join("<br>");
        el.timelineTooltip.classList.remove("hidden");

        const wrapRect = el.timelineChart.getBoundingClientRect();
        const xPos = evt.clientX - wrapRect.left;
        const clampedX = Math.max(8, Math.min(wrapRect.width - 220, xPos - 80));
        el.timelineTooltip.style.left = `${clampedX}px`;
        el.timelineTooltip.style.top = "-6px";
      });
      slot.addEventListener("mouseleave", () => {
        el.timelineTooltip.classList.add("hidden");
      });
      slot.addEventListener("click", () => {
        const idx = Number(slot.getAttribute("data-idx"));
        const d = timeline[idx];
        if (!d) return;
        state.timeframePreset = "custom";
        state.customStart = `${d.date}T00:00`;
        state.customEnd = `${d.date}T23:59`;
        el.tfStartInput.value = state.customStart;
        el.tfEndInput.value = state.customEnd;
        renderAll();
      });
    });
  }

  function renderCategoryBar(buckets) {
    const sourceList =
      state.activeTab === "noise"
        ? buckets.noise
        : state.activeTab === "acknowledged"
        ? buckets.acknowledged
        : buckets.actionable;

    const counts = new Map();
    for (const item of sourceList) {
      counts.set(item.category, (counts.get(item.category) || 0) + 1);
    }

    const categories = Array.from(counts.entries()).sort((a, b) => b[1] - a[1]);
    const pills = [
      `<button type="button" class="cat-pill ${state.categoryFilter === "all" ? "active" : ""}" data-cat="all">
        All Categories <span class="cat-pill-count">${sourceList.length}</span>
      </button>`,
    ];

    for (const [cat, cnt] of categories) {
      const active = state.categoryFilter === cat ? "active" : "";
      pills.push(
        `<button type="button" class="cat-pill ${active}" data-cat="${escapeHtml(cat)}">
          ${escapeHtml(cat)} <span class="cat-pill-count">${cnt}</span>
        </button>`
      );
    }

    el.categoryBar.innerHTML = pills.join("");
    el.categoryBar.querySelectorAll(".cat-pill").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.categoryFilter = btn.getAttribute("data-cat") || "all";
        renderAll();
      });
    });
  }

  function renderControls(buckets, range) {
    el.tabActionableCount.textContent = String(buckets.actionable.length);
    el.tabNoiseCount.textContent = String(buckets.noise.length);
    el.tabAcknowledgedCount.textContent = String(buckets.acknowledged.length);

    el.tabActionable.classList.toggle("active", state.activeTab === "actionable");
    el.tabNoise.classList.toggle("active", state.activeTab === "noise");
    el.tabAcknowledged.classList.toggle("active", state.activeTab === "acknowledged");

    el.severityPills.classList.toggle("hidden", state.activeTab === "noise");

    el.severityPills.querySelectorAll(".filter-pill").forEach((btn) => {
      const sev = btn.getAttribute("data-severity");
      btn.classList.toggle("active", sev === state.severityFilter);
    });

    el.timeframePills.querySelectorAll(".filter-pill").forEach((btn) => {
      const tf = btn.getAttribute("data-timeframe");
      btn.classList.toggle("active", tf === state.timeframePreset);
    });

    const isCustom = state.timeframePreset === "custom";
    el.customTimeframePanel.classList.toggle("hidden", !isCustom);
    if (isCustom) {
      if (el.tfStartInput.value !== state.customStart) {
        el.tfStartInput.value = state.customStart;
      }
      if (el.tfEndInput.value !== state.customEnd) {
        el.tfEndInput.value = state.customEnd;
      }
      el.tfRangeHint.classList.remove("tf-hint-error");
      if (range && range.invalid) {
        el.tfRangeHint.textContent = "Start must be before end";
        el.tfRangeHint.classList.add("tf-hint-error");
      } else if (range && range.startMs !== null && range.endMs !== null) {
        el.tfRangeHint.textContent = `${formatDurationHuman(range.endMs - range.startMs)} window`;
      } else if (range && range.startMs !== null) {
        el.tfRangeHint.textContent = "Open-ended until scan time";
      } else if (range && range.endMs !== null) {
        el.tfRangeHint.textContent = "Open-ended from start of log";
      } else {
        el.tfRangeHint.textContent = "Pick dates or minutes to filter";
      }
    }

    el.sortSelect.value = state.sortBy;
    el.clearFiltersBtn.classList.toggle("hidden", !hasActiveFilters());
  }

  function buildSparklineSvg(dailyCounts, colorVar) {
    const counts = Array.isArray(dailyCounts) ? dailyCounts : [];
    if (counts.length === 0) return "";
    const w = 112;
    const h = 28;
    const maxVal = Math.max(1, ...counts);
    const step = w / counts.length;
    const bw = Math.max(1.5, step - 1);

    const bars = counts
      .map((val, idx) => {
        if (!val) return "";
        const bh = Math.max(2, (val / maxVal) * (h - 2));
        const x = idx * step;
        const y = h - bh;
        return `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${bw.toFixed(1)}" height="${bh.toFixed(1)}" rx="1" fill="${colorVar}" opacity="0.9"></rect>`;
      })
      .join("");

    return `<svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" aria-hidden="true">
      <line x1="0" y1="${h - 0.5}" x2="${w}" y2="${h - 0.5}" stroke="var(--border)" stroke-width="1"/>
      ${bars}
    </svg>`;
  }

  function renderIssueList(buckets, range) {
    const sourceList =
      state.activeTab === "noise"
        ? buckets.noise
        : state.activeTab === "acknowledged"
        ? buckets.acknowledged
        : buckets.actionable;

    const visible = filterAndSortIssues(sourceList, range);

    const filterHints = [];
    if (state.severityFilter === "critical_high") filterHints.push("Critical & High");
    else if (state.severityFilter === "medium_low") filterHints.push("Medium & Low");
    else if (state.severityFilter !== "all") filterHints.push(state.severityFilter);
    if (state.categoryFilter !== "all") filterHints.push(state.categoryFilter);
    if (range) filterHints.push(range.label);
    if (state.searchQuery.trim()) filterHints.push(`"${state.searchQuery.trim()}"`);

    const hintSuffix = filterHints.length ? ` (filtered by ${filterHints.join(" · ")})` : "";
    el.resultsSummary.textContent = `Showing ${visible.length} of ${sourceList.length} issue group(s)${hintSuffix}`;

    if (visible.length === 0) {
      el.issueList.innerHTML = "";
      el.noMatchesState.classList.remove("hidden");
      return;
    }
    el.noMatchesState.classList.add("hidden");

    const isNoiseTab = state.activeTab === "noise";
    const isAckTab = state.activeTab === "acknowledged";
    const hasValidRange = Boolean(range && !range.invalid);

    el.issueList.innerHTML = visible
      .map(({ item, rangeMatch }) => {
        const sevClass = isNoiseTab ? "is-noise" : `sev-${escapeHtml(item.severity)}`;
        const badgeClass = isNoiseTab
          ? "sev-badge-noise"
          : `sev-badge-${escapeHtml(item.severity)}`;
        const badgeText = isNoiseTab ? "Noise" : escapeHtml(item.severity);
        const sparkColor = isNoiseTab
          ? "var(--noise)"
          : item.severity === "critical"
          ? "var(--critical)"
          : item.severity === "high"
          ? "var(--high)"
          : item.severity === "medium"
          ? "var(--medium)"
          : "var(--low)";
        const selectedClass = state.selectedIssueId === item.id ? "selected" : "";

        const ackButtonHtml = isNoiseTab
          ? ""
          : `<button type="button" class="btn btn-ghost btn-sm ack-toggle-btn" data-id="${escapeHtml(item.id)}">
               ${isAckTab ? "Restore" : "Acknowledge"}
             </button>`;

        const inRangeIso = rangeMatch.lastSeenMs ? new Date(rangeMatch.lastSeenMs).toISOString() : item.last_seen;
        const countChipsHtml = hasValidRange
          ? `<span class="chip chip-accent">${Number(rangeMatch.count).toLocaleString()}x in range</span>
             <span class="chip"><span class="chip-strong">${Number(item.count).toLocaleString()}x</span> total</span>
             <span class="chip" title="${escapeHtml(inRangeIso)}">In range: <span class="chip-strong">${escapeHtml(formatDateTime(inRangeIso))}</span></span>`
          : `<span class="chip"><span class="chip-strong">${Number(item.count).toLocaleString()}x</span> total</span>
             ${item.count_24h > 0 ? `<span class="chip"><span class="chip-strong">${item.count_24h}x</span> in 24h</span>` : ""}
             <span class="chip" title="${escapeHtml(item.last_seen)}">Last: <span class="chip-strong">${escapeHtml(formatRelativeTime(item.last_seen))}</span></span>`;

        return `
          <article class="issue-card ${sevClass} ${selectedClass}" data-id="${escapeHtml(item.id)}" tabindex="0">
            <div class="issue-main">
              <div class="issue-header-row">
                <span class="severity-badge ${badgeClass}">${badgeText}</span>
                <span class="score-badge">Score ${Number(item.priority_score)}</span>
                <span class="chip">${escapeHtml(item.category)}</span>
              </div>
              <h3 class="issue-title">${formatIssueTitleHtml(item)}</h3>
              <p class="issue-summary">${escapeHtml(item.is_noise && item.noise_reason ? item.noise_reason : item.summary)}</p>
              <div class="issue-chips">
                ${countChipsHtml}
                <span class="chip">${escapeHtml(item.log_name)}</span>
                <span class="chip">${escapeHtml(item.provider)} · ID ${Number(item.event_id)}</span>
              </div>
            </div>
            <div class="issue-side">
              <div class="sparkline-box">
                ${buildSparklineSvg(item.daily_counts, sparkColor)}
                <span class="sparkline-label">${item.distinct_days} active day(s)</span>
              </div>
              <div class="issue-actions">
                ${ackButtonHtml}
                <button type="button" class="btn btn-secondary btn-sm inspect-btn" data-id="${escapeHtml(item.id)}">Inspect</button>
              </div>
            </div>
          </article>
        `;
      })
      .join("");

    el.issueList.querySelectorAll(".issue-card").forEach((card) => {
      card.addEventListener("click", (evt) => {
        const ackBtn = evt.target.closest(".ack-toggle-btn");
        if (ackBtn) {
          evt.stopPropagation();
          toggleAcknowledge(ackBtn.getAttribute("data-id"));
          return;
        }
        openDrawerById(card.getAttribute("data-id"));
      });
      card.addEventListener("keydown", (evt) => {
        if (evt.key === "Enter" || evt.key === " ") {
          evt.preventDefault();
          openDrawerById(card.getAttribute("data-id"));
        }
      });
    });
  }

  function renderAll() {
    if (!state.report) return;
    const range = getActiveTimeRange();
    const buckets = getBucketLists(range);
    renderTopMeta();
    renderHealthAndKpis(buckets);
    renderTimelineChart(range);
    renderCategoryBar(buckets);
    renderControls(buckets, range);
    renderIssueList(buckets, range);
    if (state.selectedIssueId) {
      const found = findIssueById(state.selectedIssueId);
      if (found) renderDrawerContent(found, range);
      else closeDrawer();
    }
  }

  // --- Acknowledge & Drawer ---
  function findIssueById(id) {
    if (!state.report || !id) return null;
    return (
      state.report.issues.find((i) => i.id === id) ||
      state.report.noise_issues.find((i) => i.id === id) ||
      null
    );
  }

  function toggleAcknowledge(id) {
    if (!id) return;
    if (state.acknowledgedIds.has(id)) {
      state.acknowledgedIds.delete(id);
    } else {
      state.acknowledgedIds.add(id);
    }
    persistAckSet();
    renderAll();
  }

  function openDrawerById(id) {
    const issue = findIssueById(id);
    if (!issue) return;
    const range = getActiveTimeRange();
    state.selectedIssueId = id;
    renderDrawerContent(issue, range);
    el.drawerBackdrop.classList.remove("hidden");
    el.detailDrawer.classList.remove("hidden");
    renderIssueList(getBucketLists(range), range);
  }

  function closeDrawer() {
    state.selectedIssueId = null;
    el.drawerBackdrop.classList.add("hidden");
    el.detailDrawer.classList.add("hidden");
    if (state.report) {
      el.issueList.querySelectorAll(".issue-card.selected").forEach((c) => c.classList.remove("selected"));
    }
  }

  function renderDrawerContent(issue, range) {
    const isNoise = Boolean(issue.is_noise);
    const isAck = state.acknowledgedIds.has(issue.id);
    const hasValidRange = Boolean(range && !range.invalid);
    const rangeMatch = getIssueRangeMatch(issue, range);

    el.drawerSeverityBadge.className = `severity-badge ${
      isNoise ? "sev-badge-noise" : `sev-badge-${escapeHtml(issue.severity)}`
    }`;
    el.drawerSeverityBadge.textContent = isNoise ? "Suppressed Noise" : issue.severity.toUpperCase();
    el.drawerScoreBadge.textContent = `Priority ${issue.priority_score}/100`;
    el.drawerCategoryBadge.textContent = issue.category;

    if (isNoise) {
      el.drawerAckBtn.classList.add("hidden");
    } else {
      el.drawerAckBtn.classList.remove("hidden");
      el.drawerAckBtn.textContent = isAck ? "Restore to Actionable" : "Acknowledge";
    }

    el.drawerTitle.innerHTML = formatIssueTitleHtml(issue);
    el.drawerSubMeta.innerHTML = [
      `<span>Log: <strong>${escapeHtml(issue.log_name)}</strong></span>`,
      `<span>Provider: <strong>${escapeHtml(issue.provider)}</strong></span>`,
      `<span>Event ID: <strong>${Number(issue.event_id)}</strong></span>`,
      `<span>Windows Level: <strong>${escapeHtml(issue.windows_level_label)}</strong></span>`,
    ].join("<span>·</span>");

    el.drawerSummary.textContent = issue.summary || "";

    if (isNoise) {
      el.drawerGuidanceBox.classList.add("hidden");
      el.drawerNoiseBox.classList.remove("hidden");
      el.drawerNoiseReason.textContent = issue.noise_reason || "Matched known benign event pattern.";
    } else {
      el.drawerNoiseBox.classList.add("hidden");
      const checks = Array.isArray(issue.what_to_check) ? issue.what_to_check : [];
      if (checks.length > 0) {
        el.drawerGuidanceBox.classList.remove("hidden");
        el.drawerGuidanceList.innerHTML = checks.map((c) => `<li>${escapeHtml(c)}</li>`).join("");
      } else {
        el.drawerGuidanceBox.classList.add("hidden");
      }
    }

    el.drawerReasons.innerHTML = (issue.priority_reasons || [])
      .map((r) => `<span class="chip">${escapeHtml(r)}</span>`)
      .join("");

    el.drawerStatsGrid.innerHTML = `
      ${
        hasValidRange
          ? `<div class="stat-box"><span class="stat-box-label">In Range</span><span class="stat-box-val">${Number(rangeMatch.count).toLocaleString()}</span></div>`
          : ""
      }
      <div class="stat-box"><span class="stat-box-label">Total</span><span class="stat-box-val">${Number(issue.count).toLocaleString()}</span></div>
      <div class="stat-box"><span class="stat-box-label">Last 24h</span><span class="stat-box-val">${Number(issue.count_24h)}</span></div>
      <div class="stat-box"><span class="stat-box-label">Last 7d</span><span class="stat-box-val">${Number(issue.count_7d)}</span></div>
      <div class="stat-box"><span class="stat-box-label">First Seen</span><span class="stat-box-val" title="${escapeHtml(issue.first_seen)}">${escapeHtml(formatRelativeTime(issue.first_seen))}</span></div>
      <div class="stat-box"><span class="stat-box-label">Last Seen</span><span class="stat-box-val" title="${escapeHtml(issue.last_seen)}">${escapeHtml(formatRelativeTime(issue.last_seen))}</span></div>
    `;

    // Larger daily bar chart for this issue
    const counts = issue.daily_counts || [];
    const w = 540;
    const h = 76;
    const maxVal = Math.max(1, ...counts);
    const step = counts.length ? w / counts.length : w;
    const bw = Math.max(3, step - 3);
    const color = isNoise
      ? "var(--noise)"
      : issue.severity === "critical"
      ? "var(--critical)"
      : issue.severity === "high"
      ? "var(--high)"
      : issue.severity === "medium"
      ? "var(--medium)"
      : "var(--low)";

    el.drawerSparkChart.innerHTML = counts.length
      ? `<svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-label="Issue daily frequency">
          ${counts
            .map((v, idx) => {
              if (!v) return "";
              const bh = Math.max(3, (v / maxVal) * (h - 10));
              const x = idx * step + 1.5;
              const y = h - bh - 2;
              return `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${bw.toFixed(1)}" height="${bh.toFixed(1)}" rx="2" fill="${color}"><title>${v} event(s)</title></rect>`;
            })
            .join("")}
        </svg>`
      : "";

    el.drawerSampleMessage.textContent = issue.sample_message || "(Empty event message)";

    const occs = issue.recent_occurrences || [];
    if (hasValidRange) {
      const startBound = range.startMs !== null ? range.startMs : -Infinity;
      const endBound = range.endMs !== null ? range.endMs : Infinity;
      const filteredOccs = occs.filter((occ) => {
        const ms = Date.parse(occ.timestamp);
        return !Number.isNaN(ms) && ms >= startBound && ms <= endBound;
      });
      const shownEpochs = new Set(
        filteredOccs.map((o) => Math.floor(Date.parse(o.timestamp) / 1000))
      );
      const extraTimestamps = (rangeMatch.matchingTimestamps || []).filter(
        (ts) => !shownEpochs.has(ts)
      );

      el.drawerOccCount.textContent = `(${rangeMatch.count} in selected timeframe)`;
      const occHtml = filteredOccs
        .map((occ) => {
          const diffMsg = occ.message && occ.message !== issue.sample_message;
          return `
            <div class="occ-item">
              <div class="occ-top">
                <span class="occ-time">${escapeHtml(formatDateTime(occ.timestamp))} (${escapeHtml(formatRelativeTime(occ.timestamp))})</span>
                <span class="occ-ids">Record #${escapeHtml(occ.record_id)} · PID ${escapeHtml(occ.process_id)}</span>
              </div>
              ${
                diffMsg
                  ? `<details class="occ-msg-details"><summary>View distinct message</summary><pre>${escapeHtml(occ.message)}</pre></details>`
                  : ""
              }
            </div>
          `;
        })
        .join("");

      const extraHtml = extraTimestamps
        .slice(0, 50)
        .map((ts) => {
          const iso = new Date(ts * 1000).toISOString();
          return `
            <div class="occ-item">
              <div class="occ-top">
                <span class="occ-time">${escapeHtml(formatDateTime(iso))}</span>
                <span class="occ-ids">Historical timestamp (details kept for latest 15 events)</span>
              </div>
            </div>
          `;
        })
        .join("");

      const truncatedNote =
        extraTimestamps.length > 50
          ? `<p class="muted-count">Showing 50 of ${extraTimestamps.length} additional timestamps in range.</p>`
          : "";

      el.drawerOccurrences.innerHTML =
        occHtml + extraHtml + truncatedNote ||
        `<p class="muted-count">No occurrence details recorded inside this timeframe.</p>`;
    } else {
      el.drawerOccCount.textContent = `(latest ${occs.length})`;
      el.drawerOccurrences.innerHTML = occs
        .map((occ) => {
          const diffMsg = occ.message && occ.message !== issue.sample_message;
          return `
            <div class="occ-item">
              <div class="occ-top">
                <span class="occ-time">${escapeHtml(formatDateTime(occ.timestamp))} (${escapeHtml(formatRelativeTime(occ.timestamp))})</span>
                <span class="occ-ids">Record #${escapeHtml(occ.record_id)} · PID ${escapeHtml(occ.process_id)}</span>
              </div>
              ${
                diffMsg
                  ? `<details class="occ-msg-details"><summary>View distinct message</summary><pre>${escapeHtml(occ.message)}</pre></details>`
                  : ""
              }
            </div>
          `;
        })
        .join("");
    }
  }

  async function copyDiagnosticSummary() {
    const issue = findIssueById(state.selectedIssueId);
    if (!issue) return;
    const lines = [
      `Issue: ${issue.title}`,
      `Severity: ${issue.severity.toUpperCase()} (Priority Score: ${issue.priority_score}/100)`,
      `Category: ${issue.category}`,
      `Source: ${issue.log_name} | Provider: ${issue.provider} | Event ID: ${issue.event_id}`,
      `Count: ${issue.count} total (${issue.count_24h} in 24h, ${issue.count_7d} in 7d)`,
      `First Seen: ${issue.first_seen}`,
      `Last Seen: ${issue.last_seen}`,
      "",
      `Summary: ${issue.summary}`,
      "",
      "Sample Event Message:",
      issue.sample_message || "(none)",
    ];
    const text = lines.join("\n");

    let copied = false;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      try {
        await navigator.clipboard.writeText(text);
        copied = true;
      } catch (_) {
        copied = false;
      }
    }
    if (!copied) {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try {
        copied = document.execCommand("copy");
      } catch (_) {
        copied = false;
      }
      document.body.removeChild(ta);
    }

    const orig = el.copyDiagnosticBtn.textContent;
    el.copyDiagnosticBtn.textContent = copied ? "Copied!" : "Copy failed";
    setTimeout(() => {
      el.copyDiagnosticBtn.textContent = orig;
    }, 1600);
  }

  // --- Event Listeners ---
  function bindEvents() {
    el.themeToggle.addEventListener("click", () => {
      const current = el.html.getAttribute("data-theme") || "dark";
      applyTheme(current === "dark" ? "light" : "dark");
    });

    el.dismissErrorBtn.addEventListener("click", hideError);

    el.loadJsonBtn.addEventListener("click", () => el.jsonFileInput.click());
    el.emptyUploadBtn.addEventListener("click", () => el.jsonFileInput.click());
    el.jsonFileInput.addEventListener("change", (evt) => {
      const file = evt.target.files && evt.target.files[0];
      handleFileObject(file);
      evt.target.value = "";
    });

    // Empty-state drop zone
    el.dropZoneEmpty.addEventListener("dragover", (evt) => {
      evt.preventDefault();
      el.dropZoneEmpty.classList.add("drag-over");
    });
    el.dropZoneEmpty.addEventListener("dragleave", () => {
      el.dropZoneEmpty.classList.remove("drag-over");
    });
    el.dropZoneEmpty.addEventListener("drop", (evt) => {
      evt.preventDefault();
      el.dropZoneEmpty.classList.remove("drag-over");
      const file = evt.dataTransfer && evt.dataTransfer.files && evt.dataTransfer.files[0];
      handleFileObject(file);
    });

    // Global drag-and-drop
    let dragDepth = 0;
    window.addEventListener("dragenter", (evt) => {
      evt.preventDefault();
      dragDepth += 1;
      el.dragOverlay.classList.remove("hidden");
    });
    window.addEventListener("dragover", (evt) => {
      evt.preventDefault();
    });
    window.addEventListener("dragleave", () => {
      dragDepth = Math.max(0, dragDepth - 1);
      if (dragDepth === 0) el.dragOverlay.classList.add("hidden");
    });
    window.addEventListener("drop", (evt) => {
      evt.preventDefault();
      dragDepth = 0;
      el.dragOverlay.classList.add("hidden");
      const file = evt.dataTransfer && evt.dataTransfer.files && evt.dataTransfer.files[0];
      if (file) handleFileObject(file);
    });

    // KPI shortcuts
    el.kpiCriticalHigh.addEventListener("click", () => {
      state.activeTab = "actionable";
      state.severityFilter = "critical_high";
      renderAll();
    });
    el.kpiWarnings.addEventListener("click", () => {
      state.activeTab = "actionable";
      state.severityFilter = "medium_low";
      renderAll();
    });
    el.kpiNoise.addEventListener("click", () => {
      state.activeTab = "noise";
      state.severityFilter = "all";
      renderAll();
    });

    el.toggleIncludeNoise.addEventListener("change", () => {
      state.includeNoiseInChart = el.toggleIncludeNoise.checked;
      renderTimelineChart(getActiveTimeRange());
    });

    // Tabs
    el.tabActionable.addEventListener("click", () => {
      state.activeTab = "actionable";
      renderAll();
    });
    el.tabNoise.addEventListener("click", () => {
      state.activeTab = "noise";
      renderAll();
    });
    el.tabAcknowledged.addEventListener("click", () => {
      state.activeTab = "acknowledged";
      renderAll();
    });

    // Severity pills
    el.severityPills.querySelectorAll(".filter-pill").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.severityFilter = btn.getAttribute("data-severity") || "all";
        renderAll();
      });
    });

    // Timeframe pills & custom date/minute range
    el.timeframePills.querySelectorAll(".filter-pill").forEach((btn) => {
      btn.addEventListener("click", () => {
        const tf = btn.getAttribute("data-timeframe") || "all";
        state.timeframePreset = tf;
        if (tf === "custom" && !state.customStart && !state.customEnd) {
          const anchorMs = getReportAnchorMs();
          state.customStart = toDateTimeLocalValue(new Date(anchorMs - 60 * 60 * 1000));
          state.customEnd = toDateTimeLocalValue(new Date(anchorMs));
        }
        renderAll();
      });
    });

    el.tfStartInput.addEventListener("input", () => {
      state.timeframePreset = "custom";
      state.customStart = el.tfStartInput.value;
      renderAll();
    });

    el.tfEndInput.addEventListener("input", () => {
      state.timeframePreset = "custom";
      state.customEnd = el.tfEndInput.value;
      renderAll();
    });

    el.tfDurationBtns.querySelectorAll("button[data-minutes]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const spec = btn.getAttribute("data-minutes");
        const anchorMs = getReportAnchorMs();
        state.timeframePreset = "custom";
        if (spec === "day") {
          const baseMs = parseDateTimeLocal(state.customStart, false) || anchorMs;
          const d = new Date(baseMs);
          const pad = (n) => String(n).padStart(2, "0");
          const ymd = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
          state.customStart = `${ymd}T00:00`;
          state.customEnd = `${ymd}T23:59`;
        } else {
          const mins = Number(spec);
          let startMs = parseDateTimeLocal(state.customStart, false);
          if (startMs === null) {
            const endAnchor = parseDateTimeLocal(state.customEnd, true) || anchorMs;
            startMs = endAnchor - mins * 60 * 1000;
            state.customStart = toDateTimeLocalValue(new Date(startMs));
          }
          state.customEnd = toDateTimeLocalValue(new Date(startMs + mins * 60 * 1000));
        }
        renderAll();
      });
    });

    el.tfClearBtn.addEventListener("click", () => {
      state.timeframePreset = "all";
      state.customStart = "";
      state.customEnd = "";
      el.tfStartInput.value = "";
      el.tfEndInput.value = "";
      renderAll();
    });

    // Search & sort
    el.searchInput.addEventListener("input", () => {
      state.searchQuery = el.searchInput.value;
      renderAll();
    });
    el.sortSelect.addEventListener("change", () => {
      state.sortBy = el.sortSelect.value;
      renderAll();
    });

    el.clearFiltersBtn.addEventListener("click", resetFilters);
    el.noMatchesResetBtn.addEventListener("click", resetFilters);

    // Drawer
    el.closeDrawerBtn.addEventListener("click", closeDrawer);
    el.drawerBackdrop.addEventListener("click", closeDrawer);
    el.drawerAckBtn.addEventListener("click", () => {
      if (state.selectedIssueId) toggleAcknowledge(state.selectedIssueId);
    });
    el.copyDiagnosticBtn.addEventListener("click", copyDiagnosticSummary);

    window.addEventListener("keydown", (evt) => {
      if (evt.key === "Escape" && state.selectedIssueId) {
        closeDrawer();
      }
    });
  }

  // --- Boot ---
  state.acknowledgedIds = loadAckSet();
  applyTheme(loadStorage(THEME_STORAGE_KEY, "dark"));
  bindEvents();
  initData();
})();
