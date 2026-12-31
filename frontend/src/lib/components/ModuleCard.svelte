<script>
  import FindingRow from './FindingRow.svelte';
  import ScanStatus from './ScanStatus.svelte';

  export let module;
  export let collapsed = false;

  const MODULE_LABELS = {
    dns:        { label: 'DNS Health',    icon: '🌐' },
    tls:        { label: 'TLS / SSL',     icon: '🔒' },
    headers:    { label: 'HTTP Headers',  icon: '📋' },
    reputation: { label: 'IP Reputation', icon: '🛡️' },
    subdomains: { label: 'Subdomains',    icon: '🗺️' },
    leaks:      { label: 'Leaks (HIBP)',  icon: '🔑' },
    ports:      { label: 'Ports & WHOIS', icon: '🔌' }
  };

  $: meta = MODULE_LABELS[module.name] ?? { label: module.name, icon: '🔍' };

  function toggle() { collapsed = !collapsed; }

  $: findingsCount = module.findings?.length ?? 0;

  // What the scanner reported while running: mostly checks it could not perform.
  $: logs = module.logs ?? [];
  // Kept here so that the panel stays open when the card is collapsed and expanded.
  let diagnosticsOpen = false;

  function formatTime(iso) {
    return new Date(iso).toLocaleTimeString('en-US');
  }

  $: scoreColor =
    module.score == null  ? '#6b7280'
    : module.score >= 90  ? '#22c55e'
    : module.score >= 70  ? '#eab308'
    : module.score >= 50  ? '#f97316'
    : '#ef4444';

  const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

  $: sortedFindings = [...(module.findings ?? [])].sort((a, b) => {
    const s = (SEV_ORDER[a.severity] ?? 5) - (SEV_ORDER[b.severity] ?? 5);
    return s !== 0 ? s : (a.title ?? '').localeCompare(b.title ?? '');
  });

  $: criticalCount = module.findings?.filter(f => f.severity === 'critical').length ?? 0;
  $: highCount     = module.findings?.filter(f => f.severity === 'high').length ?? 0;
</script>

<div class="card" class:collapsed>
  <!-- svelte-ignore a11y-click-events-have-key-events -->
  <!-- svelte-ignore a11y-no-static-element-interactions -->
  <div class="card-header" on:click={toggle}>
    <span class="icon">{meta.icon}</span>
    <div class="meta">
      <span class="name">{meta.label}</span>
      <div class="badges">
        <ScanStatus status={module.status} />
        {#if criticalCount > 0}
          <span class="badge-crit">{criticalCount} critical</span>
        {/if}
        {#if highCount > 0}
          <span class="badge-high">{highCount} high</span>
        {/if}
        {#if collapsed && findingsCount > 0}
          <span class="badge-count">{findingsCount} finding{findingsCount > 1 ? 's' : ''}</span>
        {/if}
        {#if logs.length > 0}
          <span class="badge-diag">{logs.length} diagnostic{logs.length > 1 ? 's' : ''}</span>
        {/if}
      </div>
    </div>
    <div class="score-block">
      {#if module.score != null}
        <span class="score-val" style="color:{scoreColor}">{module.score}</span>
        <span class="score-max">/100</span>
      {:else}
        <span class="score-val" style="color:#4b5563">—</span>
      {/if}
    </div>
    <span class="chevron" class:open={!collapsed}>▸</span>
  </div>

  {#if !collapsed}
    {#if module.findings?.length > 0}
      <div class="findings">
        {#each sortedFindings as finding (finding.id)}
          <FindingRow {finding} />
        {/each}
      </div>
    {:else if module.status === 'completed'}
      {#if logs.length > 0}
        <p class="no-findings incomplete">Some checks could not be performed, see Diagnostics</p>
      {:else}
        <p class="no-findings">No issues found</p>
      {/if}
    {/if}

    {#if logs.length > 0}
      <details class="diagnostics" bind:open={diagnosticsOpen}>
        <summary>Diagnostics ({logs.length})</summary>
        <ul>
          {#each logs as log}
            <li>
              <span class="log-level" class:log-error={log.level !== 'warning'}>{log.level}</span>
              <time datetime={log.created_at}>{formatTime(log.created_at)}</time>
              <p>{log.message}</p>
            </li>
          {/each}
        </ul>
      </details>
    {/if}
  {/if}
</div>

<style>
  .card {
    background: #1f2937;
    border: 1px solid #374151;
    border-radius: 8px;
    overflow: hidden;
  }
  .card-header {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 14px 16px;
  }
  .icon { font-size: 1.4rem; flex-shrink: 0; }
  .meta { flex: 1; }
  .name {
    font-weight: 600;
    font-size: 0.95rem;
    color: #f3f4f6;
    display: block;
    margin-bottom: 4px;
  }
  .badges { display: flex; gap: 6px; align-items: center; flex-wrap: wrap; }
  .badge-crit {
    font-size: 0.65rem; font-weight: 700; padding: 2px 7px;
    border-radius: 4px; background: #450a0a; color: #fca5a5;
    text-transform: uppercase;
  }
  .badge-high {
    font-size: 0.65rem; font-weight: 700; padding: 2px 7px;
    border-radius: 4px; background: #431407; color: #fdba74;
    text-transform: uppercase;
  }
  .score-block { display: flex; align-items: baseline; gap: 2px; }
  .score-val { font-size: 1.75rem; font-weight: 800; }
  .score-max { font-size: 0.75rem; color: #6b7280; }

  .card-header {
    cursor: pointer;
    user-select: none;
  }
  .card-header:hover { background: #263548; }

  .chevron {
    color: #4b5563;
    font-size: 0.85rem;
    transition: transform 0.2s;
    flex-shrink: 0;
  }
  .chevron.open { transform: rotate(90deg); }

  .badge-count {
    font-size: 0.65rem; font-weight: 600; padding: 2px 7px;
    border-radius: 4px; background: #1e3a5f; color: #93c5fd;
  }

  .findings {
    padding: 0 12px 12px;
    border-top: 1px solid #374151;
    padding-top: 10px;
  }
  .no-findings {
    padding: 10px 16px;
    font-size: 0.825rem;
    color: #4ade80;
    border-top: 1px solid #374151;
    margin: 0;
  }
  .no-findings.incomplete { color: #fbbf24; }

  .badge-diag {
    font-size: 0.65rem; font-weight: 600; padding: 1px 6px;
    border-radius: 4px; border: 1px solid #92400e; color: #fbbf24;
  }

  .diagnostics {
    border-top: 1px solid #374151;
    font-size: 0.8rem;
  }
  .diagnostics summary {
    padding: 10px 16px;
    color: #9ca3af;
    cursor: pointer;
    user-select: none;
  }
  .diagnostics summary:hover { background: #263548; }
  .diagnostics ul {
    list-style: none;
    margin: 0;
    padding: 0 16px 12px;
    max-height: 320px;
    overflow-y: auto;
  }
  .diagnostics li { padding: 6px 0; }
  .diagnostics li + li { border-top: 1px solid #374151; }
  .diagnostics p {
    margin: 4px 0 0;
    color: #d1d5db;
    line-height: 1.4;
    overflow-wrap: anywhere;
  }
  .diagnostics time { color: #6b7280; margin-left: 6px; }
  .log-level {
    font-size: 0.65rem; font-weight: 700;
    text-transform: uppercase;
    color: #fbbf24;
  }
  .log-level.log-error { color: #f87171; }
</style>
