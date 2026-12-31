<script>
  import { listSchedules, createSchedule, updateSchedule, deleteSchedule } from '#lib/api.js';
  import HomographWarning from '#lib/components/HomographWarning.svelte';

  const REFRESH_INTERVAL = 10000;
  const DELETE_CONFIRM_DELAY = 3000;

  // Always replaced as a whole by the API response; null until the first one.
  let schedules = $state.raw(null);
  let loadError = $state('');

  let domain = $state('');
  let frequency = $state('daily');
  let createError = $state('');
  let homographWarning = $state.raw(null);

  let busy = $state(false); // an action is in progress
  let rowError = $state.raw(null); // { id, message } of the last failed action
  let deleteConfirm = $state(null); // id of the schedule awaiting confirmation

  let latestLoad = 0;

  async function load() {
    const current = ++latestLoad;
    try {
      const result = await listSchedules();
      // A newer load or an action has started since: this list is outdated.
      if (current !== latestLoad) return;
      schedules = result;
      loadError = '';
    } catch (e) {
      if (current !== latestLoad) return;
      loadError = e.message;
    }
  }

  // Runs one action at a time, then reloads the list: the API computes the dates.
  async function run(action, onError) {
    busy = true;
    latestLoad++;
    try {
      await action();
    } catch (e) {
      onError(e);
    }
    await load();
    busy = false;
  }

  $effect(() => {
    load();
    // The scheduler changes the dates and the alert outcomes in the background.
    const interval = setInterval(() => {
      if (!busy) load();
    }, REFRESH_INTERVAL);
    return () => clearInterval(interval);
  });

  function create(target, confirm = false) {
    createError = '';
    homographWarning = null;
    return run(
      async () => {
        const result = await createSchedule(target, frequency, confirm);
        if (result.needsConfirmation) {
          homographWarning = result;
        } else {
          domain = '';
        }
      },
      (e) => { createError = e.message; }
    );
  }

  function handleSubmit(event) {
    event.preventDefault();
    const target = domain.trim();
    if (target) create(target);
  }

  function handleFrequency(schedule, select) {
    rowError = null;
    return run(
      () => updateSchedule(schedule.id, select.value),
      (e) => {
        select.value = schedule.frequency;
        rowError = { id: schedule.id, message: `Could not change the frequency: ${e.message}` };
      }
    );
  }

  function handleDelete({ id }) {
    if (deleteConfirm !== id) {
      deleteConfirm = id;
      setTimeout(() => { if (deleteConfirm === id) deleteConfirm = null; }, DELETE_CONFIRM_DELAY);
      return;
    }
    deleteConfirm = null;
    rowError = null;
    return run(
      () => deleteSchedule(id),
      (e) => { rowError = { id, message: `Could not delete: ${e.message}` }; }
    );
  }

  function formatDate(iso) {
    return new Date(iso).toLocaleString('en-US', { dateStyle: 'medium', timeStyle: 'short' });
  }

  function formatNextRun(iso) {
    return new Date(iso) <= new Date() ? 'Due now' : formatDate(iso);
  }
</script>

<svelte:head>
  <title>Scheduled scans — SecurityScoreCard</title>
</svelte:head>

<main>
  <nav>
    <a href="/" class="back">← Back</a>
  </nav>

  <header>
    <h1>Scheduled scans</h1>
    <p>
      Each domain is scanned again every day or every week. An alert is sent when its grade drops,
      when it loses at least 5 points, or when a scan is incomplete.
    </p>
  </header>

  <section class="panel">
    <form onsubmit={handleSubmit}>
      <div class="input-row">
        <input
          type="text"
          bind:value={domain}
          placeholder="example.com"
          aria-label="Domain"
          disabled={busy}
          autocomplete="off"
          spellcheck="false"
        />
        <select bind:value={frequency} aria-label="Frequency" disabled={busy}>
          <option value="daily">Daily</option>
          <option value="weekly">Weekly</option>
        </select>
        <button type="submit" disabled={busy || !domain.trim()}>Schedule</button>
      </div>
      <p class="authorization-notice">
        Some checks contact the target directly, at every run. Only schedule domains you are
        authorized to test. The first scan starts within a minute, unless others are waiting.
      </p>
      {#if createError}
        <p class="error" role="alert">⚠ {createError}</p>
      {/if}
    </form>

    {#if homographWarning}
      <HomographWarning
        warning={homographWarning}
        confirmLabel="Schedule anyway"
        onconfirm={() => create(homographWarning.domain, true)}
        oncancel={() => { homographWarning = null; }}
      />
    {/if}
  </section>

  {#if loadError}
    <p class="error" role="alert">
      ⚠ Could not load the schedules: {loadError}. Retrying every {REFRESH_INTERVAL / 1000} seconds.
      {#if schedules}The list below may be outdated.{/if}
    </p>
  {/if}

  {#if schedules === null}
    {#if !loadError}<p class="empty">Loading…</p>{/if}
  {:else if schedules.length === 0}
    <p class="empty">No scheduled scan yet.</p>
  {:else}
    <!-- These two fields describe the server and are the same on every schedule. -->
    {#if schedules[0].scheduler_error}
      <p class="error" role="alert">
        ⚠ The scheduler is failing, scans may not run: {schedules[0].scheduler_error}
      </p>
    {/if}
    {#if !schedules[0].webhook_configured}
      <p class="warning" role="status">
        ⚠ No alert webhook is configured: scans run, but alerts are not sent. Set
        <code>ALERT_WEBHOOK_URL</code> in the <code>.env</code> file, then run
        <code>./dev.sh up</code>.
      </p>
    {/if}

    <ul class="schedule-list">
      {#each schedules as schedule (schedule.id)}
        <li class="panel schedule">
          <div class="schedule-head">
            <h2>{schedule.domain}</h2>
            <select
              value={schedule.frequency}
              onchange={(event) => handleFrequency(schedule, event.currentTarget)}
              aria-label="Frequency for {schedule.domain}"
              disabled={busy}
            >
              <option value="daily">Daily</option>
              <option value="weekly">Weekly</option>
            </select>
            <button
              type="button"
              class="delete-btn"
              class:confirm={deleteConfirm === schedule.id}
              onclick={() => handleDelete(schedule)}
              aria-label="{deleteConfirm === schedule.id ? 'Confirm deletion of' : 'Delete'} {schedule.domain}"
              disabled={busy}
            >
              {deleteConfirm === schedule.id ? 'Confirm?' : 'Delete'}
            </button>
          </div>

          <dl class="runs">
            <div>
              <dt>Next run</dt>
              <dd>{formatNextRun(schedule.next_run_at)}</dd>
            </div>
            <div>
              <dt>Last run</dt>
              <dd>
                {schedule.last_run_at ? formatDate(schedule.last_run_at) : 'Never'}
                {#if schedule.last_scan_id}
                  · <a href="/scan/{schedule.last_scan_id}">View scan</a>
                {/if}
              </dd>
            </div>
            <div>
              <dt>Last alert</dt>
              <dd>{schedule.last_alert_at ? formatDate(schedule.last_alert_at) : 'None'}</dd>
            </div>
          </dl>

          {#if rowError?.id === schedule.id}
            <p class="error" role="alert">⚠ {rowError.message}</p>
          {/if}
          {#if schedule.last_run_error}
            <p class="error">⚠ The last run failed: {schedule.last_run_error}</p>
          {/if}
          {#if schedule.last_alert_status === 'failed'}
            <p class="error">⚠ The last alert could not be sent: {schedule.last_alert_error}</p>
          {:else if schedule.last_alert_status === 'not_configured'}
            <p class="warning">⚠ The last alert was not sent: no webhook was configured.</p>
          {/if}
        </li>
      {/each}
    </ul>
  {/if}
</main>

<style>
  :global(body) {
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
    background: #0f172a;
    color: #e2e8f0;
    min-height: 100vh;
  }

  main {
    max-width: 780px;
    margin: 0 auto;
    padding: 32px 20px 60px;
  }

  .back {
    display: inline-block;
    color: #94a3b8;
    text-decoration: none;
    font-size: 0.875rem;
    margin-bottom: 24px;
  }
  .back:hover { color: #e2e8f0; }

  header { margin-bottom: 28px; }
  h1 { font-size: 1.75rem; font-weight: 800; margin: 0 0 8px; color: #f8fafc; }
  header p { color: #94a3b8; line-height: 1.5; margin: 0; }

  .panel {
    background: #1e293b;
    border: 1px solid #334155;
    border-radius: 12px;
    padding: 20px 24px;
  }
  section.panel { margin-bottom: 28px; }

  .input-row { display: flex; flex-wrap: wrap; gap: 10px; }
  input, select {
    background: #0f172a;
    border: 1px solid #334155;
    border-radius: 8px;
    color: #e2e8f0;
    font-size: 1rem;
  }
  input { flex: 1; min-width: 200px; padding: 12px 16px; }
  select { padding: 8px 12px; }
  input:focus, select:focus { border-color: #3b82f6; outline: none; }
  input:disabled, select:disabled { opacity: 0.5; }

  button[type="submit"] {
    background: #3b82f6;
    color: #fff;
    border: none;
    border-radius: 8px;
    padding: 12px 24px;
    font-size: 1rem;
    font-weight: 600;
    cursor: pointer;
  }
  button[type="submit"]:hover:not(:disabled) { background: #2563eb; }
  button:disabled { opacity: 0.5; cursor: not-allowed; }

  .authorization-notice {
    color: #cbd5e1;
    font-size: 0.875rem;
    line-height: 1.5;
    margin: 12px 0 0;
  }

  .error, .warning {
    font-size: 0.875rem;
    line-height: 1.5;
    margin: 12px 0 0;
    padding: 8px 12px;
    border-radius: 0 4px 4px 0;
    overflow-wrap: anywhere;
  }
  .error { color: #f87171; background: #450a0a44; border-left: 3px solid #ef4444; }
  .warning { color: #fde68a; background: #42200688; border-left: 3px solid #f59e0b; }

  .empty { color: #94a3b8; text-align: center; }

  .schedule-list {
    list-style: none;
    margin: 16px 0 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .schedule-head { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
  h2 {
    flex: 1 1 220px;
    min-width: 0;
    margin: 0;
    font-size: 1.05rem;
    font-weight: 700;
    overflow-wrap: anywhere;
  }
  .schedule-head select { font-size: 0.875rem; }

  .delete-btn {
    background: none;
    border: 1px solid #334155;
    border-radius: 8px;
    color: #94a3b8;
    cursor: pointer;
    font-size: 0.875rem;
    min-width: 84px;
    padding: 8px 12px;
  }
  .delete-btn:hover:not(:disabled) { color: #f87171; border-color: #f87171; }
  .delete-btn.confirm { color: #f97316; border-color: #f97316; font-weight: 700; }

  .runs { display: flex; flex-wrap: wrap; gap: 12px 32px; margin: 14px 0 0; }
  dt {
    color: #94a3b8;
    font-size: 0.72rem;
    font-weight: 600;
    letter-spacing: 0.05em;
    text-transform: uppercase;
  }
  dd { margin: 2px 0 0; font-size: 0.9rem; }
  dd a { color: #93c5fd; }
</style>
