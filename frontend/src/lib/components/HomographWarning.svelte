<script>
  /**
   * Asks the user to confirm a domain that imitates another one.
   * `warning` is the detail returned by the API: { explanation, domain, punycode }.
   */
  let { warning, confirmLabel, onconfirm, oncancel } = $props();
</script>

<div class="homograph-warning" role="alert">
  <h3>⚠ Homograph domain detected</h3>
  <p class="homograph-explain">{warning.explanation}</p>
  <dl class="homograph-forms">
    <div>
      <dt>Entered form</dt>
      <dd>{warning.domain}</dd>
    </div>
    <div>
      <dt>Actual scanned form (Punycode)</dt>
      <dd><code>{warning.punycode}</code></dd>
    </div>
  </dl>
  <div class="homograph-actions">
    <button type="button" class="cancel" onclick={oncancel}>Cancel</button>
    <button type="button" class="force" onclick={onconfirm}>{confirmLabel}</button>
  </div>
</div>

<style>
  .homograph-warning {
    margin-top: 20px;
    background: #422006;
    border: 1px solid #b45309;
    border-left: 4px solid #f59e0b;
    border-radius: 8px;
    padding: 18px 20px;
  }
  .homograph-warning h3 {
    margin: 0 0 10px;
    color: #fbbf24;
    font-size: 1rem;
    font-weight: 700;
  }
  .homograph-explain {
    margin: 0 0 14px;
    color: #fde68a;
    font-size: 0.9rem;
    line-height: 1.5;
  }
  .homograph-forms {
    display: flex;
    flex-direction: column;
    gap: 8px;
    margin: 0 0 16px;
  }
  .homograph-forms div { display: flex; flex-direction: column; gap: 2px; }
  .homograph-forms dt {
    font-size: 0.72rem;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: #d97706;
    font-weight: 600;
  }
  .homograph-forms dd {
    margin: 0;
    font-size: 0.95rem;
    color: #fef3c7;
    word-break: break-all;
  }
  .homograph-forms code {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    background: #1c1206;
    padding: 2px 6px;
    border-radius: 4px;
  }
  .homograph-actions { display: flex; gap: 10px; justify-content: flex-end; }
  .homograph-actions button {
    border: none;
    border-radius: 8px;
    padding: 10px 18px;
    font-size: 0.9rem;
    font-weight: 600;
    cursor: pointer;
    transition: background 0.2s;
  }
  .homograph-actions .cancel {
    background: #334155;
    color: #e2e8f0;
  }
  .homograph-actions .cancel:hover { background: #475569; }
  .homograph-actions .force {
    background: #dc2626;
    color: #fff;
  }
  .homograph-actions .force:hover { background: #b91c1c; }
</style>
