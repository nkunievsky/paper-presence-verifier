'use strict';

const vscode = require('vscode');
const crypto = require('node:crypto');

const actions = new Set(['start', 'stop', 'chainCurrent', 'finalize', 'status', 'publish', 'verify', 'copyLatexPreamble', 'copyLatexStatement']);

class SessionSidebar {
  constructor(readState) {
    this.readState = readState;
  }

  resolveWebviewView(view) {
    this.dispose();
    this.view = view;
    view.webview.options = {enableScripts:true, localResourceRoots:[]};
    view.webview.onDidReceiveMessage(async action => {
      if (action === 'ready') { this.send(); return this.refresh(); }
      if (action === 'refresh') return this.refresh(true);
      if (action === 'reloadWindow' && this.state?.reloadWindow && !this.busy)
        return vscode.commands.executeCommand('workbench.action.reloadWindow');
      if (this.busy || !(actions.has(action) || action === 'settings')) return;
      this.busy = true;
      this.send();
      try {
        if (action === 'settings') {
          await vscode.commands.executeCommand('workbench.action.openSettings', '@ext:proof-of-work-research.paper-presence');
        } else {
          await vscode.commands.executeCommand('paperPresence.' + action);
        }
      } finally {
        this.busy = false;
        await this.refresh();
        this.send();
      }
    });
    view.onDidChangeVisibility(() => this.watch());
    view.onDidDispose(() => { if (this.view === view) this.dispose(); });
    view.webview.html = sidebarHtml();
    this.watch();
  }

  watch() {
    clearInterval(this.timer);
    if (this.view?.visible) {
      this.refresh();
      this.timer = setInterval(() => {
        if (this.state?.state !== 'unavailable' && performance.now() - this.lastHeartbeat >= 3000) this.refresh();
      }, 3000);
    }
  }

  recordingUpdate(state) {
    if (!this.view?.visible) return;
    this.lastHeartbeat = performance.now();
    this.state = state;
    this.send();
  }

  async refresh(manual = false) {
    const view = this.view;
    if (!view?.visible) return;
    if (manual && this.checking !== view) {
      this.checking = view;
      this.send();
    }
    if (this.reading === view) return;
    this.reading = view;
    try {
      do {
        const requested = this.checking === view;
        const beforeRead = this.state;
        let state;
        try { state = await this.readState(requested); }
        catch (error) { state = {state:'unavailable', detail:error.message, reloadWindow:error.reloadWindow === true}; }
        if (this.view !== view) return;
        // A heartbeat can deliver a newer registry snapshot while this read is pending.
        if (beforeRead === this.state) this.state = state;
        if (requested) {
          this.checkedAt = new Date().toLocaleTimeString();
          this.checking = undefined;
        }
        this.send();
        // A click during an automatic read still gets a manual registry check.
      } while (this.checking === view);
    } finally {
      if (this.reading === view) this.reading = undefined;
    }
  }

  send() {
    if (this.view?.visible && this.state) {
      void this.view.webview.postMessage({...this.state, busy:Boolean(this.busy),
        checking:this.checking === this.view, checkedAt:this.checkedAt});
    }
  }

  dispose() {
    clearInterval(this.timer);
    this.view = undefined;
    this.state = undefined;
    this.lastHeartbeat = -Infinity;
    this.checkedAt = undefined;
    this.checking = undefined;
  }
}

function sidebarHtml() {
  const nonce = crypto.randomBytes(18).toString('base64');
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}'">
<style nonce="${nonce}">
*{box-sizing:border-box}body{padding:10px 12px 18px;color:var(--vscode-sideBar-foreground);font:var(--vscode-font-size)/1.45 var(--vscode-font-family)}
h2{font-size:1.1em;margin:0;overflow-wrap:anywhere}p{margin:0}.muted{color:var(--vscode-descriptionForeground)}
#entry,#detail{overflow-wrap:anywhere}#entry{margin-top:2px}#readout{margin:18px 0 14px}
#time{display:block;font-size:1.65em;font-weight:600;font-variant-numeric:tabular-nums}
#status{display:flex;align-items:center;gap:6px;font-weight:600}
#status::before{content:'';width:8px;height:8px;border:1px solid currentColor;border-radius:50%;flex:none}
body.running #status::before{background:var(--vscode-testing-iconPassed);border-color:var(--vscode-testing-iconPassed)}
#detail{margin-top:3px}.actions{display:grid;gap:6px;margin-top:12px}
section{border-top:1px solid var(--vscode-sideBarSectionHeader-border,var(--vscode-panel-border));margin-top:18px;padding-top:12px}
button{width:100%;font:inherit;cursor:pointer;white-space:normal;border:1px solid var(--vscode-button-border,transparent);border-radius:3px;padding:6px 9px;background:var(--vscode-button-secondaryBackground);color:var(--vscode-button-secondaryForeground)}
button:hover{background:var(--vscode-button-secondaryHoverBackground)}button.primary{background:var(--vscode-button-background);color:var(--vscode-button-foreground)}button.primary:hover{background:var(--vscode-button-hoverBackground)}
button.link{border:none;background:transparent;text-align:left;color:var(--vscode-textLink-foreground);padding:4px 0}button.link:hover{text-decoration:underline}
button:disabled{opacity:.5;cursor:default}button:focus-visible{outline:1px solid var(--vscode-focusBorder);outline-offset:2px}[hidden]{display:none!important}
</style></head><body>
<h2 id="paper">Current paper</h2><p id="entry" class="muted"></p>
<section id="other" hidden aria-live="polite"><strong>Another paper is recording</strong><p id="other-paper"></p><p id="other-detail"></p><p>To record this edition, stop the session in its recording window first.</p></section>
<div id="readout"><span class="muted">Credited time · this edition on this device</span><strong id="time">—</strong></div>
<p id="status" role="status">Loading session…</p><p id="detail" class="muted"></p>
<div class="actions"><button class="primary" id="session" disabled>Start session</button><button id="retry" data-action="refresh">Refresh status</button><button id="reload" data-action="reloadWindow" hidden>Reload window</button></div><p id="checked" class="muted" role="status"></p>
<section><div class="actions"><button data-action="chainCurrent" disabled>Chain current version</button>
<button data-action="finalize" disabled>Create PDF and allocate time</button></div>
<button class="link" data-action="copyLatexPreamble">Copy LaTeX preamble definition</button>
<button class="link" data-action="copyLatexStatement">Copy LaTeX time statement</button></section>
<section><button class="link" data-action="status" disabled>Session details</button>
<button class="link" data-action="publish" hidden>Publish PDF and certificate</button>
<button class="link" data-action="verify">Verify PDF and certificate</button>
<button class="link" data-action="settings">Recording settings</button></section>
<script nonce="${nonce}">
const vscode = acquireVsCodeApi();
const byId = id => document.getElementById(id);
document.addEventListener('click', event => {
  const button = event.target.closest('button[data-action]');
  if (button && !button.disabled) vscode.postMessage(button.dataset.action);
});
window.addEventListener('message', ({data}) => {
  const running = data.state === 'running', finalized = data.state === 'finalized';
  const paper = running || finalized || data.state === 'open';
  document.body.classList.toggle('running', running);
  byId('paper').textContent = data.title || 'Current paper';
  byId('entry').textContent = [data.folder, data.entry].filter(Boolean).join(' / ');
  const other = data.otherRecording;
  byId('other').hidden = !other;
  byId('other-paper').textContent = other ? other.title + ' · ' + other.entry + ' · ' + other.time + ' credited' : '';
  byId('other-detail').textContent = other?.detail || '';
  byId('time').textContent = data.time || (data.state === 'empty' ? '0h 0m 0s' : '—');
  const labels = {empty:'No paper selected', open:'Session stopped', running:'Recording session running', finalized:'Edition finalized', unavailable:'Status unavailable'};
  byId('status').textContent = labels[data.state];
  byId('detail').textContent = data.detail || (data.state === 'empty' && !other ? 'Start a session to choose your paper.' : '');
  const session = byId('session');
  session.dataset.action = running ? 'stop' : 'start';
  session.textContent = running ? 'Stop session' : finalized ? 'Start next session' : 'Start session';
  byId('retry').textContent = data.checking ? 'Refreshing…' : 'Refresh status';
  byId('checked').textContent = data.checking ? 'Checking session status…' : data.checkedAt ? 'Status checked at ' + data.checkedAt : '';
  byId('reload').hidden = !data.reloadWindow;
  for (const button of document.querySelectorAll('button[data-action]')) {
    const action = button.dataset.action;
    let enabled = true;
    if (['chainCurrent','finalize','status'].includes(action)) enabled = paper;
    if (action === 'chainCurrent') enabled = paper && data.entry.toLowerCase().endsWith('.tex');
    if (action === 'publish') button.hidden = !finalized;
    if (action === 'start' && other) enabled = false;
    if (action === 'refresh') enabled = !data.checking;
    button.disabled = data.busy || !enabled;
  }
});
vscode.postMessage('ready');
</script></body></html>`;
}

module.exports = {SessionSidebar};
