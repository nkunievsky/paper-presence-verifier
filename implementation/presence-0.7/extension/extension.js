'use strict';
const vscode = require('vscode');
const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const cp = require('child_process');
const os = require('node:os');
const crypto = require('node:crypto');
const {request, verifyCertificate} = require('./client');
const {belongsToPaper, collectWindow} = require('./windows');
const {SessionSidebar} = require('./sidebar');
const {collectActivity, activityModel} = require('./swell');
let stopWindow, sidebar, activity;
let ctx, service, launching, sessionId, timer, starting, heartbeating = false, badge;
function clearLocalSession() {
  activity?.dispose(); activity=null;
  stopWindow?.(); stopWindow = null;
  clearInterval(timer); timer = null;
  sessionId = null;
}
function formatTime(s) { return `${Math.floor(s / 3600)}h ${Math.floor(s % 3600 / 60)}m ${s % 60}s`; }
function trustedWorkspace() {
  if (!vscode.workspace.isTrusted) throw new Error('Use a trusted local workspace for this prototype');
  if (vscode.env.remoteName || !vscode.workspace.workspaceFolders?.length || vscode.workspace.workspaceFolders.some(f => f.uri.scheme !== 'file'))
    throw new Error('This prototype supports local desktop folders only');
}
// UI-only releases can reuse this exact registry build, including active sessions.
const registryRelease = '0.7.30';
function checkRegistryRelease(version) {
  if (version === registryRelease) return;
  const parts = /^\d+\.\d+\.\d+$/.test(version) ? version.split('.').map(Number) : [];
  const expected = registryRelease.split('.').map(Number);
  const firstDifference = parts.findIndex((part, i) => part !== expected[i]);
  const newer = firstDifference >= 0 && parts[firstDifference] > expected[firstDifference];
  const loaded = require('./package.json').version;
  const detail = newer
    ? 'Reload this VS Code window to load the installed extension update.'
    : 'Stop any recording in the old window, then restart the old registry or restart your computer before starting a new session.';
  throw Object.assign(new Error(`This window is running Paper Presence ${loaded} and needs registry ${registryRelease}. The running registry reports ${version ?? 'an unknown version'}. ${detail}`),
    {versionMismatch:true, reloadWindow:newer});
}
async function loadService() {
  const root = ctx.globalStorageUri.fsPath;
  const info = JSON.parse(await fsp.readFile(path.join(root, 'service.json'), 'utf8'));
  const keys = JSON.parse(await fsp.readFile(path.join(root, 'authority.json'), 'utf8'));
  const health = await request(info.url, keys.admin_token, '/health', undefined, 1500);
  if (health.registry_id !== keys.registry_id || info.registry_id !== keys.registry_id) throw new Error('Registry identity changed');
  checkRegistryRelease(health.version);
  const trust = JSON.parse(await fsp.readFile(path.join(root, 'trust.json'), 'utf8'));
  if (trust.registry_id !== keys.registry_id) throw new Error('Registry trust configuration mismatch');
  return {url: info.url, token: keys.admin_token, trust};
}
async function ensureService() {
  if (service) {
    try {
      const health = await request(service.url, service.token, '/health', undefined, 1000);
      if (health.version === registryRelease && health.registry_id === service.trust.registry_id) return service;
    } catch { /* Reconnect below. */ }
    service = null;
  }
  if (launching) return launching;
  launching = (async () => {
    try { service = await loadService(); return service; } catch (error) { if (error.versionMismatch) throw error; }
    await fsp.mkdir(ctx.globalStorageUri.fsPath, {recursive: true, mode: 0o700});
    const configured = vscode.workspace.getConfiguration('paperPresence').get('pythonPath');
    const developmentPython = path.resolve(ctx.extensionPath, '..', '.venv', 'bin', 'python');
    const python = configured || (fs.existsSync(developmentPython) ? developmentPython : 'python3');
    const bundled = path.join(ctx.extensionPath, 'backend', 'server.py');
    const backend = fs.existsSync(bundled) ? bundled : path.resolve(ctx.extensionPath, '..', 'backend', 'server.py');
    const logPath = path.join(ctx.globalStorageUri.fsPath, 'service.log');
    const log = fs.openSync(logPath, 'a', 0o600);
    const env = {...process.env, PYTHONDONTWRITEBYTECODE:'1', PAPER_PRESENCE_NODE:process.execPath};
    const tools = vscode.workspace.getConfiguration('paperPresence').get('continuityToolsPath');
    if (tools) env.PAPER_PRESENCE_TOOLS = tools;
    const child = cp.spawn(python, [backend, '--state-dir', ctx.globalStorageUri.fsPath], {detached:true, stdio:['ignore',log,log], env});
    fs.closeSync(log);
    let launchError = null;
    child.on('error', e => { launchError = e; });
    child.unref();
    for (let i = 0; i < 80; i++) {
      if (launchError) throw launchError;
      await new Promise(r => setTimeout(r, 250));
      try { service = await loadService(); return service; } catch (error) { if (error.versionMismatch) throw error; /* May still be loading OpenCV. */ }
    }
    throw new Error(`Registry did not start. Set paperPresence.pythonPath to the Python environment with requirements installed. Log: ${logPath}`);
  })();
  try { return await launching; } finally { launching = null; }
}
async function api(route, data) {
  const s = await ensureService();
  if (route === '/api/start' || route === '/api/finalize') {
    const name = 'camera-audit-key/' + s.trust.registry_id;
    let key = await ctx.secrets.get(name);
    if (!key && data?.camera_audit) {
      key = crypto.randomBytes(32).toString('hex');
      await ctx.secrets.store(name,key);
    }
    if (key) await request(s.url,s.token,'/api/camera-storage-key',{key});
  }
  const timeout = route === '/api/finalize' ? 0 : ['/api/link-finalized','/api/verify','/api/stop','/api/papers','/api/sync-stopped'].includes(route) ? 3600000 : undefined;
  try {
    return await request(s.url, s.token, route, data, timeout);
  } catch (error) {
    if (!data?.private_minutes || !['/api/start','/api/finalize'].includes(route) ||
        !error.message.includes('These earlier seconds have no timestamp checkpoints')) throw error;
    const useLegacy = 'Use this edition’s original evidence';
    const choice = await vscode.window.showWarningMessage(
      'This edition began before recording-time checkpoints were available. Its existing evidence can still be certified. A new edition can use private recording-time proofs.',
      {modal:true}, useLegacy);
    if (choice !== useLegacy) throw error;
    return request(s.url, s.token, route, {...data,private_minutes:false}, timeout);
  }
}
async function currentPaper() {
  trustedWorkspace();
  const paper = ctx.workspaceState.get('paper');
  if (!paper) throw new Error('Run “Proof of Work: Register Paper” first');
  const s = await ensureService();
  if (paper.registry_id !== s.trust.registry_id) throw new Error('This paper belongs to a different registry. Do not reset the registry to reuse time.');
  if (!vscode.workspace.workspaceFolders.some(f => path.resolve(f.uri.fsPath) === paper.root)) throw new Error('Open the workspace where this paper was registered');
  return paper;
}
async function registerPaper(folder, startingSession = false) {
  trustedWorkspace();
  folder = folder || (vscode.workspace.workspaceFolders.length === 1 ? vscode.workspace.workspaceFolders[0] : await vscode.window.showWorkspaceFolderPick());
  if (!folder) return;
  const selected = await vscode.window.showOpenDialog({defaultUri: folder.uri, canSelectMany: false, filters: {'Paper source': ['tex', 'md', 'txt']}, title: 'Choose the paper entry point'});
  if (!selected?.length) return;
  const root = path.resolve(folder.uri.fsPath);
  const entry = path.relative(root, selected[0].fsPath).split(path.sep).join('/');
  if (entry.startsWith('../') || path.isAbsolute(entry)) throw new Error('Choose an entry point inside the selected project');
  const title = await vscode.window.showInputBox({prompt: 'Name this paper. Its recorded time can finalize to one PDF.', value: path.basename(entry, path.extname(entry))});
  if (!title) return;
  await saveProject();
  return registerEntry(root, entry, title, {startingSession});
}
async function saveProject() {
  if (!await vscode.workspace.saveAll()) throw new Error('Save the manuscript and its included files, then try again.');
}
async function registerEntry(root, entry, title, {startingSession = false} = {}) {
  const work = await api('/api/register', {root, entry, title, shared:true});
  await ctx.workspaceState.update('paper', {...work, root});
  badge.text = '$(clock) Paper: 0s';
  if (!startingSession) vscode.window.showInformationMessage(`Registered “${title}”. Run Start Session to record presence.`);
  return work;
}
async function heartbeat() {
  if (!sessionId || heartbeating) return;
  const observedSession = sessionId;
  heartbeating = true;
  try {
    const paper = ctx.workspaceState.get('paper');
    const root = paper?.root;
    const bins=activity?.pending() || [];
    const status = await api('/api/context', {session_id: observedSession, activity_bins:bins, project_editor: belongsToPaper(vscode.window.activeTextEditor, root), focused: vscode.window.state.focused && vscode.workspace.isTrusted});
    if (sessionId !== observedSession) return;
    if (!activity && Number.isInteger(status.swell_origin)) activity=collectActivity(root,status.swell_origin);
    activity?.ack(bins);
    if (status.window_id) {
      stopWindow?.();
      const id = status.window_id;
      stopWindow = collectWindow(root, async mask => {
        if (observedSession !== sessionId) return;
        try { await api('/api/window', {session_id: observedSession, id, mask}); }
        catch { /* Expired or incomplete windows remain missing observations. */ }
      });
    }
    if (status.active && status.id === paper?.id && status.id === ctx.workspaceState.get('paper')?.id) {
      sidebar?.recordingUpdate(paperStatus(paper, status));
    }
    badge.text = `$(record) ${formatTime(status.credited_seconds)}`;
    const sample = status.latest_detection;
    if (sample && Date.now() / 1000 - sample.observed_at < 4) {
      badge.tooltip = `${sample.detection_reason}. ${sample.reason}. Click for status.`;
      if (!sample.present) badge.text = `$(debug-pause) ${formatTime(status.credited_seconds)} · ${!sample.face_present ? 'No face' : sample.focused ? 'Checking liveness' : 'Paused'}`;
    } else {
      badge.text = `$(clock) ${formatTime(status.credited_seconds)} · Waiting for camera`;
      badge.tooltip = 'No recent camera samples. Keep the camera page open. Click for status.';
    }
  } catch (e) {
    if (sessionId !== observedSession) return;
    if (e.statusCode === 400 && e.message === 'Session is stopped or camera link is invalid') {
      clearLocalSession();
      badge.text = '$(clock) Session ended';
      badge.tooltip = 'Run Proof of Work: Start Session to reopen the camera. Recorded time is saved.';
      return;
    }
    badge.text = '$(warning) Presence paused';
    badge.tooltip = e.message;
    // No fresh context means the registry stops issuing time within 2.5 seconds.
  } finally { heartbeating = false; }
}
async function startSession() {
  // Coalesce repeated clicks while a start/reconnect is in progress.
  if (starting) return starting;
  starting = startFreshSession();
  try { return await starting; } finally { starting = null; }
}
async function startFreshSession() {
  trustedWorkspace();
  const {sessions} = await api('/api/active');
  let paper = ctx.workspaceState.get('paper');
  const other = sessions.find(session => session.work_id !== paper?.id);
  if (other) {
    const recorded = await api('/api/status?work=' + encodeURIComponent(other.work_id));
    if (recorded.active) throw new Error(`Another paper is recording: ${recorded.title} (${recorded.entry}). Stop that session in its VS Code window before starting here.`);
  }
  if (sessions.length && !other) {
    paper = await currentPaper();
    clearLocalSession();
    for (const session of sessions)
      await api('/api/stop', {session_id:session.session_id, automatic:true});
  } else {
    clearLocalSession();
    const folders = vscode.workspace.workspaceFolders;
    const folder = folders.length === 1 ? folders[0] : await vscode.window.showWorkspaceFolderPick();
    if (!folder) return;
    const root = path.resolve(folder.uri.fsPath);
    const previous = paper?.root === root && paper.registry_id === (await ensureService()).trust.registry_id
      && (await api('/api/status?work=' + encodeURIComponent(paper.id))).state === 'finalized' ? paper : undefined;
    const papers = await api('/api/papers', {root});
    let choice;
    if (papers.length || previous) {
      choice = await vscode.window.showQuickPick([
        ...(previous ? [{label:'Continue ' + previous.title + ' as the next version', previous}] : []),
        ...papers.map(work => ({label:work.title, description:work.entry, detail:work.id, work})),
        {label:'Start a new paper…'}
      ], {title:'Start Session', placeHolder:'Choose a paper in this folder or start a new one'});
      if (!choice) return;
    }
    if (choice?.previous) {
      await saveProject();
      const work = await api('/api/continue', {work_id:previous.id});
      paper = {...work, root};
      await ctx.workspaceState.update('paper', paper);
    } else if (choice?.work) {
      const work = await api('/api/join', {root, work_id:choice.work.id});
      paper = {...work, root};
      await ctx.workspaceState.update('paper', paper);
    } else {
      paper = await registerPaper(folder, true);
      if (!paper) return;
    }
  }
  const cameraAudit = vscode.workspace.getConfiguration('paperPresence').get('timestampCameraAudit') === true;
  const result = await api('/api/start', {work_id: paper.id, engagement: true, activity_model:activityModel, private_minutes:!cameraAudit, camera_audit:cameraAudit});
  sessionId = result.session_id;
  await heartbeat();
  timer = setInterval(heartbeat, 1000);
  const s = await ensureService();
  const fragment = new URLSearchParams({session: sessionId, token: result.camera_token});
  if (!await vscode.env.openExternal(vscode.Uri.parse(`${s.url}/#${fragment}`)))
    throw new Error('The camera page could not be opened. Run Start Session to try again; recorded time is saved.');
  vscode.window.showInformationMessage('Enable the camera in the local page, then return to this VS Code project. Keep the camera page open.');
}
async function stopSession() {
  if (starting) { try { await starting; } catch { /* Clear local state even if starting failed. */ } }
  const localId = sessionId;
  const paperId = ctx.workspaceState.get('paper')?.id;
  const active = await api('/api/active');
  const matching = active.sessions.filter(s => s.session_id === localId || s.work_id === paperId);
  if (matching.length) {
    if (localId && activity) await heartbeat();
    const saved = await vscode.workspace.saveAll();
    for (const s of matching)
      await api('/api/stop', {session_id:s.session_id, capture_saved_source:saved});
    if (!saved) vscode.window.showWarningMessage('Recording stopped. Some edits could not be saved. Resume this paper to include those edits before certification.');
  }
  clearLocalSession();
  if (paperId && !active.sessions.length) await api('/api/sync-stopped', {work_id:paperId});
  badge.text = '$(clock) Presence stopped';
}
async function writeExclusive(file, bytes) {
  try { await fsp.writeFile(file, bytes, {flag: 'wx', mode: 0o600}); }
  catch (error) { if (error.code !== 'EEXIST' || !(await fsp.readFile(file)).equals(bytes)) throw error; }
}
function livenessLabel(counts) {
  if (!counts) return 'Passive liveness was not assessed.';
  const total = counts.passed + counts.rejected + counts.inconclusive;
  return `Passive liveness: ${counts.passed}/${total} windows passed, ${counts.rejected} rejected, ${counts.inconclusive} inconclusive.`;
}
function activityLabel(statement) {
  if (statement.team) {
    const t = statement.team.totals;
    const active = t.estimated_active_ms == null ? 'no modeled time' : `${(t.estimated_active_ms / 1000).toFixed(3)} estimated active person-seconds`;
    return `Team total: ${formatTime(t.recorded_seconds)} of person-time across ${t.contributor_devices} recording installations; ${active}.`;
  }
  if (statement.engagement?.modeled_seconds) {
    const estimate = (statement.engagement.estimated_active_ms / 60000).toFixed(2);
    return `Estimated active project time: ${estimate} min over ${statement.engagement.modeled_seconds}s of modeled presence (experimental).`;
  }
  const trials = statement.sampled_activity?.samples;
  if (trials?.length) return `Historical face and saved-edit checks: ${trials.filter(t => t.outcome === 'positive').length} positive out of ${trials.length} scheduled.`;
  return 'No modeled activity time for this edition.';
}
async function exportPaper(paper, open = true) {
  const artifact = await api(`/api/artifact?work=${encodeURIComponent(paper.id)}`);
  const pdf = Buffer.from(artifact.pdf, 'base64');
  verifyCertificate(artifact.certificate, pdf, (await ensureService()).trust);
  const directory = path.join(paper.root, '.presence-output', paper.id, artifact.certificate.payload.continuity?.base_certificate ? 'chained' : '');
  await fsp.mkdir(directory, {recursive: true, mode: 0o700});
  await writeExclusive(path.join(directory, 'paper.pdf'), pdf);
  await writeExclusive(path.join(directory, 'certificate.json'), Buffer.from(JSON.stringify(artifact.certificate, null, 2) + '\n'));
  await writeExclusive(path.join(directory, 'registry-public-key.json'), Buffer.from(JSON.stringify(artifact.trust, null, 2) + '\n'));
  if (artifact.certificate.payload.scoped_time && artifact.recording_credential) {
    await writeExclusive(path.join(directory, 'recording-credential.json'), Buffer.from(JSON.stringify(artifact.recording_credential, null, 2) + '\n'));
  }
  const archiveHash = artifact.certificate.payload.source_archive_sha256;
  const latexHash = artifact.certificate.payload.build_profile === 'pdflatex-v1' && archiveHash;
  let consolidated;
  if (archiveHash) {
    const source = await api('/api/source-archive?work=' + encodeURIComponent(paper.id));
    const bytes = Buffer.from(source.zip, 'base64');
    if (crypto.createHash('sha256').update(bytes).digest('hex') !== archiveHash) throw new Error('Source archive differs from the signed receipt.');
    await writeExclusive(path.join(directory, 'source.zip'), bytes);
    if (latexHash) {
      const saved = await pythonCommand('export_latex.py', [path.join(directory, 'source.zip'), latexHash, directory, '--entry=' + paper.entry]);
      consolidated = saved.consolidated;
      if (saved.consolidation_warning) vscode.window.showWarningMessage('Original sources saved. ' + saved.consolidation_warning);
    }
  }
  if (artifact.certificate.payload.visible_abstract) {
    const opening = await api('/api/abstract-opening?work=' + encodeURIComponent(paper.id));
    await writeExclusive(path.join(directory, 'observed-abstract.json'), Buffer.from(JSON.stringify(opening, null, 2) + '\n'));
  }
  if (open) {
    vscode.window.showInformationMessage(`Exported ${formatTime(artifact.certificate.payload.team?.totals.recorded_seconds ?? artifact.certificate.payload.credited_seconds)} allocated to this exact PDF. ${activityLabel(artifact.certificate.payload)} ${livenessLabel(artifact.certificate.payload.passive_liveness?.windows)}`);
    await openCertifiedPaper(paper, directory, artifact.certificate);
  }
  return {directory, latexHash, consolidated, certificate:artifact.certificate};
}
async function openCertifiedPaper(paper, directory, certificate) {
  const chain = certificate.payload.continuity;
  let pdf = path.join(directory, 'paper.pdf');
  if (certificate.payload.build_profile === 'pdflatex-v1') {
    const published = await pythonCommand('publication.py', [directory,'--state-dir',ctx.globalStorageUri.fsPath,
      `--entry-depth=${paper.entry.split('/').length - 1}`]);
    if (chain && !['author-footnote-v1', 'no-comment'].includes(chain.layout)) pdf = published.pdf;
    if (published.arxiv_warning) vscode.window.showWarningMessage('arXiv export: ' + published.arxiv_warning);
    if (published.arxiv) vscode.window.showInformationMessage('Local arXiv preview saved beside the exported PDF and certificate.', 'Show arXiv ZIP')
      .then(choice => choice && vscode.commands.executeCommand('revealFileInOS', vscode.Uri.file(published.arxiv.package)));
  }
  return vscode.commands.executeCommand('vscode.open', vscode.Uri.file(pdf));
}
async function openChangedDraft(paper) {
  const result = await vscode.window.withProgress({location: vscode.ProgressLocation.Notification, title: `Checking the saved project and building changes to ${paper.entry}`},
    () => api('/api/current-draft', {work_id:paper.id}));
  if (result.pdf === null) return false;
  const pdf = Buffer.from(result.pdf, 'base64');
  const hash = crypto.createHash('sha256').update(pdf).digest('hex');
  const folder = path.join(paper.root, '.presence-output', paper.id, 'drafts');
  await fsp.mkdir(folder, {recursive:true, mode:0o700});
  const target = path.join(folder, `current-draft-${hash.slice(0,16)}.pdf`);
  await writeExclusive(target, pdf);
  await vscode.commands.executeCommand('vscode.open', vscode.Uri.file(target));
  const choice = await vscode.window.showInformationMessage(
    `Built the saved ${paper.entry} as a draft. The previous time belongs to the certified edition. Register this version to record fresh time.`,
    'Register this version');
  if (choice === 'Register this version') await registerEntry(paper.root, paper.entry, paper.title);
  return true;
}
async function choosePdfComment(paper) {
  if (path.extname(paper.entry).toLowerCase() !== '.tex') return null;
  const {mode} = await vscode.window.withProgress({location:vscode.ProgressLocation.Notification,
    title:'Checking whether the manuscript prints a Paper Presence statement'},
    () => api('/api/comment-status', {work_id:paper.id}));
  if (mode === 'existing') return null;
  if (mode === 'omit') return 'omit';
  const add = 'Add comment', omit = 'Generate PDF without comment';
  const choice = await vscode.window.showInformationMessage(
    'This manuscript has no visible Paper Presence statement. Add one to the PDF?',
    {modal:true, detail:'The comment appears as an author footnote, or at the end if the title has no place for it. Either choice includes a signed certificate with the recorded time.'},
    add, omit);
  if (choice === add) return 'add';
  if (choice === omit) return 'omit';
}
async function finalizePaper(chainOnly = false) {
  const paper = await currentPaper();
  const status = await api(`/api/status?work=${encodeURIComponent(paper.id)}`);
  if (status.state === 'finalized') {
    await saveProject();
    if (await openChangedDraft(paper)) return;
  }
  const team = status.state === 'open' ? await api('/api/contribution-preview', {work_id:paper.id}) : {};
  if (team.participant) {
    if (chainOnly) throw new Error('Chain this version on the installation that created the shared paper.');
    await stopSession();
    vscode.window.showInformationMessage('Your recorded time is saved for this shared paper. Let the folder sync. The computer that created the paper builds its final PDF.');
    return;
  }
  const chain = await chooseVersionHistory(paper, status.state, chainOnly);
  if (chain === undefined) return;
  const options = await publicationOptions(paper, team);
  if (!options) return;
  await saveProject();
  const comment = await choosePdfComment(paper);
  if (comment === undefined) return;
  options.comment = comment;
  if (status.state === 'finalized') {
    // Storage selection may stay open while another editor saves a revision.
    if (await openChangedDraft(paper)) return;
    if (chain) {
      await vscode.window.withProgress({location:vscode.ProgressLocation.Notification, title:chain.github_repository ? 'Waiting for GitHub Actions and verifying continuity' : 'Verifying continuity and building the chained PDF'},
        () => api('/api/link-finalized', {work_id:paper.id, chain, comment_mode:comment}));
    }
  } else {
    if (sessionId) await heartbeat();
    if (sessionId || status.active) await stopSession();
    const title = chain?.github_repository ? 'Waiting for GitHub Actions and certifying the current PDF' : chain ? 'Verifying continuity and certifying the current PDF' : 'Building the PDF and certifying time. A new sampled audit includes an approximately ten-minute puzzle';
    await vscode.window.withProgress({location:vscode.ProgressLocation.Notification, title},
      () => api('/api/finalize', {work_id:paper.id, require_inline:comment !== 'omit', private_minutes:vscode.workspace.getConfiguration('paperPresence').get('timestampCameraAudit') !== true, comment_mode:comment, contribution_snapshot:team.snapshot, chain}));
  }
  badge.text = '$(check) Paper finalized';
  try { await publishCopy(paper, options); }
  catch (error) { throw new Error(`The allocation is finalized. ${error.message}. Run Publish PDF and Certificate to retry sharing this edition.`); }
}
async function showStatus() {
  const paper = await currentPaper();
  const status = await api(`/api/status?work=${encodeURIComponent(paper.id)}`);
  vscode.window.showInformationMessage(`${status.title}: ${formatTime(status.credited_seconds)} credited on this installation; ${livenessLabel(status.liveness_checks)} ${status.state}; ${status.active ? 'session active' : 'session stopped'}. Engagement probability: ${status.engagement_probability == null ? 'unavailable' : Math.round(100*status.engagement_probability)+'% (pilot)'}.`);
}
async function pythonCommand(script, args, directory = 'backend', input) {
  const development = path.resolve(ctx.extensionPath, '..', '.venv', 'bin', 'python');
  const python = vscode.workspace.getConfiguration('paperPresence').get('pythonPath') ||
    (fs.existsSync(development) ? development : 'python3');
  let entry = path.join(ctx.extensionPath, directory, script);
  if (!fs.existsSync(entry)) entry = path.resolve(ctx.extensionPath, '..', directory, script);
  const run = require('node:util').promisify(cp.execFile);
  try {
    const env = {...process.env, PAPER_PRESENCE_NODE:process.execPath};
    const tools = vscode.workspace.getConfiguration('paperPresence').get('continuityToolsPath');
    if (tools) env.PAPER_PRESENCE_TOOLS = tools;
    const task = run(python, [entry, ...args], {env, maxBuffer: 1024 * 1024, timeout: 3600000});
    if (input !== undefined) {
      // The subprocess can exit before reading stdin, for example on a missing dependency.
      task.child.stdin.on('error', () => {});
      task.child.stdin.end(input);
    }
    const result = await task;
    return JSON.parse(result.stdout);
  } catch (error) {
    throw new Error(error.stderr?.trim().split('\n').at(-1) || error.message);
  }
}
async function publicationOptions(paper, team = {}) {
  const latex = path.extname(paper.entry).toLowerCase() === '.tex';
  const author = latex ? undefined : await vscode.window.showInputBox({
    title: 'PDF proof comment · Author name', prompt: 'Who should be listed as the author of the PDF comment?',
    value: ctx.workspaceState.get('commentAuthor') || 'Authors',
    validateInput: s => s.trim() && s.length <= 120 && !/[\p{C}]/u.test(s) ? undefined : 'Enter a name (1–120 printable characters).'
  });
  if (!latex && !author?.trim()) return;
  const dest = await vscode.window.showQuickPick([
    {label:'Save beside the project', detail:'Create a share folder with the PDF and its certificate.', id:'project'},
    {label:'Link to a certificate on my website', detail:'Upload the exported certificate yourself, then paste its public HTTPS link.', id:'website'},
    {label:'Choose a local folder…', detail:'Save the pair in a new subfolder. Upload the two files together to any static host.', id:'folder'},
    {label:'Publish PDF and certificate to a GitHub repository', detail:'Push both files to the default branch. Readers need access to the repository.', id:'github'},
    {label:'Upload certificate to GitHub Gist', detail:'Anyone with the link can read the certificate. The PDF stays on this computer.', id:'gist'}
  ], {title:'Where should the proof be stored?', ignoreFocusOut:true,
    placeHolder:team.snapshot ? `Synced coauthor time: ${formatTime(team.other_seconds)} from ${team.other_devices} other installations. Include after everyone has stopped and synced.` : undefined});
  if (!dest) return;
  let folder;
  if (dest.id === 'folder') {
    const chosen = await vscode.window.showOpenDialog({title:'Choose a folder for the PDF and certificate', defaultUri:vscode.Uri.file(paper.root),
      canSelectFolders:true, canSelectFiles:false, canSelectMany:false});
    if (!chosen?.length) return;
    folder = chosen[0].fsPath;
  }
  let destination = dest.id;
  let githubAccount;
  if (destination === 'github' || destination === 'gist') {
    try {
      const setup = await vscode.window.withProgress({location:vscode.ProgressLocation.Notification, title:'Checking GitHub sign-in'},
        () => pythonCommand('github_publish.py', [destination]));
      githubAccount = setup.login;
    } catch (error) {
      const save = 'Save beside the project';
      if (await vscode.window.showErrorMessage(error.message, {modal:true}, save) !== save) return;
      destination = 'project';
    }
  }
  let repository;
  if (destination === 'github') {
    let previous = ctx.workspaceState.get('publicationRepository');
    if (previous === 'owner/repository') previous = undefined;
    while (!repository) {
      const input = await vscode.window.showInputBox({
        title:'Publish PDF and certificate to GitHub', prompt:`Paste the URL of an existing repository you can write to. Signed in as ${githubAccount}.`,
        placeHolder:'Paste your GitHub repository URL', value:previous, ignoreFocusOut:true,
        validateInput:s => /^(?:https:\/\/github\.com\/)?[A-Za-z0-9-]+\/[A-Za-z0-9_.-]+\/?$/.test(s.trim())
          ? undefined : 'Enter the full GitHub repository URL or its owner and name.'
      });
      if (!input) return;
      previous = input.trim();
      try {
        const checked = await vscode.window.withProgress({location:vscode.ProgressLocation.Notification, title:'Checking destination repository'},
          () => pythonCommand('github_publish.py', ['github', '--repository=' + previous]));
        repository = checked.repository;
      } catch (error) {
        const retry = 'Choose another repository', local = 'Save beside the project';
        const choice = await vscode.window.showErrorMessage(error.message, {modal:true}, retry, local);
        if (choice === retry) continue;
        if (choice !== local) return;
        destination = 'project';
        break;
      }
    }
    if (repository) await ctx.workspaceState.update('publicationRepository', repository);
  }
  if (author) await ctx.workspaceState.update('commentAuthor', author.trim());
  return {author:author?.trim(), destination, folder, repository};
}
async function publishCopy(paper, options) {
  const {directory, latexHash, consolidated} = await exportPaper(paper, false);
  const args = [directory, '--state-dir', ctx.globalStorageUri.fsPath, `--entry-depth=${paper.entry.split('/').length - 1}`];
  if (options.comment) args.push('--comment-mode=' + options.comment);
  if (options.author) args.push(`--author=${options.author}`);
  if (options.repository) args.push('--github-repository=' + options.repository);
  if (options.destination === 'gist') args.push('--publish-gist');
  if (options.destination === 'website') {
    const file = path.join(directory, 'certificate.json');
    await vscode.commands.executeCommand('revealFileInOS', vscode.Uri.file(file));
    const url = await vscode.window.showInputBox({
      title:'Link the paper to your hosted certificate',
      prompt:'Upload the selected certificate.json to your website, then paste its direct HTTPS URL.',
      placeHolder:'https://your-site.org/papers/your-paper/v1/certificate.json',
      ignoreFocusOut:true,
      validateInput: value => {
        try {
          const url = new URL(value.trim());
          if (url.protocol === 'https:' && !url.username && !url.password) return undefined;
        } catch { /* Show the expected format below. */ }
        return 'Enter the public HTTPS URL of the certificate file.';
      }
    });
    if (!url) {
      vscode.window.showInformationMessage('Your certificate is saved. Run Publish PDF and Certificate when its URL is ready.');
      return;
    }
    args.push(`--certificate-url=${url.trim()}`);
  }
  if (latexHash && ['website','gist'].includes(options.destination)) {
    const url = await vscode.window.showInputBox({title:'Certified PDF link for arXiv (optional)',
      prompt:'Paste a direct HTTPS link to this edition’s PDF. Leave blank to save a local arXiv preview.',
      ignoreFocusOut:true, validateInput:value => !value.trim() || /^https:\/\//i.test(value.trim()) ? undefined : 'Enter an HTTPS URL.'});
    if (url?.trim()) args.push('--hosted-pdf-url=' + url.trim());
  }
  const result = await vscode.window.withProgress({location:vscode.ProgressLocation.Notification, title:options.repository ? 'Publishing PDF and certificate to ' + options.repository : 'Preparing the PDF and verifying the certificate'},
    () => pythonCommand('publication.py', args));
  let target = result.pdf;
  let arxivPackage = result.arxiv?.package;
  const savedFolders = [path.dirname(result.pdf)];
  if (options.folder) {
    const dest = await fsp.mkdtemp(path.join(options.folder, 'paper-presence-'));
    await fsp.copyFile(result.certificate, path.join(dest, 'certificate.json'));
    target = path.join(dest, 'paper-with-proof.pdf');
    await fsp.copyFile(result.pdf, target);
    if (result.arxiv) {
      arxivPackage = path.join(dest, path.basename(result.arxiv.package));
      await fsp.copyFile(result.arxiv.package, arxivPackage);
      await fsp.copyFile(result.arxiv.preview, path.join(dest, path.basename(result.arxiv.preview)));
    }
    savedFolders.push(dest);
  }
  if (latexHash && !result.paper_url) await pythonCommand('export_latex.py', [path.join(directory, 'source.zip'), latexHash, ...savedFolders]);
  const earlierEdition = result.statement && !result.inline;
  const entry = path.join(paper.root, paper.entry);
  await vscode.commands.executeCommand('vscode.open', vscode.Uri.file(earlierEdition ? entry : target));
  if (result.arxiv_warning) vscode.window.showWarningMessage('PDF and certificate saved. arXiv export: ' + result.arxiv_warning);
  const buttons = ['Show files'];
  if (arxivPackage) buttons.push('Show arXiv ZIP');
  if (latexHash) buttons.push('Open saved LaTeX');
  if (result.paper_url) buttons.push('Open paper on GitHub');
  if (result.paper_url || options.destination === 'gist' || options.destination === 'website') buttons.push('Open online proof');
  if (result.statement) buttons.push('Copy LaTeX input');
  if (earlierEdition) buttons.push('Open certified PDF');
  const message = result.paper_url ? `Published the PDF and certificate to ${options.repository}.` : earlierEdition ? 'This paper was certified before it contained a proof link. Recompile the current manuscript to display that receipt in your macro. Use Copy LaTeX input if the preamble needs it.' : result.statement ? `Saved ${target}. The manuscript macro is available in ${result.statement}.` : `Saved PDF to ${target}`;
  const arxivNote = result.arxiv ? (result.arxiv.public_links ? ' arXiv submission ZIP ready.' :
    ' Local arXiv preview saved. For public links, publish both files to a public GitHub repository or provide their website URLs.') : '';
  const choice = await vscode.window.showInformationMessage(message + arxivNote, ...buttons);
  if (choice === 'Show arXiv ZIP') await vscode.commands.executeCommand('revealFileInOS', vscode.Uri.file(arxivPackage));
  if (choice === 'Open certified PDF') await vscode.commands.executeCommand('vscode.open', vscode.Uri.file(target));
  if (choice === 'Copy LaTeX input') {
    const relative = path.relative(path.dirname(path.join(paper.root, paper.entry)), result.statement).split(path.sep).join('/');
    await vscode.env.clipboard.writeText(`\\InputIfFileExists{${relative}}{}{\\providecommand{\\PaperPresenceStatement}{[Proof pending.]}}`);
  }
  if (choice === 'Show files') await vscode.commands.executeCommand('revealFileInOS', vscode.Uri.file(target));
  if (choice === 'Open saved LaTeX') await vscode.commands.executeCommand('vscode.open', vscode.Uri.file(consolidated || path.join(path.dirname(target), 'latex', paper.entry)));
  if (choice === 'Open paper on GitHub') await vscode.env.openExternal(vscode.Uri.parse(result.paper_url));
  if (choice === 'Open online proof') await vscode.env.openExternal(vscode.Uri.parse(result.url));
}
async function publishPaper() {
  const paper = await currentPaper();
  const status = await api('/api/status?work=' + encodeURIComponent(paper.id));
  if (status.state !== 'finalized') throw new Error('Run Build Final PDF and Allocate Time to certify this edition first.');
  const options = await publicationOptions(paper);
  if (!options) return;
  options.comment = await choosePdfComment(paper);
  if (options.comment !== undefined) await publishCopy(paper, options);
}
const sampledCertificateKind = 'paper-presence-sampled-time-certificate-v2';
const sampledExports = new Set();
async function exportSampledAudit() {
  const paper = await currentPaper();
  if (sampledExports.has(paper.id)) throw new Error('The sampled audit for this edition is already running.');
  sampledExports.add(paper.id);
  try {
    const {directory, certificate} = await exportPaper(paper, false);
    if (certificate.payload.scoped_time?.policy === 'private-utc-seconds-sampled-v3') {
      const action = await vscode.window.showInformationMessage('This edition already includes the sampled time audit in certificate.json.', 'Show certificate');
      if (action) await vscode.commands.executeCommand('revealFileInOS', vscode.Uri.file(path.join(directory, 'certificate.json')));
      return;
    }
    const destination = path.join(directory, 'certificate-with-time-audit.json');
    const result = await vscode.window.withProgress({
      location: vscode.ProgressLocation.Notification,
      title: 'Proving the sampled time audit (about ten minutes for a new puzzle, plus the sampled proofs)'
    }, () => pythonCommand('edition_audit.py', ['--state-dir', ctx.globalStorageUri.fsPath,
      path.join(directory, 'certificate.json'), destination], 'experiments/sampled_time'));
    const action = await vscode.window.showInformationMessage(
      `Audit puzzle verified. Checked ${result.sampled_seconds} of ${result.credited_seconds} newly credited seconds.`, 'Show certificate');
    if (action) await vscode.commands.executeCommand('revealFileInOS', vscode.Uri.file(destination));
  } finally {
    sampledExports.delete(paper.id);
  }
}
async function verifyPdf() {
  const pdf = await vscode.window.showOpenDialog({canSelectMany: false, filters: {PDF: ['pdf']}, title: 'Select the PDF to verify'});
  if (!pdf?.length) return;
  const cert = await vscode.window.showOpenDialog({canSelectMany: false, filters: {Certificate: ['json']}, title: 'Select certificate.json'});
  if (!cert?.length) return;
  const document = JSON.parse(await fsp.readFile(cert[0].fsPath, 'utf8'));
  const certificate = document.kind === sampledCertificateKind ? document.certificate : document;
  const {trust} = await api('/api/verify', {certificate});
  const args = [pdf[0].fsPath, cert[0].fsPath, '--trusted-registry-json', JSON.stringify(trust)];
  if (document.kind === sampledCertificateKind) args.push('--require-sampled-time-audit');
  const personalKey = path.join(ctx.globalStorageUri.fsPath, 'continuity-notary-public-key.txt');
  if (certificate.payload.continuity && fs.existsSync(personalKey)) args.push('--personal-notary-key-file', personalKey);
  const report = await pythonCommand('verify.py', args);
  const witness = report.continuity_witness === 'includes-personal-test' ? ' Continuity includes a personal-test witness.' :
    report.continuity_witness === 'independently-trusted' ? ' All continuity links have independently trusted witnesses.' : '';
  const currentWitness = report.current_witness_mode === 'github-actions' ? ' This edition used GitHub Actions.' : '';
  const history = report.version_history;
  const label = history.version > 1 ? `Version ${history.version}, ${formatTime(report.credited_seconds)} newly recorded, ${formatTime(history.recorded_seconds)} across its history.` : `${formatTime(report.team_totals?.recorded_seconds ?? report.credited_seconds)} recorded.`;
  vscode.window.showInformationMessage(`Verified ${report.document}: ${label}${report.sampled_time_audit ? ` Audit puzzle verified. Checked ${report.sampled_time_audit.sampled_seconds} sampled seconds.` : ''}${currentWitness}${witness} ${activityLabel(certificate.payload)} Finalizing installation: ${livenessLabel(report.passive_liveness?.windows)} ${report.passive_liveness?.screened_seconds ?? 0}s credited under the liveness policy.`);

}
async function chooseFile(title, filters) {
  return (await vscode.window.showOpenDialog({title,filters,canSelectMany:false,canSelectFolders:false}))?.[0]?.fsPath;
}
async function verifyContinuity() {
  trustedWorkspace();
  const files = [];
  for (const title of ['Continuity attachment', 'Earlier edition certificate', 'Current edition certificate',
                       'Trusted issuer key for the earlier edition', 'Trusted issuer key for the current edition']) {
    const file = await chooseFile(title, {JSON:['json']});
    if (!file) return;
    files.push(file);
  }
  const [attachment, earlier, current, earlierKey, currentKey] = files;
  const proof = JSON.parse(await fsp.readFile(attachment, 'utf8'));
  const witness = proof.github_witness ? {github:true} : await chooseWitness(true);
  if (!witness) return;
  const result = await vscode.window.withProgress({location:vscode.ProgressLocation.Notification,title:'Verifying the continuity proof'},
    () => pythonCommand('compare.py', ['verify','--attachment',attachment,'--certificates',earlier,current,
      '--issuer-trust',earlierKey,currentKey,...(witness.github ? ['--github-witness'] : ['--notary-key',witness.notary_key])], 'continuity'));
  vscode.window.showInformationMessage(`Verified a positive continuity judgment from ${result.provider}, model ${result.returned_model}. Witness: ${witness.github ? 'GitHub Actions' : witness.local_notary ? 'personal test' : 'independently trusted notary'}.`);
}
const {providers, listModels} = require("./modelCatalog");

async function certifiedEditions() {
  const editions = [];
  for (const folder of vscode.workspace.workspaceFolders) {
    const output = path.join(folder.uri.fsPath, '.presence-output');
    let entries;
    try { entries = await fsp.readdir(output, {withFileTypes:true}); }
    catch (error) { if (error.code === 'ENOENT') continue; throw error; }
    for (const entry of entries.filter(item => item.isDirectory())) {
      const file = path.join(output, entry.name, 'certificate.json');
      let payload;
      try { ({payload} = JSON.parse(await fsp.readFile(file, 'utf8'))); }
      catch (error) { if (error.code === 'ENOENT' || error instanceof SyntaxError) continue; throw error; }
      if (payload?.build_profile !== 'pdflatex-v1' || !Number.isFinite(payload.finalized_at)) continue;
      editions.push({label:new Date(payload.finalized_at * 1000).toLocaleString(),
        description:formatTime(payload.team?.totals?.recorded_seconds ?? payload.credited_seconds),
        detail:folder.name + ' · ' + entry.name, file, time:payload.finalized_at});
    }
  }
  return editions.sort((a,b) => a.time - b.time);
}
async function pickEdition(editions, title) {
  if (editions.length) {
    const choice = await vscode.window.showQuickPick([...editions, {label:'Browse for a certificate…'}], {title});
    if (!choice || choice.file) return choice?.file;
  }
  return chooseFile(title, {Certificate:['json']});
}
async function chooseJudge() {
  const vendor = await vscode.window.showQuickPick(providers, {title:'Bind versions · Choose a provider',
    placeHolder:'The selected provider will receive both consolidated LaTeX manuscripts.'});
  if (!vendor) return;
  const key = (await vscode.window.showInputBox({title:vendor.label + ' API key',
    prompt:'Used to list your available models and run the selected comparison.',
    password:true, ignoreFocusOut:true,
    validateInput:value => /^[A-Za-z0-9._=+/-]+$/.test(value.trim()) ? undefined : 'Enter a valid API key.'}))?.trim();
  if (!key) return;
  const models = await vscode.window.withProgress({location:vscode.ProgressLocation.Notification, title:'Loading models from ' + vendor.label},
    () => listModels(vendor, key));
  if (!models.length) throw new Error('No eligible text models appeared in this account’s catalog. Choose another provider or API key.');
  const judge = await vscode.window.showQuickPick(models, {title:'Bind versions · Choose a model',
    placeHolder:'Continuity requires structured output at temperature 0.', matchOnDescription:true, ignoreFocusOut:true});
  if (judge) return {judge, key};
}
async function openTrustedNotaries() {
  const folder = path.join(os.homedir(), '.paper-presence');
  const file = path.join(folder, 'trusted-notaries.json');
  await fsp.mkdir(folder, {recursive:true, mode:0o700});
  try { await fsp.writeFile(file, '{}\n', {flag:'wx', mode:0o600}); }
  catch (err) { if (err.code !== 'EEXIST') throw err; }
  await vscode.window.showTextDocument(await vscode.workspace.openTextDocument(file));
  vscode.window.showInformationMessage('Add each operator name as a JSON property with its independently obtained 64-digit Ed25519 public key as the value. Save before chaining.');
}
async function githubWitnessRepository() {
  let name = ctx.globalState.get('witnessRepositoryName') || 'paper-presence-witness';
  while (true) {
    let info = await pythonCommand('github_witness.py', ['--name',name], 'continuity');
    if (info.status === 'occupied') {
      name = await vscode.window.showInputBox({title:'Choose a different witness repository name',
        prompt:info.repository + ' is already in use.', value:name + '-actions',
        validateInput:value => /^[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}$/.test(value) ? undefined : 'Enter a repository name.'});
      if (!name) return;
      continue;
    }
    if (info.status !== 'ready') {
      const action = info.status === 'missing' ? 'Create witness repository' : 'Install witness workflow';
      const ok = await vscode.window.showInformationMessage(action + ' in ' + info.repository + '?',
        {modal:true, detail:'The repository and Actions run history will be public. Only the witness launcher and verification evidence go to GitHub. Your manuscript goes directly to your chosen AI provider.'}, action);
      if (ok !== action) return;
      info = await vscode.window.withProgress({location:vscode.ProgressLocation.Notification,title:'Setting up the GitHub witness'},
        () => pythonCommand('github_witness.py', ['--name',name,'--create'], 'continuity'));
      if (info.status !== 'ready') throw new Error('The repository changed during setup. Choose the GitHub witness again.');
    }
    await ctx.globalState.update('witnessRepositoryName', name);
    return {github_repository:info.repository};
  }
}
async function chooseWitness(verificationOnly = false) {
  const witness = await vscode.window.showQuickPick([
    {label:'This computer', description:'Personal test · you control the notary', local:true},
    ...(verificationOnly ? [] : [{label:'GitHub Actions', description:'Independent witness on a GitHub-hosted runner', github:true}]),
    {label:'Independent notary', description:'Use a designated witness and its trusted public key'}
  ], {title:verificationOnly ? 'Verify continuity · Choose the witness' : 'Bind versions · Choose the witness'});
  if (!witness) return;
  if (witness.github) return githubWitnessRepository();
  if (witness.local) {
    if (!verificationOnly) return {local_notary:true};
    const file = path.join(ctx.globalStorageUri.fsPath, 'continuity-notary-public-key.txt');
    if (!fs.existsSync(file)) throw new Error('No personal witness has been created on this installation.');
    return {local_notary:true, notary_key:(await fsp.readFile(file, 'utf8')).trim()};
  }
  const pins = await pythonCommand('notary_trust.py', []);
  const pick = await vscode.window.showQuickPick([
    ...Object.entries(pins).map(([label,key]) => ({label, description:key, key})),
    {label:'Edit trusted notary list…'}
  ], {title:'Choose an independently trusted notary', placeHolder:'Use a key obtained directly from the operator.'});
  if (!pick) return;
  if (!pick.key) { await openTrustedNotaries(); return; }
  if (verificationOnly) return {notary_key:pick.key};
  const address = await vscode.window.showInputBox({title:'Connection address for ' + pick.label, value:'127.0.0.1:7047',
    prompt:'Enter the server or local SSH tunnel address. Its signature must match the configured key.'});
  if (!address?.trim()) return;
  return {notary:address.trim(),notary_key:pick.key};
}
async function chooseVersionHistory(paper, state, chainOnly) {
  if (path.extname(paper.entry).toLowerCase() !== '.tex') {
    if (chainOnly) throw new Error('Version chaining requires a LaTeX paper.');
    return null;
  }
  const editions = await api('/api/editions', {work_id:paper.id});
  if (!editions.length) {
    if (chainOnly) throw new Error('No earlier certified LaTeX edition is available to chain. Use Create PDF and allocate time for a first edition.');
    return null;
  }
  const finalized = state === 'finalized';
  if (finalized) {
    const {certificate} = await api('/api/artifact?work=' + encodeURIComponent(paper.id));
    if (certificate.payload.continuity || certificate.payload.history?.length) {
      if (chainOnly) throw new Error('This edition already has a certified version history.');
      return null;
    }
  }
  const choices = [
    ...(chainOnly ? [] : [{label:finalized ? 'Keep the existing certificate' : 'Certify only the time recorded for this version'}]),
    ...editions.map(e => ({label:'Carry forward time from ' + e.title,
      description:new Date(e.time*1000).toLocaleString(), detail:e.id, edition:e}))
  ];
  const choice = await vscode.window.showQuickPick(choices, {
    title:'Build final PDF · Include time from an earlier edition?',
    placeHolder:'Choose an earlier edition to verify continuity and include its certified history.', ignoreFocusOut:true});
  if (!choice) return;
  if (!choice.edition) return null;
  const parent = choice.edition;
  let attachment;
  if (finalized && !parent.has_history) {
    const file = path.join(paper.root,'.presence-output',paper.id,'continuity.json');
    try {
      const proof = JSON.parse(await fsp.readFile(file,'utf8'));
      if (proof.policy === "paper-presence/latex-continuity/2" && proof.editions?.[0]?.certificate_sha256 === parent.certificate_sha256) attachment = proof;
    } catch (e) { if (e.code !== 'ENOENT') throw e; }
  }
  const witness = await chooseWitness();
  if (!witness) return;
  let evaluation;
  if (attachment && attachment.github_witness?.repository === witness.github_repository) {
    evaluation = {provider:attachment.session.body.provider, model:attachment.model, attachment};
  } else {
    const auth = await chooseJudge();
    if (!auth) return;
    evaluation = {provider:auth.judge.provider, model:auth.judge.model, api_key:auth.key};
  }
  return {parent:parent.id, ...evaluation, ...witness};
}
async function proveContinuity() {
  trustedWorkspace();
  const auth = await chooseJudge();
  if (!auth) return;
  const {judge,key} = auth;
  const editions = await certifiedEditions();
  const earlier = await pickEdition(editions, 'Bind versions · Choose the earlier edition');
  if (!earlier) return;
  const current = await pickEdition(editions.filter(item => item.file !== earlier).reverse(), 'Bind versions · Choose the newer edition');
  if (!current) return;
  const witness = await chooseWitness();
  if (!witness) return;
  const notaryArgs = witness.github_repository ? ['--github-repository',witness.github_repository] : witness.local_notary ? ['--local-notary'] : ['--notary',witness.notary,'--notary-key',witness.notary_key];
  const target = await vscode.window.showSaveDialog({title:'Save continuity proof attachment',
    defaultUri:vscode.Uri.file(path.join(path.dirname(current),'continuity.json')), filters:{Proof:['json']}});
  if (!target) return;
  const state = ctx.globalStorageUri.fsPath;
  const result = await vscode.window.withProgress({location:vscode.ProgressLocation.Notification,title:'Binding editions with ' + judge.label},
    () => pythonCommand('compare.py', ['prove','--states',state,state,'--certificates',earlier,current,
      '--provider',judge.provider,'--model',judge.model,'--api-key-stdin',...notaryArgs,'--attachment',target.fsPath], 'continuity', key.trim()));
  vscode.window.showInformationMessage(`Bound the two editions with ${result.returned_model}. Proof saved to ${result.attachment}.`);
}
async function copyLatexPreamble() {
  await vscode.env.clipboard.writeText(String.raw`\providecommand{\PaperPresenceStatement}{Certified time pending.}`);
  vscode.window.showInformationMessage(String.raw`Copied the LaTeX definition. Paste it once before \begin{document}.`);
}
async function copyLatexStatement() {
  await vscode.env.clipboard.writeText(String.raw`\PaperPresenceStatement{}`);
  vscode.window.showInformationMessage('Copied the LaTeX time statement. Paste it in the paper body or inside an author footnote.');
}
function recordingDetail(status) {
  const sample = status.latest_detection;
  if (!sample || Date.now() / 1000 - sample.observed_at >= 4) return 'Waiting for camera samples';
  if (!sample.focused) return (sample.face_present ? 'Face detected. ' : '') + 'Return to the VS Code window recording this paper to earn time.';
  return sample.reason;
}
function paperStatus(paper, status) {
  return {
    state:status.active ? 'running' : status.state, title:status.title,
    entry:status.entry, folder:path.basename(paper.root), time:formatTime(status.credited_seconds),
    detail:(status.timestamp_excluded_seconds ? formatTime(status.timestamp_excluded_seconds)+' excluded after missed timestamp confirmation. ' : '') + (status.active ? recordingDetail(status) + (status.activity_model===activityModel ? (status.engagement_probability==null ? ' · Editor activity awaits a complete 30s window' : ' · Editor activity (filtered, event proxies): '+Math.round(100*status.engagement_probability)+'%') : '') : '')
  };
}
async function sidebarState(manual = false) {
  trustedWorkspace();
  const paper = ctx.workspaceState.get('paper');
  if (!paper && !manual && !fs.existsSync(path.join(ctx.globalStorageUri.fsPath, 'service.json'))) return {state:'empty'};
  let model = {state:'empty'};
  if (paper) {
    await currentPaper();
    const status = await api('/api/status?work=' + encodeURIComponent(paper.id));
    model = paperStatus(paper, status);
    if (status.active) return model;
  }
  const active = await api('/api/active');
  const other = active.sessions.find(session => session.work_id !== paper?.id);
  if (other) {
    const status = await api('/api/status?work=' + encodeURIComponent(other.work_id));
    if (status.active) model.otherRecording = {
      title:status.title, entry:status.entry, time:formatTime(status.credited_seconds), detail:recordingDetail(status)
    };
  }
  return model;
}
function activate(context) {
  ctx = context;
  badge = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 10);
  badge.text = '$(clock) Paper Presence'; badge.command = 'paperPresence.status'; badge.show();
  context.subscriptions.push(badge, vscode.window.onDidChangeWindowState(() => { heartbeat(); }));
  sidebar = new SessionSidebar(sidebarState);
  context.subscriptions.push(sidebar, vscode.window.registerWebviewViewProvider('paperPresence.session', sidebar));
  const commands = {register: registerPaper, start: startSession, stop: stopSession, finalize: finalizePaper,
    exportSampledAudit, export: async () => exportPaper(await currentPaper()), status: showStatus, verify: verifyPdf, publish: publishPaper,
    chainCurrent:() => finalizePaper(true), continuity: proveContinuity, verifyContinuity, openTrustedNotaries, copyLatexPreamble, copyLatexStatement};
  for (const [name, fn] of Object.entries(commands)) context.subscriptions.push(vscode.commands.registerCommand(`paperPresence.${name}`, async () => {
    try { return await fn(); } catch (e) {
      if (e.reloadWindow) {
        const choice = await vscode.window.showErrorMessage(e.message, 'Reload window');
        if (choice === 'Reload window') await vscode.commands.executeCommand('workbench.action.reloadWindow');
      } else vscode.window.showErrorMessage(e.message);
    }
    finally { sidebar.refresh(); }
  }));
}
async function deactivate() {
  activity?.dispose();
  clearInterval(timer);
  if (sessionId && service) {
    try { await request(service.url, service.token, '/api/stop', {session_id: sessionId, automatic:true}, 2000); } catch { /* Context expires automatically. */ }
  }
}
module.exports = {activate, deactivate};

