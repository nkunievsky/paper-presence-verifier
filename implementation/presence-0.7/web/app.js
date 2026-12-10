'use strict';
const hash = new URLSearchParams(location.hash.slice(1));
const session = hash.get('session');
const token = hash.get('token');
history.replaceState(null, '', location.pathname);
const video = document.querySelector('#video');
const start = document.querySelector('#start');
const pause = document.querySelector('#pause');
const message = document.querySelector('#message');
const indicator = document.querySelector('#indicator');
let stream = null, timer = null, running = false, nonce = null;
const canvas = document.createElement('canvas');
canvas.width = 640; canvas.height = 480;
async function api(route, data = {}) {
  const response = await fetch(`/api/camera/${route}`, {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({session_id: session, token, ...data})});
  const body = await response.json();
  if (!response.ok) throw new Error(body.error || 'Camera service unavailable');
  if (route === 'challenge') document.querySelector('#audit-note').hidden = !body.timestamp_camera_audit;
  return body;
}
function timeLabel(seconds) {
  return seconds >= 3600 ? `${Math.floor(seconds / 3600)}h ${Math.floor(seconds % 3600 / 60)}m` :
    seconds >= 60 ? `${Math.floor(seconds / 60)}m ${seconds % 60}s` : `${seconds}s`;
}
async function tick() {
  if (!running) return;
  let nextSample = 1000;
  try {
    if (video.readyState < 2) { timer = setTimeout(tick, 500); return; }
    // Camera requests are preferences: a device may return widescreen/portrait.
    // Preserve the actual frame's proportions when sending it to the detector.
    const scale = Math.min(640 / video.videoWidth, 480 / video.videoHeight);
    canvas.width = Math.round(video.videoWidth * scale);
    canvas.height = Math.round(video.videoHeight * scale);
    canvas.getContext('2d').drawImage(video, 0, 0, canvas.width, canvas.height);
    const jpeg = canvas.toDataURL('image/jpeg', 0.7).split(',')[1];
    const result = await api('frame', {jpeg, nonce});
    if (!running) return;
    nonce = result.nonce;
    document.querySelector('#duration').textContent = timeLabel(result.credited_seconds);
    nextSample = result.next_sample_ms;
    document.querySelector('#liveness').textContent = result.focused ? result.liveness_reason : 'Waiting for project focus';
    indicator.textContent = result.present ? 'Liveness check passed · recording' :
      result.face_present ? 'Face detected · time paused' : result.detection_reason;
    document.querySelector('#detection').textContent = result.detection_reason;
    document.querySelector('#focus').textContent = result.focused ? 'Project active in VS Code' : 'Time paused · return to VS Code';
    message.textContent = result.reason;
  } catch (error) {
    message.textContent = error.message;
    try { nonce = (await api('challenge')).nonce; }
    catch { await stopCamera(); return; }
  }
  if (running) timer = setTimeout(tick, nextSample);
}
async function stopCamera() {
  running = false;
  clearTimeout(timer);
  if (stream) stream.getTracks().forEach(track => track.stop());
  stream = null; video.srcObject = null;
  start.disabled = !session || !token; pause.disabled = true;
  indicator.textContent = 'Camera off';
  document.querySelector('#detection').textContent = 'Camera off';
  document.querySelector('#liveness').textContent = 'Camera off';
  document.querySelector('#focus').textContent = 'Time paused';
  try { await api('pause'); } catch { /* A stopped session already cannot accrue time. */ }
}
start.addEventListener('click', async () => {
  start.disabled = true;
  try {
    const result = await api('challenge');
    nonce = result.nonce;
    document.querySelector('#paper').textContent = result.status.title;
    stream = await navigator.mediaDevices.getUserMedia({video: {width: {ideal: 640}, height: {ideal: 480}, resizeMode: 'none'}, audio: false});
    video.srcObject = stream;
    await video.play();
    nonce = (await api('challenge')).nonce;
    running = true; pause.disabled = false;
    message.textContent = 'Return to your paper in VS Code. Keep this camera page open.';
    tick();
  } catch (error) { message.textContent = error.message; await stopCamera(); }
});
pause.addEventListener('click', async () => { await stopCamera(); message.textContent = 'Paused. No additional time is being credited.'; });
window.addEventListener('pagehide', () => { running = false; if (stream) stream.getTracks().forEach(t => t.stop()); });
if (!session || !token) { start.disabled = true; message.textContent = 'Use “Proof of Work: Start Session” in VS Code to open a fresh camera link.'; }
else { api('challenge').then(r => { document.querySelector('#paper').textContent = r.status.title; document.querySelector('#duration').textContent = timeLabel(r.status.credited_seconds); }).catch(e => { message.textContent = e.message; start.disabled = true; }); }
