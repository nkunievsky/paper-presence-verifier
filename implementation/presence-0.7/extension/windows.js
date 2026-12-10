'use strict';
const vscode = require('vscode');
const path = require('node:path');

function belongsToPaper(editor, root) {
  if (!root || !editor || editor.document.uri.scheme !== 'file') return false;
  const relative = path.relative(root, editor.document.uri.fsPath);
  return !!relative && !path.isAbsolute(relative) && relative.split(path.sep).every(part =>
    part !== '..' && !part.startsWith('.') && part !== 'node_modules');
}

// Subscriptions exist only for the duration of a selected observation.
function collectWindow(root, deliver) {
  const subscriptions = [];
  const started = performance.now();
  let mask = 0, valid = true;
  const active = () => vscode.window.activeTextEditor;
  function record(bit, editor) {
    if (performance.now() - started < 5000 && vscode.window.state.focused && editor === active() && belongsToPaper(editor, root))
      mask |= 1 << bit;
  }
  valid = vscode.window.state.focused && belongsToPaper(active(), root);
  subscriptions.push(vscode.workspace.onDidChangeTextDocument(event => {
    if (event.contentChanges.length && active()?.document === event.document) record(0, active());
  }), vscode.window.onDidChangeTextEditorSelection(event => {
    if (event.kind === vscode.TextEditorSelectionChangeKind.Keyboard) record(1, event.textEditor);
    if (event.kind === vscode.TextEditorSelectionChangeKind.Mouse) record(2, event.textEditor);
  }), vscode.window.onDidChangeTextEditorVisibleRanges(event => record(3, event.textEditor)),
  vscode.window.onDidChangeActiveTextEditor(editor => {
    if (!belongsToPaper(editor, root)) valid = false;
    else record(4, editor);
  }), vscode.window.onDidChangeWindowState(state => { if (!state.focused) valid = false; }));
  function dispose() {
    clearTimeout(timer);
    for (const subscription of subscriptions.splice(0)) subscription.dispose();
  }
  const timer = setTimeout(() => {
    dispose();
    deliver(valid && performance.now() - started <= 5500 && vscode.window.state.focused ? mask : null);
  }, 5000);
  return dispose;
}
module.exports = {belongsToPaper, collectWindow};
