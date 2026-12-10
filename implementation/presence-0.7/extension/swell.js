'use strict';
const vscode = require('vscode');
const {belongsToPaper} = require('./windows');
const activityModel = 'swell-joint-pln-30s-5pct-editor-proxy-v1';

function collectActivity(root, origin) {
  const width = 30000, start = origin*1000;
  const now = () => Date.now();
  const eligible = () => vscode.window.state.focused && belongsToPaper(vscode.window.activeTextEditor,root);
  let previous = now(), monotonic = performance.now(), focused = eligible();
  let index = Math.floor((previous-start)/width), valid = focused && previous<=start;
  let counts = [0,0,0,0], queue = [];
  function tick() {
    const t = now(), m = performance.now(), current = Math.floor((t-start)/width);
    const observed = t>=previous && m-monotonic<=2500 && Math.abs(t-previous-(m-monotonic))<=500;
    if (!observed) valid=false;
    if (current!==index) {
      if (valid && index>=0 && current===index+1) queue.push([index,counts]);
      valid=observed && focused && current===index+1;
      counts=[0,0,0,0]; index=current;
    }
    previous=t; monotonic=m;
    focused=eligible();
    if (!focused) valid=false;
    queue=queue.filter(([bin])=>t-start-(bin+1)*width<=7500);
  }
  function add(editor,channel) {
    tick();
    if (index>=0 && valid && editor===vscode.window.activeTextEditor) {
      counts[channel]=Math.min(40,counts[channel]+1);
    }
  }
  const listeners = [
    vscode.workspace.onDidChangeTextDocument(e=>{
      const editor=vscode.window.activeTextEditor;
      if (editor && e.document===editor.document && e.contentChanges.length) add(editor,0);
    }),
    vscode.window.onDidChangeTextEditorSelection(e=>{
      if (e.kind===vscode.TextEditorSelectionChangeKind.Mouse) {
        add(e.textEditor,e.selections.some(s=>!s.isEmpty) ? 3 : 1);
      }
    }),
    vscode.window.onDidChangeTextEditorVisibleRanges(e=>add(e.textEditor,2)),
    vscode.window.onDidChangeActiveTextEditor(tick),
    vscode.window.onDidChangeWindowState(tick)
  ];
  const timer=setInterval(tick,500);
  return {
    pending(){tick();return queue.slice();},
    ack(sent){queue=queue.filter(row=>!sent.includes(row));},
    dispose(){clearInterval(timer);for (const listener of listeners) listener.dispose();}
  };
}
module.exports={collectActivity,activityModel};
