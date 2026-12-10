'use strict';

const fs = require('node:fs');
const path = require('node:path');
const packaged = path.join(__dirname,'continuity','temperature-zero-v2.json');
const patterns = require(fs.existsSync(packaged) ? packaged : '../continuity/temperature-zero-v2.json');
const providers = [
  {label:'Google Gemini', provider:'gemini', url:'https://generativelanguage.googleapis.com/v1beta/models'},
  {label:'OpenAI', provider:'openai', url:'https://api.openai.com/v1/models'},
  {label:'Anthropic Claude', provider:'claude', url:'https://api.anthropic.com/v1/models'}
];

function candidate(provider, row) {
  const model = provider === 'gemini' ? row.name?.replace(/^models\//, '') : row.id;
  if (typeof model !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,100}$/.test(model)) return;
  if (!new RegExp(patterns[provider]).test(model)) return;
  if (provider === 'gemini' && !row.supportedGenerationMethods?.includes('generateContent')) return;
  if (provider === 'claude' && (row.capabilities?.structured_outputs?.supported === false || row.lifecycle === 'retired')) return;
  return {label:row.displayName || row.display_name || model, model, provider, description:model};
}

async function listModels(vendor, key, fetchPage = fetch) {
  const {provider, url} = vendor;
  const headers = provider === 'gemini' ? {'x-goog-api-key':key} : provider === 'openai'
    ? {Authorization:'Bearer ' + key} : {'x-api-key':key, 'anthropic-version':'2023-06-01'};
  const endpoint = new URL(url);
  if (provider === 'gemini') endpoint.searchParams.set('pageSize','100');
  if (provider === 'claude') endpoint.searchParams.set('limit','100');
  const models = new Map(), seen = new Set();
  for (;;) {
    const response = await fetchPage(endpoint, {headers, redirect:'error', signal:AbortSignal.timeout(15000)});
    if (!response.ok) throw new Error('Model list request returned HTTP ' + response.status + '. Check the API key and provider access.');
    const page = await response.json();
    for (const row of provider === 'gemini' ? page.models : page.data) {
      const item = candidate(provider, row);
      if (item) models.set(item.model, item);
    }
    const token = provider === 'gemini' ? page.nextPageToken : provider === 'claude' && page.has_more ? page.last_id : null;
    if (!token) break;
    if (seen.has(token)) throw new Error('The provider repeated a model catalog page.');
    seen.add(token);
    endpoint.searchParams.set(provider === 'gemini' ? 'pageToken' : 'after_id', token);
  }
  return [...models.values()].sort((a,b) => b.model.localeCompare(a.model,'en',{numeric:true}));
}

module.exports = {providers, listModels};
