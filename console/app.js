import { notes, starters, executeSample, loadSaved } from './model.mjs';
const $ = selector => document.querySelector(selector);
const $$ = selector => [...document.querySelectorAll(selector)];
const state = {page:'query', starter:'records', view:'table', rows:null, busy:false, saved:[], revision:0};
try { state.saved = loadSaved(localStorage.getItem('moirai.console.saved.v1')); } catch {}
const escape = value => String(value).replace(/[&<>"']/g, character => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[character]));
let toastTimer;
function toast(message, undo) { $('#toast').textContent=message; if(undo){const button=document.createElement('button');button.textContent='Undo';button.onclick=()=>{undo();$('#toast').classList.remove('visible');};$('#toast').append(button);} $('#toast').classList.add('visible'); clearTimeout(toastTimer); toastTimer=setTimeout(()=>$('#toast').classList.remove('visible'),3500); }
function dialog(content) { $('#modal-content').innerHTML=content; if (!$('#modal').open) $('#modal').showModal(); }
function closeDialog() { $('#modal').close(); }
$('#modal').addEventListener('click', event => { if (event.target === $('#modal')) { const rect=event.target.getBoundingClientRect(); if(event.clientX<rect.left||event.clientX>rect.right||event.clientY<rect.top||event.clientY>rect.bottom) closeDialog(); }});
function guide() { closeDialog(); startWalkthrough(); }
function reference() { dialog(`<div class="eyebrow">SAMPLE QUERY GUIDE</div><h2>A few useful questions.</h2><p>The browser preview implements a small, read-only set of examples. It is not the complete Moirai query engine.</p><div class="command-list"><button data-example="all">Browse the notes<br><code>SELECT * FROM notes LIMIT 6</code></button><button data-example="filter">Focus on research<br><code>SELECT * FROM notes WHERE category = 'Research'</code></button><button data-example="graph">Follow a note’s outgoing links<br><code>NEIGHBORS 'note:001'</code></button><button data-example="vector">Compare sample embeddings<br><code>SIMILAR 'note:001' TOP 5</code></button></div><p>Filters support exact matches on category, author, or id. Vector examples compute cosine similarity from fixed sample vectors; no embeddings are generated.</p>`);
const examples={all:starters.records.query,filter:"SELECT * FROM notes\nWHERE category = 'Research'\nLIMIT 6",graph:starters.connections.query,vector:starters.similar.query};
$$('[data-example]').forEach(button=>button.onclick=()=>{const key=button.dataset.example; closeDialog();chooseStarter(key==='graph'?'connections':key==='vector'?'similar':'records');$('#query').value=examples[key];$('#query').focus();}); }
function about() { dialog(`<div class="eyebrow">LOCAL CONSOLE PREVIEW</div><h2>A safe space to explore.</h2><p>This interface currently runs entirely in your browser with eight fictional notes, sample relationships, and fixed sample embeddings.</p><p>It does not connect to a live instance, report service health, change permissions, or operate backups. Live access still needs an authenticated backend integration.</p><p>Only queries you explicitly save are stored locally in this browser. Avoid saving credentials or sensitive text on a shared computer.</p><button class="button primary" id="about-done">Got it</button>`);$('#about-done').onclick=closeDialog; }
function commands() { dialog(`<div class="eyebrow">QUICK ACTIONS</div><h2>Where would you like to go?</h2><div class="command-list"><button data-command="run">▶ Run current query <kbd>⌘ Enter</kbd></button><button data-command="new">＋ Start a new query</button><button data-command="saved">◇ Open saved queries</button><button data-command="guide">↗ Open sample query guide</button></div><p>Use Tab to move between actions. Press Escape to close.</p>`); $$('[data-command]').forEach(button=>button.onclick=()=>{closeDialog();({run:runQuery,new:newQuery,saved:()=>navigate('saved'),guide:reference})[button.dataset.command]();}); }
function navigate(page) { state.page=page; $$('[data-page]').forEach(button=>{button.classList.toggle('active',button.dataset.page===page); if(button.dataset.page===page) button.setAttribute('aria-current','page');else button.removeAttribute('aria-current');}); for(const key of ['query','collections','saved']) $(`#${key}-page`).hidden=page!==key;
const labels={query:['Query workspace','A question. A clearer picture.','Explore records, follow connections, and find what matters.'],collections:['Collections','Get to know your data.','Three perspectives on a small, connected sample dataset.'],saved:['Saved queries','Good questions, kept close.','Return to useful queries without starting from scratch.']}; const [crumb,title,description]=labels[page];$('#page-crumb').textContent=crumb;$('#page-title').textContent=title;$('#page-description').textContent=description; if(page==='saved')renderSaved(); }
function clearResults() { state.rows=null; $('#export-results').disabled=true;$('#result-count').textContent='Ready when you are';$('#result-status').textContent='Results appear here after you run a query';$('#results').innerHTML='<div class="empty-state"><div class="empty-art"><span>▤</span><i>✳</i></div><h3 id="results-title">Your next insight starts here.</h3><p>Run your query to explore the sample dataset.<br>Nothing here changes your data.</p><button class="text-button" id="run-example">Run this example →</button></div>';$('#run-example').onclick=runQuery; }
function chooseStarter(key) { if(state.busy)return; const previous=$('#query').value; const previousStarter=state.starter; const previousTitle=$('#editor-title').textContent; if(previous.trim()&&previous!==starters[key].query){toast('Query changed.',()=>{chooseStarter(previousStarter);$('#query').value=previous;$('#editor-title').textContent=previousTitle;state.revision++;clearResults();$('#query').focus();});} state.starter=key;state.revision++;navigate('query');$('#query').value=starters[key].query;$('#query-kind').textContent=starters[key].kind.toUpperCase();$('#editor-title').textContent='Untitled query';$$('[data-starter]').forEach(button=>{const chosen=button.dataset.starter===key;button.classList.toggle('selected',chosen);button.setAttribute('aria-pressed',String(chosen));});clearResults(); }
function newQuery() { if(state.busy)return;const previous=$('#query').value;const previousStarter=state.starter;chooseStarter('records');$('#query').value='';$('#query').focus();if(previous.trim())toast('New query ready.',()=>{chooseStarter(previousStarter);$('#query').value=previous;state.revision++;$('#query').focus();}); }
function renderResults() { if(!state.rows)return; if(state.view==='json'){ $('#results').innerHTML=`<pre class="json-output">${escape(JSON.stringify(state.rows,null,2))}</pre>`;return; }
if(!state.rows.length){$('#results').innerHTML='<div class="empty-state"><div class="empty-art"><span>⌕</span></div><h3>No matches this time.</h3><p>Try another category or note, or remove your filter.<br>Your query ran successfully.</p><button class="text-button" id="reset-filter">Browse all notes →</button></div>';$('#reset-filter').onclick=()=>chooseStarter('records');return;}
const keys=Object.keys(state.rows[0]);$('#results').innerHTML=`<table><caption class="sr-only">Sample query results</caption><thead><tr>${keys.map(key=>`<th scope="col">${escape(key.replaceAll('_',' '))}</th>`).join('')}</tr></thead><tbody>${state.rows.map((row,index)=>`<tr style="animation-delay:${Math.min(index*25,200)}ms">${keys.map(key=>`<td>${['category','relationship'].includes(key)?`<span class="cell-tag">${escape(row[key])}</span>`:escape(row[key])}</td>`).join('')}</tr>`).join('')}</tbody></table>`; }
async function runQuery() { if(state.busy)return; navigate('query');state.busy=true;const query=$('#query').value;const revision=state.revision;$('#run-query').disabled=true;$('#run-query').textContent='Running…';$('#export-results').disabled=true;$('.results-card').setAttribute('aria-busy','true');$('#results').innerHTML='<div class="loading-state"><span class="spinner"></span>Reading the sample dataset…</div>';$('#result-count').textContent='Running';
// Yield a paint before the synchronous, bounded sample evaluator.
await new Promise(resolve=>requestAnimationFrame(()=>setTimeout(resolve,0)));
try { state.rows=executeSample(query);renderResults();$('#result-count').textContent=`${state.rows.length} ${state.rows.length===1?'record':'records'}`;$('#result-status').textContent=state.revision===revision?'✓ Query complete · Sample data':'Query complete · Editor changed since this run';$('#export-results').disabled=false;observeWalkthrough(query);toast(`${state.rows.length} sample ${state.rows.length===1?'record':'records'} returned`); }
catch(error){state.rows=null;$('#result-count').textContent='Needs a small adjustment';$('#result-status').textContent='No changes were made';$('#results').innerHTML=`<div class="error-state" role="alert"><h3>Let’s adjust that query.</h3><p>${escape(error.message)}</p><button class="button secondary" id="error-guide">Open sample query guide</button></div>`;$('#error-guide').onclick=reference;}
finally{state.busy=false;$('#run-query').disabled=false;$('#run-query').innerHTML='<span>▶</span> Run query';$('.results-card').setAttribute('aria-busy','false');} }
function persistSaved(next) { try{localStorage.setItem('moirai.console.saved.v1',JSON.stringify(next));state.saved=next;$('#saved-count').textContent=next.length;return true;}catch{toast('Browser storage is unavailable. Your query was not saved.');return false;} }
function saveQuery() { if(!$('#query').value.trim()){toast('Add a query before saving.');$('#query').focus();return;} if($('#query').value.length>4096){toast('Keep saved queries under 4,096 characters.');return;}if(state.saved.length>=30){toast('You have 30 saved queries. Remove one to make room.');return;}
dialog('<div class="eyebrow">KEEP A GOOD QUESTION</div><h2>Save this query.</h2><p>Give it a name you’ll recognize. Query text is saved in this browser only.</p><form id="save-form"><label for="saved-name">Query name</label><input id="saved-name" required maxlength="60" placeholder="e.g. Research notes" autocomplete="off"><button class="button primary" type="submit">Save query</button></form>');$('#saved-name').focus();$('#save-form').onsubmit=event=>{event.preventDefault();const name=$('#saved-name').value.trim();if(!name){$('#saved-name').setCustomValidity('Choose a name for your query.');$('#saved-name').reportValidity();return;}const item={id:crypto.randomUUID(),name,query:$('#query').value};if(persistSaved([...state.saved,item])){closeDialog();$('#editor-title').textContent=name;toast('Query saved in this browser.');}};$('#saved-name').oninput=event=>event.target.setCustomValidity(''); }
function renderSaved(){const host=$('#saved-list');if(!state.saved.length){host.innerHTML='<div class="results-card empty-state"><div class="empty-art"><span>◇</span></div><h3>A home for your useful questions.</h3><p>Save a query from the workspace, and it will appear here.</p><button class="button primary" id="saved-start">Explore a query</button></div>';$('#saved-start').onclick=()=>navigate('query');return;}
host.innerHTML=state.saved.map(item=>`<article class="saved-card"><div><strong>${escape(item.name)}</strong><p>${escape(item.query)}</p></div><div class="saved-actions"><button class="button secondary" data-open="${escape(item.id)}">Open query →</button><button class="text-button" data-delete="${escape(item.id)}" aria-label="Remove ${escape(item.name)}">Remove</button></div></article>`).join('');$$('[data-open]').forEach(button=>button.onclick=()=>{const item=state.saved.find(value=>value.id===button.dataset.open);chooseStarter(/^NEIGHBORS/i.test(item.query)?'connections':/^SIMILAR/i.test(item.query)?'similar':'records');$('#query').value=item.query;$('#editor-title').textContent=item.name;$('#query').focus();});$$('[data-delete]').forEach(button=>button.onclick=()=>{const previous=[...state.saved];if(persistSaved(state.saved.filter(item=>item.id!==button.dataset.delete))){renderSaved();toast('Query removed.');dialog('<h2>Query removed.</h2><p>The sample data is unchanged. You can undo this removal now.</p><button class="button primary" id="undo-remove">Undo removal</button>');$('#undo-remove').onclick=()=>{if(persistSaved(previous)){closeDialog();renderSaved();toast('Query restored.');}};}});}
$('#collections').innerHTML=[['records','notes',`${notes.length} records`,'Titles, categories, and authors. A familiar starting point for exploring structured data.'],['connections','connections','4 sample relationships','Follow outgoing links between notes and discover the ideas they connect.'],['similar','embeddings','8 fixed sample vectors','Compare notes with exact cosine similarity. Embedding generation stays with you.']].map(([key,name,count,description])=>`<article class="collection-card"><span class="starter-icon">${key==='records'?'▤':key==='connections'?'⌘':'✳'}</span><h2>${name}</h2><p>${description}</p><div class="collection-meta">${count} · Sample data</div><button class="button secondary" data-browse="${key}">Explore collection →</button></article>`).join('');
$$('[data-browse]').forEach(button=>button.onclick=()=>chooseStarter(button.dataset.browse));$$('[data-page]').forEach(button=>button.onclick=()=>navigate(button.dataset.page));$$('[data-starter]').forEach(button=>button.onclick=()=>chooseStarter(button.dataset.starter));$$('[data-view]').forEach(button=>button.onclick=()=>{state.view=button.dataset.view;$$('[data-view]').forEach(tab=>{tab.classList.toggle('active',tab===button);tab.setAttribute('aria-pressed',String(tab===button));});renderResults();});
$('#query').addEventListener('input',()=>{state.revision++;if(state.rows)$('#result-status').textContent='Editor changed · Run again to update results';});
$('#export-results').onclick=()=>{if(!state.rows)return;const url=URL.createObjectURL(new Blob([JSON.stringify({source:'moirai-browser-sample',rows:state.rows},null,2)],{type:'application/json'}));const link=document.createElement('a');link.href=url;link.download='moirai-sample-results.json';link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);toast('Sample results exported as JSON.');};
$('#run-query').onclick=runQuery;$('#run-example').onclick=runQuery;$('#save-query').onclick=saveQuery;$('#new-query').onclick=newQuery;$('#open-guide').onclick=guide;$('#query-reference').onclick=reference;$('#about-preview').onclick=about;$('#shortcuts').onclick=commands;$('#command-button').onclick=commands;$('.brand').onclick=event=>{event.preventDefault();navigate('query');};$('#saved-count').textContent=state.saved.length;
document.addEventListener('keydown',event=>{const writing=['INPUT','TEXTAREA'].includes(document.activeElement.tagName);if((event.metaKey||event.ctrlKey)&&event.key.toLowerCase()==='k'){event.preventDefault();commands();}else if((event.metaKey||event.ctrlKey)&&event.key==='Enter'&&!$('#modal').open){event.preventDefault();runQuery();}else if(event.key==='?'&&!writing&&!$('#modal').open){event.preventDefault();commands();}});


// The tour only advances after the current example actually evaluates.
const journey = [
  {
    title: 'Find the facts first.', kind: 'Relational', starter: 'records',
    question: 'You’re researching connected knowledge. Which notes are research?',
    description: 'A relational query filters explicit facts, like category or author. Start with two research notes in the fictional Atlas notebook.',
    query: "SELECT * FROM notes WHERE category = 'Research' LIMIT 6",
    insight: 'Two notes match the Research category. Filtering gives you a precise starting point, but it does not tell you how those notes connect.',
    count: 2,
  },
  {
    title: 'Follow the context.', kind: 'Graph', starter: 'connections',
    question: 'What does “Designing for connected knowledge” link to?',
    description: 'Graph queries follow explicit relationships. Here, one note inspires an idea, references research, and explores a design approach.',
    query: "NEIGHBORS 'note:001'",
    insight: 'Three outgoing links reveal context across categories. These are explicit connections in the sample data, not similarity predictions.',
    count: 3,
  },
  {
    title: 'Look beyond exact words.', kind: 'Exact vector', starter: 'similar',
    question: 'Which notes have similar sample embeddings?',
    description: 'Vector search ranks numerical representations. This demo calculates exact cosine similarity using fixed, fictional vectors; it does not generate embeddings or call an AI service.',
    query: "SIMILAR 'note:001' TOP 5",
    insight: '“Finding patterns in small datasets” ranks first. The score measures similarity between sample vectors, not factual accuracy or model confidence.',
    count: 5,
  },
  {
    title: 'Bring the answers together.', kind: 'Unified', starter: 'similar',
    question: 'Which connected research note is most similar to our starting note?',
    description: 'Combine a fact filter, an explicit connection, and a similarity ranking. This is the use case: exploring structured facts and connected knowledge together.',
    query: "FIND NODE note WHERE category = 'Research' SIMILAR TO 'note:001' CONNECTED TO 'note:001' LIMIT 5",
    insight: 'One note satisfies all three conditions: “Finding patterns in small datasets.” You have narrowed the answer using facts, relationships, and similarity.',
    count: 1,
  },
];
let tour = { index: -1, passed: false, complete: false };
function showWalkthrough() {
  const focused = $('#walkthrough').contains(document.activeElement) ? document.activeElement.id : null;
  renderWalkthrough();
  if (focused) {
    let target = document.getElementById(focused);
    if (!target || target.disabled) target = $('#walkthrough h2');
    if (target) {
      if (target.tagName === 'H2') target.tabIndex = -1;
      target.focus({preventScroll:true});
    }
  }
}
function renderWalkthrough() {
  const host = $('#walkthrough');
  if (tour.complete) {
    host.innerHTML = `<div class="tour-complete"><span class="tour-emblem">✓</span><div><div class="eyebrow">WALKTHROUGH COMPLETE</div><h2>One dataset. Four ways to ask.</h2><p>You filtered facts, followed relationships, compared vectors, and combined all three. Moirai’s use case is a small knowledge or retrieval workload that needs these perspectives together.</p><p class="tour-scope">This browser demo illustrates the concepts with dummy data. The Rust server and its storage, authentication, and durability behavior are not running here.</p><div class="tour-actions"><button class="button primary" id="tour-explore">Explore on your own →</button><button class="text-button" id="tour-replay">Replay walkthrough</button></div></div></div>`;
    $('#tour-explore').onclick = () => { tour={index:-1,passed:false,complete:false};showWalkthrough();$('#query').focus(); };
    $('#tour-replay').onclick = startWalkthrough;
    return;
  }
  if (tour.index < 0) {
    host.innerHTML = `<div class="tour-intro"><div><div class="eyebrow">TRY MOIRAI · ABOUT 3 MINUTES</div><h2>A notebook full of ideas.<br>Find the ones that belong together.</h2><p>Play the role of a researcher exploring eight fictional notes. See how facts, connections, and vector similarity answer different questions—then combine them.</p><div class="tour-tags"><span>No account</span><span>No installation</span><span>No real data</span></div></div><div class="tour-intro-action"><span class="tour-emblem">✳</span><button class="button primary" id="tour-start">Start walkthrough →</button><small>Four steps. No query syntax needed.</small></div></div>`;
    $('#tour-start').onclick=startWalkthrough;
    return;
  }
  const step = journey[tour.index];
  host.innerHTML = `<div class="tour-top"><span class="eyebrow">STEP ${tour.index+1} OF ${journey.length} · ${step.kind.toUpperCase()}</span><button class="text-button" id="tour-exit">Exit walkthrough</button></div><div class="tour-progress" aria-label="Step ${tour.index+1} of ${journey.length}">${journey.map((_,i)=>`<span class="${i<=tour.index?'reached':''}"></span>`).join('')}</div><h2>${step.title}</h2><p class="tour-question">${step.question}</p><p>${step.description}</p>${tour.passed?`<div class="tour-insight" role="status"><strong>What you found</strong><p>${step.insight}</p></div>`:''}<div class="tour-actions"><button class="button secondary" id="tour-back" ${tour.index===0?'disabled':''}>← Back</button><button class="button ${tour.passed?'secondary':'primary'}" id="tour-run">${tour.passed?'Run example again':'Run this example'} <span>▶</span></button><button class="button primary" id="tour-next" ${tour.passed?'':'disabled'}>${tour.index===journey.length-1?'Finish walkthrough':'Next step'} →</button></div>${tour.passed?'':'<small class="tour-instruction">Run the example to see what it finds. You can inspect the results below.</small>'}`;
  $('#tour-exit').onclick=()=>{tour={index:-1,passed:false,complete:false};showWalkthrough();};
  $('#tour-back').onclick=()=>loadTourStep(tour.index-1);
  $('#tour-run').onclick=async()=>{loadTourQuery();await runQuery();};
  $('#tour-next').onclick=()=>{if(!tour.passed)return;if(tour.index===journey.length-1){tour.complete=true;showWalkthrough();}else loadTourStep(tour.index+1);};
}
function loadTourQuery() {
  const step=journey[tour.index];
  chooseStarter(step.starter);
  $('#query').value=step.query;
  $('#query-kind').textContent=step.kind.toUpperCase();
  $('#editor-title').textContent=step.title.replace(/\.$/,'');
  state.view='table';
  $$('[data-view]').forEach(button=>{button.classList.toggle('active',button.dataset.view==='table');button.setAttribute('aria-pressed',String(button.dataset.view==='table'));});
}
function loadTourStep(index) {
  if(state.busy)return;
  tour={index,passed:false,complete:false};
  loadTourQuery();showWalkthrough();
}
function startWalkthrough() {
  if(state.busy)return;
  navigate('query');loadTourStep(0);
  $('#walkthrough').scrollIntoView({behavior:matchMedia('(prefers-reduced-motion: reduce)').matches?'instant':'smooth',block:'start'});
}
function observeWalkthrough(query) {
  if(tour.index<0||tour.complete)return;
  const step=journey[tour.index];
  if(query===step.query && state.rows.length===step.count){tour.passed=true;showWalkthrough();}
}
showWalkthrough();
