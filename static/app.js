'use strict';
(() => {
  const $ = (id) => document.getElementById(id);
  const LIMIT = 50, MAX_BYTES = 8 * 1024 * 1024, DEMO = 'project-x-fictional-demo';
  const scope = { overview: {imports: [], cases: [], counts: {}}, page: null, caseId: null, searchSeq: 0, caseSeq: 0, inventorySeq: 0 };
  const headings = {overview:'Investigation overview', ingest:'Evidence intake', search:'Investigation', cases:'Case workspace'};
  const labels = {open:'Open', investigate:'Investigating', benign:'Benign', confirmed:'Confirmed', inconclusive:'Inconclusive', reviewed:'Reviewed'};
  const formatLabels = {zeek:'Zeek', suricata:'Suricata EVE', windows:'Windows events', siem:'Normalized SIEM', pcap:'Ethernet PCAP'};

  function el(tag, value, className) {
    const node = document.createElement(tag);
    if (value !== undefined && value !== null) node.textContent = String(value);
    if (className) node.className = className;
    return node;
  }
  function add(parent, ...children) { parent.append(...children.filter(Boolean)); return parent; }
  function button(label, handler, style) {
    const b = el('button', label, style); b.type = 'button';
    b.addEventListener('click', () => guard(b, handler));
    return b;
  }
  function guard(control, handler) {
    if (control.disabled) return;
    control.disabled = true;
    return Promise.resolve().then(handler).catch(e => notify(e.message || 'Request failed.', true))
      .finally(() => { control.disabled = false; });
  }
  function notify(message, error = false) {
    const n = error && dialog.open ? dialogNotice : $('notice'); n.textContent = message;
    n.classList.toggle('error', error);
    n.setAttribute('role', error ? 'alert' : 'status');
    if (error) n.scrollIntoView({block:'nearest'});
  }
  async function api(path, {query, body} = {}) {
    const url = '/api/' + path + (query ? '?' + new URLSearchParams(query).toString() : '');
    const options = { credentials:'same-origin', cache:'no-store' };
    if (body !== undefined) Object.assign(options, {method:'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(body)});
    const res = await fetch(url, options).catch(() => { throw new Error('Cannot reach the local session. Check that Project X is running.'); });
    let payload;
    try { payload = await res.json(); } catch (_) { throw new Error('Project X returned an unreadable response.'); }
    if (!res.ok) throw new Error(res.status === 401 ? 'This session expired. Open the private URL printed when Project X started.' : (payload.error || 'The request could not be completed.'));
    return payload;
  }
  function view(name, focus = true) {
    if (!headings[name]) return;
    document.querySelectorAll('.view').forEach(s => s.classList.toggle('hidden', s.id !== name));
    document.querySelectorAll('nav [data-view]').forEach(b => {
      if (b.dataset.view === name) {b.classList.add('active'); b.setAttribute('aria-current','page');}
      else {b.classList.remove('active'); b.removeAttribute('aria-current');}
    });
    $('heading').textContent = headings[name];
    if (focus) { $('heading').focus({preventScroll:true}); window.scrollTo({top:0}); }
  }
  function label(name, input) { return add(el('label'), el('span', name), input); }
  function field({value = '', maximum = 200, multiline = false, required = true, placeholder} = {}) {
    const input = el(multiline ? 'textarea' : 'input');
    input.value = value; input.maxLength = maximum; input.required = required;
    if (placeholder) input.placeholder = placeholder;
    return input;
  }
  function options(values, active) {
    const node = el('select');
    for (const [value, text] of values) { const o = el('option', text); o.value = value; node.append(o); }
    if (active !== undefined) node.value = active;
    return node;
  }
  function form(labelText, handler, ...nodes) {
    const root = el('form'), submit = el('button', labelText, 'primary');
    submit.type = 'submit'; add(root, ...nodes, submit);
    root.addEventListener('submit', event => { event.preventDefault(); guard(submit, handler); });
    return root;
  }
  function panel(title, ...children) { return add(el('div', null, 'panel'), el('h3', title), ...children); }
  function empty(message) { return el('p', message, 'empty'); }
  function tag(value) { return el('span', value, 'tag'); }
  function siteTag(site) { return tag(site === DEMO ? 'Fictional demo' : site); }
  function facts(rows) {
    const wrapper = el('dl', null, 'facts');
    rows.forEach(([key,value]) => add(wrapper, el('dt', key), el('dd', value)));
    return wrapper;
  }
  function jsonb64(value) {
    const bytes = new TextEncoder().encode(value);
    let binary = '';
    for (let i = 0; i < bytes.length; i += 16384) binary += String.fromCharCode(...bytes.subarray(i, i + 16384));
    return btoa(binary);
  }
  function fileb64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result).split(',')[1]);
      reader.onerror = () => reject(new Error('Unable to read this file.'));
      reader.readAsDataURL(file);
    });
  }
  function setSites() {
    const list = $('searchSite'); const old = list.value;
    const sites = [...new Set(scope.overview.imports.map(i => i.site))].sort();
    list.replaceChildren();
    if (!sites.length) {
      const o = el('option','No site imported yet'); o.value = ''; list.append(o);
    } else {
      for (const site of sites) {
        const o = el('option',site === DEMO ? 'Project X · fictional demo' : site);
        o.value = site; list.append(o);
      }
      if (sites.includes(old)) list.value = old;
    }
  }
  function setInventory() {
    const host = $('inventory'); host.replaceChildren();
    if (!scope.overview.imports.length) host.append(empty('No evidence yet. Import retained records or load the fictional demonstration.'));
    for (const i of scope.overview.imports) {
      const row = el('details',null,'source-entry');
      const head = add(el('summary'), el('strong',i.name), tag(formatLabels[i.format] || i.format), siteTag(i.site));
      add(row, head, facts([
        ['Source SHA-256',i.digest],['Indexed / rejected', i.accepted + ' / ' + i.rejected],
        ['Imported (UTC)',i.created],['Artifact ID', i.id]
      ]));
      host.append(row);
    }
  }
  function metrics() {
    $('metrics').replaceChildren(...[
      ['events','Indexed observations'], ['signals','Alerts & signals'], ['cases','Cases'], ['tasks','Open retests']
    ].map(([key,name]) => add(el('div',null,'metric'), el('strong',scope.overview.counts[key] ?? 0), el('span',name))));
  }
  async function refresh() {
    const seq = ++scope.inventorySeq;
    const data = await api('overview');
    if (seq !== scope.inventorySeq) return;
    scope.overview = data; setSites(); setInventory(); metrics(); renderCases();
  }

  const dialog = el('dialog',null,'sheet'), dialogContent = el('div',null,'sheet-content');
  const dialogNotice = el('div',null,'notice-error'); dialogNotice.setAttribute('role','alert');
  const dialogHeading = el('h2'); dialogHeading.id = 'sheet-title';
  const close = button('Close', () => dialog.close());
  dialog.setAttribute('aria-labelledby',dialogHeading.id);
  add(dialog,add(el('header',null,'sheet-head'), dialogHeading,close), dialogContent);
  document.body.append(dialog);
  function modal(title, ...children) {
    dialogHeading.textContent = title;
    dialogNotice.textContent = '';
    dialogContent.replaceChildren(dialogNotice,...children);
    close.hidden = false;
    if (!dialog.open) dialog.showModal();
  }

  async function showSource(id) {
    const s = await api('source',{query:{id}});
    modal('Source verification',
      add(el('p', s.verified ? 'Source and record SHA-256 verified against the retained bytes.' : 'Source verification unavailable.', s.verified ? 'ok' : 'error')),
      facts([['Filename',s.name],['Record / packet',s.line],['Byte offset',s.offset],['Artifact SHA-256',s.artifact_digest],['Record SHA-256',s.record_digest],['Record encoding',s.encoding === 'base64' ? 'Base64 (binary PCAP record)' : 'UTF-8']]),
      el('pre',s.content));
  }
  async function newCase(event) {
    const title = field({placeholder:'e.g. Review retained authentication signals'});
    modal('Create a case',el('p','The selected record becomes the anchor. It is verified again when attached.'),
      facts([['Site',event.site],['Anchor',event.summary],['Observation ID',event.id]]),
      form('Create case', async () => {
        if (!title.value.trim()) throw new Error('Enter a case title.');
        const detail = await api('case',{body:{anchor:event.id,title:title.value.trim()}});
        dialog.close(); view('cases'); setCase(detail); notify('Case created with its verified anchor.'); await refresh();
      }, label('Case title',title)));
    title.focus();
  }
  async function addEvidence(event) {
    await refresh();
    const allowed = scope.overview.cases.filter(c => c.site === event.site);
    if (!allowed.length) {
      modal('Add case evidence',el('p','There is no case at this site. Evidence cannot be mixed across sites.'),
        button('Create a case from this record',()=>newCase(event),'primary'));
      return;
    }
    const pick = options(allowed.map(c => [c.id,c.title]),scope.caseId);
    if (!pick.value) pick.selectedIndex = 0;
    modal('Add evidence to a case',el('p','Only cases from the same site are shown.'),
      form('Attach verified evidence',async () => {
        const d = await api('evidence',{body:{case_id:pick.value,event_id:event.id}});
        dialog.close();view('cases');setCase(d);notify('Evidence is linked to the case.');await refresh();
      },label('Case at ' + event.site,pick)));
  }
  function rows(events, mode = 'search') {
    const wrap = el('div');
    for (const e of events) {
      const left = el('div',null,'event-text');
      add(left,add(el('div',null,'event-tags'),tag(e.kind),siteTag(e.site),tag('Severity ' + e.severity)),
        el('strong',e.summary),el('p',e.time + ' · record ' + e.line));
      const entities = [e.src && 'Source ' + e.src,e.dst && 'Destination ' + e.dst,e.domain && 'Domain ' + e.domain,e.host && 'Host ' + e.host,e.user && 'User ' + e.user].filter(Boolean);
      if (entities.length) left.append(el('p',entities.join(' · ')));
      const buttons = add(el('div',null,'actions'),button('Verify source',()=>showSource(e.id)));
      if (mode === 'search') add(buttons,button('Create case',()=>newCase(e)),button('Add to case',()=>addEvidence(e)));
      if (mode === 'case' && e.anchor) left.prepend(tag('Case anchor'));
      wrap.append(add(el('article',null,'row'),left,buttons));
    }
    return wrap;
  }
  function setExact() {
    const entity = !['all','signals'].includes($('kind').value);
    $('value').disabled = !entity; $('value').required = entity;
    const placeholder = {ip:'192.0.2.42',domain:'training.example',host:'workstation-01',user:'analyst'};
    $('value').placeholder = entity ? placeholder[$('kind').value] : 'Not used for this filter';
  }
  function searchFields() {
    return {site:$('searchSite').value,kind:$('kind').value,value:$('value').value.trim(),start:$('start').value.trim(),end:$('end').value.trim()};
  }
  function pagination(query, offset, data) {
    const from = data.events.length ? offset + 1 : 0, to = offset + data.events.length;
    const prev = button('Previous',()=>search(query, Math.max(0,offset-LIMIT)));
    const next = button('Next',()=>search(query,offset+LIMIT));
    prev.disabled = offset === 0; next.disabled = to >= data.total || offset + LIMIT > 100000;
    return add(el('div',null,'pagination'),el('span',data.total ? `Showing ${from}–${to} of ${data.total}` : '0 matching observations'),
     add(el('div',null,'actions'),prev,next));
  }
  async function search(query,offset=0) {
    if (!query.site) throw new Error('Import evidence first so a site can be selected.');
    if (!['all','signals'].includes(query.kind) && !query.value) throw new Error('Enter an exact entity value.');
    const seq = ++scope.searchSeq;
    $('results').replaceChildren(panel('Searching retained records',el('p','Checking the selected site and interval…')));
    try {
      const d = await api('search',{query:{...query,offset,limit:LIMIT}});
      if (seq !== scope.searchSeq) return;
      scope.page = {query,offset,data:d};
      const coverage = el('p',`${d.searched_imports} source file(s) at this site · ${d.rejected_records} rejected record(s). ${d.notice}`,'coverage');
      $('results').replaceChildren(panel('Search results',siteTag(query.site),coverage,
        d.events.length ? rows(d.events) : empty('No retained observations match this exact query.'),
        pagination(query,offset,d)));
    }catch(e) {
      if (seq === scope.searchSeq) $('results').replaceChildren(panel('Search unavailable',el('p',e.message,'error')));
      throw e;
    }
  }

  function renderCases() {
    const dest = $('caseList'); dest.replaceChildren();
    if (!scope.overview.cases.length) {
      dest.append(panel('No cases yet',el('p','Cases start from evidence. Search and choose “Create case” on an observation.'),button('Go to investigation',()=>view('search'))));
      return;
    }
    const list = el('div',null,'case-menu');
    for (const c of scope.overview.cases) {
      const b = button(c.title,()=>openCase(c.id),c.id === scope.caseId ? 'current' : '');
      if (c.id === scope.caseId) b.setAttribute('aria-current','true');
      list.append(add(el('div',null,'case-chip'),b,siteTag(c.site),tag(labels[c.status] || c.status)));
    }
    dest.append(panel('Saved cases',list));
  }
  async function openCase(id) {
    const seq = ++scope.caseSeq;
    const d = await api('case',{query:{id}});
    if (seq === scope.caseSeq) setCase(d);
  }
  function setCase(detail) {
    ++scope.caseSeq; scope.caseId = detail.case.id;
    const i = scope.overview.cases.findIndex(c => c.id === detail.case.id);
    if (i < 0) scope.overview.cases.unshift(detail.case); else scope.overview.cases[i] = detail.case;
    renderCases(); renderCase(detail);
  }
  async function mutation(path, body, message) {
    const current = scope.caseId, seq = scope.caseSeq;
    const d = await api(path,{body});
    if (scope.caseId === current && scope.caseSeq === seq) setCase(d);
    notify(message);
    await refresh();
  }
  function disposition(c) {
    const state = options(['open','investigate','benign','confirmed','inconclusive'].map(v=>[v,labels[v]]),c.status);
    const reason = field({value:c.rationale,maximum:2000,multiline:true,placeholder:'Summarize the evidence behind your decision.'});
    return panel('Analyst disposition',el('p','Your decision is a human attestation, not an automatic determination.'),
      form('Record disposition',()=>mutation('disposition',{case_id:c.id,status:state.value,rationale:reason.value.trim()},'Human disposition recorded.'),
        label('Status',state),label('Evidence-based rationale',reason)));
  }
  function tasks(detail) {
    const c = detail.case, title = field({placeholder:'Check whether the control blocks the same behavior'}), owner = field({maximum:100,placeholder:'Name or team'});
    const list = el('div');
    for (const t of detail.tasks) {
      const item = add(el('article',null,'task-item'),add(el('h4'),el('span',t.title),tag(labels[t.status] || t.status)),
        el('p','Owner: '+t.owner));
      if (t.status === 'open') {
        const statement = field({maximum:2000,multiline:true,placeholder:'What did you retest, when, and what evidence supports the result?'});
        item.append(form('Record retest attestation',()=>mutation('retest',{case_id:c.id,task_id:t.id,verification:statement.value.trim()},'Human retest attestation recorded.'),label('Retest outcome and evidence',statement)));
      } else item.append(add(el('div',null,'attestation'),el('strong','Recorded human retest'),el('p',t.verification)));
      list.append(item);
    }
    return panel('Follow-up and retest',detail.tasks.length ? list : empty('No follow-up tasks yet.'),
      form('Assign task',()=>mutation('task',{case_id:c.id,title:title.value.trim(),owner:owner.value.trim()},'Follow-up task assigned.'),
        label('Task title',title),label('Owner',owner)));
  }
  async function assist(c) {
    const d = await api('assist',{query:{id:c.id}});
    const findings = el('ol',null,'checklist'), entities = el('div',null,'actions'), checks = el('ol',null,'checklist');
    d.findings.forEach(f => findings.append(add(el('li'),el('p',f.statement),
      el('code',f.digest), button('Verify cited source',()=>showSource(f.evidence_id)))));
    d.entities.forEach(e => entities.append(button(e.kind.toUpperCase() + ' · ' + e.value,async()=>{
      dialog.close();view('search');$('searchSite').value=c.site;$('kind').value=e.kind;setExact();$('value').value=e.value;await search(searchFields());
    })));
    d.next_checks.forEach(c => checks.append(el('li',c)));
    modal('Evidence assistant',el('p',d.mode),el('h3','Evidence-linked findings'),findings,
      el('h3','Exact entity pivots'),d.entities.length?entities:empty('The case anchor contains no searchable entities.'),
      el('h3','Suggested analyst checks'),checks,el('p',d.limitations,'coverage'));
  }
  async function related(c) {
    const limit = 20;
    const interval = options([[5,'±5 minutes'],[15,'±15 minutes'],[60,'±60 minutes']],15);
    const list = el('div');
    async function load() {
      const d = await api('related',{query:{id:c.id,minutes:interval.value,limit}});
      const factsList = add(el('div'),el('p',d.notice,'coverage'));
      if (d.truncated) factsList.append(el('p','Showing the first ' + limit + ' matches. Narrow the time window for fewer candidates.'));
      const result = el('div');
      for (const item of d.recommendations) {
        const e = item.event;
        result.append(add(el('article',null,'row'),
          add(el('div',null,'event-text'),
            el('strong',e.summary),
            el('p',e.time + ' · ' + item.seconds_from_anchor + ' seconds from case anchor'),
            el('p',item.matched_entities.map(f=>f.kind + ': ' + f.value).join(' · '))),
          add(el('div',null,'actions'),button('Verify source',()=>showSource(e.id)),
            button('Attach to case',async()=>{
              const d = await api('evidence',{body:{case_id:c.id,event_id:e.id}});
              dialog.close();setCase(d);notify('Related record verified and attached by the analyst.');await refresh();
            }))));
      }
      list.replaceChildren(factsList,d.recommendations.length ? result : empty('No additional retained observations matched the exact entities and interval.'));
    }
    modal('Related retained observations',
      el('p','Advisory exact matches only. Nothing is attached automatically.'),
      form('Check nearby observations',load,label('Time from anchor',interval)),list);
    await load();
  }
  async function exportReport(c) {
    const d = await api('report',{query:{id:c.id}});
    const url = URL.createObjectURL(new Blob([JSON.stringify(d,null,2)+'\n'],{type:'application/json'}));
    const a = el('a');a.href=url;a.download='project-x-case-'+String(c.id).replace(/[^a-zA-Z0-9_-]/g,'').slice(0,64)+'.json';
    document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),10000);
    notify('Report exported with evidence references and report SHA-256.');
  }
  function renderCase(detail) {
    const c = detail.case;
    const summary = panel(c.title,add(el('div',null,'event-tags'),siteTag(c.site),tag(labels[c.status] || c.status)),
      el('p','Case ' + c.id + ' · opened ' + c.created),
      add(el('div',null,'actions'),button('Evidence assistant',()=>assist(c),'primary'),button('Find related observations',()=>related(c)),button('Export JSON report',()=>exportReport(c))));
    const evidence = panel('Case evidence',el('p','Verify a retained source before relying on the record.'),
      rows(detail.evidence.map(e=>({...e,anchor:e.id === c.anchor})),'case'));
    const auditRows = el('ol',null,'audit');
    detail.audit.forEach(a => auditRows.append(add(el('li'),el('strong',a.action),el('time',a.time),el('p',a.detail))));
    $('caseDetail').replaceChildren(summary,evidence,disposition(c),tasks(detail),panel('Activity and attestations',auditRows));
  }

  document.querySelectorAll('[data-view]').forEach(b=>b.addEventListener('click',()=>view(b.dataset.view)));
  $('heading').tabIndex=-1;
  $('kind').addEventListener('change',setExact);setExact();
  $('searchForm').addEventListener('submit',e=>{e.preventDefault();guard(e.currentTarget.querySelector('[type="submit"],button'),()=>search(searchFields()));});
  $('importForm').addEventListener('submit', e => {
    e.preventDefault(); guard(e.currentTarget.querySelector('[type="submit"],button'),async()=>{
      const site = $('site').value.trim(), file = $('file').files[0];
      if (site.toLowerCase() === DEMO) throw new Error('Use another site identifier. This site is reserved for fictional demo evidence.');
      if (!file || !file.size || file.size > MAX_BYTES || file.name.length > 255) throw new Error('Choose a nonempty file no larger than 8 MiB and a filename no longer than 255 characters.');
      const result = await api('import',{body:{site,format:$('format').value,name:file.name,base64:await fileb64(file)}});
      $('file').value = '';await refresh();$('searchSite').value=site;
      notify(`${result.duplicate?'Already archived.':'Evidence imported.'} ${result.accepted} indexed; ${result.rejected} rejected. View exact source hashes under Overview.`);
    });
  });
  $('demo').addEventListener('click', ()=>guard($('demo'),async()=>{
    const sample = [
      {timestamp:'2026-01-15T09:00:00Z',kind:'signal',severity:1,summary:'Fictional training: repeated failed sign-in',src_ip:'192.0.2.42',host:'training-01',user:'demo-operator'},
      {timestamp:'2026-01-15T09:01:00Z',kind:'dns',severity:0,summary:'Fictional training: DNS observation',src_ip:'192.0.2.42',domain:'training.example',host:'training-01'},
      {timestamp:'2026-01-15T09:02:00Z',kind:'connection',severity:0,summary:'Fictional training: network connection',src_ip:'192.0.2.42',dst_ip:'198.51.100.12',host:'training-01'}
    ];
    const result=await api('import',{body:{site:DEMO,format:'siem',name:'FICTIONAL-training-records.jsonl',base64:jsonb64(sample.map(r=>JSON.stringify(r)).join('\n')+'\n')}});
    await refresh();view('search');$('searchSite').value=DEMO;$('kind').value='all';setExact();
    $('start').value='2026-01-15T00:00:00Z';$('end').value='2026-01-16T00:00:00Z';
    await search(searchFields());notify(result.duplicate?'Fictional demo already archived; showing existing records.':'Fictional demo loaded. These are not live alerts.');
  }));
  view('overview',false);
  $('results').append(empty('Set the site, time range and exact filter to search retained evidence.'));
  refresh().catch(e => notify(e.message,true));
})();
