'use strict';
// The authoritative revision comes from the authenticated GET, never a backup.
const delegation = (() => {
  let base, versions = {}, dashboard, generation = 0, managed = false;
  const warning = 'Изменения не применены. До синхронизации действует прежний доступ';
  const notice = text => { $('#h-notice').textContent = text; };
  const failed = () => notice(warning);
  const pinName = () => 'pw.executor.' + state.vaultId;
  const fingerprint = () => localStorage.getItem(pinName());
  const rights = 'Гермес сможет выполнять любые команды с правами этого пользователя и читать доступные ему данные, включая другие секреты. Задача не ограничивает команды.';
  const date = t => new Date(t * 1000).toLocaleString();

  function reset() {
    generation++;
    base = dashboard = undefined;
    managed = false;
    versions = {};
    $('#h-requests').replaceChildren();
    $('#h-audit').replaceChildren();
    $('#h-panel').hidden = true;
    notice('');
  }

  function reconcile(remote, list) {
    managed = Boolean(remote.delegation);
    base = remote.delegation?.revision || remote.iv;
    versions = remote.delegation?.versions || {};
    const authoritative = new Map(list.map(e => [e.id, e]));
    for (const e of state.entries.values()) {
      if (!e.hermes) continue;
      const server = authoritative.get(e.id);
      // A pending edit may be retried only against the exact version it edited.
      const pending = e.hermes.editedAtRevision === base;
      const published = versions[e.id] === e.hermes.version &&
        JSON.stringify(e) === JSON.stringify(server);
      if (e.deleted || !(published || pending)) delete e.hermes;
    }
  }

  async function call(op, payload = {}) {
    const response = await fetch('/hermes/' + state.vaultId + '/' + op, {
      method: 'POST', headers: authHeaders({'Content-Type':'application/json'}),
      body: JSON.stringify(payload), signal: AbortSignal.timeout(6000),
    });
    if (!response.ok) throw Error(response.status);
    return response.json();
  }

  async function seal(e, request) {
    const h = e.hermes;
    const recipient = dashboard;
    if (!recipient || recipient.key !== h.key || fingerprint() !== h.key ||
        await sha256hex(recipient.public) !== h.key) throw Error('executor');
    const key = await crypto.subtle.importKey('spki', u8b64(recipient.public),
      {name:'RSA-OAEP', hash:'SHA-256'}, false, ['encrypt']);
    const data = {vault:state.vaultId, entry:e.id, version:h.version, ttl:h.ttl,
      host:e.url, port:h.port, login:e.login, fingerprint:h.fingerprint, password:e.password,
      request:request?.id || null, agent:request?.agent || null};
    return new HermesJOSE.CompactEncrypt(te.encode(JSON.stringify(data)))
      .setProtectedHeader({alg:'RSA-OAEP-256', enc:'A256GCM'}).encrypt(key);
  }

  async function publication(entries) {
    if (!base) {
      if (entries.some(e => e.hermes) || managed) throw Error('no revision');
      return;
    }
    const grants = Object.create(null);
    for (const e of entries) {
      if (e.deleted || !e.hermes) continue;
      const {mode, key, version, ttl} = e.hermes;
      if (versions[e.id] === version) grants[e.id] = version;
      else {
        if (e.hermes.editedAtRevision !== base) throw Error('stale grant');
        const grant = grants[e.id] = {mode, key, version, ttl, name:e.label};
        if (mode === 'always') grant.box = await seal(e);
      }
    }
    if (dashboard || Object.keys(versions).length || Object.keys(grants).length || managed)
      return {base, grants};
  }

  function accepted(change, result, iv) {
    managed = Boolean(result.revision);
    base = result.revision || iv;
    versions = Object.fromEntries(Object.entries(change?.grants || {}).map(([id,g]) => [id, g.version || g]));
    notice('');
    poll();
  }

  function edit(e) {
    const h = e?.hermes;
    $('#h-mode').value = h?.mode || 'off';
    $('#h-port').value = h?.port || 22;
    $('#h-hostkey').value = h?.fingerprint || '';
    $('#h-minutes').value = (h?.ttl || 3600) / 60;
    $('#h-mode').disabled = !h && (!dashboard || state.localOnly);
    $('#h-help').textContent = state.localOnly ? 'Для делегирования нужен сервер.' :
      dashboard || h ? rights : 'Исполнитель недоступен или ещё не настроен.';
    $('#h-extra').hidden = !h;
  }

  function read(login, host) {
    const mode = $('#h-mode').value;
    if (mode === 'off') return null;
    const port = Number($('#h-port').value);
    const minutes = Number($('#h-minutes').value);
    const hostkey = $('#h-hostkey').value.trim();
    if (!login || !/^[a-zA-Z0-9._:-]+$/.test(host) ||
        !Number.isInteger(port) || port < 1 || port > 65535 ||
        !Number.isInteger(minutes) || minutes < 1 || minutes > 1440 ||
        !/^SHA256:[A-Za-z0-9+/]{43}$/.test(hostkey))
      throw Error('Проверьте логин, адрес без схемы, порт, срок и отпечаток SSH.');
    if (!dashboard || base !== dashboard.revision) throw Error('Сначала обновите сейф.');
    verify();
    return {mode, port, editedAtRevision:base, ttl:minutes*60, fingerprint:hostkey, key:dashboard.key,
            version:crypto.randomUUID().replaceAll('-', '')};
  }

  function verify() {
    if (!dashboard || !dashboard.key) throw Error('Нет исполнителя');
    if (fingerprint() === dashboard.key) return;
    const pin = prompt('Введите SHA256 ключа исполнителя, полученный по доверенному каналу (64 знака hex).');
    if (pin?.trim() !== dashboard.key) throw Error('Ключ исполнителя не подтверждён');
    localStorage.setItem(pinName(), dashboard.key);
  }

  function button(label, op, r) {
    const b = el('button', 'act', label);
    b.type = 'button';
    b.onclick = async () => {
      b.disabled = true;
      const current = generation;
      try {
        const data = {id:r.id, version:r.version};
        if (op === 'allow') {
          const e = state.entries.get(r.entry);
          if (e?.hermes?.version !== r.version || e.deleted || state.dirty) throw Error();
          verify();
          data.box = await seal(e, r);
        }
        if (current !== generation) return;
        await call(op, data);
        await poll();
      } catch { failed(); }
      finally { b.disabled = false; }
    };
    return b;
  }

  const events = {pending:'Запрос', approved:'Разрешено', denied:'Отказ', connecting:'Подключение',
    active:'Сеанс открыт', stopped:'Завершён владельцем', closed:'Закрыт агентом',
    disconnected:'Связь потеряна', expired:'Срок истёк', failed:'Ошибка SSH', revoked:'Доступ отозван'};
  async function poll() {
    if (state.locked || state.localOnly || state.legacy || !state.authTok) return;
    const current = generation;
    try {
      const d = await call('dashboard');
      if (current !== generation) return;
      dashboard = d;
      // A dashboard response must never move a stale client to a new revision.
      if (!base) {
        await refreshFromServer();
        if (current !== generation || !base) return;
      }
      if (d.revision !== base) notice('Доступ изменился. Обновите сейф перед сохранением.');
      else if (!state.dirty) notice('');
      $('#h-panel').hidden = false;
      const cards = [];
      for (const r of d.requests) {
        const e = state.entries.get(r.entry);
        const h = e?.hermes;
        const card = el('div','card');
        card.append(el('strong','',r.name + ' · ' + r.agent + ' · ' + events[r.status]),
                    el('p','', 'Задача агента — ' + r.task));
        if (r.status === 'pending') {
          if (h?.version === r.version && !state.dirty) {
            card.append(el('p','', e.login + '@' + e.url + ':' + h.port + ' · ' + h.ttl/60 + ' мин. ' + rights),
                        button('Разрешить сессию','allow',r));
          } else card.append(el('p','','Обновите сейф, чтобы проверить назначение.'));
          card.append(button('Отклонить','deny',r));
        } else card.append(button('Завершить','stop',r));
        card.append(el('p','small', 'До ' + date(r.expires)));
        cards.push(card);
      }
      $('#h-requests').replaceChildren(...cards);
      $('#h-audit').replaceChildren(...d.audit.reverse().map(a =>
        el('p','small',[date(a.at),a.resource,a.agent,events[a.event],a.id.slice(0,8)].join(' · '))));
    } catch (err) {
      if (current === generation && (dashboard || state.dirty) && err.message !== '404') failed();
    }
  }

  $('#h-mode').onchange = () => { $('#h-extra').hidden = $('#h-mode').value === 'off'; };
  $('#h-disable').onclick = async () => {
    try {
      await call('disable');
      for (const e of state.entries.values()) delete e.hermes;
      state.dirty = true;
      await persistLocal();
      closeSheets();
      await refreshFromServer();
      toast('Доступ Гермеса отозван');
      await poll();
    } catch { failed(); }
  };
  window.addEventListener('offline', () => { if (!state.locked && !state.localOnly) failed(); });
  setInterval(poll, 8000);
  return {reset, reconcile, publication, accepted, edit, read, poll, failed};
})();
