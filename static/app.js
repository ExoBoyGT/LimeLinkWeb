'use strict';
const $ = id => document.getElementById(id);
const enc = new TextEncoder(), dec = new TextDecoder();
let ws, keys, authed = false, outSeq = 0, inSeq = 0, lastError = '';
let sendChain = Promise.resolve(), recvChain = Promise.resolve();
const held = new Set();

const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const status = t => { $('status').textContent = t; };

async function deriveKeys(password, salt) {
  const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 600000}, base, 512);
  const imp = (b, use) => crypto.subtle.importKey('raw', b, 'AES-GCM', false, [use]);
  return {out: await imp(bits.slice(0, 32), 'encrypt'), in: await imp(bits.slice(32), 'decrypt')};
}

// всё, что уходит после рукопожатия: [1][iv 12][AES-GCM(json)]
function send(obj) {
  sendChain = sendChain.then(async () => {
    if (!ws || ws.readyState !== 1 || !keys) return;
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const data = enc.encode(JSON.stringify({...obj, seq: ++outSeq}));
    const ct = new Uint8Array(await crypto.subtle.encrypt({name: 'AES-GCM', iv}, keys.out, data));
    const msg = new Uint8Array(13 + ct.length);
    msg[0] = 1; msg.set(iv, 1); msg.set(ct, 13);
    ws.send(msg);
  });
}

async function onMessage(sock, data, password) {
  if (sock !== ws) return;
  if (typeof data === 'string') {
    if (JSON.parse(data).event === 'offline') lastError = 'ПК не в сети. Проверь название и включена ли передача.';
    return;
  }
  const buf = new Uint8Array(data);
  if (buf[0] === 0) {
    const m = JSON.parse(dec.decode(buf.subarray(1)));
    if (m.type === 'challenge') {
      status('Проверяю пароль…');
      keys = await deriveKeys(password, b64(m.salt));
      send({type: 'auth', nonce: m.nonce});
    } else if (m.type === 'denied') {
      lastError = {password: 'Неверный пароль.', locked: 'Слишком много попыток. Подожди 5 минут.',
                   busy: 'К этому ПК уже кто-то подключён.'}[m.reason] || 'Отказано в доступе.';
    }
    return;
  }
  const plain = new Uint8Array(await crypto.subtle.decrypt({name: 'AES-GCM', iv: buf.subarray(1, 13)}, keys.in, buf.subarray(13)));
  // [тип 1][номер 4][тело]
  const seq = new DataView(plain.buffer).getUint32(1);
  if (seq <= inSeq) return;
  inSeq = seq;
  if (plain[0] === 0) {
    authed = true;
    $('login').hidden = true; $('remote').hidden = false;
    $('screen').focus();
  } else if (plain[0] === 1) {
    const bmp = await createImageBitmap(new Blob([plain.subarray(5)], {type: 'image/jpeg'}));
    const c = $('screen');
    if (c.width !== bmp.width || c.height !== bmp.height) { c.width = bmp.width; c.height = bmp.height; }
    c.getContext('2d').drawImage(bmp, 0, 0);
    bmp.close();
    send({type: 'ack'});
  }
}

$('form').addEventListener('submit', e => {
  e.preventDefault();
  if (!window.isSecureContext) return status('Открой сайт по https:// — без него шифрование не работает.');
  const name = $('name').value.trim(), password = $('pass').value;
  const url = new URL('ws/client?name=' + encodeURIComponent(name), location.href);
  url.protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
  keys = null; authed = false; outSeq = inSeq = 0; lastError = '';
  sendChain = recvChain = Promise.resolve();
  $('go').disabled = true; status('Подключаюсь…'); $('title').textContent = name;
  const sock = ws = new WebSocket(url);
  sock.binaryType = 'arraybuffer';
  sock.onmessage = ev => {
    recvChain = recvChain.then(() => onMessage(sock, ev.data, password)).catch(() => { lastError = 'Ошибка связи.'; sock.close(); });
  };
  sock.onclose = () => recvChain.then(() => {
    $('go').disabled = false; $('remote').hidden = true; $('login').hidden = false;
    held.clear();
    status(lastError || (authed ? 'Соединение закрыто.' : 'Не удалось подключиться.'));
  });
});

// ---------- мышь и касания ----------
const screenEl = $('screen');
const pos = e => {
  const r = screenEl.getBoundingClientRect();
  const clamp = v => Math.min(1, Math.max(0, v));
  return {x: clamp((e.clientX - r.left) / r.width), y: clamp((e.clientY - r.top) / r.height)};
};
const BUTTONS = ['left', 'middle', 'right'];
const mouse = (e, button, down) => send({type: 'button', ...pos(e), button, down});
let lastMove = 0, touch = null;
const fingers = new Map();

screenEl.addEventListener('pointerdown', e => {
  e.preventDefault(); screenEl.focus(); screenEl.setPointerCapture(e.pointerId);
  if (e.pointerType !== 'touch') return mouse(e, BUTTONS[e.button] || 'left', true);
  fingers.set(e.pointerId, e.clientY);
  if (fingers.size > 1) { clearTimeout(touch?.timer); if (touch?.drag) mouse(e, 'left', false); touch = null; return; }
  touch = {x: e.clientX, y: e.clientY, drag: false, done: false};
  touch.timer = setTimeout(() => {  // долгое нажатие = правая кнопка
    touch.done = true; mouse(e, 'right', true); mouse(e, 'right', false);
  }, 550);
});
screenEl.addEventListener('pointermove', e => {
  if (fingers.has(e.pointerId) && fingers.size > 1) {  // два пальца = прокрутка
    const dy = e.clientY - fingers.get(e.pointerId);
    if (Math.abs(dy) > 12) { send({type: 'wheel', ...pos(e), dx: 0, dy: Math.sign(dy)}); fingers.set(e.pointerId, e.clientY); }
    return;
  }
  if (touch && !touch.done && !touch.drag && Math.hypot(e.clientX - touch.x, e.clientY - touch.y) > 10) {
    clearTimeout(touch.timer); touch.drag = true;
    mouse({clientX: touch.x, clientY: touch.y}, 'left', true);
  }
  if (e.pointerType === 'touch' && !touch?.drag) return;
  if (performance.now() - lastMove < 30) return;
  lastMove = performance.now();
  send({type: 'move', ...pos(e)});
});
function pointerEnd(e) {
  if (e.pointerType !== 'touch') return mouse(e, BUTTONS[e.button] || 'left', false);
  fingers.delete(e.pointerId);
  if (!touch) return;
  clearTimeout(touch.timer);
  if (touch.drag) mouse(e, 'left', false);
  else if (!touch.done && e.type === 'pointerup') { mouse(e, 'left', true); mouse(e, 'left', false); }
  touch = null;
}
screenEl.addEventListener('pointerup', pointerEnd);
screenEl.addEventListener('pointercancel', pointerEnd);
screenEl.addEventListener('contextmenu', e => e.preventDefault());
screenEl.addEventListener('wheel', e => {
  e.preventDefault();
  send({type: 'wheel', ...pos(e), dx: Math.sign(e.deltaX), dy: -Math.sign(e.deltaY)});
}, {passive: false});

// ---------- клавиатура ----------
const key = (k, code, down) => send({type: 'key', key: k, code, down});
screenEl.addEventListener('keydown', e => { e.preventDefault(); held.add(e.code + '|' + e.key); key(e.key, e.code, true); });
screenEl.addEventListener('keyup', e => { e.preventDefault(); held.delete(e.code + '|' + e.key); key(e.key, e.code, false); });
screenEl.addEventListener('blur', () => { send({type: 'release'}); held.clear(); });
const tap = k => { key(k, '', true); key(k, '', false); };
document.querySelectorAll('[data-key]').forEach(b => b.onclick = () => { tap(b.dataset.key); screenEl.focus(); });
document.querySelectorAll('[data-combo]').forEach(b => b.onclick = () => {
  const [mod, k] = b.dataset.combo.split(',');
  const code = k.length === 1 ? 'Key' + k.toUpperCase() : '';
  key(mod, '', true); key(k, code, true); key(k, code, false); key(mod, '', false);
  screenEl.focus();
});
// экранная клавиатура телефона
const typer = $('typer');
$('kbd').onclick = () => { typer.value = ' '; typer.focus(); };
typer.addEventListener('input', e => {
  if (e.inputType === 'deleteContentBackward') tap('Backspace');
  else if (e.inputType === 'insertLineBreak') tap('Enter');
  else if (e.data) send({type: 'text', text: e.inputType === 'insertCompositionText' ? e.data.slice(-1) : e.data});
  if (!e.isComposing) typer.value = ' ';
});
typer.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); tap('Enter'); } });
$('full').onclick = () => document.fullscreenElement ? document.exitFullscreen() : $('remote').requestFullscreen?.();
$('exit').onclick = () => ws?.close();
