/* GES Screen shell. Everything shown is fetched as ciphertext (payload.json) and
   decrypted in the browser with a key derived from the access code. The code and
   the key never leave the device. Written in plain ES5 so in-car browsers run it. */
(function () {
  'use strict';

  var STORE = 'ges-screen-key';
  var POLL_MS = 120000;

  var frame = document.getElementById('frame');
  var lock = document.getElementById('lock');
  var form = document.getElementById('form');
  var input = document.getElementById('code');
  var button = document.getElementById('go');
  var msg = document.getElementById('msg');

  var key = null;      // CryptoKey in memory
  var salt = '';       // salt the key belongs to
  var latest = null;   // last payload fetched
  var shown = '';      // ciphertext currently on screen

  function b64(s) {
    var bin = atob(s), a = new Uint8Array(bin.length), i;
    for (i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i);
    return a;
  }
  function hex(buf) {
    var a = new Uint8Array(buf), s = '', i;
    for (i = 0; i < a.length; i++) s += (a[i] < 16 ? '0' : '') + a[i].toString(16);
    return s;
  }
  function unhex(s) {
    var a = new Uint8Array(s.length / 2), i;
    for (i = 0; i < a.length; i++) a[i] = parseInt(s.substr(i * 2, 2), 16);
    return a;
  }
  function norm(code) { return String(code).toLowerCase().replace(/[^a-z0-9]/g, ''); }

  function load() {
    try { return JSON.parse(localStorage.getItem(STORE) || 'null'); } catch (e) { return null; }
  }
  function save(v) { try { localStorage.setItem(STORE, JSON.stringify(v)); } catch (e) {} }
  function forget() { try { localStorage.removeItem(STORE); } catch (e) {} key = null; salt = ''; }

  function fetchPayload() {
    return fetch('payload.json?t=' + Date.now(), { cache: 'no-store' }).then(function (r) {
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.json();
    });
  }
  function importKey(raw) {
    return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['decrypt']);
  }
  function deriveBits(code, p) {
    return crypto.subtle.importKey('raw', new TextEncoder().encode(norm(code)), 'PBKDF2', false, ['deriveBits'])
      .then(function (base) {
        return crypto.subtle.deriveBits(
          { name: 'PBKDF2', salt: b64(p.salt), iterations: p.iter, hash: 'SHA-256' }, base, 256);
      });
  }
  function decrypt(k, p) {
    return crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64(p.iv) }, k, b64(p.ct)).then(function (buf) {
      return new TextDecoder().decode(buf);
    });
  }

  function showLock(text) {
    shown = '';
    frame.srcdoc = '';
    frame.hidden = true;
    lock.hidden = false;
    msg.textContent = text || '';
    button.disabled = false;
  }
  function showScreen(html, p) {
    shown = p.ct;
    frame.srcdoc = html;
    frame.hidden = false;
    lock.hidden = true;
    input.value = '';
  }

  function unlock(code) {
    if (!latest) { showLock('No connection. Try again in a moment.'); return; }
    var p = latest;
    button.disabled = true;
    msg.textContent = 'Unlocking';
    deriveBits(code, p).then(function (bits) {
      return importKey(bits).then(function (k) {
        return decrypt(k, p).then(function (html) {
          key = k; salt = p.salt;
          save({ salt: p.salt, key: hex(bits) });
          showScreen(html, p);
        });
      });
    }).catch(function () {
      showLock('That code does not match.');
    });
  }

  function render(p) {
    latest = p;
    if (key && salt === p.salt) {
      if (p.ct === shown) return Promise.resolve();
      return decrypt(key, p).then(function (html) { showScreen(html, p); })
        .catch(function () { forget(); showLock('Enter the access code.'); });
    }
    var kept = load();
    if (kept && kept.salt === p.salt) {
      return importKey(unhex(kept.key)).then(function (k) {
        return decrypt(k, p).then(function (html) { key = k; salt = p.salt; showScreen(html, p); });
      }).catch(function () { forget(); showLock(''); });
    }
    if (kept) forget();
    showLock('');
    return Promise.resolve();
  }

  function poll() {
    fetchPayload().then(render).catch(function () {
      if (!shown && lock.hidden) showLock('No connection. Try again in a moment.');
    });
  }

  if (!window.crypto || !crypto.subtle || !window.fetch) {
    showLock('This browser cannot open the screen.');
    form.hidden = true;
    return;
  }

  // "#lock" forgets this device. "#<code>" unlocks from a bookmarked link.
  // The part after # is never sent to the server, and it is removed from the address bar.
  function takeHash() {
    var h = location.hash.replace(/^#/, '');
    if (h) { try { history.replaceState(null, '', location.pathname); } catch (e) {} }
    return h;
  }
  var hash = takeHash();
  if (hash === 'lock') { forget(); hash = ''; }
  window.addEventListener('hashchange', function () {
    var h = takeHash();
    if (h === 'lock') { forget(); showLock(''); }
    else if (h) unlock(h);
  });

  form.addEventListener('submit', function (e) {
    e.preventDefault();
    if (norm(input.value)) unlock(input.value);
  });

  fetchPayload().then(function (p) {
    return render(p).then(function () {
      if (!key && hash) unlock(hash);
    });
  }).catch(function () {
    showLock('No connection. Try again in a moment.');
  });

  setInterval(poll, POLL_MS);
  document.addEventListener('visibilitychange', function () { if (!document.hidden) poll(); });
})();
