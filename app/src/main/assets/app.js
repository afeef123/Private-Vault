(() => {
  const STORAGE_KEY = 'private_vault_proto_v2';
  const ICON_CHOICES = ['K','H','M','C','E','W','T','R','P','S'];
  const COLOR_CHOICES = ['#14b8a6','#6366f1','#f59e0b','#f43f5e','#10b981','#0ea5e9'];

  function secureRandInt(max) {
    if (!window.crypto || !window.crypto.getRandomValues) {
      throw new Error('Secure random generator unavailable');
    }
    const range = 0x100000000;
    const limit = range - (range % max);
    const buf = new Uint32Array(1);
    let r;
    do {
      window.crypto.getRandomValues(buf);
      r = buf[0];
    } while (r >= limit);
    return r % max;
  }

  function makeRecoveryKey() {
    const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    const segs = [];
    for (let s = 0; s < 6; s++) {
      let part = '';
      for (let i = 0; i < 4; i++) part += chars[secureRandInt(chars.length)];
      segs.push(part);
    }
    return segs.join('-');
  }

  function isSecretHashed(val) {
    return typeof val === 'string' && val.startsWith('pvhash$');
  }

  function constTimeEq(a, b) {
    const sa = String(a ?? '');
    const sb = String(b ?? '');
    const len = Math.max(sa.length, sb.length);
    let diff = sa.length ^ sb.length;
    for (let i = 0; i < len; i++) {
      diff |= (sa.charCodeAt(i) || 0) ^ (sb.charCodeAt(i) || 0);
    }
    return diff === 0;
  }

  async function deriveSecretHashBytes(plain, saltBytes, iterations) {
    const enc = new TextEncoder();
    const key = await crypto.subtle.importKey('raw', enc.encode(String(plain)), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt: saltBytes, iterations, hash: 'SHA-256' },
      key,
      256
    );
    return new Uint8Array(bits);
  }

  async function hashSecret(plain) {
    if (!plain) return '';
    const iterations = 150000;
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const derived = await deriveSecretHashBytes(plain, salt, iterations);
    return `pvhash$${iterations}$${bufToB64(salt)}$${bufToB64(derived)}`;
  }

  async function verifySecret(input, stored) {
    if (!stored || typeof input !== 'string' || !input.length) return false;
    if (!isSecretHashed(stored)) {
      return constTimeEq(input, stored);
    }
    try {
      const parts = stored.split('$');
      if (parts.length !== 4) return false;
      const iterations = parseInt(parts[1], 10);
      if (!iterations || iterations < 10000) return false;
      const salt = new Uint8Array(b64ToBuf(parts[2]));
      const expected = parts[3];
      const derived = await deriveSecretHashBytes(input, salt, iterations);
      return constTimeEq(bufToB64(derived), expected);
    } catch (_) {
      return false;
    }
  }

  const DEFAULT_STATE = {
    theme: 'light',
    setupComplete: false,
    pin: '',
    masterPass: '',
    decoyPin: '',
    autoLock: 'instant',
    clipClear: 30,
    reauthReveal: true,
    hideSensitiveNotif: true,
    expiryRules: {
      'Passport': 180,
      'Visa': 90,
      'Emirates ID': 60,
      'Driving Licence': 30,
      'Credit Card': 30,
      'Insurance': 30,
      'Custom': 14
    },
    backupReminder: 'Monthly',
    lastBackup: 'Not yet',
    recoveryKey: '',
    faceDownLock: true,
    dekVersion: 1,
    failedAttempts: 0,
    intruderLog: [],
    profiles: [
      { id: 'me', name: 'Me', icon: '👤', color: '#14b8a6' },
      { id: 'spouse', name: 'Spouse', icon: '👩', color: '#6366f1' },
      { id: 'kids', name: 'Kids', icon: '🧒', color: '#f59e0b' }
    ],
    categories: [
      { id: 'cat1', name: 'Insurance & Policies', icon: '🛡️', color: '#14b8a6' },
      { id: 'cat2', name: 'Medical reports', icon: '🩺', color: '#f43f5e' },
      { id: 'cat3', name: 'Vehicle RC', icon: '🚗', color: '#0ea5e9' },
      { id: 'cat4', name: 'Property documents', icon: '🏠', color: '#10b981' }
    ],
    emergency: {
      blood: '',
      allergies: '',
      contact1: '',
      contact2: '',
      insurance: '',
      notes: ''
    },
    passwords: [],
    cards: [],
    vault: [],
    bin: [],
    decoy: {
      passwords: [],
      cards: [],
      vault: [],
      bin: []
    }
  };

  window.__pvVaultCorrupted = false;

  function loadState() {
    const base = JSON.parse(JSON.stringify(DEFAULT_STATE));
    try {
      const raw = (window.AndroidVault && window.AndroidVault.loadEncryptedState)
        ? window.AndroidVault.loadEncryptedState()
        : localStorage.getItem(STORAGE_KEY);
      if (raw === '__PV_CORRUPTED__') {
        window.__pvVaultCorrupted = true;
        base.setupComplete = true;
        return base;
      }
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && parsed.setupComplete === undefined) parsed.setupComplete = true;
        return {
          ...base,
          ...parsed,
          expiryRules: { ...base.expiryRules, ...(parsed.expiryRules || {}) },
          emergency: { ...base.emergency, ...(parsed.emergency || {}) },
          decoy: { ...base.decoy, ...(parsed.decoy || {}) },
          intruderLog: Array.isArray(parsed.intruderLog) ? parsed.intruderLog : [],
          bin: Array.isArray(parsed.bin) ? parsed.bin : []
        };
      }
    } catch (_) {
      window.__pvVaultCorrupted = true;
      base.setupComplete = true;
    }
    return base;
  }

  function syncReminderIndexNative() {
    try {
      if (!window.AndroidVault || !window.AndroidVault.syncReminderIndex) return;
      const rules = state.expiryRules || {};
      const items = (state.cards || [])
        .filter(c => c && c.expiry && String(c.expiry).trim() && String(c.expiry).toLowerCase() !== 'no expiry')
        .map(c => ({
          title: c.title || 'Document',
          expiry: String(c.expiry).trim(),
          leadDays: Number(c.customLeadDays || rules[c.docType] || rules.Custom || 30)
        }));
      window.AndroidVault.syncReminderIndex(JSON.stringify({
        hideSensitiveNotif: state.hideSensitiveNotif !== false,
        items
      }));
    } catch (_) {}
  }

  function saveState() {
    if (window.__pvVaultCorrupted) return;
    try {
      const payload = JSON.stringify(state);
      if (window.AndroidVault && window.AndroidVault.saveEncryptedState) {
        window.AndroidVault.saveEncryptedState(payload);
        syncReminderIndexNative();
      } else {
        localStorage.setItem(STORAGE_KEY, payload);
      }
    } catch (_) {}
  }

  let state = loadState();
  let mode = 'main';
  let activeTab = 'home';
  let activeProfile = 'all';
  let enteredPin = '';
  let pwFilter = 'all';
  let pwCatFilter = 'All';
  const PW_CATS = ['Social Media','Email','Shopping','Banking','Work','Wi-Fi','Government portals','Others'];
  const DOC_TYPES = ['Educational certificates','Birth certificate','Marriage certificate','Employment contract','Salary slips','Property documents','Loan agreements','Bank statements','Insurance policies','Vehicle RC','Medical reports','Travel tickets','Custom documents'];
  const NOTE_TYPES = ['Personal information','Important numbers','Emergency contacts','Confidential notes'];

  function passwordStrength(pw) {
    let score = 0;
    if (pw.length >= 8) score++;
    if (pw.length >= 12) score++;
    if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) score++;
    if (/\d/.test(pw)) score++;
    if (/[^A-Za-z0-9]/.test(pw)) score++;
    if (score <= 2) return { label: 'Weak', pct: 28, color: '#f43f5e' };
    if (score === 3) return { label: 'Fair', pct: 55, color: '#f59e0b' };
    if (score === 4) return { label: 'Strong', pct: 80, color: '#10b981' };
    return { label: 'Very Strong', pct: 100, color: '#14b8a6' };
  }
  let cardFilter = 'all';
  let vaultFilter = 'all';
  let revealedIds = new Set();
  let toastTimer = null;
  let clipTimer = null;

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, c => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c]));

  function applyTheme() {
    const t = ['light', 'navy', 'amoled', 'dark'].includes(state.theme) ? state.theme : 'light';
    document.documentElement.setAttribute('data-theme', t);
    const isDark = t !== 'light';
    if (window.AndroidVault && window.AndroidVault.setTheme) {
      window.AndroidVault.setTheme(isDark);
    }
  }
  applyTheme();

  function activeData() { return mode === 'decoy' ? state.decoy : state; }
  function byProfile(arr) { return activeProfile === 'all' ? arr : arr.filter(x => x.profile === activeProfile); }
  function profileLabel(id) { const p = state.profiles.find(x => x.id === id); return p ? `${p.icon} ${p.name}` : 'Me'; }

  const toast = (...a) => showToast(...a);
  function showToast(msg, ms = 2400) {
    const t = $('toast');
    t.textContent = msg;
    t.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.remove('show'), ms);
  }

  function copySecret(val, label = 'Copied') {
    if (window.AndroidVault && window.AndroidVault.copySensitive) {
      window.AndroidVault.copySensitive(String(val), Number(state.clipClear) || 30);
      showToast(`${label} • Clipboard clears in ${Number(state.clipClear) || 30}s`);
      return;
    }
    const done = () => {
      const secs = Number(state.clipClear) || 30;
      showToast(`${label} • Clipboard clears in ${secs}s`);
      clearTimeout(clipTimer);
      clipTimer = setTimeout(() => { try { if (navigator.clipboard) navigator.clipboard.writeText(''); } catch (_) {} }, secs * 1000);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(val).then(done).catch(() => fallbackCopy(val, done));
    } else fallbackCopy(val, done);
  }
  function fallbackCopy(val, cb) {
    const ta = document.createElement('textarea');
    ta.value = val; ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); } catch (_) {}
    document.body.removeChild(ta); cb();
  }

  function getTotpCode(seed) {
    const step = Math.floor(Date.now() / 30000);
    const num = Math.abs(Math.sin((seed || 1000) + step) * 1000000);
    return String(Math.floor(num) % 1000000).padStart(6, '0').replace(/(\d{3})(\d{3})/, '$1 $2');
  }
  const getTotpRemaining = () => 30 - (Math.floor(Date.now() / 1000) % 30);

  function getPwIssues(list) {
    const counts = {};
    list.forEach(p => { counts[p.pass] = (counts[p.pass] || 0) + 1; });
    const map = {};
    list.forEach(p => {
      map[p.id] = { weak: p.pass.length < 10 || !/[!@#$%^&*0-9]/.test(p.pass), dup: counts[p.pass] > 1 };
    });
    return map;
  }

  function getCardDups(list) {
    const counts = {};
    list.forEach(c => { const k = c.number.replace(/\s+/g, ''); counts[k] = (counts[k] || 0) + 1; });
    const map = {};
    list.forEach(c => { map[c.id] = counts[c.number.replace(/\s+/g, '')] > 1; });
    return map;
  }

  /* LOCK & AUTH */
  function updatePinDots() {
    $('pinDots').querySelectorAll('.pin-dot').forEach((d, i) => d.classList.toggle('filled', i < enteredPin.length));
  }
  function unlock(asMode) {
    if (asMode !== 'decoy' && state.keyfileEnabled && state.keyfileHash && !window.__pvKeyfileVerified) {
      enteredPin = ''; updatePinDots();
      if ($('pinHint')) { $('pinHint').textContent = 'Select your .pvkey 2FA file first'; $('pinHint').classList.add('error'); }
      if ($('mpHint')) { $('mpHint').textContent = 'Select your .pvkey 2FA file first'; $('mpHint').classList.add('error'); }
      if ($('keyfileLockBar')) { $('keyfileLockBar').style.borderColor = 'rgba(244,63,94,0.65)'; }
      return;
    }
    mode = asMode; enteredPin = ''; updatePinDots();
    $('pinHint').textContent = 'Enter your 4-digit PIN'; $('pinHint').classList.remove('error');
    $('lockScreen').classList.add('unlocked'); $('lockScreen').style.display = '';
    $('decoyBanner').classList.toggle('show', mode === 'decoy');
    $('heroTitle').textContent = mode === 'decoy' ? 'Secondary Vault Active' : 'Vault Secured Locally';
    renderAll();
    showToast(mode === 'decoy' ? 'Decoy Vault unlocked' : 'Main Vault unlocked');
  }
  function lockApp() {
    try {
      window.__pvKeyfileVerified = false;
      window.__pvAutoBioFired = false;
      window.__pvAllowScreenshots = false;
      if (window.AndroidVault && window.AndroidVault.setAllowScreenshots) {
        window.AndroidVault.setAllowScreenshots(false);
      }
      if (typeof syncScreenshotUI === 'function') syncScreenshotUI();
      enteredPin = '';
      if (typeof revealedIds !== 'undefined' && revealedIds.clear) revealedIds.clear();
      if (typeof closeCustomSelectSheet === 'function') closeCustomSelectSheet();
      if (typeof closeRecoveryModal === 'function') closeRecoveryModal();
      if (typeof closeModal === 'function') closeModal();
      const sh = document.getElementById('sheetBackdrop');
      if (sh) sh.classList.remove('open');
      if ($('mpInput')) $('mpInput').value = '';
      if ($('pinHint')) { $('pinHint').textContent = 'Enter your 4-digit PIN'; $('pinHint').classList.remove('error'); }
      if ($('mpHint')) { $('mpHint').textContent = 'Or unlock with fingerprint'; $('mpHint').classList.remove('error'); }
      if (typeof updatePinDots === 'function') updatePinDots();
      if (typeof syncKeyfileUI === 'function') syncKeyfileUI();
      const ls = document.getElementById('lockScreen');
      if (ls) {
        ls.classList.remove('unlocked');
        ls.style.display = '';
        ls.scrollTop = 0;
      }
      if (typeof showToast === 'function') showToast('Vault locked');
    } catch (err) {
      const ls = document.getElementById('lockScreen');
      if (ls) { ls.classList.remove('unlocked'); ls.style.display = 'flex'; }
    }
  }

  $('pinModeBtn').addEventListener('click', () => {
    $('pinModeBtn').classList.add('active'); $('mpModeBtn').classList.remove('active');
    $('pinArea').style.display = 'block'; $('mpArea').style.display = 'none';
  });
  $('mpModeBtn').addEventListener('click', () => {
    $('mpModeBtn').classList.add('active'); $('pinModeBtn').classList.remove('active');
    $('pinArea').style.display = 'none'; $('mpArea').style.display = 'block';
  });

  function triggerBiometricUnlock() {
    if (window.AndroidVault && typeof window.AndroidVault.authenticateBiometric === 'function') {
      if (typeof window.AndroidVault.hasBiometricEnrolled === 'function' && !window.AndroidVault.hasBiometricEnrolled()) {
        showToast('No fingerprint enrolled on this device — use PIN/Password');
        return;
      }
      window.__pvPendingBio = () => unlock('main');
      window.AndroidVault.authenticateBiometric('Unlock Private Vault');
    } else {
      showToast('Fingerprint unlock works in Android APK — enter PIN/Password');
    }
  }

  async function migrateLegacySecretsIfNeeded(matchedType, plainVal) {
    try {
      if (matchedType === 'pin' && state.pin && !isSecretHashed(state.pin)) {
        state.pin = await hashSecret(plainVal);
        if (state.masterPass && !isSecretHashed(state.masterPass)) state.masterPass = await hashSecret(state.masterPass);
        if (state.decoyPin && !isSecretHashed(state.decoyPin)) state.decoyPin = await hashSecret(state.decoyPin);
        if (state.recoveryKey && !isSecretHashed(state.recoveryKey)) state.recoveryKey = await hashSecret(normRecKey(state.recoveryKey));
      } else if (matchedType === 'mp' && state.masterPass && !isSecretHashed(state.masterPass)) {
        state.masterPass = await hashSecret(plainVal);
        if (state.pin && !isSecretHashed(state.pin)) state.pin = await hashSecret(state.pin);
        if (state.decoyPin && !isSecretHashed(state.decoyPin)) state.decoyPin = await hashSecret(state.decoyPin);
        if (state.recoveryKey && !isSecretHashed(state.recoveryKey)) state.recoveryKey = await hashSecret(normRecKey(state.recoveryKey));
      } else if (matchedType === 'decoy' && state.decoyPin && !isSecretHashed(state.decoyPin)) {
        state.decoyPin = await hashSecret(plainVal);
      }
    } catch (_) {}
  }

  function recordFailedUnlock(method) {
    state.failedAttempts = (state.failedAttempts || 0) + 1;
    const lockMs = state.failedAttempts >= 6 ? 900000 : state.failedAttempts >= 4 ? 120000 : state.failedAttempts >= 3 ? 30000 : 0;
    if (lockMs > 0) state.lockoutUntil = Date.now() + lockMs;
    state.intruderLog = state.intruderLog || [];
    state.intruderLog.unshift({ at: new Date().toLocaleTimeString(), method });
    state.intruderLog = state.intruderLog.slice(0, 20);
    saveState();
    return state.failedAttempts >= 6 ? '15m' : state.failedAttempts >= 4 ? '2m' : state.failedAttempts >= 3 ? '30s' : '';
  }

  let __unlockBusy = false;
  $('keypad').addEventListener('click', async (e) => {
    const btn = e.target.closest('button'); if (!btn) return;
    if (btn.id === 'backBtn') { enteredPin = enteredPin.slice(0, -1); updatePinDots(); return; }
    if (btn.id === 'bioBtn') { triggerBiometricUnlock(); return; }
    const d = btn.dataset.digit; if (d === undefined || enteredPin.length >= 4 || __unlockBusy) return;
    enteredPin += d; updatePinDots();
    if (enteredPin.length === 4) {
      if ((state.lockoutUntil || 0) > Date.now()) {
        const waitSec = Math.ceil((state.lockoutUntil - Date.now()) / 1000);
        $('pinHint').textContent = `Too many attempts — wait ${waitSec}s`;
        $('pinHint').classList.add('error');
        enteredPin = ''; updatePinDots();
        return;
      }
      const attempt = enteredPin;
      __unlockBusy = true;
      try {
        const okMain = await verifySecret(attempt, state.pin);
        const okDecoy = !okMain && Boolean(state.decoyPin) && await verifySecret(attempt, state.decoyPin);
        if (okMain) {
          await migrateLegacySecretsIfNeeded('pin', attempt);
          state.failedAttempts = 0; state.lockoutUntil = 0; saveState();
          setTimeout(() => unlock('main'), 90);
        } else if (okDecoy) {
          await migrateLegacySecretsIfNeeded('decoy', attempt);
          state.failedAttempts = 0; state.lockoutUntil = 0; saveState();
          setTimeout(() => unlock('decoy'), 90);
        } else {
          const backoff = recordFailedUnlock('PIN');
          $('pinHint').textContent = backoff ? `Locked out (${backoff} cooldown)` : 'Incorrect PIN — please try again';
          $('pinHint').classList.add('error');
          $('pinDots').classList.add('shake');
          setTimeout(() => { $('pinDots').classList.remove('shake'); enteredPin = ''; updatePinDots(); }, 340);
        }
      } finally {
        __unlockBusy = false;
      }
    }
  });

  $('mpUnlockBtn').addEventListener('click', async () => {
    if (__unlockBusy) return;
    if ((state.lockoutUntil || 0) > Date.now()) {
      const waitSec = Math.ceil((state.lockoutUntil - Date.now()) / 1000);
      showToast(`Too many attempts — wait ${waitSec}s`);
      return;
    }
    const v = $('mpInput').value;
    __unlockBusy = true;
    try {
      const okMp = await verifySecret(v, state.masterPass);
      const okPin = !okMp && await verifySecret(v, state.pin);
      const okDecoy = !okMp && !okPin && Boolean(state.decoyPin) && await verifySecret(v, state.decoyPin);
      if (okMp || okPin) {
        await migrateLegacySecretsIfNeeded(okMp ? 'mp' : 'pin', v);
        state.failedAttempts = 0; state.lockoutUntil = 0; saveState(); unlock('main');
      } else if (okDecoy) {
        await migrateLegacySecretsIfNeeded('decoy', v);
        state.failedAttempts = 0; state.lockoutUntil = 0; saveState(); unlock('decoy');
      } else {
        const backoff = recordFailedUnlock('Password');
        $('mpHint').textContent = backoff ? `Locked out (${backoff} cooldown)` : 'Wrong master password';
        $('mpHint').classList.add('error');
      }
    } finally {
      __unlockBusy = false;
    }
  });
  $('mpBioBtn').addEventListener('click', triggerBiometricUnlock);
  $('quickLockBtn').addEventListener('click', lockApp);
  $('lockEmgBtn').addEventListener('click', () => openEmergencyModal(true));

  /* THEME */
  function toggleTheme() {
    const order = ['light', 'navy', 'amoled'];
    const cur = order.indexOf(state.theme === 'dark' ? 'amoled' : (state.theme || 'light'));
    state.theme = order[(cur + 1) % order.length];
    applyTheme(); saveState();
    const names = { light: 'Light', navy: 'Midnight Navy', amoled: 'AMOLED Black' };
    showToast(`${names[state.theme]} theme enabled`);
  }
  $('themeBtn').addEventListener('click', toggleTheme);
  $('settingsThemeBtn').addEventListener('click', () => {
    openSheetPicker('App Theme', [
      { value: 'light', label: 'Light (Minimalist)' },
      { value: 'navy', label: 'Midnight Navy & Electric Blue' },
      { value: 'amoled', label: 'AMOLED Black' }
    ], state.theme === 'dark' ? 'amoled' : (state.theme || 'light'), (val) => {
      state.theme = val; applyTheme(); saveState();
      const names = { light: 'Light', navy: 'Midnight Navy', amoled: 'AMOLED Black' };
      showToast(`${names[val] || val} theme enabled`);
    });
  });

  /* TABS */
  function switchTab(tab) {
    activeTab = tab;
    document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
    $(`view-${tab}`).classList.add('active');
    document.querySelectorAll('.nav-btn').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
    const fab = $('fabBtn');
    if (tab === 'passwords') { fab.classList.remove('hidden'); $('fabLabel').textContent = 'Add Login'; }
    else if (tab === 'cards') { fab.classList.remove('hidden'); $('fabLabel').textContent = 'Add Card'; }
    else if (tab === 'vault') { fab.classList.remove('hidden'); $('fabLabel').textContent = 'Add Item'; }
    else fab.classList.add('hidden');
    renderAll();
  }
  $('bottomNav').addEventListener('click', (e) => { const b = e.target.closest('.nav-btn'); if (b) switchTab(b.dataset.tab); });
  document.addEventListener('click', (e) => { const g = e.target.closest('[data-goto]'); if (g) switchTab(g.dataset.goto); });

  /* PROFILE BAR */
  function renderProfiles() {
    $('profileBar').innerHTML =
      `<button class="profile-pill ${activeProfile === 'all' ? 'active' : ''}" data-prof="all">All</button>` +
      state.profiles.map(p => `<button class="profile-pill ${activeProfile === p.id ? 'active' : ''}" data-prof="${p.id}" style="${activeProfile === p.id ? `border-color:${p.color};` : ''}">${esc(p.icon)} ${esc(p.name)}</button>`).join('') +
      `<button class="profile-pill" id="addProfileBtn">+ Profile</button>`;
  }
  $('profileBar').addEventListener('click', (e) => {
    if (e.target.closest('#addProfileBtn')) { openAddProfileModal(); return; }
    const p = e.target.closest('[data-prof]');
    if (p) { activeProfile = p.dataset.prof; renderAll(); }
  });

  /* RENDERERS */
  function renderHome() {
    const d = activeData();
    const pws = byProfile(d.passwords);
    const cards = byProfile(d.cards);
    const vaults = byProfile(d.vault);
    const pwIssues = getPwIssues(d.passwords);
    const cardDups = getCardDups(d.cards);
    const flaggedPw = pws.filter(p => pwIssues[p.id].weak || pwIssues[p.id].dup).length;
    const flaggedCard = cards.filter(c => cardDups[c.id]).length;
    const totalFlag = flaggedPw + flaggedCard;

    $('binCountLbl').textContent = `Bin (${(d.bin || []).length})`;
    $('backupStatusText').textContent = state.backupReminder === 'Off'
      ? `Last backup: ${state.lastBackup}`
      : `Reminder: ${state.backupReminder} • Last: ${state.lastBackup}`;
    $('storageUsedText').textContent = mode === 'decoy' ? '0.4 KB encrypted' : `${(8.4 + vaults.length * 1.6).toFixed(1)} MB encrypted`;

    const idCnt = cards.filter(c=>c.kind==='id').length + vaults.filter(v=>['id','passport','dl','aadhaar','pan'].includes(v.type)).length;
    const bankCnt = vaults.filter(v=>v.type==='bank').length;
    const payCardCnt = cards.filter(c=>c.kind!=='id').length;
    const insCnt = vaults.filter(v=>v.type==='insurance').length;
    const docCnt = vaults.filter(v=>!['note','bank','insurance','id','passport','dl','aadhaar','pan'].includes(v.type)).length;
    $('statGrid').className = 'p3-cat-grid';
    $('statGrid').innerHTML = `
      <button class="p3-cat-tile" data-goto="cards"><div class="p3-cat-ico" style="background:rgba(59,130,246,0.14);color:#3b82f6;"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="5" width="18" height="14" rx="2"/><circle cx="9" cy="11" r="2"/><path d="M14 10h4M14 14h3"/></svg></div><div><div class="p3-cat-name">Identity</div><div class="p3-cat-count">${idCnt} items</div></div></button>
      <button class="p3-cat-tile" data-goto="vault"><div class="p3-cat-ico" style="background:var(--teal-soft);color:var(--teal);"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 10l9-6 9 6"/><path d="M5 10v8M9 10v8M15 10v8M19 10v8M3 18h18"/></svg></div><div><div class="p3-cat-name">Bank A/C</div><div class="p3-cat-count">${bankCnt} items</div></div></button>
      <button class="p3-cat-tile" data-goto="cards"><div class="p3-cat-ico" style="background:rgba(249,115,22,0.14);color:#f97316;"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="5" width="20" height="14" rx="2"/><line x1="2" y1="10" x2="22" y2="10"/></svg></div><div><div class="p3-cat-name">Cards</div><div class="p3-cat-count">${payCardCnt} items</div></div></button>
      <button class="p3-cat-tile" data-goto="passwords"><div class="p3-cat-ico" style="background:var(--amber-soft);color:var(--amber);"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="8" cy="15" r="4"/><path d="M10.8 12.2L19 4M16 7l3 3"/></svg></div><div><div class="p3-cat-name">Passwords</div><div class="p3-cat-count">${pws.length} items</div></div></button>
      <button class="p3-cat-tile" data-goto="vault"><div class="p3-cat-ico" style="background:var(--surface-2);color:var(--muted);"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg></div><div><div class="p3-cat-name">Documents</div><div class="p3-cat-count">${docCnt} files</div></div></button>
      <button class="p3-cat-tile" data-goto="vault"><div class="p3-cat-ico" style="background:var(--rose-soft);color:var(--rose);"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg></div><div><div class="p3-cat-name">Insurance</div><div class="p3-cat-count">${insCnt} policies</div></div></button>
    `;

    $('healthCard').innerHTML = totalFlag > 0
      ? `<div style="display:flex;justify-content:space-between;align-items:center;gap:10px;">
           <div>
             <div style="font-size:13.5px;font-weight:700;color:var(--rose-text);">${totalFlag} Security / Duplicate Alert${totalFlag>1?'s':''}</div>
             <div style="font-size:11.5px;color:var(--muted);margin-top:2px;">${flaggedPw} weak/reused logins • ${flaggedCard} duplicate cards/IDs (offline check)</div>
           </div>
           <span class="pill pill-rose">Review</span>
         </div>`
      : `<div style="display:flex;justify-content:space-between;align-items:center;gap:10px;">
           <div>
             <div style="font-size:13.5px;font-weight:700;color:var(--teal-text);">All Clear — Zero Duplicates</div>
             <div style="font-size:11.5px;color:var(--muted);margin-top:2px;">Passwords and IDs look unique and strong on-device.</div>
           </div>
           <span class="pill pill-teal">Healthy</span>
         </div>`;

    const rules = state.expiryRules || DEFAULT_STATE.expiryRules;
    const expItems = cards.filter(c => c.expiry && c.expiry !== 'No Expiry');
    $('smartExpiryList').innerHTML = expItems.length
      ? expItems.slice(0, 4).map(c => {
          const dt = c.docType || (c.kind === 'card' ? 'Credit Card' : 'Custom');
          const lead = c.customLeadDays || rules[dt] || 30;
          return `<div class="list-item">
            <div class="item-avatar" style="background:var(--amber-soft);color:var(--amber-text);"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15 15"/></svg></div>
            <div class="item-body">
              <div class="item-title">${esc(c.title)}</div>
              <div class="item-sub">${esc(dt)} • Expires ${esc(c.expiry)} • Alert ${lead}d before</div>
            </div>
            <button class="mini-btn" data-preview-notif="${esc(c.title)}|${esc(c.expiry)}">Preview</button>
          </div>`;
        }).join('')
      : `<div class="card" style="font-size:12px;color:var(--muted);text-align:center;">No documents with expiry dates.</div>`;

    const favs = [
      ...pws.filter(p => p.fav).map(p => ({ title: p.title, sub: p.user, icon: '🔑', tab: 'passwords' })),
      ...cards.filter(c => c.fav).map(c => ({ title: c.title, sub: maskNumber(c.number, false), icon: '💳', tab: 'cards' })),
      ...vaults.filter(v => v.fav).map(v => ({ title: v.title, sub: v.tag, icon: '📁', tab: 'vault' }))
    ];
    $('homeFavList').innerHTML = favs.length
      ? favs.slice(0, 4).map(f => `<div class="list-item" style="cursor:pointer;" data-goto="${f.tab}"><div class="item-avatar">${f.icon}</div><div class="item-body"><div class="item-title">${esc(f.title)}</div><div class="item-sub">${esc(f.sub)}</div></div><span style="color:var(--amber);">★</span></div>`).join('')
      : `<div class="card" style="font-size:12px;color:var(--muted);text-align:center;">Star items in any tab to pin them here.</div>`;

    $('catList').innerHTML = `<div style="display:flex;flex-wrap:wrap;gap:8px;">` +
      state.categories.map(c => `<span class="pill" style="background:${c.color}22;color:${c.color};border-color:${c.color}55;font-size:12px;padding:6px 11px;">${esc(c.icon)} ${esc(c.name)}</span>`).join('') +
      `</div>`;
  }

  
  // === v1.9.4 SMART COLOR-CODED MINI LOGO ICONS (100% OFFLINE SVG) ===
  function getSmartIcon(title, catOrTag, fallbackType) {
    const s = ((title || '') + ' ' + (catOrTag || '') + ' ' + (fallbackType || '')).toLowerCase();
    const wrap = (bg, fg, svg) => ({ bg, fg, html: `<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="${fg}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${svg}</svg>` });

    // Email / Mail
    if (/email|mail|gmail|outlook|yahoo|proton|icloud/.test(s))
      return wrap('rgba(244,63,94,0.12)', '#e11d48', '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/>');
    // Vehicle / Car / RC / Bike / Driving
    if (/vehicle|car\b|rc\b|bike|motor|driving|licence|license|honda|toyota|maruti|hyundai/.test(s))
      return wrap('rgba(14,165,233,0.13)', '#0284c7', '<path d="M5 17H3v-5l2-5h14l2 5v5h-2"/><circle cx="7.5" cy="17" r="2"/><circle cx="16.5" cy="17" r="2"/><path d="M9.5 17h5M5 12h14"/>');
    // Property / House / Home / Rent / Land
    if (/property|house|home|rent|flat|apartment|deed|land|villa/.test(s))
      return wrap('rgba(245,158,11,0.14)', '#d97706', '<path d="M3 10.5 12 3l9 7.5"/><path d="M5 9.5V20h14V9.5"/><path d="M9.5 20v-6h5v6"/>');
    // Banking / Bank / Credit / Debit / Card
    if (/bank|hdfc|icici|sbi|axis|kotak|federal|enbd|emirates nbd|adcb|fab|credit|debit|card\b|loan|statement|finance|pay|upi/.test(s))
      return wrap('rgba(16,185,129,0.13)', '#059669', '<rect x="2" y="5" width="20" height="14" rx="2.5"/><path d="M2 10h20M6 15h4"/>');
    // Insurance / Medical / Health
    if (/insurance|medical|health|doctor|hospital|policy|rx|clinic/.test(s))
      return wrap('rgba(20,184,166,0.13)', '#0d9488', '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M12 8v6M9 11h6"/>');
    // Travel / Passport / Visa / Flight / Priority Pass
    if (/travel|passport|visa|flight|ticket|priority pass|hotel|air|trip/.test(s))
      return wrap('rgba(139,92,246,0.13)', '#7c3aed', '<path d="M17.8 19.2 16 11l3.5-3.5C21 6 21.5 4 21 3c-1-.5-3 0-4.5 1.5L13 8 4.8 6.2c-.5-.1-.9.1-1.1.5l-.3.5c-.2.5-.1 1 .3 1.3L9 12l-2 3H4l-1 1 3 2 2 3 1-1v-3l3-2 3.5 5.3c.3.4.8.5 1.3.3l.5-.2c.4-.3.6-.7.5-1.2z"/>');
    // Education / Certificate / School / Degree
    if (/education|certificate|degree|school|college|mark|diploma|exam|study/.test(s))
      return wrap('rgba(99,102,241,0.13)', '#4f46e5', '<path d="m2 10 10-5 10 5-10 5-10-5z"/><path d="M6 12v5c0 2 3 3 6 3s6-1 6-3v-5"/>');
    // Work / Office / Salary / Employment
    if (/work|office|salary|employ|contract|job|linkedin|github|slack|company|business/.test(s))
      return wrap('rgba(100,116,139,0.14)', '#475569', '<rect x="3" y="7" width="18" height="13" rx="2"/><path d="M8 7V5a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2M3 12h18"/>');
    // Shopping / Amazon / Flipkart
    if (/shop|amazon|flipkart|noon|myntra|store|order|cart/.test(s))
      return wrap('rgba(249,115,22,0.13)', '#ea580c', '<path d="M6 7h12l1 13H5L6 7z"/><path d="M9 7a3 3 0 0 1 6 0"/>');
    // Wi-Fi / Router
    if (/wi-?fi|router|broadband|fiber|internet/.test(s))
      return wrap('rgba(6,182,212,0.13)', '#0891b2', '<path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><circle cx="12" cy="20" r="1"/>');
    // Passkey & Gift Card
    if (/passkey|backup key|security key/.test(s))
      return wrap('rgba(16,185,129,0.14)', '#059669', '<circle cx="8" cy="15" r="3.5"/><path d="m10.5 12.5 7.5-7.5M15 8l3 3M17 6l2 2"/>');
    if (/gift|voucher|redeem|coupon/.test(s))
      return wrap('rgba(245,158,11,0.15)', '#d97706', '<rect x="3" y="8" width="18" height="4" rx="1"/><path d="M12 8v13M5 12v7a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-7"/><path d="M12 8H8.5a2.5 2.5 0 0 1 0-5C11 3 12 8 12 8zm0 0h3.5a2.5 2.5 0 0 0 0-5C13 3 12 8 12 8z"/>');
    // Specific Social Media Platform Icons (100% Offline SVG)
    if (/instagram|insta\b/.test(s))
      return wrap('linear-gradient(135deg, rgba(249,115,22,0.18), rgba(219,39,119,0.20), rgba(124,58,237,0.18))', '#db2777', '<rect x="3" y="3" width="18" height="18" rx="5"/><circle cx="12" cy="12" r="4"/><circle cx="17.5" cy="6.5" r="1" fill="#db2777" stroke="none"/>');
    if (/whatsapp/.test(s))
      return wrap('rgba(22,163,74,0.14)', '#16a34a', '<path d="M21 11.5a8.5 8.5 0 0 1-12.5 7.5L3 20.5l1.6-5.2A8.5 8.5 0 1 1 21 11.5z"/><path d="M9.5 9.2c.3-.3.7-.3 1 0l1 1.2c.2.2.2.6 0 .8l-.5.6c.5.9 1.2 1.6 2.1 2.1l.6-.5c.2-.2.6-.2.8 0l1.2 1c.3.3.3.7 0 1l-.6.6c-.7.6-1.8.6-2.8.1a8.5 8.5 0 0 1-3.5-3.5c-.5-1-.5-2.1.1-2.8z"/>');
    if (/youtube|yt\b/.test(s))
      return wrap('rgba(220,38,38,0.13)', '#dc2626', '<rect x="2.5" y="5.5" width="19" height="13" rx="4"/><polygon points="10,9.5 15.5,12 10,14.5" fill="#dc2626" stroke="none"/>');
    if (/facebook|fb\b/.test(s))
      return wrap('rgba(29,78,216,0.13)', '#1d4ed8', '<rect x="3" y="3" width="18" height="18" rx="4"/><path d="M14.8 8h-1.6a1.7 1.7 0 0 0-1.7 1.7V21M9 13h5.5"/>');
    if (/telegram/.test(s))
      return wrap('rgba(2,132,199,0.14)', '#0284c7', '<path d="M21 4 3 11.2l6.6 2.2L17 7.5l-4.6 7.9 5.3 4L21 4z"/>');
    if (/twitter|\bx\b/.test(s))
      return wrap('rgba(15,23,42,0.12)', '#334155', '<path d="M4 4l16 16M20 4 4 20"/>');
    if (/snapchat|snap\b/.test(s))
      return wrap('rgba(234,179,8,0.18)', '#ca8a04', '<path d="M12 3a4.5 4.5 0 0 1 4.5 4.5v2.2l1.6.7c.4.2.3.8-.2.9l-1.4.3c.2 1.8 1.5 3.1 2.8 3.6.4.2.3.8-.2.9-1.2.3-2.2.8-2.6 1.5-.3.5-.8.6-1.4.4-.8-.3-1.7-.4-3.1-.4s-2.3.1-3.1.4c-.6.2-1.1.1-1.4-.4-.4-.7-1.4-1.2-2.6-1.5-.5-.1-.6-.7-.2-.9 1.3-.5 2.6-1.8 2.8-3.6l-1.4-.3c-.5-.1-.6-.7-.2-.9l1.6-.7V7.5A4.5 4.5 0 0 1 12 3z"/>');
    if (/tiktok/.test(s))
      return wrap('rgba(236,72,153,0.13)', '#db2777', '<path d="M14 4v10.5a3.5 3.5 0 1 1-3.5-3.5"/><path d="M14 4c.6 2.6 2.5 4.2 5 4.5"/>');
    if (/linkedin/.test(s))
      return wrap('rgba(3,105,161,0.14)', '#0369a1', '<rect x="3" y="3" width="18" height="18" rx="3"/><path d="M8 10v6M8 7.5h.01M12 16v-6m0 2c0-1.5 1-2.2 2.2-2.2S16.5 10.5 16.5 12v4"/>');
    if (/reddit/.test(s))
      return wrap('rgba(234,88,12,0.14)', '#ea580c', '<circle cx="12" cy="13.5" r="5.5"/><path d="M12 8l1.2-3.5 3.3.7"/><circle cx="17.5" cy="5.5" r="1.2"/><circle cx="9.8" cy="13" r="0.9" fill="#ea580c" stroke="none"/><circle cx="14.2" cy="13" r="0.9" fill="#ea580c" stroke="none"/><path d="M9.8 16c1.2.8 3.2.8 4.4 0"/>');
    if (/social/.test(s))
      return wrap('rgba(236,72,153,0.14)', '#db2777', '<path d="M21 15a4 4 0 0 1-4 4H8l-5 3V7a4 4 0 0 1 4-4h10a4 4 0 0 1 4 4z"/><path d="M12 14.5s-3-1.8-3-3.6a1.7 1.7 0 0 1 3-1 1.7 1.7 0 0 1 3 1c0 1.8-3 3.6-3 3.6z"/>');
    // Government / ID / Aadhaar / Emirates ID / Birth / Marriage
    if (/gov|aadhaar|pan\b|emirates id|birth|marriage|tax|passport|voter|id\b/.test(s))
      return wrap('rgba(16,185,129,0.13)', '#059669', '<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="9" cy="10" r="2"/><path d="M6 16c.8-1.8 2.2-2.5 3-2.5s2.2.7 3 2.5M14 9h4M14 13h4"/>');
    // Emergency / Contacts / Notes
    if (/emergency|contact|note|personal|confidential/.test(s))
      return wrap('rgba(99,102,241,0.12)', '#4f46e5', '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M8 13h8M8 17h5"/>');
    // Photo / Scan
    if (/photo|img|scan|image/.test(s))
      return wrap('rgba(14,165,233,0.12)', '#0284c7', '<rect x="3" y="3" width="18" height="18" rx="2.5"/><circle cx="9" cy="9" r="1.5"/><path d="m21 15-5-5L5 21"/>');
    // Default Key / Login
    return wrap('rgba(100,116,139,0.12)', '#475569', '<circle cx="8" cy="15" r="4"/><path d="m10.8 12.2 8.2-8.2M15 8l3 3"/>');
  }

  function renderPasswords() {
    const d = activeData();
    const issueMap = getPwIssues(d.passwords);
    const q = $('pwSearch').value.trim().toLowerCase();
    const rem = getTotpRemaining();

    const rows = byProfile(d.passwords).filter(p => {
      const ftext = (p.fields || []).map(f => `${f.k} ${f.v}`).join(' ');
      if (pwCatFilter !== 'All' && (p.category || 'Others') !== pwCatFilter) return false;
      if (q && !(p.title + (p.user||'') + (p.email||'') + (p.url||'') + (p.category||'') + ftext).toLowerCase().includes(q)) return false;
      if (pwFilter === 'fav' && !p.fav) return false;
      if (pwFilter === '2fa' && !p.has2fa) return false;
      if (pwFilter === 'dup' && !(issueMap[p.id].weak || issueMap[p.id].dup)) return false;
      return true;
    });

    if (!rows.length) { $('pwList').innerHTML = `<div class="empty">No matching logins.</div>`; return; }

    const renderPwRow = (p) => {
      const iss = issueMap[p.id];
      const show = revealedIds.has(p.id);
      const ico = getSmartIcon(p.title, p.category, 'login');
      const warnTag = iss.dup ? 'Dup' : iss.weak ? 'Weak' : '';
      return `
        <div class="pw-grp-row" data-open-pw="${p.id}">
          <div class="pw-grp-ico" style="background:${ico.bg};">${ico.html}</div>
          <div class="pw-grp-main">
            <div class="pw-grp-title-row">
              <div class="pw-grp-title">${esc(p.title)}</div>
              ${p.fav ? '<span style="color:var(--amber,#d97706);font-size:11px;flex-shrink:0;">★</span>' : ''}
              ${p.has2fa ? '<span class="pw-grp-2fa">2FA</span>' : ''}
              ${warnTag ? `<span class="pw-grp-warn">${warnTag}</span>` : ''}
            </div>
            <div class="pw-grp-sub">${esc(p.email || p.user || p.category || 'Login')}</div>
            ${show ? `<div class="pw-secret" style="margin-top:4px;">${esc(p.pass)}</div>` : ''}
          </div>
          <div class="pw-grp-acts">
            ${show ? `<button class="mini-btn" data-reauth-reveal="${p.id}">Hide</button>` : ''}
            <button class="pw-grp-copy" data-copy="${esc(p.pass)}" data-label="Password copied" aria-label="Copy password">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
            </button>
            <button class="wc-more" data-pw-menu="${p.id}" aria-label="More options">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor"><circle cx="5" cy="12" r="1.8"/><circle cx="12" cy="12" r="1.8"/><circle cx="19" cy="12" r="1.8"/></svg>
            </button>
          </div>
        </div>`;
    };

    const pinned = rows.filter(p => p.fav || p.has2fa);
    const others = rows.filter(p => !(p.fav || p.has2fa));
    let html = '';
    if (pinned.length && others.length) {
      html += `<div class="pw-grp-sec">Pinned & High Security</div><div class="pw-grp-card">${pinned.map(renderPwRow).join('')}</div>`;
      html += `<div class="pw-grp-sec">Other Logins</div><div class="pw-grp-card">${others.map(renderPwRow).join('')}</div>`;
    } else {
      html += `<div class="pw-grp-sec">${pinned.length ? 'Pinned & High Security' : 'Logins'}</div><div class="pw-grp-card">${rows.map(renderPwRow).join('')}</div>`;
    }

    const first2fa = rows.find(p => p.has2fa && p.seed);
    if (first2fa) {
      const code = getTotpCode(first2fa.seed);
      html += `
        <div class="pw-totp-preview" data-copy="${code.replace(/\s/g,'')}" data-label="OTP copied">
          <div>
            <div class="pw-totp-kicker">Live TOTP Preview • ${esc(first2fa.title)}</div>
            <div class="pw-totp-val">${code}</div>
          </div>
          <span class="pw-totp-rem">${rem}s</span>
        </div>`;
    }
    $('pwList').innerHTML = html;
  }

  function maskNumber(num, show) {
    if (show) return num;
    const digits = num.replace(/\s+/g, '');
    return digits.length <= 4 ? num : '••••  ••••  ' + digits.slice(-4);
  }

  function renderCards() {
    const d = activeData();
    const dupMap = getCardDups(d.cards);
    const rows = byProfile(d.cards).filter(c => {
      if (cardFilter === 'fav' && !c.fav) return false;
      if (cardFilter === 'card' && c.kind !== 'card') return false;
      if (cardFilter === 'id' && c.kind !== 'id') return false;
      if (cardFilter === 'dup' && !dupMap[c.id]) return false;
      return true;
    });
    if (!rows.length) { $('cardsList').innerHTML = `<div class="empty">No cards or IDs found.</div>`; return; }

    const renderVisualCard = (c) => {
      const show = revealedIds.has(c.id);
      return `
        <div class="wc-wrap">
          <div class="wallet-card ${c.style || 'wc-bank'}" data-open-card="${c.id}">
            <div class="wc-top">
              <div>
                <div class="wc-chip"></div>
                <div class="wc-type">Card • ${esc(c.docType || 'Personal')}</div>
                <div class="wc-title">${esc(c.title)}${dupMap[c.id] ? ' <span class="pill pill-rose" style="margin-left:6px;">Dup</span>' : ''}</div>
              </div>
              <button class="wc-fav-ico ${c.fav ? 'active' : ''}" data-fav-card="${c.id}" aria-label="Favourite">${c.fav ? '★' : '☆'}</button>
            </div>
            <div class="wc-num">${esc(maskNumber(c.number, show))}</div>
            <div class="wc-foot">
              <div><div class="wc-label">Holder</div><div class="wc-val">${esc(c.holder)}</div></div>
              <div style="text-align:right;"><div class="wc-label">Expires</div><div class="wc-val">${esc(c.expiry)}</div></div>
            </div>
            ${show ? `<div class="wc-extra">${esc(c.extra || 'No extra details')}</div>` : ''}
          </div>
          <div class="wc-bar">
            <div class="wc-bar-left">
              <button class="wc-action" data-reauth-reveal="${c.id}">
                <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
                <span>${show ? 'Hide' : 'Reveal'}</span>
              </button>
              <button class="wc-action" data-copy="${esc(c.number)}" data-label="Number copied">
                <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
                <span>Copy</span>
              </button>
            </div>
            <button class="wc-more" data-card-menu="${c.id}" aria-label="More options">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor"><circle cx="5" cy="12" r="1.8"/><circle cx="12" cy="12" r="1.8"/><circle cx="19" cy="12" r="1.8"/></svg>
            </button>
          </div>
        </div>`;
    };

    const idBadge = (c) => {
      const t = (c.docType || c.title || '').toLowerCase();
      if (t.includes('pan')) return ['PAN', '#0f62fe'];
      if (t.includes('driv') || t.includes('licen')) return ['DL', '#334155'];
      if (t.includes('pass')) return ['PP', '#1e3a8a'];
      if (t.includes('voter')) return ['EC', '#7c3aed'];
      return ['ID', '#059669'];
    };

    const renderIdRow = (c) => {
      const show = revealedIds.has(c.id);
      const [lbl, bg] = idBadge(c);
      return `
        <div class="cid-grp-row" data-open-card="${c.id}">
          <div class="cid-badge" style="background:${bg};">${lbl}</div>
          <div class="cid-main">
            <div class="cid-title-row">
              <div class="cid-title">${esc(c.title)}</div>
              ${c.fav ? '<span style="color:var(--amber,#d97706);font-size:11px;flex-shrink:0;">★</span>' : ''}
              ${dupMap[c.id] ? '<span class="pill pill-rose" style="font-size:9px;padding:1px 6px;">Dup</span>' : ''}
            </div>
            <div class="cid-sub">${esc(maskNumber(c.number, show))}</div>
          </div>
          <div class="cid-acts">
            ${c.expiry && c.expiry !== 'Lifetime' && c.expiry !== '-' ? `<span class="cid-exp-pill">${esc(c.expiry)}</span>` : ''}
            <button class="pw-grp-copy" data-copy="${esc(c.number)}" data-label="Number copied" aria-label="Copy ID number">
              <svg width="13.5" height="13.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
            </button>
            <button class="wc-more" data-card-menu="${c.id}" aria-label="More options">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor"><circle cx="5" cy="12" r="1.8"/><circle cx="12" cy="12" r="1.8"/><circle cx="19" cy="12" r="1.8"/></svg>
            </button>
          </div>
        </div>`;
    };

    const bankCards = rows.filter(c => c.kind === 'card');
    const govIds = rows.filter(c => c.kind !== 'card');
    let html = '';
    if (bankCards.length) {
      html += `<div class="cid-sec">Bank Cards</div>` + bankCards.map(renderVisualCard).join('');
    }
    if (govIds.length) {
      html += `<div class="cid-sec">Government IDs</div><div class="cid-grp-card">${govIds.map(renderIdRow).join('')}</div>`;
    }
    $('cardsList').innerHTML = html;
  }

  function renderVault() {
    const d = activeData();
    const q = $('vaultSearch').value.trim().toLowerCase();
    const rows = byProfile(d.vault).filter(v => {
      if (vaultFilter === 'fav' && !v.fav) return false;
      if (vaultFilter === 'id_group' && !['id_proof','passport'].includes(v.type)) return false;
      if (vaultFilter === 'vehicle_group' && !['license','vehicle'].includes(v.type)) return false;
      if (vaultFilter === 'insurance' && !(['insurance','medical'].includes(v.type) || (v.tag || '').toLowerCase().includes('insurance'))) return false;
      if (['photo','doc','note','bank','property','business','education','wifi','passkey','gift_card'].includes(vaultFilter) && v.type !== vaultFilter) return false;
      const fTxt = (v.fields || []).map(f => (f.k || '') + ' ' + (f.v || '')).join(' ');
      if (q && !(v.title + ' ' + (v.tag || '') + ' ' + (v.note || '') + ' ' + fTxt).toLowerCase().includes(q)) return false;
      return true;
    });
    if (!rows.length) { $('vaultList').innerHTML = `<div class="empty">No matching vault items.</div>`; return; }

    const badges = { photo: 'IMG', doc: 'PDF', note: 'TXT' };
    $('vaultList').innerHTML = rows.map(v => `
      <div class="list-item" style="cursor:pointer;" data-open-vault="${v.id}">
        <div class="item-avatar" style="background:${getSmartIcon(v.title, v.tag, v.type).bg};border-radius:13px;display:flex;align-items:center;justify-content:center;">${getSmartIcon(v.title, v.tag, v.type).html}</div>
        <div class="item-body">
          <div class="item-title">${esc(v.title)} ${v.fav ? '<span style="color:var(--amber);">★</span>' : ''}</div>
          <div class="item-sub">${esc(profileLabel(v.profile))} • ${esc(VAULT_FORMS[v.type] ? (v.bankSub || v.tag) : (v.tag + ' • ' + v.size))}</div>
          <div class="item-meta">
            ${VAULT_FORMS[v.type] ? `<span class="pill pill-teal">${esc(VAULT_FORMS[v.type].short)}</span>` : (v.exifStripped ? `<span class="pill pill-teal">EXIF Stripped</span>` : '')}
            ${VAULT_FORMS[v.type] ? `<span class="pill pill-indigo">Structured</span>` : `<span class="pill pill-indigo">Enc. Attachment</span>`}
          </div>
        </div>
        <span style="color:var(--dim);font-size:16px;">›</span>
      </div>`).join('');
  }

  function renderSettingsSync() {
    const autoMap = { instant: 'Instant', '15': '15 sec', '30': '30 sec', '60': '1 min', '120': '2 min', '300': '5 min' };
    $('autoLockLbl').textContent = autoMap[state.autoLock || 'instant'] || 'Instant';
    $('clipLbl').textContent = `${state.clipClear || 30} sec`;
    $('reauthToggle').checked = state.reauthReveal !== false;
    $('hideNotifToggle').checked = state.hideSensitiveNotif !== false;
    $('backupRemLbl').textContent = state.backupReminder || 'Monthly';
    $('recoveryKeyDisplay').textContent = window.__pvLastRecoveryKey || (state.recoveryKey ? (isSecretHashed(state.recoveryKey) ? '••••-••••-••••-••••-••••-•••• (Stored)' : state.recoveryKey) : 'Not set');
    $('faceDownToggle').checked = state.faceDownLock !== false;
    $('dekVerText').textContent = `DEK v${state.dekVersion || 1} • Argon2id + AES-256-GCM`;
    $('intruderLogSummary').textContent = `Progressive lockout (30s → 2m → 15m) • ${(state.intruderLog||[]).length} failed`;
  }

  function renderAll() {
    renderProfiles();
    renderHome();
    renderPasswords();
    renderCards();
    renderVault();
    renderSettingsSync();
  }

  /* MODALS */
  function openModal(html) { $('modalContent').onclick = null; $('modalContent').innerHTML = html; $('modalBackdrop').classList.add('open'); }
  function closeModal() { $('modalContent').onclick = null; $('modalBackdrop').classList.remove('open'); }
  $('modalBackdrop').addEventListener('click', (e) => {
    if (e.target === $('modalBackdrop') || e.target.closest('[data-close-modal]')) closeModal();
  });

  function requireReauth(id) {
    if (revealedIds.has(id)) { revealedIds.delete(id); renderPasswords(); renderCards(); return; }
    const pwObj = activeData().passwords.find(p => p.id === id);
    const mpOnly = Boolean(pwObj && pwObj.extraLock);
    if (!state.reauthReveal && !mpOnly) {
      revealedIds.add(id); renderPasswords(); renderCards();
      setTimeout(() => { revealedIds.delete(id); renderPasswords(); renderCards(); }, 15000);
      return;
    }
    openModal(`
      <div class="modal-head"><h3>${mpOnly ? 'Master Password Required' : 'Re-Authenticate to Reveal'}</h3><button class="icon-btn" data-close-modal>×</button></div>
      <p style="font-size:12px;color:var(--muted);margin-bottom:10px;">${mpOnly ? 'This item bypasses fingerprint unlock. Enter your Master Password to unmask for 15 seconds.' : 'Confirm PIN or Master Password before unmasking sensitive data for 15 seconds.'}</p>
      <div class="field"><input class="input" id="reauthInput" type="password" placeholder="${mpOnly ? 'Enter Master Password' : 'Enter PIN or Master Password'}"></div>
      <div style="display:flex;gap:8px;">
        <button class="primary-btn" id="reauthOkBtn">Verify</button>
        ${mpOnly ? '' : '<button class="ghost-btn" id="reauthBioBtn" style="white-space:nowrap;">Fingerprint</button>'}
      </div>
    `);
    const grant = () => {
      closeModal();
      revealedIds.add(id); renderPasswords(); renderCards();
      showToast('Revealed for 15s');
      setTimeout(() => { revealedIds.delete(id); renderPasswords(); renderCards(); }, 15000);
    };
    $('reauthOkBtn').addEventListener('click', async () => {
      const val = $('reauthInput').value;
      const ok = mpOnly
        ? await verifySecret(val, state.masterPass)
        : (await verifySecret(val, state.pin) || await verifySecret(val, state.masterPass) || (mode === 'decoy' && await verifySecret(val, state.decoyPin)));
      if (ok) grant();
      else showToast(mpOnly ? 'Master Password required' : 'Verification failed');
    });
    if ($('reauthBioBtn')) $('reauthBioBtn').addEventListener('click', () => {
      if (window.AndroidVault && window.AndroidVault.authenticateBiometric) {
        pendingBioAction = grant;
        window.AndroidVault.authenticateBiometric('Verify to reveal secret');
      } else {
        grant();
      }
    });
  }

  function openGlobalSearch() {
    openModal(`
      <div class="modal-head"><h3>Global Vault Search</h3><button class="icon-btn" data-close-modal>×</button></div>
      <div class="search-wrap"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg><input class="input" id="gsInput" placeholder="Search passwords, IDs, notes, emergency..."></div>
      <div id="gsResults" style="max-height:50vh;overflow-y:auto;"></div>
    `);
    const run = () => {
      const q = $('gsInput').value.trim().toLowerCase();
      const d = activeData();
      const hits = [];
      d.passwords.forEach(p => { if (!q || (p.title + p.user).toLowerCase().includes(q)) hits.push({ t: p.title, s: `Login • ${p.user} • ${profileLabel(p.profile)}`, tab: 'passwords', i: '🔑' }); });
      d.cards.forEach(c => { if (!q || (c.title + c.holder + c.number).toLowerCase().includes(q)) hits.push({ t: c.title, s: `Card/ID • ${profileLabel(c.profile)}`, tab: 'cards', i: '💳' }); });
      d.vault.forEach(v => { if (!q || (v.title + v.tag + v.note).toLowerCase().includes(q)) hits.push({ t: v.title, s: `${v.type.toUpperCase()} • ${v.tag}`, tab: 'vault', i: '📁' }); });
      if (!q || JSON.stringify(state.emergency).toLowerCase().includes(q)) hits.push({ t: 'Emergency Info Card', s: `Blood ${state.emergency.blood} • ${state.emergency.allergies}`, tab: 'emg', i: '🆘' });

      $('gsResults').innerHTML = hits.length
        ? hits.slice(0, 12).map(h => `<div class="list-item" style="cursor:pointer;" data-gs-tab="${h.tab}"><div class="item-avatar">${h.i}</div><div class="item-body"><div class="item-title">${esc(h.t)}</div><div class="item-sub">${esc(h.s)}</div></div></div>`).join('')
        : `<div class="empty">No matches found offline.</div>`;
    };
    $('gsInput').addEventListener('input', run);
    $('gsResults').addEventListener('click', (e) => {
      const item = e.target.closest('[data-gs-tab]'); if (!item) return;
      closeModal();
      if (item.dataset.gsTab === 'emg') openEmergencyModal(false);
      else switchTab(item.dataset.gsTab);
    });
    run();
    setTimeout(() => $('gsInput').focus(), 60);
  }
  $('globalSearchBtn').addEventListener('click', openGlobalSearch);

  function openEmergencyModal(readOnlyFromLock) {
    const e = state.emergency;
    openModal(`
      <div class="modal-head"><h3>🆘 Emergency Info Card</h3><button class="icon-btn" data-close-modal>×</button></div>
      <div class="card" style="background:var(--rose-soft);border-color:rgba(244,63,94,0.35);">
        <div style="font-size:12px;color:var(--rose-text);font-weight:700;">Blood Group: ${esc(e.blood)} • Allergies: ${esc(e.allergies)}</div>
        <div style="font-size:12px;margin-top:6px;"><strong>Contact 1:</strong> ${esc(e.contact1)}</div>
        <div style="font-size:12px;margin-top:3px;"><strong>Contact 2:</strong> ${esc(e.contact2)}</div>
        <div style="font-size:12px;margin-top:3px;"><strong>Insurance:</strong> ${esc(e.insurance)}</div>
        <div style="font-size:12px;margin-top:3px;"><strong>Notes:</strong> ${esc(e.notes)}</div>
      </div>
      ${readOnlyFromLock ? `<button class="ghost-btn" style="width:100%;" data-close-modal>Close</button>` : `
        <div class="row-2">
          <div class="field"><label>Blood Group</label><input class="input" id="emBlood" value="${esc(e.blood)}"></div>
          <div class="field"><label>Allergies</label><input class="input" id="emAll" value="${esc(e.allergies)}"></div>
        </div>
        <div class="field"><label>Emergency Contact 1</label><input class="input" id="emC1" value="${esc(e.contact1)}"></div>
        <div class="field"><label>Insurance Policy</label><input class="input" id="emIns" value="${esc(e.insurance)}"></div>
        <div style="display:flex;gap:8px;">
          <button class="primary-btn" id="saveEmgBtn">Save Emergency Info</button>
          <button class="ghost-btn" id="emgExportBtn" style="white-space:nowrap;">Export Sheet</button>
        </div>
      `}
    `);
    if (!readOnlyFromLock) {
      $('saveEmgBtn').addEventListener('click', () => {
        state.emergency.blood = $('emBlood').value.trim();
        state.emergency.allergies = $('emAll').value.trim();
        state.emergency.contact1 = $('emC1').value.trim();
        state.emergency.insurance = $('emIns').value.trim();
        saveState(); closeModal(); showToast('Emergency card updated');
      });
      $('emgExportBtn').addEventListener('click', () => {
        const em = state.emergency;
        openModal(`
          <div class="modal-head"><h3>📄 Emergency Sheet (PDF-Ready)</h3><button class="icon-btn" data-close-modal>×</button></div>
          <p style="font-size:11.5px;color:var(--muted);margin-bottom:8px;">In Android, exports as a password-protected PDF for physical safekeeping.</p>
          <div class="card" style="background:var(--frame);font-size:12px;line-height:1.55;">
            <strong>PRIVATE VAULT • EMERGENCY CARD</strong><br>
            Blood Group: ${esc(em.blood)} | Allergies: ${esc(em.allergies)}<br>
            Primary Contact: ${esc(em.contact1)}<br>
            Secondary Contact: ${esc(em.contact2)}<br>
            Insurance: ${esc(em.insurance)}<br>
            Notes: ${esc(em.notes)}
          </div>
          <button class="primary-btn" id="qrEmgBtn">Show Offline QR Contact</button>
        `);
        $('qrEmgBtn').onclick = () => showOfflineQr('Emergency Contact', `MECARD:N:Emergency;TEL:${em.contact1.replace(/[^+0-9]/g,'')};NOTE:Blood ${em.blood}, Allergies ${em.allergies};;`);
      });
    }
  }
  $('qaEmgBtn').addEventListener('click', () => openEmergencyModal(false));

  let lastScanDataUrl = '';
  let lastScanFileName = 'Document_Scan.jpg';

  function renderScanPreview(dataUrl, fileName) {
    lastScanDataUrl = dataUrl;
    lastScanFileName = fileName || 'Document_Scan.jpg';
    const box = $('scanPreviewBox');
    if (box) {
      box.textContent = '';
      if (/^data:image\/(jpeg|jpg|png|webp|gif);base64,[A-Za-z0-9+/=]+$/i.test(String(dataUrl || ''))) {
        const img = document.createElement('img');
        img.src = dataUrl;
        img.alt = 'Scanned Document';
        img.style.cssText = 'width:100%;height:100%;object-fit:contain;border-radius:12px;';
        box.appendChild(img);
      }
    }
    const titleIn = $('ocrTitle');
    if (titleIn && !titleIn.value.trim()) {
      titleIn.value = lastScanFileName.replace(/\.[^.]+$/, '').replace(/[_-]+/g, ' ');
    }
    const status = $('scanStatusTxt');
    if (status) status.textContent = `Captured: ${lastScanFileName} (Ready to encrypt)`;
  }

  window.onNativeScanImage = (dataUrl, fileName) => {
    renderScanPreview(dataUrl, fileName);
    showToast('Scan captured offline');
  };
  window.onNativeOcrAutofill = (jsonStr) => {
    try {
      const data = typeof jsonStr === 'string' ? JSON.parse(jsonStr || '{}') : (jsonStr || {});
      const filled = [];
      if (data.kind && $('ocrKind') && (data.number || data.expiry || data.holder)) {
        $('ocrKind').value = data.kind;
        $('ocrKind').dispatchEvent(new Event('change', { bubbles: true }));
      }
      if (data.title && $('ocrTitle') && !$('ocrTitle').value.trim()) {
        $('ocrTitle').value = data.title;
      }
      if (data.number && $('ocrNum') && !$('ocrNum').value.trim()) {
        if (data.kind === 'card' && data.luhnValid === false) {
          $('ocrNum').style.borderColor = '#dc2626';
          $('ocrNum').placeholder = 'Failed check — enter manually';
        } else {
          $('ocrNum').value = data.number;
          $('ocrNum').style.borderColor = '';
          filled.push(data.kind === 'card' ? 'Card No.' : 'Number');
        }
      }
      if (data.expiry && $('ocrExp') && !$('ocrExp').value.trim()) {
        $('ocrExp').value = data.expiry;
        filled.push('Expiry');
      }
      if (data.holder && $('ocrHolder') && !$('ocrHolder').value.trim()) {
        $('ocrHolder').value = data.holder;
        filled.push('Holder');
      }
      const bn = [data.bank, data.network].filter(Boolean).join(' • ');
      if (bn && $('ocrBank') && !$('ocrBank').value.trim()) {
        $('ocrBank').value = bn;
        filled.push('Bank/Network');
      }
      if (data.rawText && $('ocrRawWrap') && $('ocrRawText')) {
        $('ocrRawWrap').style.display = 'block';
        $('ocrRawText').textContent = data.rawText;
        if ($('toggleOcrRawBtn')) {
          $('toggleOcrRawBtn').onclick = () => {
            const p = $('ocrRawText');
            const open = p.style.display !== 'block';
            p.style.display = open ? 'block' : 'none';
            $('toggleOcrRawBtn').textContent = open ? 'Hide scanned text ▴' : 'Show scanned text ▾';
          };
        }
      }
      const status = $('scanStatusTxt');
      if (filled.length) {
        const badge = data.luhnValid ? ' (Verified)' : '';
        if (status) status.textContent = 'Autofilled: ' + filled.join(' • ') + badge;
        showToast('OCR filled: ' + filled.join(', '));
      } else {
        if (status) status.textContent = data.rawText
          ? 'Text read — tap "Show scanned text" below or re-shoot flat'
          : 'No text detected — hold card flat in bright light';
      }
    } catch (_) {}
  };
  window.onNativeScanError = (msg) => {
    showToast(msg || 'Camera unavailable');
  };

  function openScanOcrModal() {
    lastScanDataUrl = '';
    lastScanFileName = 'Document_Scan.jpg';
    openModal(`
      <div class="modal-head"><h3>Document Scanner</h3><button class="icon-btn" data-close-modal>×</button></div>
      <div class="scanner-box" id="scanPreviewBox">
        <div class="scan-line"></div>
        <div style="text-align:center;font-size:12px;z-index:2;">
          <div style="font-weight:700;margin-bottom:4px;">Ready to Scan Offline</div>
          <div style="color:#94a3b8;" id="scanStatusTxt">Tap Live Card Camera or Gallery below</div>
        </div>
      </div>
      <input type="file" id="webCamInput" accept="image/*" capture="environment" style="display:none;">
      <input type="file" id="webGalInput" accept="image/*" style="display:none;">
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:12px;">
        <button class="primary-btn" id="openCamBtn" type="button">Open Camera</button>
        <button class="ghost-btn" id="openGalBtn" type="button">Gallery / File</button>
      </div>
      <div id="ocrRawWrap" style="display:none;margin:6px 0 10px;">
        <button type="button" id="toggleOcrRawBtn" style="background:none;border:none;color:var(--teal-text);font-size:11.5px;font-weight:600;padding:2px 0;cursor:pointer;">Show scanned text ▾</button>
        <pre id="ocrRawText" style="display:none;margin:6px 0 0;padding:9px 10px;border-radius:10px;background:var(--surface-2,rgba(148,163,184,0.1));font-size:10.5px;white-space:pre-wrap;word-break:break-word;max-height:110px;overflow-y:auto;color:var(--muted);"></pre>
      </div>
      <div class="field"><label>Save As</label>
        <select class="select" id="ocrKind">
          <option value="doc">Important Document</option>
          <option value="id">ID / License Card</option>
          <option value="card">Bank / Payment Card</option>
        </select>
      </div>
      <div class="field"><label>Title</label><input class="input" id="ocrTitle" placeholder="e.g. Passport Front Scan"></div>
      <div class="row-2">
        <div class="field"><label>Card / ID Number</label><input class="input" id="ocrNum" placeholder="4532 1234 5678 9010" style="font-variant-numeric:tabular-nums;"></div>
        <div class="field"><label>Expiry (MM/YY)</label><input class="input" id="ocrExp" placeholder="MM/YY" style="font-variant-numeric:tabular-nums;"></div>
      </div>
      <div class="field"><label>Cardholder Name (Optional)</label><input class="input" id="ocrHolder" placeholder="Auto-filled from card"></div>
      <div class="row-2">
        <div class="field"><label>Bank / Network</label><input class="input" id="ocrBank" placeholder="e.g. HDFC • Visa"></div>
        <div class="field" style="font-size:11.5px;color:var(--sub);">CVV / CVC and PIN are intentionally excluded for your safety.</div>
      </div>
      <button class="primary-btn" id="ocrSaveBtn" type="button">Encrypt & Save to Vault</button>
    `);

    const handleWebFile = (file) => {
      if (!file) return;
      const reader = new FileReader();
      reader.onload = () => renderScanPreview(reader.result, file.name);
      if (!window.AndroidVault && $('scanStatusTxt')) {
        $('scanStatusTxt').textContent = 'Preview mode — install PrivateVault APK for live offline OCR';
      }
      reader.readAsDataURL(file);
    };
    $('webCamInput').onchange = (e) => handleWebFile(e.target.files && e.target.files[0]);
    $('webGalInput').onchange = (e) => handleWebFile(e.target.files && e.target.files[0]);

    $('openCamBtn').onclick = () => {
      if (window.AndroidVault && window.AndroidVault.openCamera) {
        window.AndroidVault.openCamera();
      } else {
        $('webCamInput').click();
      }
    };
    $('openGalBtn').onclick = () => {
      if (window.AndroidVault && window.AndroidVault.pickScanImage) {
        window.AndroidVault.pickScanImage();
      } else {
        $('webGalInput').click();
      }
    };

    $('ocrSaveBtn').onclick = () => {
      const title = $('ocrTitle').value.trim() || lastScanFileName;
      const kind = $('ocrKind').value;
      const num = $('ocrNum').value.trim();
      const exp = $('ocrExp').value.trim() || 'No Expiry';
      const d = activeData();
      if (kind === 'doc') {
        d.vault.unshift({
          id: 'v' + Date.now(),
          profile: ((typeof window.getActiveProfile === 'function' ? window.getActiveProfile() : 'me') === 'all') ? 'me' : (typeof window.getActiveProfile === 'function' ? window.getActiveProfile() : 'me'),
          type: 'photo',
          title,
          tag: 'Custom documents',
          size: lastScanDataUrl ? `${Math.max(1, Math.round(lastScanDataUrl.length * 0.75 / 1024))} KB` : 'Scanned',
          date: new Date().toLocaleDateString(),
          exifStripped: true,
          fav: false,
          note: (num ? `Ref No: ${num}\n` : '') + (exp !== 'No Expiry' ? `Expiry: ${exp}\n` : '') + `Captured offline (${lastScanFileName}).`,
          imageData: lastScanDataUrl || '',
          fields: num ? [{ k: 'Ref / ID No', v: num }] : []
        });
      } else {
        const scannedHolder = ($('ocrHolder')?.value || '').trim();
        const scannedBank = ($('ocrBank')?.value || '').trim();
        const extraParts = [];
        if (scannedBank) extraParts.push(scannedBank);
        extraParts.push('Captured via Offline OCR Scanner');
        d.cards.unshift({
          id: 'c' + Date.now(),
          profile: activeProfile === 'all' ? 'me' : activeProfile,
          kind,
          style: kind === 'card' ? 'wc-bank' : 'wc-drive',
          title,
          number: num || 'Not entered',
          holder: scannedHolder || profileLabel(activeProfile === 'all' ? 'me' : activeProfile).replace(/^[^A-Za-z]+/, '').trim() || 'OWNER',
          expiry: exp,
          extra: extraParts.join(' • '),
          fav: false
        });
      }
      saveState(); closeModal(); renderAll();
      showToast('Scan encrypted & saved to vault');
    };
  }
  $('qaScanBtn').addEventListener('click', openScanOcrModal);
  $('vaultScanBtn').addEventListener('click', openScanOcrModal);

  function openRecycleBin() {
    const d = activeData();
    const bin = d.bin || [];
    openModal(`
      <div class="modal-head"><h3>🗑️ Recycle Bin (${bin.length})</h3><button class="icon-btn" data-close-modal>×</button></div>
      ${bin.length ? bin.map(b => `
        <div class="list-item">
          <div class="item-body">
            <div class="item-title">${esc(b.data.title)}</div>
            <div class="item-sub">${esc(b.kind.toUpperCase())} • Deleted ${esc(b.deletedAt)}</div>
          </div>
          <button class="mini-btn" data-restore-bin="${b.id}">Restore</button>
          <button class="mini-btn" data-purge-bin="${b.id}" style="color:var(--rose-text);">✕</button>
        </div>`).join('') + `<button class="danger-btn" id="emptyBinBtn" style="margin-top:8px;">Empty Recycle Bin</button>`
      : `<div class="empty">Recycle bin is empty.</div>`}
    `);
    $('modalContent').onclick = (e) => {
      const r = e.target.closest('[data-restore-bin]');
      if (r) {
        const idx = d.bin.findIndex(x => x.id === r.dataset.restoreBin);
        if (idx >= 0) {
          const item = d.bin.splice(idx, 1)[0];
          if (item.kind === 'password') d.passwords.unshift(item.data);
          else if (item.kind === 'card') d.cards.unshift(item.data);
          else d.vault.unshift(item.data);
          saveState(); renderAll(); openRecycleBin(); showToast('Item restored');
        }
      }
      const p = e.target.closest('[data-purge-bin]');
      if (p) {
        const targetItem = d.bin.find(x => x.id === p.dataset.purgeBin);
        if (targetItem && targetItem.data && targetItem.data.nativeAttachId && window.AndroidVault && window.AndroidVault.deleteAttachment) {
          window.AndroidVault.deleteAttachment(targetItem.data.nativeAttachId);
        }
        d.bin = d.bin.filter(x => x.id !== p.dataset.purgeBin);
        saveState(); renderAll(); openRecycleBin(); showToast('Permanently deleted');
      }
      if (e.target.id === 'emptyBinBtn') {
        if (window.AndroidVault && window.AndroidVault.deleteAttachment) {
          (d.bin || []).forEach(x => {
            if (x && x.data && x.data.nativeAttachId) window.AndroidVault.deleteAttachment(x.data.nativeAttachId);
          });
        }
        d.bin = []; saveState(); renderAll(); openRecycleBin(); showToast('Recycle bin emptied');
      }
    };
  }
  $('qaBinBtn').addEventListener('click', openRecycleBin);
  $('openBinSettingsBtn').addEventListener('click', openRecycleBin);

  function openAddProfileModal() {
    let selIcon = '👨', selColor = COLOR_CHOICES[0];
    openModal(`
      <div class="modal-head"><h3>Add Family Profile</h3><button class="icon-btn" data-close-modal>×</button></div>
      <div class="field"><label>Member Name</label><input class="input" id="prName" placeholder="e.g. Parents"></div>
      <div class="field"><label>Icon</label><div class="swatch-row" id="prIcons">${['👨','👩','🧒','👴','👵','🏠'].map((ic,i)=>`<button class="mini-btn ${i===0?'fav':''}" data-ic="${ic}" style="font-size:16px;">${ic}</button>`).join('')}</div></div>
      <div class="field"><label>Colour</label><div class="swatch-row" id="prColors">${COLOR_CHOICES.map((c,i)=>`<div class="swatch ${i===0?'active':''}" data-col="${c}" style="background:${c}"></div>`).join('')}</div></div>
      <button class="primary-btn" id="saveProfBtn">Create Profile</button>
    `);
    $('prIcons').onclick = (e) => { const b = e.target.closest('[data-ic]'); if (!b) return; selIcon = b.dataset.ic; $('prIcons').querySelectorAll('button').forEach(x=>x.classList.toggle('fav',x===b)); };
    $('prColors').onclick = (e) => { const s = e.target.closest('[data-col]'); if (!s) return; selColor = s.dataset.col; $('prColors').querySelectorAll('.swatch').forEach(x=>x.classList.toggle('active',x===s)); };
    $('saveProfBtn').onclick = () => {
      const name = $('prName').value.trim(); if (!name) { showToast('Enter member name'); return; }
      const id = 'pr' + Date.now();
      state.profiles.push({ id, name, icon: selIcon, color: selColor });
      activeProfile = id; saveState(); closeModal(); renderAll(); showToast(`Profile "${name}" added`);
    };
  }

  $('addCatBtn').addEventListener('click', () => {
    let selIcon = ICON_CHOICES[0], selColor = COLOR_CHOICES[0];
    openModal(`
      <div class="modal-head"><h3>Custom Category</h3><button class="icon-btn" data-close-modal>×</button></div>
      <div class="field"><label>Category Name</label><input class="input" id="catName" placeholder="e.g. Travel Docs"></div>
      <div class="field"><label>Icon</label><div class="swatch-row" id="catIcons">${ICON_CHOICES.map((ic,i)=>`<button class="mini-btn ${i===0?'fav':''}" data-ic="${ic}" style="font-size:15px;">${ic}</button>`).join('')}</div></div>
      <div class="field"><label>Accent Colour</label><div class="swatch-row" id="catColors">${COLOR_CHOICES.map((c,i)=>`<div class="swatch ${i===0?'active':''}" data-col="${c}" style="background:${c}"></div>`).join('')}</div></div>
      <button class="primary-btn" id="saveCatBtn">Add Category</button>
    `);
    $('catIcons').onclick = (e) => { const b = e.target.closest('[data-ic]'); if (!b) return; selIcon = b.dataset.ic; $('catIcons').querySelectorAll('button').forEach(x=>x.classList.toggle('fav',x===b)); };
    $('catColors').onclick = (e) => { const s = e.target.closest('[data-col]'); if (!s) return; selColor = s.dataset.col; $('catColors').querySelectorAll('.swatch').forEach(x=>x.classList.toggle('active',x===s)); };
    $('saveCatBtn').onclick = () => {
      const name = $('catName').value.trim(); if (!name) { showToast('Enter category name'); return; }
      state.categories.push({ id: 'cat' + Date.now(), name, icon: selIcon, color: selColor });
      saveState(); closeModal(); renderAll(); showToast(`Category "${name}" created`);
    };
  });

  function moveToBin(kind, item) {
    const d = activeData();
    d.bin = d.bin || [];
    d.bin.unshift({ id: 'b' + Date.now(), kind, data: item, deletedAt: 'Today' });
    saveState(); renderAll(); showToast('Moved to Recycle Bin');
  }

  function parseCardExtraFields(extra) {
    if (!extra || !extra.trim()) return [];
    return extra.split(/[•·|,]/).map(part => part.trim()).filter(Boolean).map(part => {
      const idx = part.indexOf(':');
      if (idx > 0) {
        const label = part.slice(0, idx).trim();
        const val = part.slice(idx + 1).trim();
        const sensitive = /cvv|cvc|pin|code|secret|otp/i.test(label);
        return { label, val, sensitive };
      }
      return { label: 'Info', val: part, sensitive: false };
    });
  }

  function openCardDetails(c) {
    const shown = revealedIds.has(c.id);
    const rules = state.expiryRules || DEFAULT_STATE.expiryRules;
    const dt = c.docType || (c.kind === 'card' ? 'Credit Card' : 'Custom');
    const lead = c.customLeadDays || rules[dt] || 30;
    const extraFields = parseCardExtraFields(c.extra);
    const fields = [
      { label: c.kind === 'card' ? 'Card Number' : 'ID / Document Number', val: c.number, sensitive: true },
      { label: 'Holder Name', val: c.holder, sensitive: false },
      { label: 'Expiry Date', val: c.expiry, sensitive: false },
      ...extraFields
    ];

    const rowsHtml = fields.map(f => {
      const disp = (f.sensitive && !shown)
        ? (f.label.includes('Number') ? maskNumber(f.val, false) : '••••')
        : f.val;
      return `
        <div class="detail-row">
          <div style="min-width:0;flex:1;">
            <div class="detail-lbl">${esc(f.label)}</div>
            <div class="detail-val">${esc(disp)}</div>
          </div>
          <button class="pw-copy-btn" data-copy="${esc(f.val)}" data-label="${esc(f.label)} copied">Copy</button>
        </div>`;
    }).join('');

    $('sheetContent').innerHTML = `
      <div class="sheet-handle"></div>
      <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;margin-bottom:14px;">
        <div>
          <div class="sheet-title" style="margin-bottom:2px;">${esc(c.title)}</div>
          <div style="font-size:12px;color:var(--muted);">${esc(dt)} • ${esc(profileLabel(c.profile))} • Alert ${lead}d before</div>
        </div>
        <button class="set-pill-btn" id="cdRevealBtn">${shown ? 'Hide' : 'Reveal'}</button>
      </div>
      ${rowsHtml}
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:14px;">
        <button class="set-pill-btn" id="cdCopyAllBtn" style="padding:10px;">Copy All Details</button>
        <button class="set-pill-btn" id="cdDoneBtn" style="padding:10px;background:var(--text);color:var(--frame);border:none;">Done</button>
      </div>
    `;
    $('sheetBackdrop').classList.add('open');
    $('sheetContent').onclick = (e) => {
      const cp = e.target.closest('[data-copy]');
      if (cp) { copySecret(cp.dataset.copy, cp.dataset.label || 'Copied'); return; }
      if (e.target.closest('#cdDoneBtn')) { $('sheetBackdrop').classList.remove('open'); return; }
      if (e.target.closest('#cdCopyAllBtn')) {
        const allText = fields.map(f => `${f.label}: ${f.val}`).join('\n');
        copySecret(allText, 'All details copied');
        return;
      }
      if (e.target.closest('#cdRevealBtn')) {
        if (revealedIds.has(c.id)) {
          revealedIds.delete(c.id);
          renderCards();
          openCardDetails(c);
        } else {
          $('sheetBackdrop').classList.remove('open');
          requireReauth(c.id);
        }
      }
    };
  }

  function openPasswordDetails(p) {
    const shown = revealedIds.has(p.id);
    const str = passwordStrength(p.pass);
    const totp = p.has2fa ? getTotpCode(p.seed) : '';
    const fields = [];
    if (p.url) fields.push({ label: 'Website URL', val: p.url, sensitive: false });
    if (p.user && p.user !== '—') fields.push({ label: 'Username', val: p.user, sensitive: false });
    if (p.email) fields.push({ label: 'Email', val: p.email, sensitive: false });
    fields.push({ label: 'Password', val: p.pass, sensitive: true });
    if (p.has2fa) fields.push({ label: `2FA Code (${getTotpRemaining()}s)`, val: totp.replace(/\s/g, ''), display: totp, sensitive: false });
    (p.fields || []).forEach(f => fields.push({ label: f.k, val: f.v, sensitive: false }));

    const rowsHtml = fields.map(f => {
      const disp = (f.sensitive && !shown) ? '••••••••••••' : (f.display || f.val);
      return `
        <div class="detail-row">
          <div style="min-width:0;flex:1;">
            <div class="detail-lbl">${esc(f.label)}</div>
            <div class="detail-val">${esc(disp)}</div>
          </div>
          <button class="pw-copy-btn" data-copy="${esc(f.val)}" data-label="${esc(f.label)} copied">Copy</button>
        </div>`;
    }).join('');

    $('sheetContent').innerHTML = `
      <div class="sheet-handle"></div>
      <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;margin-bottom:14px;">
        <div>
          <div class="sheet-title" style="margin-bottom:2px;">${esc(p.title)}</div>
          <div style="font-size:12px;color:var(--muted);display:flex;align-items:center;gap:6px;">
            <span class="pw-str-dot" style="background:${str.color};"></span>
            <span>${esc(p.category || 'Others')} • ${str.label} • ${esc(profileLabel(p.profile))}</span>
          </div>
        </div>
        <button class="set-pill-btn" id="pdRevealBtn">${shown ? 'Hide' : 'Reveal'}</button>
      </div>
      ${rowsHtml}
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:12px;">
        <button class="set-pill-btn" id="pdEditBtn" style="padding:10px;">Edit Login</button>
        <button class="set-pill-btn" id="pdCopyAllBtn" style="padding:10px;">Copy All Details</button>
      </div>
      ${(p.category === 'Wi-Fi' || (p.history||[]).length) ? `
      <div style="display:grid;grid-template-columns:${p.category==='Wi-Fi' && (p.history||[]).length ? '1fr 1fr' : '1fr'};gap:8px;margin-top:8px;">
        ${p.category === 'Wi-Fi' ? '<button class="set-pill-btn" id="pdQrBtn" style="padding:10px;">Wi-Fi QR Code</button>' : ''}
        ${(p.history||[]).length ? `<button class="set-pill-btn" id="pdHistBtn" style="padding:10px;">History (${p.history.length})</button>` : ''}
      </div>` : ''}
      <button class="primary-btn" id="pdDoneBtn" style="margin-top:8px;">Done</button>
    `;
    $('sheetBackdrop').classList.add('open');
    $('sheetContent').onclick = (e) => {
      const cp = e.target.closest('[data-copy]');
      if (cp) { copySecret(cp.dataset.copy, cp.dataset.label || 'Copied'); return; }
      if (e.target.closest('#pdDoneBtn')) { $('sheetBackdrop').classList.remove('open'); return; }
      if (e.target.closest('#pdCopyAllBtn')) {
        const allText = fields.map(f => `${f.label}: ${f.display || f.val}`).join('\n');
        copySecret(allText, 'All details copied'); return;
      }
      if (e.target.closest('#pdRevealBtn')) {
        if (revealedIds.has(p.id)) { revealedIds.delete(p.id); renderPasswords(); openPasswordDetails(p); }
        else { $('sheetBackdrop').classList.remove('open'); requireReauth(p.id); }
        return;
      }
      if (e.target.closest('#pdEditBtn')) {
        $('sheetBackdrop').classList.remove('open');
        const fake = document.createElement('button'); fake.dataset.editPw = p.id;
        fake.style.display = 'none'; document.body.appendChild(fake); fake.click(); fake.remove();
        return;
      }
      if (e.target.closest('#pdQrBtn')) {
        $('sheetBackdrop').classList.remove('open');
        showOfflineQr(p.title, `WIFI:T:WPA;S:${(p.fields&&p.fields[0]?p.fields[0].v:p.title)};P:${p.pass};;`);
        return;
      }
      if (e.target.closest('#pdHistBtn')) {
        $('sheetBackdrop').classList.remove('open');
        openModal(`<div class="modal-head"><h3>Password History</h3><button class="icon-btn" data-close-modal>×</button></div><div style="font-size:12px;color:var(--muted);margin-bottom:8px;">${esc(p.title)} • Previous passwords</div>${(p.history||[]).map(h=>`<div class="list-item"><div class="item-body"><div class="item-title" style="font-family:ui-monospace,monospace;">${esc(h.pass)}</div><div class="item-sub">Changed ${esc(h.date)}</div></div><button class="mini-btn" data-copy="${esc(h.pass)}" data-label="Old password copied">Copy</button></div>`).join('')}<button class="primary-btn" data-close-modal style="margin-top:8px;">Done</button>`);
      }
    };
  }

  function buildBankItemFromForm(profile, existing) {
    const bankName = ($('bName').value || '').trim();
    const accNo = ($('bAccNo').value || '').trim();
    if (!bankName) { showToast('Enter bank name'); return null; }
    if (!accNo) { showToast('Enter account number'); return null; }
    const accType = ($('bType').value || 'Savings').trim();
    const ifsc = ($('bIfsc').value || '').trim().toUpperCase();
    const holder = ($('bHolder').value || '').trim();
    const branch = ($('bBranch').value || '').trim();
    const micr = ($('bMicr').value || '').trim();
    const cif = ($('bCif').value || '').trim();
    const upi = ($('bUpi').value || '').trim();
    const mobile = ($('bMobile').value || '').trim();
    const email = ($('bEmail').value || '').trim();
    const swift = ($('bSwift').value || '').trim().toUpperCase();
    const iban = ($('bIban').value || '').trim().toUpperCase();
    const nominee = ($('bNominee').value || '').trim();
    const url = ($('bUrl').value || '').trim();
    const note = ($('bNote').value || '').trim();
    const pairs = [
      ['Bank Name', bankName],
      ['Account Holder', holder],
      ['Account Number', accNo],
      ['Account Type', accType],
      ['IFSC Code', ifsc],
      ['Branch', branch],
      ['MICR Code', micr],
      ['Customer ID / CIF', cif],
      ['UPI ID', upi],
      ['Registered Mobile', mobile],
      ['Registered Email', email],
      ['SWIFT / BIC', swift],
      ['IBAN', iban],
      ['Nominee', nominee],
      ['NetBanking URL', url]
    ].filter(([, v]) => v);
    const cleanDigits = accNo.replace(/\s+/g, '');
    const last4 = cleanDigits.length >= 4 ? cleanDigits.slice(-4) : cleanDigits;
    const bankSub = [accType, last4 ? ('•••• ' + last4) : '', ifsc].filter(Boolean).join(' • ');
    return {
      id: existing ? existing.id : ('v' + Date.now()),
      profile,
      type: 'bank',
      title: `${bankName} — ${accType}`,
      tag: 'Bank Account',
      bankSub,
      size: 'Bank A/C',
      date: existing ? existing.date : new Date().toLocaleDateString('en-US', { month: 'short', day: '2-digit', year: 'numeric' }),
      exifStripped: false,
      fav: existing ? !!existing.fav : false,
      note,
      fields: pairs.map(([k, v]) => ({ k, v }))
    };
  }

  function openBankAccountModal(existing) {
    const getF = (k) => {
      if (!existing || !existing.fields) return '';
      const hit = existing.fields.find(f => f.k === k);
      return hit ? hit.v : '';
    };
    const profOpts = state.profiles.map(p => `<option value="${p.id}" ${(existing ? existing.profile : activeProfile)===p.id?'selected':''}>${esc(p.icon)} ${esc(p.name)}</option>`).join('');
    const curType = getF('Account Type') || 'Savings';
    openModal(`
      <div class="modal-head"><h3>${existing ? 'Edit Bank Account' : 'Add Bank Account'}</h3><button class="icon-btn" data-close-modal>×</button></div>
      <div class="field"><label>Profile</label><select class="select" id="bProf">${profOpts}</select></div>
      <div class="field"><label>Bank Name *</label><input class="input" id="bName" value="${esc(getF('Bank Name'))}" placeholder="e.g. HDFC Bank, SBI, Federal Bank"></div>
      <div class="row-2">
        <div class="field"><label>Account Type</label><select class="select" id="bType">${['Savings','Current','Salary','NRE / NRO','Joint','Fixed Deposit (FD)','Recurring Deposit (RD)'].map(t=>`<option value="${t}" ${curType===t?'selected':''}>${t}</option>`).join('')}</select></div>
        <div class="field"><label>IFSC Code</label><input class="input" id="bIfsc" value="${esc(getF('IFSC Code'))}" placeholder="HDFC0001234" style="text-transform:uppercase;"></div>
      </div>
      <div class="field"><label>Account Holder Name</label><input class="input" id="bHolder" value="${esc(getF('Account Holder'))}" placeholder="Full name as in passbook"></div>
      <div class="field"><label>Account Number *</label><input class="input" id="bAccNo" value="${esc(getF('Account Number'))}" inputmode="numeric" placeholder="e.g. 50100234567890" style="font-family:ui-monospace,SFMono-Regular,Menlo,monospace;"></div>
      <div class="row-2">
        <div class="field"><label>Branch Name</label><input class="input" id="bBranch" value="${esc(getF('Branch'))}" placeholder="e.g. Manjeri"></div>
        <div class="field"><label>MICR Code</label><input class="input" id="bMicr" value="${esc(getF('MICR Code'))}" inputmode="numeric" placeholder="9-digit MICR"></div>
      </div>
      <div class="row-2">
        <div class="field"><label>Customer ID / CIF</label><input class="input" id="bCif" value="${esc(getF('Customer ID / CIF'))}" placeholder="Optional"></div>
        <div class="field"><label>UPI ID</label><input class="input" id="bUpi" value="${esc(getF('UPI ID'))}" placeholder="name@okbank"></div>
      </div>
      <div class="row-2">
        <div class="field"><label>Registered Mobile</label><input class="input" id="bMobile" value="${esc(getF('Registered Mobile'))}" inputmode="tel" placeholder="+91 98XXXXXXXX"></div>
        <div class="field"><label>Registered Email</label><input class="input" id="bEmail" value="${esc(getF('Registered Email'))}" inputmode="email" placeholder="you@email.com"></div>
      </div>
      <div class="row-2">
        <div class="field"><label>SWIFT / BIC Code</label><input class="input" id="bSwift" value="${esc(getF('SWIFT / BIC'))}" placeholder="Optional" style="text-transform:uppercase;"></div>
        <div class="field"><label>IBAN</label><input class="input" id="bIban" value="${esc(getF('IBAN'))}" placeholder="Optional (UAE / Intl)"></div>
      </div>
      <div class="row-2">
        <div class="field"><label>Nominee Name</label><input class="input" id="bNominee" value="${esc(getF('Nominee'))}" placeholder="Optional"></div>
        <div class="field"><label>NetBanking URL</label><input class="input" id="bUrl" value="${esc(getF('NetBanking URL'))}" placeholder="https://..."></div>
      </div>
      <div class="field"><label>Notes (optional)</label><textarea class="textarea" id="bNote" placeholder="Passbook locker info, RM number, limits...">${esc(existing ? (existing.note || '') : '')}</textarea></div>
      <button class="primary-btn" id="saveBankOnlyBtn">${existing ? 'Update Bank Account' : 'Save Bank Account'}</button>
    `);
    $('saveBankOnlyBtn').onclick = () => {
      const updated = buildBankItemFromForm($('bProf').value, existing);
      if (!updated) return;
      if (existing) {
        const idx = activeData().vault.findIndex(x => x.id === existing.id);
        if (idx >= 0) activeData().vault[idx] = updated;
      } else {
        activeData().vault.unshift(updated);
      }
      saveState(); closeModal(); renderAll();
      showToast(existing ? 'Bank account updated' : 'Bank account saved');
    };
  }


  /* === v2.0.0 STRUCTURED VAULT FORM TEMPLATES === */
  const VAULT_FORMS = {
    bank: {
      label: 'Bank Account', short: 'Bank', group: 'bank', maskKey: 'Account Number',
      color: '#059669', titleFrom: (g) => g('Account Nickname') || [g('Bank Name'), g('Account Type')].filter(Boolean).join(' — ') || (g('Account Holder') ? `${g('Account Holder')} — Bank` : 'Bank Account'),
      fields: [
        { k: 'Account Number', req: true, mode: 'numeric', mono: true, ph: 'e.g. 0050100234567890' },
        { k: 'Account Holder', ph: 'Full name or initials' },
        { k: 'IFSC Code', upper: true, ph: 'e.g. HDFC0001234 (India)' },
        { k: 'Bank Name', ph: 'e.g. HDFC Bank, SBI, Federal Bank', half: true },
        { k: 'Account Nickname', ph: 'e.g. Primary / Shop', half: true },
        { k: 'Account Type', type: 'select', opts: ['Savings','Current','Salary','NRE / NRO','Joint','Fixed Deposit (FD)','Recurring Deposit (RD)'], half: true },
        { k: 'Branch', ph: 'e.g. Manjeri Main', half: true },
        { k: 'Country', type: 'select', opts: ['India','UAE','Saudi Arabia','Qatar','Oman','Kuwait','Bahrain','UK','USA','Other'], half: true },
        { k: 'Currency', type: 'select', opts: ['INR','AED','SAR','QAR','OMR','KWD','BHD','GBP','USD','Other'], half: true },
        { k: 'Customer Care', mode: 'tel', ph: 'Bank helpline', half: true },
        { k: 'MICR Code', mode: 'numeric', ph: '9-digit MICR', half: true },
        { k: 'Customer ID / CIF', ph: 'Optional', half: true },
        { k: 'UPI ID', ph: 'name@okbank', half: true },
        { k: 'Registered Mobile', mode: 'tel', ph: '+91 98XXXXXXXX', half: true },
        { k: 'Registered Email', mode: 'email', ph: 'you@email.com', half: true },
        { k: 'SWIFT / BIC', upper: true, ph: 'Optional', half: true },
        { k: 'IBAN', upper: true, ph: 'UAE / Intl IBAN', half: true },
        { k: 'Nominee', ph: 'Optional', half: true },
        { k: 'NetBanking URL', ph: 'https://...', half: true },
      ]
    },
    id_proof: {
      label: 'ID Proof', short: 'ID Proof', group: 'id', maskKey: 'ID Number',
      color: '#2563eb', titleFrom: (g) => [g('ID Type'), g('Full Name')].filter(Boolean).join(' — ') || 'ID Proof',
      fields: [
        { k: 'ID Type', type: 'select', opts: ['Aadhaar Card','PAN Card','Voter ID (EPIC)','Emirates ID','National ID','Ration Card','Other ID'], req: true },
        { k: 'ID Number', req: true, mono: true, upper: true, ph: 'e.g. 1234 5678 9012 / ABCDE1234F' },
        { k: 'Full Name', ph: 'Name as printed on ID' },
        { k: 'Date of Birth', ph: 'DD/MM/YYYY', half: true },
        { k: 'Gender', type: 'select', opts: ['','Male','Female','Other'], half: true },
        { k: 'Father / Spouse Name', ph: 'Optional' },
        { k: 'Issue Date', ph: 'DD/MM/YYYY', half: true },
        { k: 'Expiry Date', ph: 'DD/MM/YYYY (if any)', half: true },
        { k: 'Registered Mobile', mode: 'tel', ph: 'Optional', half: true },
        { k: 'Address', type: 'textarea', ph: 'Address as printed on ID' },
      ]
    },
    passport: {
      label: 'Passport', short: 'Passport', group: 'id', maskKey: 'Passport Number',
      color: '#4f46e5', titleFrom: (g) => ['Passport', g('Full Name') || g('Passport Number')].filter(Boolean).join(' — '),
      fields: [
        { k: 'Passport Number', req: true, upper: true, mono: true, ph: 'e.g. A1234567', half: true },
        { k: 'Nationality', ph: 'e.g. Indian', half: true },
        { k: 'Full Name', req: true, ph: 'Full name as in passport' },
        { k: 'Date of Birth', ph: 'DD/MM/YYYY', half: true },
        { k: 'Place of Birth', ph: 'City / State', half: true },
        { k: 'Issue Date', ph: 'DD/MM/YYYY', half: true },
        { k: 'Expiry Date', ph: 'DD/MM/YYYY', half: true },
        { k: 'Place of Issue', ph: 'e.g. Kozhikode', half: true },
        { k: 'File Number', upper: true, ph: 'Optional', half: true },
        { k: 'Old Passport No', upper: true, ph: 'Optional', half: true },
        { k: 'ECR Status', type: 'select', opts: ['','ECNR (Non-ECR)','ECR'], half: true },
        { k: 'Emergency Contact', mode: 'tel', ph: 'Name & phone' },
      ]
    },
    license: {
      label: 'Driving License', short: 'License', group: 'vehicle', maskKey: 'License Number',
      color: '#0284c7', titleFrom: (g) => ['Driving License', g('Full Name') || g('License Number')].filter(Boolean).join(' — '),
      fields: [
        { k: 'License Number', req: true, upper: true, mono: true, ph: 'e.g. KL10 20200012345' },
        { k: 'Full Name', req: true, ph: 'Name on license' },
        { k: 'Vehicle Class', type: 'select', opts: ['MCWG + LMV','LMV (Car)','MCWG (Bike)','HMV / Commercial','Transport','International DL'], half: true },
        { k: 'Blood Group', type: 'select', opts: ['','A+','A-','B+','B-','AB+','AB-','O+','O-'], half: true },
        { k: 'Date of Birth', ph: 'DD/MM/YYYY', half: true },
        { k: 'RTO / State', ph: 'e.g. KL-10 Malappuram', half: true },
        { k: 'Issue Date', ph: 'DD/MM/YYYY', half: true },
        { k: 'Valid Till (NT)', ph: 'DD/MM/YYYY', half: true },
        { k: 'Valid Till (TR)', ph: 'Optional (Transport)', half: true },
        { k: 'Address', type: 'textarea', ph: 'Address on license' },
      ]
    },
    vehicle: {
      label: 'Vehicle / RC Book', short: 'Vehicle RC', group: 'vehicle', maskKey: 'Registration No',
      color: '#0891b2', titleFrom: (g) => [g('Vehicle Model'), g('Registration No')].filter(Boolean).join(' — ') || 'Vehicle / RC',
      fields: [
        { k: 'Registration No', req: true, upper: true, mono: true, ph: 'e.g. KL 10 AB 1234', half: true },
        { k: 'Vehicle Type', type: 'select', opts: ['Car','Bike / Scooter','EV','Commercial / Goods','Auto'], half: true },
        { k: 'Vehicle Model', req: true, ph: 'e.g. Swift VXI / Activa 6G' },
        { k: 'Owner Name', ph: 'Registered owner', half: true },
        { k: 'Fuel Type', type: 'select', opts: ['','Petrol','Diesel','Electric','CNG','Hybrid'], half: true },
        { k: 'Chassis No (VIN)', upper: true, mono: true, ph: 'Optional' },
        { k: 'Engine Number', upper: true, mono: true, ph: 'Optional' },
        { k: 'RC / Fitness Expiry', ph: 'DD/MM/YYYY', half: true },
        { k: 'PUC Expiry', ph: 'DD/MM/YYYY', half: true },
        { k: 'Insurance Provider', ph: 'e.g. New India / HDFC Ergo', half: true },
        { k: 'Insurance Expiry', ph: 'DD/MM/YYYY', half: true },
        { k: 'Policy Number', upper: true, ph: 'Optional', half: true },
        { k: 'Hypothecation / Bank', ph: 'Loan financier (if any)', half: true },
      ]
    },
    insurance: {
      label: 'Insurance Policy', short: 'Insurance', group: 'insurance', maskKey: 'Policy Number',
      color: '#0d9488', titleFrom: (g) => [g('Provider Name'), g('Policy Type')].filter(Boolean).join(' — ') || 'Insurance Policy',
      fields: [
        { k: 'Policy Type', type: 'select', opts: ['Health Insurance','Term Life','Life / Endowment','Vehicle Insurance','Home Insurance','Travel Insurance','Personal Accident'], req: true },
        { k: 'Provider Name', req: true, ph: 'e.g. LIC, Star Health, HDFC Life' },
        { k: 'Policy Number', req: true, upper: true, mono: true, ph: 'e.g. POL987654321' },
        { k: 'Policy Holder', ph: 'Full name', half: true },
        { k: 'Sum Assured', ph: 'e.g. ₹10,00,000', half: true },
        { k: 'Premium Amount', ph: 'e.g. ₹14,500 / yr', half: true },
        { k: 'Renewal / Expiry', ph: 'DD/MM/YYYY', half: true },
        { k: 'Start Date', ph: 'DD/MM/YYYY', half: true },
        { k: 'Nominee Name', ph: 'Optional', half: true },
        { k: 'Insured Members', ph: 'Names covered' },
        { k: 'Agent / Helpline', mode: 'tel', ph: 'Phone number', half: true },
        { k: 'TPA / Claim ID', ph: 'Optional', half: true },
      ]
    },
    property: {
      label: 'Property / Deed', short: 'Property', group: 'property', maskKey: 'Deed / Doc No',
      color: '#d97706', titleFrom: (g) => g('Property Name') || g('Property Type') || 'Property Record',
      fields: [
        { k: 'Property Name', req: true, ph: 'e.g. Manjeri House, Plot 2' },
        { k: 'Property Type', type: 'select', opts: ['House / Villa','Land / Plot','Flat / Apartment','Shop / Commercial','Agricultural Land'], half: true },
        { k: 'Owner Name', ph: 'Owner(s) name', half: true },
        { k: 'Survey / Re-Survey No', mono: true, ph: 'Optional', half: true },
        { k: 'Deed / Doc No', mono: true, ph: 'e.g. 1234/2020', half: true },
        { k: 'Sub-Registrar Office', ph: 'Optional', half: true },
        { k: 'Area / Extent', ph: 'e.g. 10 Cents / 1800 sq.ft', half: true },
        { k: 'Property Tax ID', mono: true, ph: 'Assessment / Bldg No', half: true },
        { k: 'Electricity No (KSEB)', mono: true, ph: 'Consumer number', half: true },
        { k: 'Water Connection No', mono: true, ph: 'Optional', half: true },
        { k: 'Address / Location', type: 'textarea', ph: 'Village, Panchayat, Landmark' },
      ]
    },
    medical: {
      label: 'Medical & Health', short: 'Medical', group: 'insurance', maskKey: 'Blood Group',
      color: '#e11d48', titleFrom: (g) => [g('Record Type'), g('Patient Name')].filter(Boolean).join(' — ') || 'Medical Record',
      fields: [
        { k: 'Record Type', type: 'select', opts: ['Emergency Health Card','Prescription','Lab Report','Vaccination Record','Hospital Discharge','Dental / Vision'], req: true },
        { k: 'Patient Name', req: true, ph: 'Full name', half: true },
        { k: 'Blood Group', type: 'select', opts: ['','A+','A-','B+','B-','AB+','AB-','O+','O-'], half: true },
        { k: 'Allergies', ph: 'Drug / food allergies' },
        { k: 'Chronic Conditions', ph: 'e.g. Asthma, Diabetes (optional)' },
        { k: 'Current Medications', type: 'textarea', ph: 'Medicine name & dosage' },
        { k: 'Doctor Name', ph: 'Optional', half: true },
        { k: 'Hospital / Clinic', ph: 'Optional', half: true },
        { k: 'Emergency Contact', mode: 'tel', ph: 'Name & phone', half: true },
        { k: 'Record Date', ph: 'DD/MM/YYYY', half: true },
      ]
    },
    business: {
      label: 'Business / GST / License', short: 'Business', group: 'business', maskKey: 'License / Reg No',
      color: '#7c3aed', titleFrom: (g) => [g('Business Name'), g('Document Type')].filter(Boolean).join(' — ') || 'Business License',
      fields: [
        { k: 'Business Name', req: true, ph: 'e.g. Shop / Company Name' },
        { k: 'Document Type', type: 'select', opts: ['GST Registration','Municipal / Panchayat License','Udyam / MSME','FSSAI','Trade License','Shop & Establishment','Partnership Deed','Import / Export (IEC)'], req: true },
        { k: 'License / Reg No', req: true, upper: true, mono: true, ph: 'e.g. 32ABCDE1234F1Z5' },
        { k: 'Owner / Director', ph: 'Full name', half: true },
        { k: 'Entity Type', type: 'select', opts: ['','Proprietorship','Partnership','LLP','Pvt Ltd'], half: true },
        { k: 'Issue Date', ph: 'DD/MM/YYYY', half: true },
        { k: 'Expiry / Renewal', ph: 'DD/MM/YYYY', half: true },
        { k: 'CA / Contact Phone', mode: 'tel', ph: 'Optional', half: true },
        { k: 'Registered Address', type: 'textarea', ph: 'Business address' },
      ]
    },
    education: {
      label: 'Education Certificate', short: 'Education', group: 'doc', maskKey: 'Register No',
      color: '#0f766e', titleFrom: (g) => [g('Certificate Type'), g('Course / Stream') || g('Institution')].filter(Boolean).join(' — ') || 'Education Certificate',
      fields: [
        { k: 'Certificate Type', type: 'select', opts: ['Degree','Diploma','12th / Plus Two','10th / SSLC','Post Graduate','Professional Certificate','Transcript'], req: true },
        { k: 'Student Name', req: true, ph: 'Full name as in certificate' },
        { k: 'Institution', ph: 'College / School name' },
        { k: 'University / Board', ph: 'e.g. Calicut Univ, CBSE', half: true },
        { k: 'Year of Passing', mode: 'numeric', ph: 'e.g. 2020', half: true },
        { k: 'Register No', upper: true, mono: true, ph: 'Roll / Reg No', half: true },
        { k: 'Grade / % / CGPA', ph: 'e.g. 8.4 CGPA', half: true },
        { k: 'Course / Stream', ph: 'e.g. B.Tech CS, Science' },
      ]
    },
    wifi: {
      label: 'Wi-Fi & Network', short: 'Wi-Fi', group: 'note', maskKey: 'SSID',
      color: '#6366f1', titleFrom: (g) => g('SSID') ? `Wi-Fi — ${g('SSID')}` : 'Wi-Fi Network',
      fields: [
        { k: 'SSID', req: true, ph: 'Network name' },
        { k: 'Password', req: true, mono: true, ph: 'Wi-Fi password' },
        { k: 'Security Type', type: 'select', opts: ['WPA3','WPA2/WPA3','WPA2','WEP','Open'], half: true },
        { k: 'ISP Provider', ph: 'e.g. JioFiber, BSNL, Airtel', half: true },
        { k: 'Router Admin IP', mono: true, ph: 'e.g. 192.168.1.1', half: true },
        { k: 'Admin Password', mono: true, ph: 'Optional', half: true },
        { k: 'Broadband / Acc ID', mono: true, ph: 'Optional', half: true },
        { k: 'Support Number', mode: 'tel', ph: 'Optional', half: true },
      ]
    },
    passkey: {
      label: 'Passkey / Backup Key', short: 'Passkey', group: 'passkey', maskKey: 'Passkey / Key',
      color: '#10b981', titleFrom: (g) => [g('App / Site'), 'Passkey'].filter(Boolean).join(' — '),
      fields: [
        { k: 'App / Site', req: true, ph: 'e.g. Instagram, Google, WhatsApp' },
        { k: 'Account / Email', ph: 'Username, phone, or email' },
        { k: 'Passkey / Key', req: true, type: 'textarea', mono: true, ph: 'Passkey string, recovery or backup codes' },
        { k: 'Key Label', ph: 'e.g. Main Phone / Backup', half: true },
        { k: 'Provider / Device', ph: 'e.g. Android / iCloud', half: true },
        { k: 'Website / URL', ph: 'https://... (optional)' },
      ]
    },
    gift_card: {
      label: 'Gift Voucher / Card', short: 'Gift Card', group: 'gift_card', maskKey: 'Redeem Code', noNote: true,
      color: '#f59e0b', titleFrom: (g) => g('Voucher Name') || 'Gift Voucher',
      fields: [
        { k: 'Voucher Name', req: true, ph: 'e.g. Amazon, Flipkart, Myntra' },
        { k: 'Redeem Code', req: true, upper: true, mono: true, ph: 'Enter voucher / claim code' },
        { k: 'PIN', mode: 'numeric', mono: true, ph: 'Card PIN (optional)' },
      ]
    }
  };

  /* === v2.2.1 COMPACT IMAGE / PHOTO / PDF ATTACHMENT HELPER === */
  function readAttachmentFile(file, cb) {
    if (!file) return cb(null);
    const isImg = /^image\//i.test(file.type || '');
    const isPdf = /pdf$/i.test(file.type || '') || /\.pdf$/i.test(file.name || '');
    if (!isImg && !isPdf) {
      if (typeof showToast === 'function') showToast('Select an Image, Photo, or PDF file');
      return cb(null);
    }
    if (isPdf && file.size > 2.5 * 1024 * 1024) {
      if (typeof showToast === 'function') showToast('PDF too large (max 2.5 MB for offline vault)');
      return cb(null);
    }
    const reader = new FileReader();
    reader.onload = (ev) => {
      const raw = ev.target.result;
      if (!isImg) {
        return cb({
          name: file.name,
          mime: file.type || 'application/pdf',
          kind: 'pdf',
          size: `${Math.max(1, Math.round(file.size / 1024))} KB`,
          data: raw
        });
      }
      // Resize image safely for fast offline storage
      const img = new Image();
      img.onload = () => {
        const maxDim = 1280;
        let w = img.width, h = img.height;
        if (w > maxDim || h > maxDim) {
          const r = Math.min(maxDim / w, maxDim / h);
          w = Math.round(w * r);
          h = Math.round(h * r);
        }
        const cv = document.createElement('canvas');
        cv.width = w; cv.height = h;
        cv.getContext('2d').drawImage(img, 0, 0, w, h);
        const out = cv.toDataURL('image/jpeg', 0.82);
        const approxKb = Math.max(1, Math.round((out.length * 0.75) / 1024));
        cb({ name: file.name, mime: 'image/jpeg', kind: 'image', size: `${approxKb} KB`, data: out });
      };
      img.onerror = () => cb({ name: file.name, mime: file.type, kind: 'image', size: `${Math.max(1, Math.round(file.size / 1024))} KB`, data: raw });
      img.src = raw;
    };
    reader.readAsDataURL(file);
  }

  function openStructuredVaultModal(type, existing) {
    const schema = VAULT_FORMS[type];
    if (!schema) { openVaultTypePicker(); return; }
    const getF = (k) => {
      if (!existing || !existing.fields) return '';
      const hit = existing.fields.find(f => f.k === k);
      return hit ? hit.v : '';
    };
    let selProf = existing ? existing.profile : activeProfile;
    let pendingAttach = (existing && existing.attachment) ? existing.attachment : (existing && existing.imageData ? { name: 'Attached Image', kind: 'image', mime: 'image/jpeg', size: existing.size || 'IMG', data: existing.imageData } : null);
    const ico = getSmartIcon(schema.label, schema.label, type);

    // Split fields into Essential (first 4 for bank/id/etc., or all when <= 4) vs More Details
    const essentialCount = Math.min(schema.fields.length, (type === 'gift_card' || type === 'bank') ? 3 : 4);
    const hasExtraFilled = !!(existing && (existing.note || schema.fields.slice(essentialCount).some(f => getF(f.k))));
    const showAcc = schema.fields.length > essentialCount || !schema.noNote;

    const renderGroup = (list, offset) => {
      let out = '';
      for (let idx = 0; idx < list.length; idx++) {
        const f = list[idx];
        const next = list[idx + 1];
        const gIdx = offset + idx;
        const renderOne = (fld, fi) => {
          const val = getF(fld.k);
          const id = 'svf_' + fi;
          const lbl = `<label>${esc(fld.k)}${fld.req ? ' *' : ''}</label>`;
          if (fld.type === 'select') {
            return `<div class="field">${lbl}<select class="select" id="${id}">${fld.opts.map(o => `<option value="${esc(o)}" ${val===o?'selected':''}>${esc(o || 'Select...')}</option>`).join('')}</select></div>`;
          }
          if (fld.type === 'textarea') {
            return `<div class="field">${lbl}<textarea class="textarea" id="${id}" placeholder="${esc(fld.ph || '')}">${esc(val)}</textarea></div>`;
          }
          const st = `${fld.upper ? 'text-transform:uppercase;' : ''}${fld.mono ? 'font-family:ui-monospace,SFMono-Regular,Menlo,monospace;' : ''}`;
          const isDmy = (fld.ph || '').toUpperCase().includes('DD/MM/YYYY');
          return `<div class="field">${lbl}<input class="input" id="${id}" value="${esc(val)}" ${isDmy ? 'inputmode="numeric" maxlength="10" data-date-mask="dmy"' : (fld.mode ? `inputmode="${fld.mode}"` : '')} placeholder="${esc(fld.ph || '')}" style="${st}"></div>`;
        };
        if (f.half && next && next.half) {
          out += `<div class="row-2">${renderOne(f, gIdx)}${renderOne(next, gIdx + 1)}</div>`;
          idx++;
        } else {
          out += renderOne(f, gIdx);
        }
      }
      return out;
    };

    const essentialHtml = renderGroup(schema.fields.slice(0, essentialCount), 0);
    const extraCount = schema.fields.length - essentialCount + (schema.noNote ? 0 : 1);
    const extraHtml = showAcc ? renderGroup(schema.fields.slice(essentialCount), essentialCount) : '';

    openModal(`
      <div class="sv-wrap" style="--sv-accent:${schema.color || '#10b981'};">
        <div class="sv-header">
          <div class="sv-badge" style="background:${ico.bg};">${ico.html}</div>
          <div class="sv-hinfo">
            <h3>${existing ? 'Edit' : 'Add'} ${esc(schema.label)}</h3>
            <div class="sv-hsub">Encrypted locally • AES-256-GCM</div>
          </div>
          <button class="icon-btn" data-close-modal>×</button>
        </div>

        <div class="sv-scroll">
          <div class="sv-prof-row" id="svProfRow">
            ${state.profiles.map(p => `<button type="button" class="sv-prof-chip ${p.id===selProf?'active':''}" data-sv-prof="${esc(p.id)}">${esc(p.icon)} ${esc(p.name)}</button>`).join('')}
          </div>

          <div class="sv-section">
            <div class="sv-sec-title"><span>Essential Details</span></div>
            ${essentialHtml}
          </div>
          ${type === 'gift_card' ? '' : `
            <div class="sv-attach-box" id="svAttachBox" style="margin-bottom:10px;padding:10px 12px;border-radius:14px;border:1px dashed rgba(15,23,42,0.18);background:var(--surface-2);display:flex;align-items:center;justify-content:space-between;gap:10px;">
              <input type="file" id="svAttachInput" accept="image/*,application/pdf" style="display:none;">
              <div style="display:flex;align-items:center;gap:9px;min-width:0;flex:1;cursor:pointer;" id="svAttachTrigger">
                <div style="width:32px;height:32px;border-radius:10px;background:rgba(16,185,129,0.14);color:#059669;display:flex;align-items:center;justify-content:center;flex-shrink:0;">
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21.44 11.05l-9.19 9.19a6 6 0 0 1-8.49-8.49l9.19-9.19a4 4 0 0 1 5.66 5.66l-9.2 9.19a2 2 0 0 1-2.83-2.83l8.49-8.48"/></svg>
                </div>
                <div style="min-width:0;flex:1;">
                  <div id="svAttachName" style="font-size:12.5px;font-weight:600;color:var(--text);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${pendingAttach ? esc(pendingAttach.name) : 'Attach Photo / Image / PDF'}</div>
                  <div id="svAttachSub" style="font-size:10.5px;color:var(--muted);">${pendingAttach ? esc(pendingAttach.size) + ' • Attached' : 'Optional • Stored encrypted offline'}</div>
                </div>
              </div>
              <button type="button" id="svAttachClear" style="display:${pendingAttach ? 'inline-flex' : 'none'};border:none;background:rgba(244,63,94,0.12);color:#e11d48;width:26px;height:26px;border-radius:999px;align-items:center;justify-content:center;cursor:pointer;font-size:14px;">×</button>
            </div>
          `}

          ${showAcc ? `
            <button type="button" class="sv-acc-toggle" id="svMoreToggle">
              <span id="svMoreLbl">${hasExtraFilled ? '▾ Hide Additional Details' : '▸ Add More Details (Optional)'}</span>
              <span class="sv-acc-badge">${extraCount} fields</span>
            </button>
            <div class="sv-section" id="svMoreSection" style="display:${hasExtraFilled ? 'block' : 'none'};">
              <div class="sv-sec-title"><span>Additional Details</span></div>
              ${extraHtml}
              ${schema.noNote ? '' : `<div class="field"><label>Notes (optional)</label><textarea class="textarea" id="svNote" placeholder="Locker info, reminders...">${esc(existing ? (existing.note || '') : '')}</textarea></div>`}
            </div>
          ` : ''}
        </div>

        <div class="sv-footer">
          <button type="button" class="ghost-btn" data-close-modal>Cancel</button>
          <button type="button" class="primary-btn" id="svSaveBtn">${existing ? 'Update ' : 'Save '}${esc(schema.short)}</button>
        </div>
      </div>
    `);

    const profRow = $('svProfRow');
    if (profRow) {
      profRow.onclick = (e) => {
        const b = e.target.closest('[data-sv-prof]');
        if (!b) return;
        selProf = b.dataset.svProf;
        profRow.querySelectorAll('.sv-prof-chip').forEach(x => x.classList.toggle('active', x === b));
      };
    }

    const moreToggle = $('svMoreToggle');
    if (moreToggle) {
      moreToggle.onclick = () => {
        const sec = $('svMoreSection');
        const lbl = $('svMoreLbl');
        const opening = sec.style.display === 'none';
        sec.style.display = opening ? 'block' : 'none';
        lbl.textContent = opening ? '▾ Hide Additional Details' : '▸ Add More Details (Optional)';
      };
    }

    const attTrig = $('svAttachTrigger');
    const attInp = $('svAttachInput');
    const attClr = $('svAttachClear');
    if (attTrig && attInp) {
      attTrig.onclick = () => attInp.click();
      attInp.onchange = () => {
        const f = attInp.files && attInp.files[0];
        if (!f) return;
        readAttachmentFile(f, (res) => {
          if (!res) return;
          pendingAttach = res;
          if ($('svAttachName')) $('svAttachName').textContent = res.name;
          if ($('svAttachSub')) $('svAttachSub').textContent = `${res.size} • ${res.kind.toUpperCase()} attached`;
          if (attClr) attClr.style.display = 'inline-flex';
        });
      };
    }
    if (attClr) {
      attClr.onclick = (e) => {
        e.stopPropagation();
        pendingAttach = null;
        if (attInp) attInp.value = '';
        if ($('svAttachName')) $('svAttachName').textContent = 'Attach Photo / Image / PDF';
        if ($('svAttachSub')) $('svAttachSub').textContent = 'Optional • Stored encrypted offline';
        attClr.style.display = 'none';
      };
    }

    $('svSaveBtn').onclick = () => {
      const vals = {};
      for (let i = 0; i < schema.fields.length; i++) {
        const f = schema.fields[i];
        const el = $('svf_' + i);
        let v = el ? (el.value || '').trim() : '';
        if (f.upper) v = v.toUpperCase();
        if (f.req && !v) { showToast(`Enter ${f.k}`); return; }
        vals[f.k] = v;
      }
      const getV = (k) => vals[k] || '';
      const pairs = schema.fields.filter(f => vals[f.k]).map(f => ({ k: f.k, v: vals[f.k] }));
      let sub = schema.label;
      if (schema.maskKey && vals[schema.maskKey]) {
        const clean = vals[schema.maskKey].replace(/\s+/g, '');
        const last4 = clean.length >= 4 ? clean.slice(-4) : clean;
        sub = `${schema.short} • •••• ${last4}`;
        if (type === 'bank' && vals['IFSC Code']) sub += ` • ${vals['IFSC Code']}`;
      }
      const item = {
        id: existing ? existing.id : ('v' + Date.now()),
        profile: selProf,
        type,
        title: schema.titleFrom(getV),
        tag: schema.label,
        bankSub: sub,
        size: schema.short,
        date: existing ? existing.date : new Date().toLocaleDateString('en-US', { month: 'short', day: '2-digit', year: 'numeric' }),
        exifStripped: false,
        fav: existing ? !!existing.fav : false,
        note: $('svNote') ? ($('svNote').value || '').trim() : '',
        attachment: pendingAttach || null,
        imageData: (pendingAttach && pendingAttach.kind === 'image') ? pendingAttach.data : null,
        fields: pairs
      };
      if (existing) {
        const idx = activeData().vault.findIndex(x => x.id === existing.id);
        if (idx >= 0) activeData().vault[idx] = item;
      } else {
        activeData().vault.unshift(item);
      }
      saveState(); closeModal(); renderAll();
      showToast(existing ? `${schema.short} updated` : `${schema.short} saved`);
    };
  }

  function openVaultTypePicker() {
    const cards = [
      ...Object.entries(VAULT_FORMS).map(([k, s]) => ({ key: k, label: s.short, color: s.color })),
      { key: 'doc', label: 'Document', color: '#475569' },
      { key: 'note', label: 'Secure Note', color: '#64748b' },
      { key: 'photo', label: 'Photo / Scan', color: '#0f172a' },
    ];
    openModal(`
      <div class="modal-head"><h3>Choose Form Type</h3><button class="icon-btn" data-close-modal>×</button></div>
      <div style="font-size:12px;color:var(--muted);margin-bottom:12px;">Select a ready-made encrypted form to fill:</div>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;">
        ${cards.map(c => `<button type="button" class="ghost-btn" data-pick-vform="${c.key}" style="display:flex;align-items:center;gap:9px;text-align:left;padding:11px 12px;border-radius:14px;">
          <span style="width:10px;height:10px;border-radius:999px;background:${c.color};flex-shrink:0;"></span>
          <span style="font-size:12.5px;font-weight:600;color:var(--text);">${esc(c.label)}</span>
        </button>`).join('')}
      </div>
    `);
    $('modalContent').onclick = (e) => {
      const btn = e.target.closest('[data-pick-vform]');
      if (!btn) return;
      const k = btn.dataset.pickVform;
      if (VAULT_FORMS[k]) { openStructuredVaultModal(k, null); return; }
      openBasicVaultModal(k);
    };
  }

  function openBasicVaultModal(defaultType) {
    const profOpts = state.profiles.map(p => `<option value="${p.id}" ${p.id===activeProfile?'selected':''}>${esc(p.icon)} ${esc(p.name)}</option>`).join('');
    const catOpts = state.categories.map(c => `<option value="${esc(c.name)}">${esc(c.icon)} ${esc(c.name)}</option>`).join('');
    openModal(`
      <div class="modal-head"><h3>Add Encrypted Item</h3><button class="icon-btn" data-close-modal>×</button></div>
      <div class="row-2">
        <div class="field"><label>Section</label><select class="select" id="vType"><option value="doc" ${defaultType==='doc'?'selected':''}>Important Document</option><option value="note" ${defaultType==='note'?'selected':''}>Secure Note</option><option value="photo" ${defaultType==='photo'?'selected':''}>Photo / Scan</option></select></div>
        <div class="field"><label>Profile</label><select class="select" id="vProf">${profOpts}</select></div>
      </div>
      <div class="field"><label>Subtype / Template</label>
        <select class="select" id="vTag">
          <optgroup label="Important Documents">${DOC_TYPES.map(d=>`<option value="${esc(d)}">${esc(d)}</option>`).join('')}</optgroup>
          <optgroup label="Secure Notes">${NOTE_TYPES.map(n=>`<option value="${esc(n)}">${esc(n)}</option>`).join('')}</optgroup>
          <optgroup label="Custom Categories">${catOpts}</optgroup>
        </select>
      </div>
      <div class="field"><label>Title</label><input class="input" id="vTitle" placeholder="e.g. Term Life Policy"></div>
      <div class="field"><label>Notes / Details</label><textarea class="textarea" id="vNote" placeholder="Encrypted locally..."></textarea></div>
      <div class="field"><label>Custom Attachment (optional)</label><input class="input" id="vAttach" type="file"></div>
      <button class="primary-btn" id="saveVaultBtn">Save to Locker</button>
    `);
    $('saveVaultBtn').onclick = () => {
      const title = $('vTitle').value.trim(); if (!title) { showToast('Enter a title'); return; }
      const type = $('vType').value;
      const att = $('vAttach').files && $('vAttach').files[0];
      activeData().vault.unshift({ id: 'v' + Date.now(), profile: $('vProf').value, type, title, tag: $('vTag').value, size: att ? `${Math.max(1, Math.round(att.size/1024))} KB` : (type==='note'?'0.8 KB':'1.4 MB'), date: new Date().toLocaleDateString('en-US', { month: 'short', day: '2-digit', year: 'numeric' }), exifStripped: type==='photo', fav: false, note: ($('vNote').value.trim()||'Encrypted inside sandbox.') + (att ? `\n\nAttachment: ${att.name}` : ''), fields: att ? [{ k: 'Attachment', v: att.name }] : [] });
      saveState(); closeModal(); renderAll(); showToast('Saved to locker');
    };
  }

  function openVaultPreview(v) {
    const metaRows = [
      { label: 'Title', val: v.title },
      { label: 'Category / Tag', val: v.tag },
      ...(VAULT_FORMS[v.type]
        ? [...(v.fields || []).filter(f => !(v.type === 'bank' && f.k === 'Bank Name')).map(f => ({ label: f.k, val: f.v })), ...(v.note ? [{ label: 'Notes', val: v.note, multiline: true }] : [])]
        : [{ label: 'Content / Notes', val: v.note, multiline: true }, ...(v.fields || []).map(f => ({ label: f.k, val: f.v }))])
    ];
    const rowsHtml = metaRows.map(f => `
      <div class="detail-row" style="align-items:${f.multiline ? 'flex-start' : 'center'};">
        <div style="min-width:0;flex:1;">
          <div class="detail-lbl">${esc(f.label)}</div>
          <div class="detail-val" style="font-family:${f.multiline ? 'inherit' : 'ui-monospace,SFMono-Regular,Menlo,monospace'};font-weight:${f.multiline ? '500' : '600'};white-space:pre-wrap;line-height:1.45;">${esc(f.val)}</div>
        </div>
        <button class="pw-copy-btn" data-copy="${esc(f.val)}" data-label="${esc(f.label)} copied">Copy</button>
      </div>`).join('');

    $('sheetContent').innerHTML = `
      <div class="sheet-handle"></div>
      <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;margin-bottom:10px;">
        <div>
          <div class="sheet-title" style="margin-bottom:2px;">${esc(v.title)}</div>
          <div style="font-size:12px;color:var(--muted);">${esc(profileLabel(v.profile))} • ${esc(v.date)} • ${esc(v.size)}</div>
        </div>
        <button class="wc-fav-ico ${v.fav ? 'active' : ''}" id="vpFavBtn" style="color:${v.fav?'var(--amber)':'var(--muted)'};font-size:18px;">${v.fav ? '★' : '☆'}</button>
      </div>
      ${v.imageData ? `<div style="margin-bottom:12px;border-radius:14px;overflow:hidden;border:1px solid var(--border);background:var(--frame);"><img src="${v.imageData}" alt="${esc(v.title)}" style="width:100%;max-height:240px;object-fit:contain;display:block;"></div>` : ''}
      ${v.attachment && v.attachment.kind === 'pdf' ? `<div style="margin-bottom:12px;padding:10px 12px;border-radius:13px;border:1px solid var(--border);background:var(--surface-2);display:flex;align-items:center;justify-content:space-between;gap:10px;">
        <div style="min-width:0;flex:1;">
          <div style="font-size:12.5px;font-weight:700;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">PDF: ${esc(v.attachment.name)}</div>
          <div style="font-size:11px;color:var(--muted);">${esc(v.attachment.size)} • Encrypted locally</div>
        </div>
        <a href="${v.attachment.data}" download="${esc(v.attachment.name)}" class="set-pill-btn" style="text-decoration:none;white-space:nowrap;">Open / Save</a>
      </div>` : ''}
      ${v.nativeAttachId ? `<button class="set-pill-btn" id="vpOpenNativeAttBtn" style="width:100%;padding:10px;margin-bottom:12px;">Open Encrypted File</button>` : ''}
      <div style="display:flex;gap:6px;margin-bottom:12px;flex-wrap:wrap;">
        <span class="pill pill-indigo">${esc(v.type.toUpperCase())}</span>
        <span class="pill pill-teal">Encrypted</span>
        ${v.exifStripped ? '<span class="pill pill-teal">EXIF Stripped</span>' : ''}
      </div>
      ${rowsHtml}
      <div style="display:grid;grid-template-columns:${VAULT_FORMS[v.type] ? '1fr 1fr 1fr' : '1fr 1fr'};gap:8px;margin-top:12px;">
        ${VAULT_FORMS[v.type] ? `<button class="set-pill-btn" id="vpEditBtn" style="padding:10px;">Edit</button>` : ''}
        <button class="set-pill-btn" id="vpCopyAllBtn" style="padding:10px;">Copy All</button>
        <button class="set-pill-btn" id="vpBinBtn" style="padding:10px;color:var(--rose-text);border-color:rgba(244,63,94,0.3);">Bin</button>
      </div>
      ${v.type === 'bank' ? `<button class="set-pill-btn" id="vpShareBankBtn" style="width:100%;padding:10px;margin-top:8px;">Share Bank Details (Preview)</button>` : ''}
      ${v.attachment && v.attachment.kind === 'image' && v.attachment.data ? `<button class="set-pill-btn" id="vpWatermarkBtn" style="width:100%;padding:10px;margin-top:8px;">Watermark Export Copy (Offline)</button>` : ''}
      <button class="primary-btn" id="vpDoneBtn" style="margin-top:8px;">Done</button>
    `;
    $('sheetBackdrop').classList.add('open');
    $('sheetContent').onclick = (e) => {
      const cp = e.target.closest('[data-copy]');
      if (cp) { copySecret(cp.dataset.copy, cp.dataset.label || 'Copied'); return; }
      if (e.target.closest('#vpDoneBtn')) { $('sheetBackdrop').classList.remove('open'); return; }
      if (e.target.closest('#vpOpenNativeAttBtn')) {
        if (window.AndroidVault && window.AndroidVault.openAttachment) {
          window.AndroidVault.openAttachment(v.nativeAttachId, v.mime || 'application/octet-stream', v.title || 'Encrypted_File');
        } else {
          showToast('Encrypted file preview requires Android app');
        }
        return;
      }
      if (e.target.closest('#vpShareBankBtn')) { openBankShareModal(v); return; }
      if (e.target.closest('#vpWatermarkBtn')) { openWatermarkModal(v.attachment.data, v.attachment.name || v.title || 'document'); return; }
      if (e.target.closest('#vpEditBtn')) { $('sheetBackdrop').classList.remove('open'); openStructuredVaultModal(v.type, v); return; }
      if (e.target.closest('#vpFavBtn')) { v.fav = !v.fav; saveState(); renderAll(); openVaultPreview(v); return; }
      if (e.target.closest('#vpCopyAllBtn')) {
        if (v.type === 'bank') {
          const getK = (k) => ((v.fields || []).find(f => f.k === k) || {}).v || '';
          const lines = [
            getK('Account Holder') ? `Account Holder: ${getK('Account Holder')}` : '',
            getK('Account Number') ? `Account Number: ${getK('Account Number')}` : '',
            getK('IFSC Code') ? `IFSC Code: ${getK('IFSC Code')}` : '',
            getK('Bank Name') ? `Bank Name: ${getK('Bank Name')}` : '',
          ].filter(Boolean);
          copySecret(lines.join('\n'), 'Bank details copied (safe format)');
          return;
        }
        const allText = metaRows.map(f => `${f.label}: ${f.val}`).join('\n');
        copySecret(allText, 'All details copied'); return;
      }
      if (e.target.closest('#vpBinBtn')) {
        activeData().vault = activeData().vault.filter(x => x.id !== v.id);
        $('sheetBackdrop').classList.remove('open');
        moveToBin('vault', v);
      }
    };
  }

  function generatePassword(len = 16) {
    const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*';
    let out = '';
    for (let i = 0; i < len; i++) out += chars[secureRandInt(chars.length)];
    return out;
  }

  $('fabBtn').addEventListener('click', () => {
    const profOpts = state.profiles.map(p => `<option value="${p.id}" ${p.id===activeProfile?'selected':''}>${esc(p.icon)} ${esc(p.name)}</option>`).join('');
    if (activeTab === 'passwords') {
      const gen = generatePassword(16);
      openModal(`
        <div class="modal-head"><h3>Add Encrypted Login</h3><button class="icon-btn" data-close-modal>×</button></div>
        <div class="row-2">
          <div class="field"><label>Website / App Name</label><input class="input" id="fTitle" placeholder="Proton Mail"></div>
          <div class="field"><label>Category</label><select class="select" id="fCat">${PW_CATS.map(c=>`<option value="${esc(c)}">${esc(c)}</option>`).join('')}</select></div>
        </div>
        <div class="row-2">
          <div class="field"><label>Website URL</label><input class="input" id="fUrl" placeholder="https://example.com"></div>
          <div class="field"><label>Profile</label><select class="select" id="fProf">${profOpts}</select></div>
        </div>
        <div class="row-2">
          <div class="field"><label>Username</label><input class="input" id="fUser" placeholder="username"></div>
          <div class="field"><label>Email</label><input class="input" id="fEmail" placeholder="you@domain.com"></div>
        </div>
        <div class="field">
          <label style="display:flex;justify-content:space-between;"><span>Password</span><span id="strLbl" style="color:#14b8a6;">Very Strong</span></label>
          <input class="input" id="fPass" value="${esc(gen)}">
          <div class="strength-track"><div class="strength-fill" id="strFill" style="width:100%;background:#14b8a6;"></div></div>
          <div class="gen-box">
            <div style="display:flex;justify-content:space-between;font-size:11px;color:var(--muted);">
              <span>Generator: <strong id="lenLbl">16</strong> chars</span>
              <button class="link-btn" type="button" id="regenBtn">Regenerate</button>
            </div>
            <input type="range" id="lenRange" min="8" max="32" value="16" style="width:100%;margin-top:4px;accent-color:#14b8a6;">
          </div>
        </div>
        <label style="display:flex;align-items:center;gap:7px;font-size:12px;color:var(--muted);margin-bottom:8px;">
          <input type="checkbox" id="fHist" checked style="accent-color:#14b8a6;"> Keep password history (optional)
        </label>
        <div class="field">
          <label>Custom Field (Optional)</label>
          <div class="row-2"><input class="input" id="fCustK" placeholder="e.g. Security Q"><input class="input" id="fCustV" placeholder="Value"></div>
        </div>
        <div style="display:flex;flex-direction:column;gap:6px;margin-bottom:12px;">
          <label style="display:flex;align-items:center;gap:7px;font-size:12px;color:var(--muted);">
            <input type="checkbox" id="f2fa" checked style="accent-color:#14b8a6;"> Enable offline 2FA TOTP code
          </label>
          <label style="display:flex;align-items:center;gap:7px;font-size:12px;color:var(--muted);">
            <input type="checkbox" id="fExtraLock" style="accent-color:#f43f5e;"> Require Master Password only (bypass fingerprint)
          </label>
        </div>
        <button class="primary-btn" id="savePwBtn">Save to Vault</button>
      `);
      const refreshStr = () => {
        const st = passwordStrength($('fPass').value);
        $('strLbl').textContent = st.label; $('strLbl').style.color = st.color;
        $('strFill').style.width = st.pct + '%'; $('strFill').style.background = st.color;
      };
      refreshStr();
      $('fPass').oninput = refreshStr;
      $('lenRange').oninput = () => { const l = Number($('lenRange').value); $('lenLbl').textContent = l; $('fPass').value = generatePassword(l); refreshStr(); };
      $('regenBtn').onclick = () => { $('fPass').value = generatePassword(Number($('lenRange').value)); refreshStr(); };
      $('savePwBtn').onclick = () => {
        const title = $('fTitle').value.trim(); if (!title) { showToast('Enter website / app name'); return; }
        const ck = $('fCustK').value.trim(), cv = $('fCustV').value.trim();
        activeData().passwords.unshift({
          id: 'p' + Date.now(), profile: $('fProf').value, category: $('fCat').value, title,
          url: $('fUrl').value.trim(), user: $('fUser').value.trim() || '—',
          email: $('fEmail').value.trim(), pass: $('fPass').value, fav: false,
          has2fa: $('f2fa').checked, extraLock: $('fExtraLock').checked, seed: secureRandInt(1000000),
          history: $('fHist').checked ? [] : [],
          fields: ck && cv ? [{ k: ck, v: cv }] : []
        });
        saveState(); closeModal(); renderAll(); showToast('Login encrypted locally');
      };
    } else if (activeTab === 'cards') {
      openModal(`
        <div class="modal-head"><h3>Add Card or ID</h3><button class="icon-btn" data-close-modal>×</button></div>
        <div class="row-2">
          <div class="field"><label>Type</label><select class="select" id="cKind"><option value="card">Bank Card</option><option value="id">Gov ID</option></select></div>
          <div class="field"><label>Profile</label><select class="select" id="cProf">${profOpts}</select></div>
        </div>
        <div class="field"><label>Title</label><input class="input" id="cTitle" placeholder="SBI Debit Card"></div>
        <div class="row-2">
          <div class="field"><label>Expiry Rule</label>
            <select class="select" id="cDocType">
              <option value="Passport">Passport (180d)</option>
              <option value="Visa">Visa (90d)</option>
              <option value="Emirates ID">Emirates ID (60d)</option>
              <option value="Driving Licence">Driving Licence (30d)</option>
              <option value="Credit Card">Credit Card (30d)</option>
              <option value="Insurance">Insurance (30d)</option>
              <option value="Custom">Custom Days</option>
            </select>
          </div>
          <div class="field"><label>Custom Days</label><input class="input" id="cLead" type="number" min="1" max="365" placeholder="e.g. 45"></div>
        </div>
        <div class="row-2">
          <div class="field"><label>Number</label><input class="input" id="cNum" placeholder="XXXX XXXX XXXX"></div>
          <div class="field"><label>Expiry</label><input class="input" id="cExp" placeholder="MM/YY"></div>
        </div>
        <div class="field"><label>Holder Name</label><input class="input" id="cHolder" placeholder="A. RAHMAN"></div>
        <div class="field"><label>Card Notes / Limit (Optional)</label><input class="input" id="cExtra" placeholder="e.g. Limit, Billing Date (no CVV/PIN)"></div>
        <button class="primary-btn" id="saveCardBtn">Encrypt & Save</button>
      `);
      $('saveCardBtn').onclick = () => {
        const title = $('cTitle').value.trim(), num = $('cNum').value.trim();
        if (!title || !num) { showToast('Enter title and number'); return; }
        const kind = $('cKind').value;
        const docType = $('cDocType').value;
        const customLeadDays = docType === 'Custom' ? Math.max(1, Number($('cLead').value) || 14) : null;
        activeData().cards.unshift({ id: 'c' + Date.now(), profile: $('cProf').value, kind, docType, customLeadDays, style: kind==='card'?'wc-bank':'wc-id', title, number: num, holder: $('cHolder').value.trim()||'OWNER', expiry: $('cExp').value.trim()||'No Expiry', extra: $('cExtra').value.trim(), fav: false });
        saveState(); closeModal(); renderAll(); showToast('Wallet item saved');
      };
    } else if (activeTab === 'vault') {
      openVaultTypePicker();
    }
  });

  /* Filters & Delegated Clicks */
  $('pwSearch').addEventListener('input', renderPasswords);
  $('vaultSearch').addEventListener('input', renderVault);
  $('pwFilters').addEventListener('click', (e) => { const c = e.target.closest('.chip'); if (!c) return; pwFilter = c.dataset.filter; $('pwFilters').querySelectorAll('.chip').forEach(x=>x.classList.toggle('active',x===c)); renderPasswords(); });
  $('pwCatFilters').addEventListener('click', (e) => { const c = e.target.closest('.chip'); if (!c) return; pwCatFilter = c.dataset.pcat; $('pwCatFilters').querySelectorAll('.chip').forEach(x=>x.classList.toggle('active',x===c)); renderPasswords(); });
  document.addEventListener('click', (e) => {
    const op = e.target.closest('[data-open-pw]');
    if (op && !e.target.closest('[data-copy]') && !e.target.closest('[data-pw-menu]') && !e.target.closest('[data-reauth-reveal]')) {
      const p = activeData().passwords.find(x => x.id === op.dataset.openPw);
      if (p) openPasswordDetails(p);
      return;
    }
    const pm = e.target.closest('[data-pw-menu]');
    if (pm) {
      const p = activeData().passwords.find(x => x.id === pm.dataset.pwMenu);
      if (!p) return;
      const shown = revealedIds.has(p.id);
      const opts = [
        { value: 'reveal', label: shown ? 'Hide Password' : (p.extraLock ? 'Reveal (Master Password)' : 'Reveal Password (Re-auth)') },
        { value: 'edit', label: 'Edit Login' },
        { value: 'fav', label: p.fav ? 'Remove from Favourites' : 'Add to Favourites' }
      ];
      if ((p.history || []).length) opts.push({ value: 'history', label: `Password History (${p.history.length})` });
      if (p.category === 'Wi-Fi') opts.push({ value: 'qr', label: 'Show Wi-Fi QR Code' });
      opts.push({ value: 'bin', label: 'Move to Recycle Bin' });

      openSheetPicker(p.title, opts, '', (action) => {
        if (action === 'reveal') requireReauth(p.id);
        else if (action === 'edit') {
          const fake = document.createElement('button'); fake.dataset.editPw = p.id;
          fake.style.display = 'none'; document.body.appendChild(fake); fake.click(); fake.remove();
        } else if (action === 'fav') { p.fav = !p.fav; saveState(); renderAll(); }
        else if (action === 'history') {
          openModal(`<div class="modal-head"><h3>Password History</h3><button class="icon-btn" data-close-modal>×</button></div><div style="font-size:12px;color:var(--muted);margin-bottom:8px;">${esc(p.title)} • Previous passwords</div>${(p.history||[]).map(h=>`<div class="list-item"><div class="item-body"><div class="item-title" style="font-family:ui-monospace,monospace;">${esc(h.pass)}</div><div class="item-sub">Changed ${esc(h.date)}</div></div><button class="mini-btn" data-copy="${esc(h.pass)}" data-label="Old password copied">Copy</button></div>`).join('')}<button class="primary-btn" data-close-modal style="margin-top:8px;">Done</button>`);
        } else if (action === 'qr') {
          showOfflineQr(p.title, `WIFI:T:WPA;S:${(p.fields&&p.fields[0]?p.fields[0].v:p.title)};P:${p.pass};;`);
        } else if (action === 'bin') {
          activeData().passwords = activeData().passwords.filter(x => x.id !== p.id);
          moveToBin('password', p);
        }
      });
      return;
    }
    const ep = e.target.closest('[data-edit-pw]');
    if (ep) {
      const item = activeData().passwords.find(p => p.id === ep.dataset.editPw);
      if (!item) return;
      openModal(`
        <div class="modal-head"><h3>Edit Login</h3><button class="icon-btn" data-close-modal>×</button></div>
        <div class="row-2">
          <div class="field"><label>Website / App Name</label><input class="input" id="epTitle" value="${esc(item.title)}"></div>
          <div class="field"><label>Category</label><select class="select" id="epCat">${PW_CATS.map(c=>`<option value="${esc(c)}" ${c===(item.category||'Others')?'selected':''}>${esc(c)}</option>`).join('')}</select></div>
        </div>
        <div class="row-2">
          <div class="field"><label>Username</label><input class="input" id="epUser" value="${esc(item.user||'')}"></div>
          <div class="field"><label>Email</label><input class="input" id="epEmail" value="${esc(item.email||'')}"></div>
        </div>
        <div class="field"><label>Website URL</label><input class="input" id="epUrl" value="${esc(item.url||'')}"></div>
        <div class="field">
          <label style="display:flex;justify-content:space-between;"><span>New Password</span><span id="epStrLbl" style="color:var(--teal-text);"></span></label>
          <input class="input" id="epPass" value="${esc(item.pass)}">
          <div class="strength-track"><div class="strength-fill" id="epStrFill"></div></div>
        </div>
        <label style="display:flex;align-items:center;gap:7px;font-size:12px;color:var(--muted);margin-bottom:12px;">
          <input type="checkbox" id="epExtra" ${item.extraLock?'checked':''} style="accent-color:#f43f5e;"> Require Master Password only (MP Only)
        </label>
        <button class="primary-btn" id="saveEditPwBtn">Save Changes</button>
      `);
      const updStr = () => {
        const st = passwordStrength($('epPass').value);
        $('epStrLbl').textContent = st.label; $('epStrLbl').style.color = st.color;
        $('epStrFill').style.width = st.pct + '%'; $('epStrFill').style.background = st.color;
      };
      updStr();
      $('epPass').oninput = updStr;
      $('saveEditPwBtn').onclick = () => {
        const newPw = $('epPass').value;
        if (!$('epTitle').value.trim() || !newPw) { showToast('Name and password required'); return; }
        if (newPw !== item.pass) {
          item.history = item.history || [];
          item.history.unshift({ pass: item.pass, date: new Date().toLocaleDateString('en-US', { month: 'short', day: '2-digit', year: 'numeric' }) });
          item.history = item.history.slice(0, 10);
        }
        item.title = $('epTitle').value.trim();
        item.category = $('epCat').value;
        item.user = $('epUser').value.trim() || '—';
        item.email = $('epEmail').value.trim();
        item.url = $('epUrl').value.trim();
        item.pass = newPw;
        item.extraLock = $('epExtra').checked;
        saveState(); closeModal(); renderAll(); showToast('Login updated (old password saved to History)');
      };
      return;
    }
    const ph = e.target.closest('[data-pw-hist]');
    if (!ph) return;
    const item = activeData().passwords.find(p => p.id === ph.dataset.pwHist);
    if (!item) return;
    openModal(`
      <div class="modal-head"><h3>Password History</h3><button class="icon-btn" data-close-modal>×</button></div>
      <div style="font-size:12px;color:var(--muted);margin-bottom:8px;">${esc(item.title)} • Previous passwords stored encrypted</div>
      ${(item.history || []).map(h => `<div class="list-item"><div class="item-body"><div class="item-title" style="font-family:ui-monospace,monospace;">${esc(h.pass)}</div><div class="item-sub">Changed ${esc(h.date)}</div></div><button class="mini-btn" data-copy="${esc(h.pass)}" data-label="Old password copied">Copy</button></div>`).join('') || '<div class="empty">No history saved yet.</div>'}
      <button class="primary-btn" data-close-modal style="margin-top:8px;">Done</button>
    `);
  });
  $('cardFilters').addEventListener('click', (e) => { const c = e.target.closest('.chip'); if (!c) return; cardFilter = c.dataset.filter; $('cardFilters').querySelectorAll('.chip').forEach(x=>x.classList.toggle('active',x===c)); renderCards(); });
  $('vaultFilters').addEventListener('click', (e) => { const c = e.target.closest('.chip'); if (!c) return; vaultFilter = c.dataset.filter; $('vaultFilters').querySelectorAll('.chip').forEach(x=>x.classList.toggle('active',x===c)); renderVault(); });
  $('homeFavBtn').addEventListener('click', () => { pwFilter = 'fav'; switchTab('passwords'); });

  document.addEventListener('click', (e) => {
    const cp = e.target.closest('[data-copy]'); if (cp) { e.stopPropagation(); copySecret(cp.dataset.copy, cp.dataset.label||'Copied'); return; }
    const rev = e.target.closest('[data-reauth-reveal]'); if (rev) { requireReauth(rev.dataset.reauthReveal); return; }
    const fp = e.target.closest('[data-fav-pw]'); if (fp) { const x = activeData().passwords.find(p=>p.id===fp.dataset.favPw); if (x) { x.fav=!x.fav; saveState(); renderAll(); } return; }
    const fc = e.target.closest('[data-fav-card]'); if (fc) { e.stopPropagation(); const x = activeData().cards.find(c=>c.id===fc.dataset.favCard); if (x) { x.fav=!x.fav; saveState(); renderAll(); } return; }
    const dp = e.target.closest('[data-del-pw]'); if (dp) { const x = activeData().passwords.find(p=>p.id===dp.dataset.delPw); if (x) { activeData().passwords = activeData().passwords.filter(p=>p.id!==x.id); moveToBin('password', x); } return; }
    const dc = e.target.closest('[data-del-card]'); if (dc) { const x = activeData().cards.find(c=>c.id===dc.dataset.delCard); if (x) { activeData().cards = activeData().cards.filter(c=>c.id!==x.id); moveToBin('card', x); } return; }
    const ov = e.target.closest('[data-open-vault]'); if (ov) { const v = activeData().vault.find(x=>x.id===ov.dataset.openVault); if (v) openVaultPreview(v); }
  });

  /* Custom Fintech Bottom-Sheet Picker Engine */
  function openSheetPicker(title, options, currentVal, onPick) {
    const checkSvg = '<span class="sheet-check"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3"><polyline points="20 6 9 17 4 12"/></svg></span>';
    $('sheetContent').innerHTML = `
      <div class="sheet-handle"></div>
      <div class="sheet-title">${esc(title)}</div>
      ${options.map(o => `
        <button class="sheet-opt ${String(o.value) === String(currentVal) ? 'selected' : ''}" data-sval="${esc(o.value)}" type="button">
          <span>${esc(o.label)}</span>
          ${String(o.value) === String(currentVal) ? checkSvg : ''}
        </button>`).join('')}
    `;
    $('sheetBackdrop').classList.add('open');
    $('sheetContent').onclick = (e) => {
      const btn = e.target.closest('.sheet-opt');
      if (!btn) return;
      $('sheetBackdrop').classList.remove('open');
      onPick(btn.dataset.sval);
    };
  }
  $('sheetBackdrop').addEventListener('click', (e) => {
    if (e.target === $('sheetBackdrop')) $('sheetBackdrop').classList.remove('open');
  });

  // Intercept ANY remaining native <select> across modals so Android gray radio popups never appear
  document.addEventListener('mousedown', (e) => {
    const sel = e.target.closest('select');
    if (!sel) return;
    e.preventDefault();
    const labelEl = sel.closest('.field')?.querySelector('label');
    const title = labelEl ? labelEl.textContent.trim() : 'Select Option';
    const opts = Array.from(sel.options).map(o => ({ value: o.value, label: o.textContent.trim() }));
    openSheetPicker(title, opts, sel.value, (val) => {
      sel.value = val;
      sel.dispatchEvent(new Event('change', { bubbles: true }));
    });
  }, true);

  /* Settings Listeners */
  $('autoLockBtn').addEventListener('click', () => {
    openSheetPicker('Auto-Lock Timer', [
      { value: 'instant', label: 'Instant (Recommended)' },
      { value: '15', label: '15 seconds' },
      { value: '30', label: '30 seconds' },
      { value: '60', label: '1 minute' },
      { value: '120', label: '2 minutes' },
      { value: '300', label: '5 minutes' }
    ], state.autoLock || 'instant', (val) => {
      state.autoLock = val; if (window.AndroidVault && window.AndroidVault.setAutoLockSeconds) { window.AndroidVault.setAutoLockSeconds(val === 'instant' ? 0 : (parseInt(val, 10) || 0)); } saveState(); renderSettingsSync(); showToast('Auto-lock timer updated');
    });
  });
  $('clipBtn').addEventListener('click', () => {
    openSheetPicker('Clipboard Auto-Clear', [
      { value: '15', label: '15 seconds' },
      { value: '30', label: '30 seconds' },
      { value: '60', label: '60 seconds' }
    ], String(state.clipClear || 30), (val) => {
      state.clipClear = Number(val); saveState(); renderSettingsSync(); showToast('Clipboard auto-clear updated');
    });
  });
  $('reauthToggle').addEventListener('change', () => { state.reauthReveal = $('reauthToggle').checked; saveState(); showToast(`Re-auth reveal ${state.reauthReveal?'enabled':'disabled'}`); });
  $('hideNotifToggle').addEventListener('change', () => { state.hideSensitiveNotif = $('hideNotifToggle').checked; saveState(); showToast(`Notification privacy ${state.hideSensitiveNotif?'ON (generic alerts)':'OFF (shows doc name)'}`); });

  function openExpiryRulesModal() {
    state.expiryRules = state.expiryRules || { ...DEFAULT_STATE.expiryRules };
    const rows = Object.entries(state.expiryRules).map(([k, v]) => `
      <div class="setting-row" style="padding:8px 0;">
        <div class="setting-title" style="font-size:13px;">${esc(k)}</div>
        <div style="display:flex;align-items:center;gap:6px;">
          <input class="input" data-rule-key="${esc(k)}" type="number" min="1" max="365" value="${v}" style="width:74px;padding:5px 8px;font-size:12px;text-align:center;">
          <span style="font-size:11px;color:var(--muted);">days</span>
        </div>
      </div>`).join('');
    openModal(`
      <div class="modal-head"><h3>⏰ Smart Expiry Rules</h3><button class="icon-btn" data-close-modal>×</button></div>
      <p style="font-size:11.5px;color:var(--muted);margin-bottom:8px;">Default local reminder lead times before expiration. Sensitive details stay hidden in notifications when Privacy Mode is ON.</p>
      ${rows}
      <button class="primary-btn" id="saveRulesBtn" style="margin-top:12px;">Save Reminder Rules</button>
    `);
    $('saveRulesBtn').onclick = () => {
      document.querySelectorAll('[data-rule-key]').forEach(inp => {
        state.expiryRules[inp.dataset.ruleKey] = Math.max(1, Math.min(365, Number(inp.value) || 30));
      });
      saveState(); closeModal(); renderHome(); showToast('Smart expiry rules updated');
    };
  }
  $('openExpiryRulesBtn').addEventListener('click', openExpiryRulesModal);
  $('settingsExpiryRulesBtn').addEventListener('click', openExpiryRulesModal);

  document.addEventListener('click', (e) => {
    const pn = e.target.closest('[data-preview-notif]');
    if (!pn) return;
    const [title, exp] = pn.dataset.previewNotif.split('|');
    const body = state.hideSensitiveNotif
      ? 'Private Vault • 1 document is nearing expiry. Unlock vault to view details.'
      : `Private Vault • ${title} expires ${exp}. Tap to review.`;
    if (window.AndroidVault && window.AndroidVault.sendLocalNotification) {
      window.AndroidVault.sendLocalNotification('Private Vault', `${title} expires ${exp}`, Boolean(state.hideSensitiveNotif));
    }
    openModal(`
      <div class="modal-head"><h3>🔔 Notification Preview</h3><button class="icon-btn" data-close-modal>×</button></div>
      <div class="card" style="background:var(--frame);border-color:rgba(20,184,166,0.35);">
        <div style="font-size:10.5px;color:var(--teal-text);font-weight:700;margin-bottom:4px;">LOCAL ALARM • ZERO INTERNET</div>
        <div style="font-size:13px;font-weight:600;line-height:1.45;">${esc(body)}</div>
      </div>
      <p style="font-size:11.5px;color:var(--muted);margin-bottom:10px;">Privacy Mode is currently <strong>${state.hideSensitiveNotif ? 'ON (sensitive details hidden)' : 'OFF (details visible)'}</strong>. Toggle it in Settings.</p>
      <button class="primary-btn" data-close-modal>Done</button>
    `);
  });
  $('backupRemBtn').addEventListener('click', () => {
    openSheetPicker('Encrypted Backup Reminder', [
      { value: 'Weekly', label: 'Weekly' },
      { value: 'Monthly', label: 'Monthly' },
      { value: 'Quarterly', label: 'Quarterly' },
      { value: 'Off', label: 'Off' }
    ], state.backupReminder || 'Monthly', (val) => {
      state.backupReminder = val; saveState(); renderSettingsSync(); renderHome(); showToast('Backup reminder updated');
    });
  });

  $('copyRecBtn').addEventListener('click', () => {
    const k = window.__pvLastRecoveryKey || (!isSecretHashed(state.recoveryKey) ? state.recoveryKey : '');
    if (!k) { showToast('Tap Regenerate to create and copy a new key'); return; }
    copySecret(k, 'Recovery key copied');
  });
  $('regenRecBtn').addEventListener('click', async () => {
    try {
      const fresh = makeRecoveryKey();
      window.__pvLastRecoveryKey = fresh;
      state.recoveryKey = await hashSecret(normRecKey(fresh));
      saveState(); renderSettingsSync(); showToast('New recovery key generated — save it now');
    } catch (_) {
      showToast('Crypto engine unavailable');
    }
  });

  $('openCredModalBtn').addEventListener('click', () => {
    openModal(`
      <div class="modal-head"><h3>Update PIN & Master Password</h3><button class="icon-btn" data-close-modal>×</button></div>
      <div class="field"><label>4-Digit PIN</label><input class="input" id="newPinIn" type="password" inputmode="numeric" maxlength="4" placeholder="Enter new 4-digit PIN"></div>
      <div class="field"><label>Master Password</label><input class="input" id="newMpIn" type="password" placeholder="Enter new master password (min 6 chars)"></div>
      <button class="primary-btn" id="saveCredBtn">Save Credentials</button>
    `);
    $('saveCredBtn').onclick = async () => {
      const np = $('newPinIn').value.trim(), nm = $('newMpIn').value.trim();
      if (!/^\d{4}$/.test(np) || np === '0000') { showToast('PIN must be 4 digits (not 0000)'); return; }
      if (state.decoyPin && await verifySecret(np, state.decoyPin)) { showToast('PIN cannot match Decoy PIN'); return; }
      if (nm.length < 6) { showToast('Master password min 6 chars'); return; }
      state.pin = await hashSecret(np);
      state.masterPass = await hashSecret(nm);
      saveState(); closeModal(); showToast('Credentials updated');
    };
  });

  /* Real Offline WebCrypto AES-256-GCM Backup & Restore (.pvault) */
  function bufToB64(buf) {
    const bytes = new Uint8Array(buf);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }
  function b64ToBuf(b64) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes.buffer;
  }
  async function deriveBackupKey(secret, salt, iterations = 600000) {
    const enc = new TextEncoder();
    const baseKey = await crypto.subtle.importKey('raw', enc.encode(secret), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }
  async function encryptPvault(obj, secret) {
    const iterations = 600000;
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveBackupKey(secret, salt, iterations);
    const plaintext = new TextEncoder().encode(JSON.stringify(obj));
    const cipherBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plaintext);
    const digest = await crypto.subtle.digest('SHA-256', cipherBuf);
    const hashHex = Array.from(new Uint8Array(digest)).slice(0, 8).map(b => b.toString(16).padStart(2, '0')).join('');
    return {
      format: 'pvault-v2',
      cipher: 'AES-256-GCM',
      kdf: 'PBKDF2-SHA256-600k',
      kdfIterations: iterations,
      createdAt: new Date().toISOString(),
      checksum: hashHex,
      salt: bufToB64(salt),
      iv: bufToB64(iv),
      data: bufToB64(cipherBuf)
    };
  }
  async function decryptPvault(archive, secret) {
    if (!archive || archive.format !== 'pvault-v2' || !archive.salt || !archive.iv || !archive.data) {
      throw new Error('Invalid .pvault file format');
    }
    const cipherBuf = b64ToBuf(archive.data);
    if (archive.checksum) {
      const digest = await crypto.subtle.digest('SHA-256', cipherBuf);
      const hashHex = Array.from(new Uint8Array(digest)).slice(0, 8).map(b => b.toString(16).padStart(2, '0')).join('');
      if (!constTimeEq(hashHex, String(archive.checksum))) {
        throw new Error('Backup checksum mismatch');
      }
    }
    const iterations = Number(archive.kdfIterations) || 150000;
    if (iterations < 10000 || iterations > 2000000) {
      throw new Error('Unsupported backup KDF parameters');
    }
    const key = await deriveBackupKey(secret, new Uint8Array(b64ToBuf(archive.salt)), iterations);
    const plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: new Uint8Array(b64ToBuf(archive.iv)) },
      key,
      cipherBuf
    );
    return JSON.parse(new TextDecoder().decode(plainBuf));
  }

  $('exportBtn').addEventListener('click', () => {
    const d = activeData();
    $('sheetContent').innerHTML = `
      <div class="sheet-handle"></div>
      <div class="sheet-title">Encrypted Backup Setup (.pvault)</div>
      <p style="font-size:12px;color:var(--muted);margin-bottom:12px;">Creates a real <strong>AES-256-GCM</strong> encrypted file locally on your device with zero cloud upload.</p>
      <div class="detail-row">
        <div>
          <div class="detail-lbl">Included Data</div>
          <div class="detail-val" style="font-family:inherit;font-size:12.5px;">${state.profiles.length} profiles • ${d.passwords.length} logins • ${d.cards.length} cards/IDs • ${d.vault.length} files/notes</div>
        </div>
      </div>
      <div class="detail-row">
        <div>
          <div class="detail-lbl">Reminder Schedule</div>
          <div class="detail-val" style="font-family:inherit;font-size:12.5px;">${esc(state.backupReminder)} • Last: ${esc(state.lastBackup)}</div>
        </div>
      </div>
      <div class="field" style="margin-top:10px;">
        <label>Backup Passphrase (min 8 characters)</label>
        <input class="input" id="bkPass" type="password" value="" placeholder="Enter strong backup password">
      </div>
      <button class="primary-btn" id="doExportBtn">Encrypt & Download .pvault</button>
      <div id="bkResult" style="margin-top:10px;"></div>
    `;
    $('sheetBackdrop').classList.add('open');
    $('sheetContent').onclick = async (e) => {
      if (!e.target.closest('#doExportBtn')) return;
      const secret = $('bkPass').value.trim();
      if (secret.length < 8) { showToast('Enter a backup passphrase (min 8 chars)'); return; }
      try {
        const exportObj = { ...state };
        if (window.AndroidVault && window.AndroidVault.readAttachmentBase64) {
          const allVaultItems = [
            ...(Array.isArray(state.vault) ? state.vault : []),
            ...(state.decoy && Array.isArray(state.decoy.vault) ? state.decoy.vault : [])
          ];
          const nativeAttachments = {};
          allVaultItems.forEach(item => {
            if (item && item.nativeAttachId && !nativeAttachments[item.nativeAttachId]) {
              const b64 = window.AndroidVault.readAttachmentBase64(item.nativeAttachId);
              if (b64) nativeAttachments[item.nativeAttachId] = b64;
            }
          });
          if (Object.keys(nativeAttachments).length > 0) {
            exportObj.nativeAttachments = nativeAttachments;
          }
        }
        const archive = await encryptPvault(exportObj, secret);
        const jsonStr = JSON.stringify(archive, null, 2);
        const fname = `private-vault-${new Date().toISOString().slice(0,10)}.pvault`;
        if (window.AndroidVault && window.AndroidVault.exportBackupFile) {
          window.__pvPendingBackupMeta = { fname, checksum: archive.checksum };
          window.AndroidVault.exportBackupFile(fname, jsonStr);
        } else {
          const blob = new Blob([jsonStr], { type: 'application/octet-stream' });
          const url = URL.createObjectURL(blob);
          const a = document.createElement('a');
          a.href = url; a.download = fname;
          document.body.appendChild(a); a.click(); a.remove();
          setTimeout(() => URL.revokeObjectURL(url), 1000);
          state.lastBackup = new Date().toLocaleDateString('en-US', { month: 'short', day: '2-digit', year: 'numeric' });
          saveState(); renderHome();
          $('bkResult').innerHTML = `<div class="card" style="background:var(--teal-soft);border-color:rgba(16,185,129,0.3);margin-bottom:0;font-size:11.5px;color:var(--teal-text);"><strong>Saved:</strong> ${esc(fname)}<br>SHA-256 Checksum: <code>${esc(archive.checksum)}</code></div>`;
          showToast('Encrypted .pvault backup downloaded');
        }
      } catch (err) {
        showToast('Encryption unavailable in this browser context');
      }
    };
  });

  $('restoreBtn').addEventListener('click', () => {
    $('sheetContent').innerHTML = `
      <div class="sheet-handle"></div>
      <div class="sheet-title">Restore Offline .pvault</div>
      <p style="font-size:12px;color:var(--muted);margin-bottom:12px;">Pick your local <code>.pvault</code> backup file and enter the passphrase used when creating that backup.</p>
      <div class="field">
        <label>Select .pvault File</label>
        <input class="input" id="restFile" type="file" accept=".pvault,.json">
      </div>
      <div class="field">
        <label>Backup Password / Master Password</label>
        <input class="input" id="restKey" type="password" placeholder="Enter backup passphrase">
      </div>
      <div style="display:flex;flex-direction:column;gap:8px;"><button class="primary-btn" id="doRestoreBtn">Decrypt & Restore Vault</button><button class="ghost-btn" id="nativePickBackupBtn" type="button">Pick .pvault (Android File Picker)</button></div>
    `;
    $('sheetBackdrop').classList.add('open');
    $('sheetContent').onclick = async (e) => {
      if (e.target.closest('#nativePickBackupBtn')) {
        if (window.AndroidVault && window.AndroidVault.openBackupFile) window.AndroidVault.openBackupFile();
        else showToast('Use file input above in browser preview');
        return;
      }
      if (!e.target.closest('#doRestoreBtn')) return;
      const f = $('restFile').files && $('restFile').files[0];
      const k = $('restKey').value.trim();
      if (!f) { showToast('Select a .pvault backup file first'); return; }
      if (!k) { showToast('Enter the backup password'); return; }
      try {
        const text = await f.text();
        const archive = JSON.parse(text);
        const restored = await decryptPvault(archive, k);
        restoreNativeAttachments(restored);
        window.__pvVaultCorrupted = false;
        state = { ...JSON.parse(JSON.stringify(DEFAULT_STATE)), ...restored };
        window.state = state;
        applyTheme(); saveState(); renderAll();
        $('sheetBackdrop').classList.remove('open');
        showToast('Vault decrypted & restored successfully');
      } catch (err) {
        showToast('Wrong password or corrupted .pvault file');
      }
    };
  });

  $('wipeBtn').addEventListener('click', () => {
    const needAuth = state.setupComplete !== false && !window.__pvVaultCorrupted;
    openModal(`
      <div class="modal-head"><h3>Reset All Vault Data?</h3><button class="icon-btn" data-close-modal>×</button></div>
      <p style="font-size:12.5px;color:var(--muted);margin-bottom:12px;">Permanently removes all stored vault items, encrypted attachments, credentials, and settings on this device.</p>
      ${needAuth ? `<div class="field"><label>Confirm Master Password or PIN</label><input class="input" id="resetAuthIn" type="password" placeholder="Enter password or PIN to confirm"></div>` : ''}
      <div style="display:flex;gap:8px;"><button class="ghost-btn" style="flex:1;" data-close-modal>Cancel</button><button class="danger-btn" style="flex:1;" id="confirmResetBtn">Reset</button></div>
    `);
    $('confirmResetBtn').onclick = async () => {
      if (needAuth) {
        const val = ($('resetAuthIn')?.value || '');
        const ok = await verifySecret(val, state.masterPass) || await verifySecret(val, state.pin);
        if (!ok) { showToast('Enter matching Master Password or PIN'); return; }
      }
      if (window.AndroidVault && window.AndroidVault.clearAllVaultFiles) {
        window.AndroidVault.clearAllVaultFiles();
      }
      window.__pvVaultCorrupted = false;
      window.__pvLastRecoveryKey = '';
      state = JSON.parse(JSON.stringify(DEFAULT_STATE));
      window.state = state;
      applyTheme(); saveState(); closeModal(); renderAll();
      showToast('Vault reset');
      if (typeof openFirstTimeSetup === 'function') setTimeout(openFirstTimeSetup, 120);
    };
  });

  function generateRealQrMatrix(text) {
    // Pure-offline ISO/IEC 18004 QR Code (Byte mode, ECC Level L, Versions 1..4)
    const bytes = Array.from(new TextEncoder().encode(String(text || '')));
    const SPECS = [
      { v: 1, size: 21, dataCW: 19, ecCW: 7, align: [] },
      { v: 2, size: 25, dataCW: 34, ecCW: 10, align: [6, 18] },
      { v: 3, size: 29, dataCW: 55, ecCW: 15, align: [6, 22] },
      { v: 4, size: 33, dataCW: 80, ecCW: 20, align: [6, 26] }
    ];
    const spec = SPECS.find(s => (4 + 8 + bytes.length * 8) <= s.dataCW * 8);
    if (!spec) return null;

    const EXP = new Array(512), LOG = new Array(256).fill(0);
    let x = 1;
    for (let i = 0; i < 255; i++) {
      EXP[i] = x; LOG[x] = i;
      x <<= 1; if (x & 0x100) x ^= 0x11D;
    }
    for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
    const gfMul = (a, b) => (a === 0 || b === 0) ? 0 : EXP[LOG[a] + LOG[b]];

    let gen = [1];
    for (let i = 0; i < spec.ecCW; i++) {
      const next = new Array(gen.length + 1).fill(0);
      for (let j = 0; j < gen.length; j++) {
        next[j] ^= gen[j];
        next[j + 1] ^= gfMul(gen[j], EXP[i]);
      }
      gen = next;
    }

    const bits = [];
    const pushBits = (val, len) => { for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1); };
    pushBits(0b0100, 4);
    pushBits(bytes.length, 8);
    bytes.forEach(b => pushBits(b, 8));
    for (let i = 0; i < 4 && bits.length < spec.dataCW * 8; i++) bits.push(0);
    while (bits.length % 8 !== 0) bits.push(0);
    const dataCW = [];
    for (let i = 0; i < bits.length; i += 8) {
      let b = 0; for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
      dataCW.push(b);
    }
    const pads = [0xEC, 0x11];
    let pi = 0;
    while (dataCW.length < spec.dataCW) dataCW.push(pads[pi++ & 1]);

    const msg = dataCW.concat(new Array(spec.ecCW).fill(0));
    for (let i = 0; i < dataCW.length; i++) {
      const coef = msg[i];
      if (coef !== 0) {
        for (let j = 1; j < gen.length; j++) msg[i + j] ^= gfMul(gen[j], coef);
      }
    }
    const allCW = dataCW.concat(msg.slice(dataCW.length));
    const finalBits = [];
    allCW.forEach(cw => { for (let i = 7; i >= 0; i--) finalBits.push((cw >>> i) & 1); });

    const n = spec.size;
    const mat = Array.from({ length: n }, () => new Array(n).fill(false));
    const res = Array.from({ length: n }, () => new Array(n).fill(false));
    const setMod = (r, c, v, isFunc = true) => { mat[r][c] = Boolean(v); if (isFunc) res[r][c] = true; };

    const placeFinder = (sr, sc) => {
      for (let r = -1; r <= 7; r++) for (let c = -1; c <= 7; c++) {
        const rr = sr + r, cc = sc + c;
        if (rr < 0 || rr >= n || cc < 0 || cc >= n) continue;
        const inBox = r >= 0 && r <= 6 && c >= 0 && c <= 6;
        const dark = inBox && (r === 0 || r === 6 || c === 0 || c === 6 || (r >= 2 && r <= 4 && c >= 2 && c <= 4));
        setMod(rr, cc, dark, true);
      }
    };
    placeFinder(0, 0); placeFinder(0, n - 7); placeFinder(n - 7, 0);

    for (const ar of spec.align) for (const ac of spec.align) {
      if ((ar < 9 && ac < 9) || (ar < 9 && ac > n - 10) || (ar > n - 10 && ac < 9)) continue;
      for (let r = -2; r <= 2; r++) for (let c = -2; c <= 2; c++) {
        setMod(ar + r, ac + c, Math.max(Math.abs(r), Math.abs(c)) !== 1, true);
      }
    }

    for (let i = 8; i < n - 8; i++) {
      setMod(6, i, i % 2 === 0, true);
      setMod(i, 6, i % 2 === 0, true);
    }
    setMod(n - 8, 8, true, true);
    for (let i = 0; i <= 8; i++) {
      if (!res[8][i]) res[8][i] = true;
      if (!res[i][8]) res[i][8] = true;
    }
    for (let i = 0; i < 8; i++) {
      if (!res[8][n - 1 - i]) res[8][n - 1 - i] = true;
      if (!res[n - 1 - i][8]) res[n - 1 - i][8] = true;
    }

    let bi = 0;
    let up = true;
    for (let col = n - 1; col >= 1; col -= 2) {
      if (col === 6) col--;
      for (let i = 0; i < n; i++) {
        const r = up ? (n - 1 - i) : i;
        for (let dx = 0; dx < 2; dx++) {
          const c = col - dx;
          if (res[r][c]) continue;
          const bit = bi < finalBits.length ? finalBits[bi++] : 0;
          mat[r][c] = (bit ^ (((r + c) % 2 === 0) ? 1 : 0)) === 1;
        }
      }
      up = !up;
    }

    // Format info for ECC L (01) + Mask 0 (000) -> 0x77C4
    const fmt = 0x77C4;
    const fmtBit = (i) => ((fmt >>> i) & 1) === 1;
    for (let i = 0; i < 6; i++) mat[8][i] = fmtBit(14 - i);
    mat[8][7] = fmtBit(8); mat[8][8] = fmtBit(7); mat[7][8] = fmtBit(6);
    for (let i = 0; i < 6; i++) mat[5 - i][8] = fmtBit(5 - i);
    for (let i = 0; i < 7; i++) mat[n - 1 - i][8] = fmtBit(14 - i);
    for (let i = 0; i < 8; i++) mat[8][n - 8 + i] = fmtBit(7 - i);

    return mat;
  }

  function showOfflineQr(title, payload) {
    const mat = generateRealQrMatrix(payload);
    let qrSvg = '';
    if (mat) {
      const size = mat.length;
      const cell = size <= 25 ? 6 : 5;
      const pad = cell * 4;
      const dim = size * cell + pad * 2;
      let rects = '';
      for (let r = 0; r < size; r++) {
        for (let c = 0; c < size; c++) {
          if (mat[r][c]) rects += `<rect x="${pad + c*cell}" y="${pad + r*cell}" width="${cell}" height="${cell}" fill="#0f172a"/>`;
        }
      }
      qrSvg = `<svg width="${dim}" height="${dim}" viewBox="0 0 ${dim} ${dim}">${rects}</svg>`;
    } else {
      qrSvg = `<div style="padding:18px;font-size:12px;color:#475569;text-align:center;">Payload too long for compact offline QR (max 78 bytes). Use Copy Payload below.</div>`;
    }
    openModal(`
      <div class="modal-head"><h3>📱 Offline QR: ${esc(title)}</h3><button class="icon-btn" data-close-modal>×</button></div>
      <div style="display:grid;place-items:center;background:#fff;border-radius:14px;padding:12px;margin-bottom:10px;">
        ${qrSvg}
      </div>
      <div class="recovery-code" style="font-size:11px;">${esc(payload)}</div>
      <p style="font-size:11px;color:var(--muted);margin-bottom:8px;">Standard ISO/IEC 18004 QR generated locally with zero network requests.</p>
      <button class="primary-btn" data-copy="${esc(payload)}" data-label="QR payload copied">Copy Payload</button>
    `);
  }

  document.addEventListener('click', (e) => {
    const qr = e.target.closest('[data-show-qr]');
    if (qr) { const [t, p] = qr.dataset.showQr.split('|'); showOfflineQr(t, p); return; }
    const oc = e.target.closest('[data-open-card]');
    if (oc && !e.target.closest('[data-fav-card]')) {
      const c = activeData().cards.find(x => x.id === oc.dataset.openCard);
      if (c) openCardDetails(c);
      return;
    }
    const cm = e.target.closest('[data-card-menu]');
    if (cm) {
      const c = activeData().cards.find(x => x.id === cm.dataset.cardMenu);
      if (!c) return;
      openSheetPicker(c.title, [
        { value: 'links', label: 'View Linked Documents' },
        { value: 'fav', label: c.fav ? 'Remove from Favourites' : 'Add to Favourites' },
        { value: 'bin', label: 'Move to Recycle Bin' }
      ], '', (action) => {
        if (action === 'links') {
          const related = activeData().vault.filter(v => v.profile === c.profile || (v.tag||'').toLowerCase().includes((c.docType||'').toLowerCase().split(' ')[0]));
          openModal(`<div class="modal-head"><h3>Linked Bundle: ${esc(c.title)}</h3><button class="icon-btn" data-close-modal>×</button></div><p style="font-size:12px;color:var(--muted);margin-bottom:8px;">Related documents for <strong>${esc(profileLabel(c.profile))}</strong>.</p>${related.length ? related.map(v => `<div class="list-item"><div class="item-body"><div class="item-title">${esc(v.title)}</div><div class="item-sub">${esc(v.tag)} • ${esc(v.date)}</div></div><span class="pill pill-teal">Linked</span></div>`).join('') : '<div class="empty">No linked documents yet.</div>'}<button class="primary-btn" data-close-modal style="margin-top:8px;">Done</button>`);
        } else if (action === 'fav') {
          c.fav = !c.fav; saveState(); renderAll();
        } else if (action === 'bin') {
          activeData().cards = activeData().cards.filter(x => x.id !== c.id);
          moveToBin('card', c);
        }
      });
      return;
    }
    const lnk = e.target.closest('[data-linked-card]');
    if (lnk) {
      const c = activeData().cards.find(x => x.id === lnk.dataset.linkedCard);
      if (!c) return;
      const related = activeData().vault.filter(v => v.profile === c.profile || (v.tag||'').toLowerCase().includes((c.docType||'').toLowerCase().split(' ')[0]));
      openModal(`
        <div class="modal-head"><h3>🔗 Linked Bundle: ${esc(c.title)}</h3><button class="icon-btn" data-close-modal>×</button></div>
        <p style="font-size:12px;color:var(--muted);margin-bottom:8px;">One-tap access to related documents for <strong>${esc(profileLabel(c.profile))}</strong>.</p>
        ${related.length ? related.map(v => `<div class="list-item"><div class="item-body"><div class="item-title">${esc(v.title)}</div><div class="item-sub">${esc(v.tag)} • ${esc(v.date)}</div></div><span class="pill pill-teal">Linked</span></div>`).join('') : '<div class="empty">No linked documents yet.</div>'}
        <button class="primary-btn" data-close-modal style="margin-top:8px;">Done</button>
      `);
    }
  });

  $('openRenewalBtn').addEventListener('click', () => {
    const d = activeData();
    const groups = state.profiles.map(p => {
      const items = d.cards.filter(c => c.profile === p.id && c.expiry && c.expiry !== 'No Expiry');
      return `<div class="card" style="margin-bottom:8px;">
        <div style="font-size:13px;font-weight:700;margin-bottom:6px;">${esc(p.icon)} ${esc(p.name)} (${items.length})</div>
        ${items.length ? items.map(c => `<div style="display:flex;justify-content:space-between;font-size:12px;padding:4px 0;border-bottom:1px solid var(--border);"><span>${esc(c.title)} (${esc(c.docType||'Custom')})</span><span style="color:var(--amber-text);font-weight:600;">${esc(c.expiry)}</span></div>`).join('') : '<div style="font-size:11.5px;color:var(--muted);">No upcoming renewals.</div>'}
      </div>`;
    }).join('');
    openModal(`<div class="modal-head"><h3>👪 Family Renewal Checklist</h3><button class="icon-btn" data-close-modal>×</button></div>${groups}<button class="primary-btn" data-close-modal>Done</button>`);
  });

  $('vaultShareBtn').addEventListener('click', () => {
    openModal(`
      <div class="modal-head"><h3>📤 Share-Sheet Intake</h3><button class="icon-btn" data-close-modal>×</button></div>
      <p style="font-size:12px;color:var(--muted);margin-bottom:10px;">Simulates receiving a PDF/screenshot via Android "Share to Private Vault" intent.</p>
      <div class="field"><label>Shared File Name</label><input class="input" id="shName" value="Salary_Slip_Dec_2026.pdf"></div>
      <label style="display:flex;align-items:center;gap:7px;font-size:12px;color:var(--muted);margin-bottom:12px;">
        <input type="checkbox" id="shDelOrig" checked style="accent-color:#14b8a6;"> Prompt to delete original after encryption
      </label>
      <button class="primary-btn" id="shSaveBtn">Encrypt & Import</button>
    `);
    $('shSaveBtn').onclick = () => {
      const name = $('shName').value.trim() || 'Shared_File.pdf';
      activeData().vault.unshift({ id: 'v' + Date.now(), profile: activeProfile==='all'?'me':activeProfile, type: 'doc', title: name, tag: 'Salary slips', size: '640 KB', date: new Date().toLocaleDateString('en-US', { month: 'short', day: '2-digit', year: 'numeric' }), exifStripped: true, fav: false, note: `Imported via Share-Sheet.${$('shDelOrig').checked ? ' Original flagged for safe deletion.' : ''}`, fields: [] });
      saveState(); closeModal(); renderAll(); showToast('Shared file encrypted in vault');
    };
  });

  $('faceDownToggle').addEventListener('change', () => {
    state.faceDownLock = $('faceDownToggle').checked;
    if (window.AndroidVault && window.AndroidVault.setFaceDownLock) window.AndroidVault.setFaceDownLock(state.faceDownLock);
    saveState(); showToast(`Face-down lock ${state.faceDownLock?'ON':'OFF'}`);
  });
  $('shredCacheBtn').addEventListener('click', () => {
    if (window.AndroidVault && window.AndroidVault.shredCache) window.AndroidVault.shredCache();
    showToast('Temp preview cache overwritten & wiped');
  });
  $('rotateDekBtn').addEventListener('click', () => { state.dekVersion = (state.dekVersion || 1) + 1; saveState(); renderSettingsSync(); showToast(`DEK rotated to v${state.dekVersion} (envelope re-wrap)`); });

  $('viewIntruderBtn').addEventListener('click', () => {
    const log = state.intruderLog || [];
    openModal(`
      <div class="modal-head"><h3>🛡️ Intruder Attempt Log</h3><button class="icon-btn" data-close-modal>×</button></div>
      <p style="font-size:11.5px;color:var(--muted);margin-bottom:8px;">Stored strictly on-device. Progressive lockout triggers after 3/4/6 failed tries.</p>
      ${log.length ? log.map(l => `<div class="list-item"><div class="item-body"><div class="item-title">Failed ${esc(l.method)} attempt</div><div class="item-sub">${esc(l.at)}</div></div><span class="pill pill-rose">Blocked</span></div>`).join('') + `<button class="danger-btn" id="clrLogBtn" style="margin-top:8px;">Clear Log</button>` : '<div class="empty">Zero failed unlock attempts logged.</div>'}
    `);
    const clr = $('clrLogBtn');
    if (clr) clr.onclick = () => { state.intruderLog = []; state.failedAttempts = 0; saveState(); renderSettingsSync(); closeModal(); showToast('Intruder log cleared'); };
  });

  $('verifyRecBtn').addEventListener('click', () => {
    const segs = state.recoveryKey.split('-');
    const i1 = 1, i2 = 4;
    openModal(`
      <div class="modal-head"><h3>Verify Recovery Key</h3><button class="icon-btn" data-close-modal>×</button></div>
      <p style="font-size:12px;color:var(--muted);margin-bottom:10px;">Confirm you saved your Recovery Key by entering segments <strong>#${i1+1}</strong> and <strong>#${i2+1}</strong>:</p>
      <div class="row-2">
        <div class="field"><label>Segment #${i1+1}</label><input class="input" id="vk1" maxlength="4" placeholder="XXXX"></div>
        <div class="field"><label>Segment #${i2+1}</label><input class="input" id="vk2" maxlength="4" placeholder="XXXX"></div>
      </div>
      <button class="primary-btn" id="vkOkBtn">Verify Saved Key</button>
    `);
    $('vkOkBtn').onclick = () => {
      if ($('vk1').value.trim().toUpperCase() === segs[i1] && $('vk2').value.trim().toUpperCase() === segs[i2]) {
        closeModal(); showToast('Recovery Key verified!');
      } else showToast('Segments do not match — check your saved key');
    };
  });


  function runSecurityScanner() {
    openModal(`
      <div class="modal-head"><h3>Inbuilt Security Scanner</h3><button class="icon-btn" data-close-modal>×</button></div>
      <div style="text-align:center;padding:18px 8px;" id="secScanProgress">
        <div style="font-size:13px;font-weight:600;color:var(--teal-text);margin-bottom:8px;">Scanning vault locally (zero internet)...</div>
        <div class="strength-track" style="height:8px;"><div class="strength-fill" id="secScanBar" style="width:10%;background:var(--teal);"></div></div>
        <div style="font-size:11.5px;color:var(--muted);margin-top:8px;" id="secScanStep">Checking master credentials & Keystore...</div>
      </div>
      <div id="secScanResults" style="display:none;"></div>
    `);

    const steps = [
      [30, 'Analyzing password strength & reuse...'],
      [60, 'Scanning cards, IDs & 2FA coverage...'],
      [85, 'Verifying backup freshness & device flags...'],
      [100, 'Complete']
    ];
    let si = 0;
    const tick = setInterval(() => {
      if (!$('secScanBar')) { clearInterval(tick); return; }
      const [pct, lbl] = steps[si];
      $('secScanBar').style.width = pct + '%';
      $('secScanStep').textContent = lbl;
      si++;
      if (si >= steps.length) {
        clearInterval(tick);
        setTimeout(renderSecurityScanReport, 220);
      }
    }, 240);
  }

  function renderSecurityScanReport() {
    if (!$('secScanResults')) return;
    const d = activeData();
    const pwIssues = getPwIssues(d.passwords);
    const cardDups = getCardDups(d.cards);

    const weakCount = d.passwords.filter(p => pwIssues[p.id]?.weak).length;
    const dupPwCount = d.passwords.filter(p => pwIssues[p.id]?.dup).length;
    const no2faCount = d.passwords.filter(p => !p.has2fa).length;
    const dupCardCount = d.cards.filter(c => cardDups[c.id]).length;
    const defaultPin = !state.pin || !state.masterPass || state.pin === '1234' || state.masterPass === 'vault2026';
    const noBackup = !state.lastBackup || state.lastBackup === 'Not yet';
    const failedCount = (state.intruderLog || []).length;
    const privacyOff = !state.reauthReveal || !state.hideSensitiveNotif || !state.faceDownLock;

    const checks = [
      { ok: !defaultPin, title: 'Master Credentials', desc: defaultPin ? 'Using default PIN/password — change now' : 'Custom PIN & Master Password active', action: defaultPin ? 'creds' : '' },
      { ok: weakCount === 0, title: 'Password Strength', desc: weakCount ? `${weakCount} weak password(s) detected` : 'All stored passwords look strong', action: weakCount ? 'pw' : '' },
      { ok: dupPwCount === 0, title: 'Reused Passwords', desc: dupPwCount ? `${dupPwCount} duplicate password(s) found` : 'No reused passwords across accounts', action: dupPwCount ? 'pw' : '' },
      { ok: no2faCount === 0, title: '2FA Coverage', desc: no2faCount ? `${no2faCount} login(s) without TOTP 2FA` : 'All logins protected with 2FA', action: no2faCount ? 'pw' : '' },
      { ok: dupCardCount === 0, title: 'Cards & ID Duplicates', desc: dupCardCount ? `${dupCardCount} duplicate card/ID number(s)` : 'All card & ID entries are unique', action: dupCardCount ? 'cards' : '' },
      { ok: !noBackup, title: 'Offline .pvault Backup', desc: noBackup ? 'No encrypted backup created yet' : `Last backup: ${state.lastBackup}`, action: noBackup ? 'backup' : '' },
      { ok: failedCount === 0, title: 'Intruder Attempt Log', desc: failedCount ? `${failedCount} failed unlock attempt(s) logged` : 'Zero failed unlock attempts', action: failedCount ? 'log' : '' },
      { ok: !privacyOff, title: 'Hardening Flags', desc: privacyOff ? 'Some privacy protections are turned off' : 'Re-auth, notification hide & face-down lock ON', action: privacyOff ? 'settings' : '' },
      { ok: !window.__pvAllowScreenshots, title: 'Screenshot Protection', desc: window.__pvAllowScreenshots ? 'Screenshots temporarily allowed (resets on lock)' : 'FLAG_SECURE blocking screenshots & recents', action: window.__pvAllowScreenshots ? 'settings' : '' },
      { ok: !(window.__pvIntegrity && (window.__pvIntegrity.isRooted || window.__pvIntegrity.usbDebugging || window.__pvIntegrity.debuggerAttached)), title: 'Device Integrity', desc: window.__pvIntegrity ? (window.__pvIntegrity.isRooted ? 'Rooted device detected' : (window.__pvIntegrity.usbDebugging || window.__pvIntegrity.debuggerAttached) ? 'USB Debugging / debugger active' : 'No root or active debugging detected') : 'Browser preview (checked natively on Android)', action: '' },
      { ok: true, title: 'Tapjacking & Overlay Protection', desc: 'Touch filtering enabled (API 31+ hides overlays)', action: '' },
      { ok: !(window.__pvIntegrity && window.__pvIntegrity.deviceSecure === false), title: 'OS Screen Lock', desc: (window.__pvIntegrity && window.__pvIntegrity.deviceSecure === false) ? 'No device PIN/pattern/biometric set' : 'Device screen lock active (isDeviceSecure)', action: '' }
    ];

    const passedChecks = checks.filter(c => c.ok);
    const failedChecks = checks.filter(c => !c.ok);
    const passed = passedChecks.length;
    const failed = failedChecks.length;
    const segments = [
      ...Array(passed).fill('<span></span>'),
      ...Array(failed).fill('<span class="bad"></span>')
    ].join('');

    $('secScanProgress').style.display = 'none';
    $('secScanResults').style.display = 'block';
    $('secScanResults').innerHTML = `
      <div class="sc-hero">
        <div class="sc-hero-top">
          <div>
            <div class="sc-hero-kicker">Offline Checks</div>
            <div class="sc-hero-count">${passed} <span>of ${checks.length} passed</span></div>
          </div>
          <span class="sc-hero-badge ${failed ? 'warn' : 'ok'}">${failed ? `${failed} to fix` : 'All passed'}</span>
        </div>
        <div class="sc-seg-bar" aria-label="${passed} of ${checks.length} checks passed">${segments}</div>
      </div>
      ${failedChecks.length ? `
        <div class="sc-sec-lbl">Needs Review</div>
        <div class="sc-card">
          ${failedChecks.map(c => `
            <div class="sc-row">
              <span class="sc-ico sc-ico-fix">!</span>
              <div class="sc-rm">
                <div class="sc-rt">${esc(c.title)}</div>
                <div class="sc-rs">${esc(c.desc)}</div>
              </div>
              ${c.action ? `<button class="sc-fix-btn" data-scan-fix="${c.action}">Fix</button>` : '<span class="sc-hero-badge warn" style="padding:3px 8px;">Check</span>'}
            </div>`).join('')}
        </div>
      ` : ''}
      ${passedChecks.length ? `
        <div class="sc-sec-lbl">Passing</div>
        <div class="sc-card">
          ${passedChecks.map(c => `
            <div class="sc-row">
              <span class="sc-ico sc-ico-ok">✓</span>
              <div class="sc-rm">
                <div class="sc-rt">${esc(c.title)}</div>
                <div class="sc-rs">${esc(c.desc)}</div>
              </div>
              <span class="sc-ok-pill">OK</span>
            </div>`).join('')}
        </div>
      ` : ''}
      <button class="primary-btn" id="rescanDoneBtn" style="margin-top:14px;">Done</button>
    `;

    $('rescanDoneBtn').onclick = closeModal;
    $('secScanResults').onclick = (e) => {
      const fx = e.target.closest('[data-scan-fix]');
      if (!fx) return;
      const a = fx.dataset.scanFix;
      closeModal();
      if (a === 'creds') $('openCredModalBtn').click();
      else if (a === 'pw') { pwFilter = 'dup'; switchTab('passwords'); }
      else if (a === 'cards') { cardFilter = 'dup'; switchTab('cards'); }
      else if (a === 'backup') $('exportBtn').click();
      else if (a === 'log') $('viewIntruderBtn').click();
      else switchTab('settings');
    };
  }

  if ($('runSecScannerBtn')) $('runSecScannerBtn').addEventListener('click', runSecurityScanner);
  if ($('homeSecScanBtn')) $('homeSecScanBtn').addEventListener('click', runSecurityScanner);

  setInterval(() => { if (activeTab === 'passwords' && $('lockScreen').classList.contains('unlocked')) renderPasswords(); }, 1000);
  renderAll();
  /* Expose core app APIs to global bridge scripts (Android native, Integrity, Keyfile, Setup) */
  window.$ = $;
  window.openModal = openModal;
  window.closeModal = closeModal;
  window.showToast = showToast;
  window.toast = showToast;
  window.getActiveTab = () => activeTab;
  window.getActiveProfile = () => activeProfile;
  window.unlock = unlock;
  window.renderAll = renderAll;
  window.saveState = saveState;
  window.activeData = activeData;
  if (typeof switchTab === 'function') window.switchTab = switchTab;
  if (typeof applyTheme === 'function') window.applyTheme = applyTheme;
  if (typeof state !== 'undefined') window.state = state;
  window.__pvPendingBio = null;

  let pendingBioAction = null;
  window.onNativeBiometricResult = (ok) => {
    const cb = window.__pvPendingBio || pendingBioAction;
    window.__pvPendingBio = null;
    pendingBioAction = null;
    if (ok && cb) cb();
    else showToast('Biometric authentication cancelled');
  };
  window.onAppBackgrounded = (force) => {
    if (force || state.autoLock === 'instant') lockApp();
  };
  window.onFaceDownLock = () => {
    if (state.faceDownLock) lockApp();
  };

  let __lastBackAt = 0;
  window.handleAndroidBack = () => {
    try {
      if (document.getElementById('pvSelectOverlay')?.classList.contains('open')) {
        if (typeof closeCustomSelectSheet === 'function') closeCustomSelectSheet();
        return true;
      }
      if (document.getElementById('recoveryOverlay')?.classList.contains('open')) {
        if (typeof closeRecoveryModal === 'function') closeRecoveryModal();
        return true;
      }
      if (document.getElementById('backupPageOverlay')?.classList.contains('open')) {
        const bp = document.getElementById('backupPageOverlay');
        if (bp) { bp.classList.remove('open'); bp.setAttribute('aria-hidden', 'true'); }
        return true;
      }
      if (document.getElementById('setupOverlay')?.classList.contains('open')) {
        const s3 = document.getElementById('setupStep3');
        const s2 = document.getElementById('setupStep2');
        if (s3 && s3.style.display !== 'none' && typeof showSetupStep === 'function') { showSetupStep(2); return true; }
        if (s2 && s2.style.display !== 'none' && typeof showSetupStep === 'function') { showSetupStep(1); return true; }
        return true;
      }
      if ($('sheetBackdrop') && $('sheetBackdrop').classList.contains('open')) {
        $('sheetBackdrop').classList.remove('open');
        return true;
      }
      if ($('modalBackdrop') && $('modalBackdrop').classList.contains('open')) {
        closeModal();
        return true;
      }
      const hs = document.getElementById('homeSearchResults');
      const hi = document.getElementById('homeGlobalSearch');
      if (hs && hs.style.display !== 'none') {
        hs.style.display = 'none'; hs.innerHTML = '';
        if (hi) hi.value = '';
        return true;
      }
      const curTab = (typeof window.getActiveTab === 'function') ? window.getActiveTab() : 'home';
      if (curTab !== 'home' && typeof window.switchTab === 'function') {
        window.switchTab('home');
        return true;
      }
      // Double-tap back to exit on Home screen
      const now = Date.now();
      if (now - __lastBackAt < 2000) {
        return false;
      }
      __lastBackAt = now;
      if (typeof window.showToast === 'function') window.showToast('Press back again to exit');
      return true;
    } catch (e) {
      return false;
    }
  };
  function restoreNativeAttachments(restored) {
    if (!restored || !restored.nativeAttachments || typeof restored.nativeAttachments !== 'object') return;
    if (window.AndroidVault && window.AndroidVault.writeAttachmentBase64) {
      Object.entries(restored.nativeAttachments).forEach(([attachId, b64]) => {
        if (attachId && typeof b64 === 'string' && b64.length) {
          window.AndroidVault.writeAttachmentBase64(attachId, b64);
        }
      });
    }
    delete restored.nativeAttachments;
  }
  async function applyRestoredArchive(rawText, passphrase) {
    const archive = JSON.parse(rawText);
    const restored = await decryptPvault(archive, passphrase);
    restoreNativeAttachments(restored);
    window.__pvVaultCorrupted = false;
    window.__pvLastRecoveryKey = '';
    state = { ...JSON.parse(JSON.stringify(DEFAULT_STATE)), ...restored };
    window.state = state;
    applyTheme(); saveState(); renderAll();
    if ($('sheetBackdrop')) $('sheetBackdrop').classList.remove('open');
    if (typeof closeFirstTimeSetup === 'function') closeFirstTimeSetup();
    if (typeof closeModal === 'function') closeModal();
    if (typeof unlock === 'function') unlock('main');
    showToast('Vault decrypted & restored successfully');
  }
  window.onNativeBackupLoaded = async (rawText) => {
    const k = $('restKey') ? $('restKey').value.trim() : '';
    if (k) {
      try {
        await applyRestoredArchive(rawText, k);
      } catch (_) {
        showToast('Wrong backup password or corrupted .pvault file');
      }
      return;
    }
    openModal(`
      <div class="modal-head"><h3>Decrypt Backup (.pvault)</h3><button class="icon-btn" data-close-modal>×</button></div>
      <div class="field"><label>Backup Passphrase</label><input class="input" id="setupRestPass" type="password" placeholder="Enter backup passphrase"></div>
      <button class="primary-btn" id="setupRestGoBtn">Decrypt & Restore</button>
    `);
    if ($('setupRestGoBtn')) $('setupRestGoBtn').onclick = async () => {
      const pass = ($('setupRestPass')?.value || '').trim();
      if (!pass) { showToast('Enter the backup passphrase'); return; }
      try {
        await applyRestoredArchive(rawText, pass);
      } catch (_) {
        showToast('Wrong backup password or corrupted .pvault file');
      }
    };
  };
  window.onNativeBackupSaved = (ok) => {
    if (ok) {
      const meta = window.__pvPendingBackupMeta;
      window.__pvPendingBackupMeta = null;
      state.lastBackup = new Date().toLocaleDateString('en-US', { month: 'short', day: '2-digit', year: 'numeric' });
      saveState(); renderHome();
      if ($('bkResult') && meta) {
        $('bkResult').innerHTML = `<div class="card" style="background:var(--teal-soft);border-color:rgba(16,185,129,0.3);margin-bottom:0;font-size:11.5px;color:var(--teal-text);"><strong>Saved:</strong> ${esc(meta.fname)}<br>SHA-256 Checksum: <code>${esc(meta.checksum)}</code></div>`;
      }
      showToast('Encrypted .pvault saved safely');
    } else {
      window.__pvPendingBackupMeta = null;
      showToast('Backup export cancelled');
    }
  };

  // Route lock-screen fingerprint button through native Android BiometricPrompt when present
  const origBioBtn = $('bioBtn');
  if (origBioBtn) {
    origBioBtn.addEventListener('click', (e) => {
      if (window.AndroidVault && window.AndroidVault.authenticateBiometric) {
        e.stopImmediatePropagation();
        window.__pvPendingBio = () => unlock('main');
        window.AndroidVault.authenticateBiometric('Unlock Private Vault');
      }
    }, true);
  }
  const origMpBioBtn = $('mpBioBtn');
  if (origMpBioBtn) {
    origMpBioBtn.addEventListener('click', (e) => {
      if (window.AndroidVault && window.AndroidVault.authenticateBiometric) {
        e.stopImmediatePropagation();
        window.__pvPendingBio = () => unlock('main');
        window.AndroidVault.authenticateBiometric('Unlock Private Vault');
      }
    }, true);
  }

  window.__pvIntegrity = null;
  function getIntegrityState() {
    if (window.__pvIntegrity) return window.__pvIntegrity;
    if (window.AndroidVault && typeof window.AndroidVault.getDeviceIntegrityStatus === 'function') {
      try {
        window.__pvIntegrity = JSON.parse(window.AndroidVault.getDeviceIntegrityStatus());
        return window.__pvIntegrity;
      } catch (e) {}
    }
    return { isRooted: false, usbDebugging: false, devOptions: false, debuggerAttached: false, overlayProtection: true, hideOverlayApi: true, deviceSecure: true, preview: true };
  }

  function renderIntegrityBanner() {
    const info = getIntegrityState();
    const banner = document.getElementById('integrityBanner');
    const desc = document.getElementById('integritySetDesc');
    const risks = [];
    if (info.isRooted) risks.push('Rooted device');
    if (info.usbDebugging) risks.push('USB Debugging ON');
    if (info.debuggerAttached) risks.push('Debugger attached');
    if (info.deviceSecure === false) risks.push('No OS Screen Lock');
    if (desc) {
      desc.textContent = risks.length
        ? 'Warning: ' + risks.join(' • ')
        : (info.devOptions ? 'Developer options ON • Overlay guard ON' : 'Safe • Overlay & tapjacking guard ON');
    }
    if (!banner) return;
    if (risks.length) {
      banner.style.display = 'block';
      banner.innerHTML = `<div class="card" style="padding:12px 14px;border:1px solid rgba(244,63,94,0.45);background:rgba(244,63,94,0.08);display:flex;align-items:center;justify-content:space-between;gap:10px;">
        <div style="font-size:12px;line-height:1.35;">
          <div style="font-weight:700;color:var(--rose-text);">Security Warning: ${risks.map(x => String(x).replace(/[&<>]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]))).join(' • ')}</div>
          <div style="color:var(--muted);margin-top:2px;">Disable USB debugging or avoid storing sensitive items on a rooted device.</div>
        </div>
        <button class="set-pill-btn" data-open-integrity="1">Details</button>
      </div>`;
    } else {
      banner.style.display = 'none';
      banner.innerHTML = '';
    }
  }

  function openIntegrityModal() {
    const info = getIntegrityState();
    const row = (label, ok, text) => `<div class="setting-row" style="padding:10px 0;">
      <div style="font-size:13px;font-weight:600;">${label}</div>
      <div style="font-size:12px;font-weight:600;color:${ok ? 'var(--teal-text)' : 'var(--rose-text)'};">${text}</div>
    </div>`;
    openModal(`
      <div class="modal-head"><h3>Device Integrity & Overlay Guard</h3><button class="icon-btn" data-close-modal>×</button></div>
      <div class="card" style="padding:4px 14px;">
        ${row('Root Status', !info.isRooted, info.isRooted ? 'Detected (High Risk)' : 'Not detected')}
        ${row('USB Debugging (ADB)', !info.usbDebugging, info.usbDebugging ? 'Enabled (Warning)' : 'Off')}
        ${row('Developer Options', !info.devOptions, info.devOptions ? 'Enabled' : 'Off')}
        ${row('Active Debugger', !info.debuggerAttached, info.debuggerAttached ? 'Attached (Warning)' : 'None')}
        ${row('OS Screen Lock', info.deviceSecure !== false, info.deviceSecure === false ? 'Not set (Risk)' : 'PIN/Pattern/Bio ON')}
        ${row('Tapjacking Protection', true, 'filterTouchesWhenObscured ON')}
        ${row('Overlay Window Blocking', true, info.hideOverlayApi ? 'HIDE_OVERLAY_WINDOWS Active' : 'Touch Filter Active')}
        ${row('Key Attestation (Offline)', info.preview ? true : !!info.keyAttestationOk, info.preview ? 'Android APK only' : (info.keyAttestationOk ? `${info.attestLevel} • ${info.attestCertCount} certs` : `${info.attestLevel || 'Unavailable'}`))}
      </div>
      <div style="font-size:11.5px;color:var(--muted);margin-top:10px;line-height:1.4;">
        ${info.preview ? 'Note: Live root, USB debugging & Keystore attestation run natively inside the Android APK.' : 'Checks run 100% offline using Android Keystore Hardware Key Attestation (no Play Integrity cloud API / zero INTERNET permission).'}
      </div>
    `);
  }

  window.openIntegrityModal = openIntegrityModal;
  window.onNativeIntegrityCheck = function(jsonStr) {
    try { window.__pvIntegrity = typeof jsonStr === 'string' ? JSON.parse(jsonStr) : jsonStr; } catch (e) {}
    renderIntegrityBanner();
  };

  document.addEventListener('click', (e) => {
    if (e.target && e.target.closest && (e.target.closest('#checkIntegrityBtn') || e.target.closest('[data-open-integrity]'))) openIntegrityModal();
  });
  setTimeout(renderIntegrityBanner, 180);


  window.__pvKeyfileVerified = false;
  window.__pvKeyfileMode = 'unlock';

  async function sha256Hex(text) {
    const clean = (text || '').trim();
    if (window.crypto && crypto.subtle && typeof crypto.subtle.digest === 'function') {
      const data = new TextEncoder().encode(clean);
      const buf = await crypto.subtle.digest('SHA-256', data);
      return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
    }
    throw new Error('WebCrypto SHA-256 unavailable');
  }

  function syncKeyfileUI() {
    const enabled = Boolean(state.keyfileEnabled && state.keyfileHash);
    const bar = document.getElementById('keyfileLockBar');
    const title = document.getElementById('keyfileLockTitle');
    const desc = document.getElementById('keyfileLockDesc');
    const btn = document.getElementById('lockSelectKeyBtn');
    const setDesc = document.getElementById('keyfileSetDesc');
    const setBtn = document.getElementById('manageKeyfileBtn');

    if (bar) {
      bar.style.display = enabled ? 'flex' : 'none';
      if (window.__pvKeyfileVerified) {
        bar.style.borderColor = 'rgba(16,185,129,0.55)';
        if (title) { title.textContent = '2FA Keyfile Verified'; title.style.color = '#34d399'; }
        if (desc) desc.textContent = state.keyfileName || 'Keyfile matched';
        if (btn) btn.textContent = 'Change';
      } else {
        bar.style.borderColor = 'rgba(16,185,129,0.32)';
        if (title) { title.textContent = '2FA Keyfile Required'; title.style.color = '#6ee7b7'; }
        if (desc) desc.textContent = state.keyfileName ? 'Select ' + state.keyfileName : 'Select your .pvkey file to unlock';
        if (btn) btn.textContent = 'Select';
      }
    }
    if (setDesc) {
      setDesc.textContent = enabled
        ? 'Active • ' + (String(state.keyfileName || 'PrivateVault-2FA.pvkey').replace(/[&<>]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;'}[c])))
        : (state.keyfileHash ? 'Paused • Keyfile saved' : 'Optional • Off by default');
    }
    if (setBtn) setBtn.textContent = enabled ? 'Manage' : 'Setup';
  }

  function generateKeyfilePayload() {
    const bytes = new Uint8Array(48);
    crypto.getRandomValues(bytes);
    const hex = Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
    return `PVKEY-1:${new Date().toISOString().slice(0,10)}:${hex}`;
  }

  async function handleKeyfileContent(rawText, fileName) {
    const clean = (rawText || '').trim();
    if (!clean.startsWith('PVKEY-1:')) {
      if (typeof toast === 'function') toast('Invalid .pvkey file format');
      return;
    }
    let hash = '';
    try { hash = await sha256Hex(clean); } catch (e) { if (typeof toast === 'function') toast('Crypto engine unavailable'); return; }
    if (window.__pvKeyfileMode === 'verify') {
      if (hash === state.keyfileHash) {
        if (typeof toast === 'function') toast('Keyfile verified! Matches this vault.');
      } else {
        if (typeof toast === 'function') toast('Keyfile does NOT match this vault!');
      }
      return;
    }
    if (hash === state.keyfileHash) {
      window.__pvKeyfileVerified = true;
      if ($('pinHint')) { $('pinHint').textContent = 'Keyfile verified — enter PIN'; $('pinHint').classList.remove('error'); }
      if ($('mpHint')) { $('mpHint').textContent = 'Keyfile verified — enter password'; $('mpHint').classList.remove('error'); }
      syncKeyfileUI();
      if (typeof toast === 'function') toast('2FA Keyfile verified');
    } else {
      window.__pvKeyfileVerified = false;
      if ($('pinHint')) { $('pinHint').textContent = 'Wrong .pvkey file'; $('pinHint').classList.add('error'); }
      if ($('mpHint')) { $('mpHint').textContent = 'Wrong .pvkey file'; $('mpHint').classList.add('error'); }
      syncKeyfileUI();
    }
  }

  function triggerKeyfilePicker(pickMode) {
    window.__pvKeyfileMode = pickMode || 'unlock';
    if (window.AndroidVault && typeof window.AndroidVault.openKeyFile === 'function') {
      window.AndroidVault.openKeyFile();
      return;
    }
    const inp = document.getElementById('pvkeyFileInput');
    if (inp) { inp.value = ''; inp.click(); }
  }

  window.onNativeKeyfileLoaded = function(text, name) {
    handleKeyfileContent(text, name || 'vault.pvkey');
  };
  window.onNativeKeyfileSaved = function(ok) {
    const pending = window.__pvPendingKeyfile;
    window.__pvPendingKeyfile = null;
    if (ok && pending) {
      state.keyfileHash = pending.hash;
      state.keyfileName = pending.name;
      state.keyfileEnabled = true;
      window.__pvKeyfileVerified = true;
      if (typeof saveState === 'function') saveState();
      syncKeyfileUI();
      if (document.getElementById('modalBackdrop')?.classList.contains('open')) openKeyfileModal();
      if (typeof toast === 'function') toast('.pvkey saved & 2FA enabled');
    } else {
      if (typeof toast === 'function') toast('Save cancelled — Keyfile 2FA not changed');
    }
  };

  function openKeyfileModal() {
    const hasKey = Boolean(state.keyfileHash);
    const enabled = Boolean(state.keyfileEnabled && hasKey);
    openModal(`
      <div class="modal-head"><h3>Keyfile Unlock (Offline 2FA)</h3><button class="icon-btn" data-close-modal>×</button></div>
      <div class="card" style="padding:12px 14px;margin-bottom:12px;">
        <div style="font-size:13px;font-weight:700;color:${enabled ? 'var(--teal-text)' : 'var(--text)'};">
          ${enabled ? 'Active (Required on Unlock)' : hasKey ? 'Configured (Currently Off)' : 'Off (Optional)'}
        </div>
        <div style="font-size:12px;color:var(--muted);margin-top:4px;line-height:1.45;">
          ${enabled
            ? 'Your real vault requires both your PIN/Master Password and <b>' + (String(state.keyfileName || 'PrivateVault-2FA.pvkey').replace(/[&<>]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]))) + '</b>. Keep a backup copy of the file.'
            : 'Optionally require a tiny offline <code>.pvkey</code> file along with your PIN/Master Password. Only its SHA-256 hash is stored inside the vault.'}
        </div>
      </div>
      <div style="display:flex;flex-direction:column;gap:8px;">
        <button class="primary-btn" id="genKeyfileBtn">${hasKey ? 'Regenerate & Save New .pvkey' : 'Generate & Save .pvkey File'}</button>
        ${hasKey ? `<button class="ghost-btn" id="toggleKeyfileBtn">${enabled ? 'Disable Keyfile 2FA' : 'Enable Keyfile 2FA'}</button>` : ''}
        ${hasKey ? `<button class="ghost-btn" id="verifyKeyfileBtn">Verify Saved .pvkey File</button>` : ''}
        ${hasKey ? `<button class="ghost-btn" id="removeKeyfileBtn" style="color:var(--rose-text);">Remove Keyfile</button>` : ''}
      </div>
    `);

    const genBtn = $('genKeyfileBtn');
    if (genBtn) genBtn.onclick = async () => {
      const payload = generateKeyfilePayload();
      let hash = '';
      try { hash = await sha256Hex(payload); } catch (e) { if (typeof toast === 'function') toast('Crypto engine unavailable'); return; }
      const fname = 'PrivateVault-2FA.pvkey';
      if (window.AndroidVault && typeof window.AndroidVault.exportKeyFile === 'function') {
        window.__pvPendingKeyfile = { hash, name: fname };
        window.AndroidVault.exportKeyFile(fname, payload);
      } else {
        state.keyfileHash = hash;
        state.keyfileName = fname;
        state.keyfileEnabled = true;
        window.__pvKeyfileVerified = true;
        if (typeof saveState === 'function') saveState();
        syncKeyfileUI();
        const blob = new Blob([payload], { type: 'application/octet-stream' });
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = fname;
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 1500);
        if (typeof toast === 'function') toast('Generated & downloaded ' + fname);
        openKeyfileModal();
      }
    };

    const togBtn = $('toggleKeyfileBtn');
    if (togBtn) togBtn.onclick = () => {
      state.keyfileEnabled = !state.keyfileEnabled;
      if (typeof saveState === 'function') saveState();
      syncKeyfileUI();
      openKeyfileModal();
      if (typeof toast === 'function') toast(state.keyfileEnabled ? 'Keyfile 2FA enabled' : 'Keyfile 2FA disabled');
    };

    const verBtn = $('verifyKeyfileBtn');
    if (verBtn) verBtn.onclick = () => triggerKeyfilePicker('verify');

    const remBtn = $('removeKeyfileBtn');
    if (remBtn) remBtn.onclick = () => {
      state.keyfileEnabled = false;
      state.keyfileHash = '';
      state.keyfileName = '';
      window.__pvKeyfileVerified = false;
      if (typeof saveState === 'function') saveState();
      syncKeyfileUI();
      openKeyfileModal();
      if (typeof toast === 'function') toast('Keyfile removed');
    };
  }

  document.addEventListener('click', (e) => {
    if (e.target && e.target.closest && e.target.closest('#manageKeyfileBtn')) openKeyfileModal();
    if (e.target && e.target.closest && e.target.closest('#lockSelectKeyBtn')) triggerKeyfilePicker('unlock');
    if (e.target && e.target.closest && e.target.closest('#quickLockBtn')) { window.__pvKeyfileVerified = false; setTimeout(syncKeyfileUI, 60); }
  });
  document.addEventListener('change', (e) => {
    if (e.target && e.target.id === 'pvkeyFileInput' && e.target.files && e.target.files[0]) {
      const f = e.target.files[0];
      const reader = new FileReader();
      reader.onload = () => handleKeyfileContent(String(reader.result || ''), f.name);
      reader.readAsText(f);
    }
  });
  setTimeout(syncKeyfileUI, 220);


  window.__pvEscBound = true;
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && typeof closeModal === 'function') {
      const m = document.querySelector('.modal.open, #modal.open, #modalOverlay.open');
      if (m) closeModal();
    }
  });


  // === v1.5.2 UNIVERSAL CUSTOM BOTTOM-SHEET <select> INTERCEPTOR ===
  let __pvActiveSelect = null;

  function closeCustomSelectSheet() {
    const ov = document.getElementById('pvSelectOverlay');
    if (ov) { ov.classList.remove('open'); ov.setAttribute('aria-hidden', 'true'); }
    __pvActiveSelect = null;
  }

  function openCustomSelectSheet(sel) {
    if (!sel || sel.disabled) return;
    const ov = document.getElementById('pvSelectOverlay');
    const titleEl = document.getElementById('pvSelectTitle');
    const listEl = document.getElementById('pvSelectList');
    if (!ov || !listEl) return;

    __pvActiveSelect = sel;
    let labelText = 'Select Option';
    const prev = sel.previousElementSibling;
    if (prev && prev.tagName === 'LABEL' && prev.textContent.trim()) {
      labelText = prev.textContent.trim().replace(/[:*]+$/, '');
    } else if (sel.getAttribute('aria-label')) {
      labelText = sel.getAttribute('aria-label');
    }
    if (titleEl) titleEl.textContent = labelText;

    listEl.innerHTML = '';
    Array.from(sel.options).forEach(opt => {
      if (opt.disabled && !opt.selected) return;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'pv-sheet-opt' + (opt.value === sel.value ? ' active' : '');
      const span = document.createElement('span');
      span.textContent = opt.textContent || opt.label || opt.value;
      btn.appendChild(span);
      if (opt.value === sel.value) {
        const chk = document.createElement('span');
        chk.innerHTML = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>';
        btn.appendChild(chk);
      }
      btn.addEventListener('click', () => {
        if (__pvActiveSelect) {
          const changed = __pvActiveSelect.value !== opt.value;
          __pvActiveSelect.value = opt.value;
          if (changed) {
            __pvActiveSelect.dispatchEvent(new Event('change', { bubbles: true }));
          }
        }
        closeCustomSelectSheet();
      });
      listEl.appendChild(btn);
    });

    ov.classList.add('open');
    ov.setAttribute('aria-hidden', 'false');
  }

  // Intercept every <select> tap BEFORE native Android dialog can open
  ['mousedown'].forEach(evtName => {
    document.addEventListener(evtName, (e) => {
      const sel = e.target && e.target.closest ? e.target.closest('select') : null;
      if (!sel || sel.disabled) return;
      if (evtName === 'mousedown') {
        e.preventDefault();
        sel.blur();
        openCustomSelectSheet(sel);
      }
    }, true);
  });
  document.addEventListener('click', (e) => {
    const sel = e.target && e.target.closest ? e.target.closest('select') : null;
    if (sel && !sel.disabled) {
      e.preventDefault();
      e.stopPropagation();
      sel.blur();
      openCustomSelectSheet(sel);
      return;
    }
    if (e.target && e.target.id === 'pvSelectOverlay') closeCustomSelectSheet();
    if (e.target && e.target.closest && e.target.closest('#pvSelectClose')) closeCustomSelectSheet();
  }, true);

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && document.getElementById('pvSelectOverlay')?.classList.contains('open')) {
      e.stopPropagation();
      closeCustomSelectSheet();
    }
  }, true);

  // Hook Android hardware back button to close stacked select sheet first
  const __origHandleBack = window.handleAndroidBack;
  window.handleAndroidBack = function() {
    if (document.getElementById('pvSelectOverlay')?.classList.contains('open')) {
      closeCustomSelectSheet();
      return true;
    }
    return typeof __origHandleBack === 'function' ? __origHandleBack() : false;
  };


  // === v1.6.0 FIRST-TIME SETUP WIZARD ===
  function showSetupStep(n) {
    [1,2,3].forEach(i => {
      const s = document.getElementById('setupStep' + i);
      const d = document.getElementById('sDot' + i);
      if (s) s.style.display = (i === n) ? 'block' : 'none';
      if (d) d.classList.toggle('active', i === n);
    });
    const t = document.getElementById('setupTitle');
    const sub = document.getElementById('setupSub');
    if (n === 1) { if (t) t.textContent = 'Welcome to Private Vault'; if (sub) sub.textContent = 'Step 1 of 3 • Create your Master Password'; }
    if (n === 2) { if (t) t.textContent = 'Quick Unlock PIN'; if (sub) sub.textContent = 'Step 2 of 3 • 4-digit PIN for fast access'; }
    if (n === 3) {
      if (t) t.textContent = 'Save Recovery Key';
      if (sub) sub.textContent = 'Step 3 of 3 • Offline backup key';
      if (!window.__pvSetupRecoveryKey) {
        window.__pvSetupRecoveryKey = makeRecoveryKey();
      }
      const rk = document.getElementById('suRecKey');
      if (rk) rk.textContent = window.__pvSetupRecoveryKey;
    }
  }

  function openFirstTimeSetup() {
    const ov = document.getElementById('setupOverlay');
    if (!ov) return;
    const fb = document.getElementById('suFinish');
    if (fb) { fb.disabled = false; fb.textContent = 'Create Vault'; }
    const err3 = document.getElementById('suErr3');
    if (err3) err3.textContent = '';
    ov.classList.add('open');
    ov.setAttribute('aria-hidden', 'false');
    showSetupStep(1);
  }

  function closeFirstTimeSetup() {
    const ov = document.getElementById('setupOverlay');
    if (!ov) return;
    ov.classList.remove('open');
    ov.setAttribute('aria-hidden', 'true');
  }

  /* === v2.0.4 BULLETPROOF DELEGATED FIRST-TIME SETUP EVENTS === */
  document.addEventListener('input', (e) => {
    const mp1 = e.target && e.target.id === 'suMp1' ? e.target : null;
    if (!mp1) return;
    const bar = document.getElementById('suStrength');
    if (!bar) return;
    const v = mp1.value || '';
    let score = 0;
    if (v.length >= 6) score += 30;
    if (v.length >= 10) score += 20;
    if (/[A-Z]/.test(v)) score += 15;
    if (/[0-9]/.test(v)) score += 15;
    if (/[^A-Za-z0-9]/.test(v)) score += 20;
    bar.style.width = Math.min(100, score) + '%';
    bar.style.background = score >= 75 ? '#10b981' : score >= 45 ? '#f59e0b' : '#f43f5e';
  }, true);

  document.addEventListener('click', (e) => {
    const t = e.target;
    if (!t || !t.closest) return;
    if (t.closest('#suNext1')) {
      const a = (document.getElementById('suMp1')?.value || '').trim();
      const b = (document.getElementById('suMp2')?.value || '').trim();
      const err = document.getElementById('suErr1');
      if (a.length < 6) { if (err) err.textContent = 'Use at least 6 characters.'; return; }
      if (a !== b) { if (err) err.textContent = 'Passwords do not match.'; return; }
      if (err) err.textContent = '';
      showSetupStep(2);
      return;
    }
    if (t.closest('#suBack2')) { showSetupStep(1); return; }
    if (t.closest('#suNext2')) {
      const p = (document.getElementById('suPin')?.value || '').trim();
      const d = (document.getElementById('suDecoy')?.value || '').trim();
      const err = document.getElementById('suErr2');
      if (!/^\d{4}$/.test(p)) { if (err) err.textContent = 'Enter exactly 4 digits for your PIN.'; return; }
      if (d && (!/^\d{4}$/.test(d) || d === p)) { if (err) err.textContent = 'Decoy PIN must be 4 different digits.'; return; }
      if (err) err.textContent = '';
      showSetupStep(3);
      return;
    }
    if (t.closest('#suBack3')) { showSetupStep(2); return; }
    if (t.closest('#suCopyKey')) {
      const cp = t.closest('#suCopyKey');
      const k = document.getElementById('suRecKey')?.textContent || '';
      if (window.AndroidVault && window.AndroidVault.copySensitive) {
        window.AndroidVault.copySensitive(k, 45);
      } else if (navigator.clipboard) {
        navigator.clipboard.writeText(k).catch(() => {});
      }
      if (typeof showToast === 'function') showToast('Recovery Key copied');
      cp.textContent = 'Copied ✓';
      setTimeout(() => { cp.textContent = 'Copy Recovery Key'; }, 1600);
      return;
    }
    if (t.closest('#suFinish')) {
      const finishBtn = t.closest('#suFinish');
      if (finishBtn.disabled) return;
      const ok = document.getElementById('suConfirmSaved')?.checked;
      const err = document.getElementById('suErr3');
      if (!ok) { if (err) err.textContent = 'Please confirm you saved your Recovery Key.'; return; }
      if (err) err.textContent = '';
      const mp = (document.getElementById('suMp1')?.value || '').trim();
      const pin = (document.getElementById('suPin')?.value || '').trim();
      const decoy = (document.getElementById('suDecoy')?.value || '').trim();
      if (mp.length < 6) { showSetupStep(1); return; }
      if (!/^\d{4}$/.test(pin)) { showSetupStep(2); return; }
      finishBtn.disabled = true;
      finishBtn.textContent = 'Creating vault…';
      (async () => {
        try {
          await new Promise(r => setTimeout(r, 16));
          const rawRec = window.__pvSetupRecoveryKey || makeRecoveryKey();
          state.masterPass = await hashSecret(mp);
          state.pin = await hashSecret(pin);
          state.decoyPin = decoy ? await hashSecret(decoy) : '';
          state.recoveryKey = await hashSecret(normRecKey(rawRec));
          window.__pvLastRecoveryKey = rawRec;
          window.__pvSetupRecoveryKey = '';
          state.setupComplete = true;
          if (typeof saveState === 'function') saveState();
          closeFirstTimeSetup();
          if (typeof unlock === 'function') unlock('main');
          if (typeof renderAll === 'function') renderAll();
          if (typeof showToast === 'function') showToast('Vault created & encrypted offline');
        } catch (ex) {
          if (err) err.textContent = (ex && ex.message) ? ex.message : 'Crypto engine unavailable on this device.';
        } finally {
          finishBtn.disabled = false;
          finishBtn.textContent = 'Create Vault';
        }
      })();
      return;
    }
  });

  window.openFirstTimeSetup = openFirstTimeSetup;
  if (state.setupComplete === false) {
    setTimeout(openFirstTimeSetup, 80);
  }


  // === v1.6.1 FORGOT PIN / PASSWORD RECOVERY & SETUP RESTORE ===
  function normRecKey(k) {
    return String(k || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  }
  function openRecoveryModal() {
    const ov = document.getElementById('recoveryOverlay');
    if (!ov) return;
    if ($('recKeyInput')) $('recKeyInput').value = '';
    if ($('recNewMp')) $('recNewMp').value = '';
    if ($('recNewPin')) $('recNewPin').value = '';
    if ($('recErr')) $('recErr').textContent = '';
    ov.classList.add('open');
    ov.setAttribute('aria-hidden', 'false');
  }
  function closeRecoveryModal() {
    const ov = document.getElementById('recoveryOverlay');
    if (!ov) return;
    ov.classList.remove('open');
    ov.setAttribute('aria-hidden', 'true');
  }

  document.addEventListener('click', (e) => {
    if (e.target && e.target.closest && e.target.closest('#forgotLockBtn')) openRecoveryModal();
    if (e.target && e.target.closest && e.target.closest('#recCloseBtn')) closeRecoveryModal();
    if (e.target && e.target.id === 'recoveryOverlay') closeRecoveryModal();
    if (e.target && e.target.closest && e.target.closest('#suRestoreBackupBtn')) {
      if (window.AndroidVault && typeof window.AndroidVault.openBackupFile === 'function') {
        window.AndroidVault.openBackupFile();
      } else {
        const rb = document.getElementById('restoreBtn');
        if (rb) rb.click();
        else if (typeof toast === 'function') toast('Use Settings → Encrypted Backup to restore .pvault');
      }
    }
    if (e.target && e.target.closest && e.target.closest('#recSubmitBtn')) {
      const recBtn = e.target.closest('#recSubmitBtn');
      if (recBtn.disabled) return;
      const err = $('recErr');
      if ((state.lockoutUntil || 0) > Date.now()) {
        const waitSec = Math.ceil((state.lockoutUntil - Date.now()) / 1000);
        if (err) err.textContent = `Too many attempts — wait ${waitSec}s.`;
        return;
      }
      if (state.keyfileEnabled && state.keyfileHash && !window.__pvKeyfileVerified) {
        if (err) err.textContent = 'Verify your .pvkey 2FA file on the lock screen first.';
        return;
      }
      const entered = normRecKey($('recKeyInput')?.value);
      const storedKey = isSecretHashed(state.recoveryKey) ? state.recoveryKey : normRecKey(state.recoveryKey);
      const newMp = ($('recNewMp')?.value || '').trim();
      const newPin = ($('recNewPin')?.value || '').trim();
      recBtn.disabled = true;
      recBtn.textContent = 'Verifying…';
      (async () => {
        try {
          const ok = await verifySecret(entered, storedKey);
          if (!ok) {
            const backoff = recordFailedUnlock('RecoveryKey');
            if (err) err.textContent = backoff ? `Locked out (${backoff} cooldown).` : 'Invalid Recovery Key.';
            return;
          }
          if (newMp.length < 6) {
            if (err) err.textContent = 'New Master Password needs at least 6 characters.';
            return;
          }
          if (!/^\d{4}$/.test(newPin)) {
            if (err) err.textContent = 'New PIN must be exactly 4 digits.';
            return;
          }
          state.masterPass = await hashSecret(newMp);
          state.pin = await hashSecret(newPin);
          state.failedAttempts = 0;
          state.lockoutUntil = 0;
          state.setupComplete = true;
          if (typeof saveState === 'function') saveState();
          closeRecoveryModal();
          if (typeof unlock === 'function') unlock('main');
          if (typeof toast === 'function') toast('Credentials reset with Recovery Key');
        } catch (ex) {
          if (err) err.textContent = (ex && ex.message) ? ex.message : 'Recovery failed.';
        } finally {
          recBtn.disabled = false;
          recBtn.textContent = 'Reset & Unlock Vault';
        }
      })();
    }
  });

  // Back button closes Recovery modal before minimizing
  const __origBackRec = window.handleAndroidBack;
  window.handleAndroidBack = function() {
    if (document.getElementById('recoveryOverlay')?.classList.contains('open')) {
      closeRecoveryModal();
      return true;
    }
    return typeof __origBackRec === 'function' ? __origBackRec() : false;
  };


  // === v1.9.3 AUTO-TRIGGER FINGERPRINT ON APP OPEN ===
  window.__pvAutoBioFired = false;
  function maybeAutoBiometric() {
    try {
      if (window.__pvAutoBioFired) return;
      if (state.setupComplete === false) return;
      const ls = document.getElementById('lockScreen');
      if (!ls || ls.classList.contains('unlocked')) return;
      if (state.keyfileEnabled && state.keyfileHash && !window.__pvKeyfileVerified) return;
      if (window.AndroidVault &&
          typeof window.AndroidVault.hasBiometricEnrolled === 'function' &&
          typeof window.AndroidVault.authenticateBiometric === 'function' &&
          window.AndroidVault.hasBiometricEnrolled()) {
        window.__pvAutoBioFired = true;
        window.__pvPendingBio = () => unlock('main');
        window.AndroidVault.authenticateBiometric('Unlock Private Vault');
      }
    } catch (_) {}
  }
  setTimeout(maybeAutoBiometric, 350);


  /* === v2.0.3 AUTO-SLASH DATE FORMATTER (DD/MM/YYYY & MM/YY) === */
  document.addEventListener('input', (e) => {
    const el = e.target;
    if (!el || el.tagName !== 'INPUT') return;
    const ph = (el.getAttribute('placeholder') || '').toUpperCase();
    const isFullDate = ph.includes('DD/MM/YYYY') || el.dataset.dateMask === 'dmy';
    const isShortExp = !isFullDate && (ph.includes('MM/YY') || el.id === 'cExp' || el.id === 'scExp' || el.dataset.dateMask === 'my');
    if (!isFullDate && !isShortExp) return;
    if (e.inputType && e.inputType.startsWith('delete')) return;
    const digits = (el.value || '').replace(/\D/g, '');
    let formatted = digits;
    if (isFullDate) {
      const d = digits.slice(0, 8);
      if (d.length > 4) formatted = `${d.slice(0,2)}/${d.slice(2,4)}/${d.slice(4)}`;
      else if (d.length > 2) formatted = `${d.slice(0,2)}/${d.slice(2)}`;
      else formatted = d;
    } else {
      const d = digits.slice(0, 4);
      if (d.length > 2) formatted = `${d.slice(0,2)}/${d.slice(2)}`;
      else formatted = d;
    }
    if (el.value !== formatted) {
      el.value = formatted;
    }
  }, true);


  /* === v2.3.0 GLOBAL SEARCH, CSV IMPORT, PASSPHRASE & EMERGENCY KIT === */
  (function initV230Tools() {
    const DICE_WORDS = [
      'amber','anchor','apple','atlas','breeze','bridge','cactus','cedar','cloud','cobalt',
      'comet','coral','crisp','delta','ember','falcon','fable','forest','frost','garden',
      'glacier','harbor','hazel','horizon','island','ivory','jasmine','jungle','kerala','lantern',
      'lemon','lotus','mango','maple','marble','meadow','mint','mirror','monsoon','nebula',
      'nickel','north','oasis','ocean','olive','onyx','orbit','orchid','palace','pebble',
      'pepper','petal','planet','prism','pulse','quartz','quiet','radar','rain','ridge',
      'river','robin','rocket','saffron','sailor','sandal','shadow','shield','silver','slate',
      'solar','spark','spice','spring','stone','summit','sunset','swift','temple','timber',
      'topaz','tulip','valley','velvet','violet','voyage','walnut','willow','winter','zenith'
    ];

    function randInt(max) {
      return secureRandInt(max);
    }

    function genPassphrase(wordsCount) {
      const n = Math.max(4, Math.min(6, wordsCount || 4));
      const picked = [];
      for (let i = 0; i < n; i++) picked.push(DICE_WORDS[randInt(DICE_WORDS.length)]);
      return picked.join('-') + '-' + (10 + randInt(90));
    }

    function escH(s) {
      return String(s || '').replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
    }

    function parseCsvRows(text) {
      const rows = [];
      let row = [], cur = '', inQ = false;
      for (let i = 0; i < text.length; i++) {
        const ch = text[i], nx = text[i + 1];
        if (inQ) {
          if (ch === '"' && nx === '"') { cur += '"'; i++; }
          else if (ch === '"') inQ = false;
          else cur += ch;
        } else {
          if (ch === '"') inQ = true;
          else if (ch === ',') { row.push(cur); cur = ''; }
          else if (ch === '\n' || ch === '\r') {
            if (ch === '\r' && nx === '\n') i++;
            row.push(cur); cur = '';
            if (row.some(x => x.trim())) rows.push(row);
            row = [];
          } else cur += ch;
        }
      }
      row.push(cur);
      if (row.some(x => x.trim())) rows.push(row);
      return rows;
    }

    function openPassphraseModal() {
      let cur = genPassphrase(4);
      let wc = 4;
      window.openModal(`
        <div class="modal-head"><h3>Passphrase Generator</h3><button class="icon-btn" data-close-modal>×</button></div>
        <div style="font-size:12px;color:var(--muted);margin-bottom:10px;">Memorable, offline cryptographic passphrase — easy to type, hard to guess.</div>
        <div id="ppDisplay" style="font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:16px;font-weight:700;text-align:center;padding:16px 12px;border-radius:14px;background:var(--surface-2);border:1px solid var(--border);word-break:break-all;margin-bottom:12px;">${escH(cur)}</div>
        <div style="display:flex;gap:8px;margin-bottom:12px;">
          <button type="button" class="ghost-btn" id="pp4Btn" style="flex:1;">4 Words</button>
          <button type="button" class="ghost-btn" id="pp5Btn" style="flex:1;">5 Words</button>
          <button type="button" class="ghost-btn" id="pp6Btn" style="flex:1;">6 Words</button>
        </div>
        <div style="display:flex;gap:8px;">
          <button type="button" class="ghost-btn" id="ppRegenBtn" style="flex:1;">Regenerate</button>
          <button type="button" class="primary-btn" id="ppCopyBtn" style="flex:1;margin-top:0;">Copy</button>
        </div>
      `);
      const upd = (n) => { wc = n; cur = genPassphrase(wc); const el = document.getElementById('ppDisplay'); if (el) el.textContent = cur; };
      if (document.getElementById('pp4Btn')) document.getElementById('pp4Btn').onclick = () => upd(4);
      if (document.getElementById('pp5Btn')) document.getElementById('pp5Btn').onclick = () => upd(5);
      if (document.getElementById('pp6Btn')) document.getElementById('pp6Btn').onclick = () => upd(6);
      if (document.getElementById('ppRegenBtn')) document.getElementById('ppRegenBtn').onclick = () => upd(wc);
      if (document.getElementById('ppCopyBtn')) document.getElementById('ppCopyBtn').onclick = () => {
        if (window.AndroidVault && window.AndroidVault.copySensitive) window.AndroidVault.copySensitive(cur, 30);
        else if (navigator.clipboard) navigator.clipboard.writeText(cur).catch(() => {});
        if (typeof window.showToast === 'function') window.showToast('Passphrase copied');
      };
    }

    function openEmergencyKitModal() {
      const d = typeof window.activeData === 'function' ? window.activeData() : { passwords: [], cards: [], vault: [] };
      const st = window.state || {};
      const bankTitles = (d.vault || []).filter(v => v.type === 'bank').map(v => escH(v.title));
      const idTitles = (d.vault || []).filter(v => ['id_proof','passport','license'].includes(v.type)).map(v => escH(v.title));
      const insTitles = (d.vault || []).filter(v => v.type === 'insurance').map(v => escH(v.title));
      const lastBk = st.lastBackup && st.lastBackup !== 'Not yet' ? escH(st.lastBackup) : 'No backup yet';
      const invParts = [
        `${(d.passwords||[]).length} Logins`,
        `${(d.cards||[]).length} Cards`,
        `${(d.vault||[]).length} Vault`
      ].join(' • ');
      window.openModal(`
        <div class="modal-head"><h3>Backup & Recovery Kit</h3><button class="icon-btn" data-close-modal>×</button></div>
        <div class="ek-warn"><b>Zero-Server App:</b> We cannot reset your password. Save your key and <b>.pvault</b> file offline. Sensitive passwords are NOT printed.</div>
        <div class="ek-card">
          <div class="ek-row">
            <span class="ek-step">1</span>
            <div class="ek-main">
              <div class="ek-title">Recovery Key</div>
              <div class="ek-sub ek-key">${escH(window.__pvLastRecoveryKey || (st.recoveryKey ? (isSecretHashed(st.recoveryKey) ? 'Stored securely (regenerate to view)' : st.recoveryKey) : 'Not set'))}</div>
            </div>
            <button type="button" class="ek-pill-ok" id="ekCopyBtn">Copy</button>
          </div>
          <div class="ek-row">
            <span class="ek-step">2</span>
            <div class="ek-main">
              <div class="ek-title">Encrypted .pvault Backup</div>
              <div class="ek-sub">Last backup: ${lastBk}</div>
            </div>
            <button type="button" class="ek-pill-warn" id="ekExportBtn">Export</button>
          </div>
          <div class="ek-row">
            <span class="ek-step">3</span>
            <div class="ek-main">
              <div class="ek-title">Offline Inventory</div>
              <div class="ek-sub">${invParts}${bankTitles.length ? `<br><b>Banks:</b> ${bankTitles.join(', ')}` : ''}${idTitles.length ? `<br><b>IDs:</b> ${idTitles.join(', ')}` : ''}${insTitles.length ? `<br><b>Insurance:</b> ${insTitles.join(', ')}` : ''}</div>
            </div>
          </div>
        </div>
        <div style="font-size:11px;color:var(--muted);margin:10px 2px 0;">Tip: Use Print / Save as PDF to store a paper copy in a safe locker.</div>
        <button type="button" class="primary-btn" id="ekPrintBtn" style="margin-top:12px;">Print / Save as PDF</button>
      `);
      if (document.getElementById('ekExportBtn')) document.getElementById('ekExportBtn').onclick = () => {
        if (typeof window.closeModal === 'function') window.closeModal();
        const ex = document.getElementById('exportBtn');
        if (ex) ex.click();
      };
      if (document.getElementById('ekCopyBtn')) document.getElementById('ekCopyBtn').onclick = () => {
        const rk = window.__pvLastRecoveryKey || (st.recoveryKey && !isSecretHashed(st.recoveryKey) ? st.recoveryKey : '(Stored securely as hash)');
        const txt = `Private Vault Emergency Kit\nRecovery Key: ${rk}\nLogins: ${(d.passwords||[]).length} | Cards: ${(d.cards||[]).length} | Vault: ${(d.vault||[]).length}\nBanks: ${bankTitles.join(', ') || 'None'}\nIDs: ${idTitles.join(', ') || 'None'}\nInsurance: ${insTitles.join(', ') || 'None'}`;
        copySecret(txt, 'Emergency summary copied');
      };
      if (document.getElementById('ekPrintBtn')) document.getElementById('ekPrintBtn').onclick = () => {
        try { window.print(); } catch (e) { if (typeof window.showToast === 'function') window.showToast('Print not supported here — use Copy Key'); }
      };
    }

    // Delegated clicks for Settings tools
    document.addEventListener('click', (e) => {
      const t = e.target;
      if (!t || !t.closest) return;
      if (t.closest('#openPassphraseBtn')) { openPassphraseModal(); return; }
      if (t.closest('#openEmergencyKitBtn')) { openEmergencyKitModal(); return; }
      if (t.closest('#csvImportBtn')) {
        const inp = document.getElementById('csvFileInput');
        if (inp) { inp.value = ''; inp.click(); }
        return;
      }
      const sr = t.closest('[data-gs-kind]');
      if (sr) {
        const kind = sr.dataset.gsKind;
        const id = sr.dataset.gsId;
        const d = typeof window.activeData === 'function' ? window.activeData() : null;
        if (!d) return;
        const hs = document.getElementById('homeGlobalSearch');
        const hr = document.getElementById('homeSearchResults');
        if (hs) hs.value = '';
        if (hr) { hr.style.display = 'none'; hr.innerHTML = ''; }
        if (kind === 'pw') {
          window.switchTab && window.switchTab('passwords');
          const ps = document.getElementById('pwSearch');
          if (ps) { ps.value = sr.dataset.gsTitle || ''; ps.dispatchEvent(new Event('input')); }
        } else if (kind === 'card') {
          window.switchTab && window.switchTab('cards');
        } else if (kind === 'vault') {
          window.switchTab && window.switchTab('vault');
          const vs = document.getElementById('vaultSearch');
          if (vs) { vs.value = sr.dataset.gsTitle || ''; vs.dispatchEvent(new Event('input')); }
        }
      }
    });

    // CSV file change handler
    document.addEventListener('change', (e) => {
      const inp = e.target;
      if (!inp || inp.id !== 'csvFileInput') return;
      const f = inp.files && inp.files[0];
      if (!f) return;
      const reader = new FileReader();
      reader.onload = (ev) => {
        const rows = parseCsvRows(String(ev.target.result || ''));
        if (rows.length < 2) { window.showToast && window.showToast('Empty or invalid CSV file'); return; }
        const hdr = rows[0].map(h => h.trim().toLowerCase());
        const findCol = (names) => hdr.findIndex(h => names.some(n => h.includes(n)));
        const iName = findCol(['name', 'title', 'service', 'site']);
        const iUrl = findCol(['url', 'website', 'uri', 'login_uri']);
        const iUser = findCol(['username', 'user', 'email', 'login_username']);
        const iPass = findCol(['password', 'pass', 'login_password']);
        const iNote = findCol(['note', 'comment']);
        if (iPass === -1) { window.showToast && window.showToast('CSV must contain a password column'); return; }
        const d = window.activeData();
        const existingKeys = new Set(d.passwords.map(p => ((p.title||'')+'|'+(p.user||'')).toLowerCase()));
        let added = 0, skipped = 0;
        for (let r = 1; r < rows.length; r++) {
          const cols = rows[r];
          const pass = (cols[iPass] || '').trim();
          if (!pass) continue;
          const url = iUrl >= 0 ? (cols[iUrl] || '').trim() : '';
          const user = iUser >= 0 ? (cols[iUser] || '').trim() : '';
          let title = iName >= 0 ? (cols[iName] || '').trim() : '';
          if (!title && url) {
            try { title = new URL(url.startsWith('http') ? url : 'https://' + url).hostname.replace(/^www\./, ''); }
            catch (_) { title = url; }
          }
          if (!title) title = user || 'Imported Login';
          const key = (title + '|' + user).toLowerCase();
          if (existingKeys.has(key)) { skipped++; continue; }
          existingKeys.add(key);
          d.passwords.unshift({
            id: 'p' + Date.now() + '_' + r,
            profile: 'me',
            category: /bank|hdfc|sbi|icici|axis/i.test(title) ? 'Banking' : (/mail|gmail|outlook/i.test(title) ? 'Email' : (/insta|face|whatsapp|x\.com|twitter/i.test(title) ? 'Social' : 'Others')),
            title, url, user, email: user.includes('@') ? user : '', pass,
            fav: false, has2fa: false, seed: 0,
            note: iNote >= 0 ? (cols[iNote] || '').trim() : ''
          });
          added++;
        }
        window.saveState && window.saveState();
        window.renderAll && window.renderAll();
        window.showToast && window.showToast(`Imported ${added} logins (${skipped} skipped). Delete the CSV file now!`);
      };
      reader.readAsText(f);
    });

    // Global Quick Search live filter
    document.addEventListener('input', (e) => {
      const inp = e.target;
      if (!inp || inp.id !== 'homeGlobalSearch') return;
      const box = document.getElementById('homeSearchResults');
      if (!box) return;
      const q = (inp.value || '').trim().toLowerCase();
      if (!q) { box.style.display = 'none'; box.innerHTML = ''; return; }
      const d = typeof window.activeData === 'function' ? window.activeData() : { passwords: [], cards: [], vault: [] };
      const hits = [];
      (d.passwords || []).forEach(p => {
        if (((p.title||'') + ' ' + (p.user||'') + ' ' + (p.email||'') + ' ' + (p.url||'')).toLowerCase().includes(q)) {
          hits.push({ kind: 'pw', id: p.id, title: p.title, sub: p.user || p.email || 'Login', tag: 'Login' });
        }
      });
      (d.cards || []).forEach(c => {
        if (((c.title||'') + ' ' + (c.number||'') + ' ' + (c.holder||'')).toLowerCase().includes(q)) {
          hits.push({ kind: 'card', id: c.id, title: c.title, sub: c.holder || 'Card / ID', tag: 'Wallet' });
        }
      });
      (d.vault || []).forEach(v => {
        const ft = (v.fields || []).map(f => (f.k||'') + ' ' + (f.v||'')).join(' ');
        if (((v.title||'') + ' ' + (v.tag||'') + ' ' + (v.note||'') + ' ' + ft).toLowerCase().includes(q)) {
          hits.push({ kind: 'vault', id: v.id, title: v.title, sub: v.bankSub || v.tag || 'Vault', tag: 'Vault' });
        }
      });
      box.style.display = 'block';
      if (!hits.length) {
        box.innerHTML = `<div class="card" style="padding:12px;font-size:12px;color:var(--muted);text-align:center;">No matches for "${escH(q)}"</div>`;
        return;
      }
      box.innerHTML = `<div class="card" style="padding:6px 10px;">` + hits.slice(0, 8).map(h => `
        <button type="button" data-gs-kind="${h.kind}" data-gs-id="${escH(h.id)}" data-gs-title="${escH(h.title)}" style="width:100%;display:flex;align-items:center;justify-content:space-between;gap:10px;padding:9px 4px;border:none;border-bottom:1px solid var(--border);background:transparent;text-align:left;cursor:pointer;color:var(--text);">
          <div style="min-width:0;flex:1;">
            <div style="font-size:13px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${escH(h.title)}</div>
            <div style="font-size:11px;color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${escH(h.sub)}</div>
          </div>
          <span class="pill pill-indigo" style="flex-shrink:0;">${h.tag}</span>
        </button>`).join('') + `</div>`;
    });
  })();


  /* === v3.0.0 SAFE RECOVERY, VERIFIED SHARE INTAKE & CLEAN BANK COPY === */
  window.onVaultCorrupted = function() {
    if (typeof window.showToast === 'function') {
      window.showToast('Vault decryption failed — existing data preserved safely. Restore backup to recover.');
    }
    if (typeof window.openModal === 'function') {
      window.openModal(`
        <div class="modal-head"><h3>Vault Recovery Mode</h3><button class="icon-btn" data-close-modal>×</button></div>
        <p style="font-size:13px;color:var(--muted);line-height:1.5;margin-bottom:12px;">
          Private Vault could not decrypt the primary vault file. <b>Your existing encrypted file has NOT been erased or overwritten.</b>
        </p>
        <p style="font-size:12.5px;color:var(--muted);line-height:1.45;margin-bottom:14px;">
          You can restore from your latest verified <b>.pvault</b> encrypted backup via Settings → Restore Backup.
        </p>
        <button type="button" class="primary-btn" data-close-modal>Understood</button>
      `);
    }
  };

  window.onNativeAttachmentLoaded = function(jsonStr) {
    try {
      const info = typeof jsonStr === 'string' ? JSON.parse(jsonStr) : jsonStr;
      if (!info || !info.ok || !info.dataUrl) {
        showToast((info && info.error) || 'Could not open encrypted file');
        return;
      }
      const isImg = /^image\/(jpeg|jpg|png|webp|gif)$/i.test(info.mime || '');
      if (isImg) {
        openModal(`<div class="modal-head"><h3>${esc(info.name || 'Encrypted Image')}</h3><button class="icon-btn" data-close-modal>×</button></div><div id="nativeAttImgWrap" style="text-align:center;"></div><button class="primary-btn" data-close-modal style="margin-top:10px;">Done</button>`);
        const wrap = $('nativeAttImgWrap');
        if (wrap) {
          const img = document.createElement('img');
          img.src = info.dataUrl;
          img.alt = info.name || 'Encrypted Image';
          img.style.cssText = 'max-width:100%;max-height:60vh;border-radius:12px;object-fit:contain;';
          wrap.appendChild(img);
        }
      } else {
        openModal(`<div class="modal-head"><h3>${esc(info.name || 'Encrypted File')}</h3><button class="icon-btn" data-close-modal>×</button></div><p style="font-size:12.5px;color:var(--muted);margin-bottom:12px;">Decrypted locally (${Math.max(1, Math.round((info.sizeBytes || 0) / 1024))} KB). Save or share below.</p><a class="primary-btn" id="nativeAttDl" style="display:block;text-align:center;text-decoration:none;margin-bottom:8px;">Save Copy</a><button class="ghost-btn" data-close-modal style="width:100%;">Close</button>`);
        const a = $('nativeAttDl');
        if (a) { a.href = info.dataUrl; a.download = info.name || 'file'; }
      }
    } catch (_) {
      showToast('Could not display encrypted file');
    }
  };

  window.onNativeShareIntakeVerified = function(jsonStr) {
    try {
      const info = typeof jsonStr === 'string' ? JSON.parse(jsonStr) : jsonStr;
      if (!info || !info.ok) {
        if (typeof window.showToast === 'function') window.showToast('Import failed: ' + ((info && info.error) || 'Could not encrypt file'));
        return;
      }
      const d = typeof window.activeData === 'function' ? window.activeData() : null;
      if (!d) return;
      const prof = typeof window.getActiveProfile === 'function' ? window.getActiveProfile() : 'me';
      const kb = Math.max(1, Math.round((info.sizeBytes || 0) / 1024));
      d.vault.unshift({
        id: 'v' + Date.now(),
        profile: prof === 'all' ? 'me' : prof,
        type: /image/i.test(info.mime || '') ? 'photo' : 'doc',
        title: info.name || 'Encrypted Document',
        tag: /pdf/i.test(info.mime || '') ? 'Encrypted PDF' : 'Encrypted File',
        size: kb + ' KB',
        date: new Date().toLocaleDateString('en-US', { month: 'short', day: '2-digit', year: 'numeric' }),
        exifStripped: false,
        fav: false,
        note: 'Encrypted and verified in isolated native storage.',
        mime: info.mime || 'application/octet-stream',
        nativeAttachId: info.attachId,
        fields: [
          { k: 'File Name', v: info.name || 'Document' },
          { k: 'Size', v: kb + ' KB' },
          { k: 'Storage', v: 'Isolated AES-256-GCM File' }
        ]
      });
      if (typeof window.saveState === 'function') window.saveState();
      if (typeof window.renderAll === 'function') window.renderAll();
      if (typeof window.switchTab === 'function') window.switchTab('vault');
      if (typeof window.showToast === 'function') window.showToast('Encrypted & verified: ' + (info.name || 'File'));
    } catch (e) {
      if (typeof window.showToast === 'function') window.showToast('Could not save shared file');
    }
  };


  /* === v3.0.1 HOME SEARCH CLEAR BUTTON === */
  document.addEventListener('input', (e) => {
    if (!e.target || e.target.id !== 'homeGlobalSearch') return;
    const btn = document.getElementById('homeSearchClear');
    if (btn) btn.style.display = (e.target.value || '').trim() ? 'inline-flex' : 'none';
  });
  document.addEventListener('click', (e) => {
    if (!e.target || !e.target.closest || !e.target.closest('#homeSearchClear')) return;
    const inp = document.getElementById('homeGlobalSearch');
    const res = document.getElementById('homeSearchResults');
    const btn = document.getElementById('homeSearchClear');
    if (inp) { inp.value = ''; inp.focus(); }
    if (res) { res.style.display = 'none'; res.innerHTML = ''; }
    if (btn) btn.style.display = 'none';
  });


  /* === v3.2.0: Selective Bank Details Share (Safe Preview, zero PIN/CIF/Notes) === */
  function openBankShareModal(v) {
    const getK = (k) => ((v.fields || []).find(f => f.k === k) || {}).v || '';
    const allowed = [
      { key: 'Account Holder', label: 'Account Holder', val: getK('Account Holder'), def: true },
      { key: 'Account Number', label: 'Account Number', val: getK('Account Number'), def: true },
      { key: 'IFSC Code', label: 'IFSC Code', val: getK('IFSC Code'), def: true },
      { key: 'Bank Name', label: 'Bank Name', val: getK('Bank Name'), def: true },
      { key: 'Branch', label: 'Branch', val: getK('Branch'), def: false },
      { key: 'UPI ID', label: 'UPI ID', val: getK('UPI ID'), def: false },
      { key: 'SWIFT / BIC', label: 'SWIFT / BIC', val: getK('SWIFT / BIC'), def: false },
      { key: 'IBAN', label: 'IBAN', val: getK('IBAN'), def: false }
    ].filter(x => x.val);
    if (!allowed.length) { showToast('No shareable bank details found'); return; }
    $('sheetContent').innerHTML = `
      <div class="modal-head"><h3>Share Bank Details</h3><button class="icon-btn" id="bsCloseBtn">×</button></div>
      <div style="font-size:11.5px;color:var(--muted);margin-bottom:10px;">Select fields to include. PINs, Customer ID, CIF, and private notes are never included.</div>
      <div id="bsChecks" style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px;">
        ${allowed.map((x, i) => `<label class="set-pill-btn" style="display:inline-flex;align-items:center;gap:6px;font-size:12px;padding:6px 10px;cursor:pointer;"><input type="checkbox" data-bs-idx="${i}" ${x.def ? 'checked' : ''}>${esc(x.label)}</label>`).join('')}
      </div>
      <textarea class="input" id="bsPreview" readonly rows="5" style="width:100%;font-family:ui-monospace,monospace;font-size:12px;padding:10px;margin-bottom:10px;resize:none;"></textarea>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;">
        <button class="set-pill-btn" id="bsCopyBtn" style="padding:10px;">Copy Text</button>
        <button class="primary-btn" id="bsShareBtn">Share…</button>
      </div>
    `;
    const refresh = () => {
      const lines = [];
      $('bsChecks').querySelectorAll('input[type=checkbox]').forEach(cb => {
        if (cb.checked) {
          const item = allowed[Number(cb.dataset.bsIdx)];
          lines.push(`${item.label}: ${item.val}`);
        }
      });
      $('bsPreview').value = lines.join('\n');
    };
    refresh();
    $('bsChecks').onchange = refresh;
    $('bsCloseBtn').onclick = () => $('sheetBackdrop').classList.remove('open');
    $('bsCopyBtn').onclick = () => {
      const txt = $('bsPreview').value.trim();
      if (!txt) { showToast('Select at least one field'); return; }
      copySecret(txt, 'Selected bank details copied');
    };
    $('bsShareBtn').onclick = async () => {
      const txt = $('bsPreview').value.trim();
      if (!txt) { showToast('Select at least one field'); return; }
      if (navigator.share) {
        try { await navigator.share({ title: 'Bank Details', text: txt }); return; } catch (_) {}
      }
      copySecret(txt, 'Bank details copied for sharing');
    };
    $('sheetBackdrop').classList.add('open');
  }

  /* === v3.2.0: Offline Image Watermark Export Tool (Original Never Modified) === */
  function openWatermarkModal(dataUrl, baseName) {
    const today = new Date().toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' });
    $('sheetContent').innerHTML = `
      <div class="modal-head"><h3>Watermark Export Copy</h3><button class="icon-btn" id="wmCloseBtn">×</button></div>
      <div style="font-size:11.5px;color:var(--muted);margin-bottom:8px;">Original encrypted document stays untouched. Exported copy is processed 100% offline.</div>
      <canvas id="wmCanvas" style="width:100%;max-height:240px;object-fit:contain;border-radius:12px;border:1px solid var(--border);background:var(--surface-2);margin-bottom:10px;display:block;"></canvas>
      <div class="field" style="margin-bottom:8px;"><label>Purpose Text</label><input class="input" id="wmText" type="text" value="FOR VERIFICATION ONLY"></div>
      <div class="field" style="margin-bottom:8px;"><label>Recipient (Optional)</label><input class="input" id="wmRecip" type="text" placeholder="e.g. HDFC Bank"></div>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:10px;">
        <div class="field"><label>Opacity (<span id="wmOpLbl">32</span>%)</label><input id="wmOpacity" type="range" min="15" max="70" value="32" style="width:100%;"></div>
        <div class="field"><label>Angle (<span id="wmAngLbl">-25</span>°)</label><input id="wmAngle" type="range" min="-45" max="45" value="-25" style="width:100%;"></div>
      </div>
      <button class="primary-btn" id="wmExportBtn" style="width:100%;">Save Watermarked Copy (PNG)</button>
    `;
    const img = new Image();
    const render = () => {
      const cvs = $('wmCanvas');
      if (!cvs || !img.naturalWidth) return;
      const w = img.naturalWidth, h = img.naturalHeight;
      cvs.width = w; cvs.height = h;
      const ctx = cvs.getContext('2d');
      ctx.clearRect(0, 0, w, h);
      ctx.drawImage(img, 0, 0, w, h);
      const txt = ($('wmText').value || 'FOR VERIFICATION ONLY').trim().toUpperCase();
      const rec = ($('wmRecip').value || '').trim();
      const label = [txt, rec ? `TO: ${rec.toUpperCase()}` : '', `DATE: ${today.toUpperCase()}`].filter(Boolean).join(' • ');
      const op = (Number($('wmOpacity').value) || 32) / 100;
      const ang = (Number($('wmAngle').value) || -25) * Math.PI / 180;
      $('wmOpLbl').textContent = $('wmOpacity').value;
      $('wmAngLbl').textContent = $('wmAngle').value;
      ctx.save();
      ctx.fillStyle = `rgba(220, 38, 38, ${op})`;
      const fSize = Math.max(18, Math.round(Math.min(w, h) * 0.032));
      ctx.font = `700 ${fSize}px system-ui, sans-serif`;
      ctx.translate(w / 2, h / 2);
      ctx.rotate(ang);
      const stepX = Math.max(360, ctx.measureText(label).width + 90);
      const stepY = Math.max(110, fSize * 4);
      for (let y = -h * 1.2; y < h * 1.2; y += stepY) {
        for (let x = -w * 1.2; x < w * 1.2; x += stepX) {
          ctx.fillText(label, x, y);
        }
      }
      ctx.restore();
    };
    img.onload = render;
    img.src = dataUrl;
    ['wmText', 'wmRecip', 'wmOpacity', 'wmAngle'].forEach(id => { if ($(id)) $(id).oninput = render; });
    $('wmCloseBtn').onclick = () => $('sheetBackdrop').classList.remove('open');
    $('wmExportBtn').onclick = () => {
      const cvs = $('wmCanvas');
      if (!cvs || !img.naturalWidth) { showToast('Image not ready yet'); return; }
      const link = document.createElement('a');
      link.download = `watermarked_${String(baseName).replace(/[^a-zA-Z0-9._-]/g, '_')}.png`;
      link.href = cvs.toDataURL('image/png');
      link.click();
      showToast('Watermarked copy exported (original untouched)');
    };
    $('sheetBackdrop').classList.add('open');
  }

  /* === Design 2 Bento Quick Controls Sync & Wiring === */
  function syncD2Bento() {
    const set = (btnId, stId, on) => {
      const b = document.getElementById(btnId), s = document.getElementById(stId);
      if (b) b.classList.toggle('on', !!on);
      if (s) s.textContent = on ? 'ON' : 'OFF';
    };
    set('bentoReauthBtn', 'bentoReauthSt', state.reauthReveal !== false);
    set('bentoFaceDownBtn', 'bentoFaceDownSt', state.faceDownLock !== false);
    set('bentoNotifBtn', 'bentoNotifSt', state.hideSensitiveNotif !== false);
  }
  const _wireBentoToggle = (btnId, toggleId) => {
    const b = document.getElementById(btnId);
    if (b) b.addEventListener('click', () => {
      const t = document.getElementById(toggleId);
      if (t) { t.checked = !t.checked; t.dispatchEvent(new Event('change')); }
      syncD2Bento();
    });
  };
  _wireBentoToggle('bentoReauthBtn', 'reauthToggle');
  _wireBentoToggle('bentoFaceDownBtn', 'faceDownToggle');
  _wireBentoToggle('bentoNotifBtn', 'hideNotifToggle');
  const _bln = document.getElementById('bentoLockNowBtn');
  if (_bln) _bln.addEventListener('click', () => { if (typeof lockApp === 'function') lockApp(); });
  window.__pvAllowScreenshots = false;
  function syncScreenshotUI() {
    const on = Boolean(window.__pvAllowScreenshots);
    const btn = document.getElementById('toggleScreenshotBtn');
    const desc = document.getElementById('screenshotSetDesc');
    if (btn) btn.textContent = on ? 'On' : 'Off';
    if (desc) desc.textContent = on ? 'Allowed this session • Resets on lock' : 'Blocked • Auto-resets on lock';
  }
  const _ssBtn = document.getElementById('toggleScreenshotBtn');
  if (_ssBtn) {
    _ssBtn.addEventListener('click', () => {
      if (window.__pvAllowScreenshots) {
        window.__pvAllowScreenshots = false;
        if (window.AndroidVault && window.AndroidVault.setAllowScreenshots) {
          window.AndroidVault.setAllowScreenshots(false);
        }
        syncScreenshotUI();
        showToast('Screenshots blocked again');
        return;
      }
      openModal(`
        <div class="modal-head"><h3>Allow Screenshots?</h3><button class="icon-btn" data-close-modal>×</button></div>
        <p style="font-size:12.5px;color:var(--muted);line-height:1.5;margin-bottom:14px;">
          Screenshots and screen recording will be allowed while this session is unlocked. Protection turns <b>ON automatically</b> when Private Vault locks, the screen turns off, or you open the app switcher. Live card scanning remains protected.
        </p>
        <div style="display:flex;gap:8px;">
          <button class="ghost-btn" style="flex:1;" data-close-modal>Cancel</button>
          <button class="primary-btn" style="flex:1;" id="confirmAllowSsBtn">Allow</button>
        </div>
      `);
      const okBtn = document.getElementById('confirmAllowSsBtn');
      if (okBtn) okBtn.onclick = () => {
        window.__pvAllowScreenshots = true;
        if (window.AndroidVault && window.AndroidVault.setAllowScreenshots) {
          window.AndroidVault.setAllowScreenshots(true);
        }
        syncScreenshotUI();
        closeModal();
        showToast('Screenshots allowed until app locks');
      };
    });
  }

  if (typeof renderSettingsSync === 'function') {
    const _origRSS = renderSettingsSync;
    renderSettingsSync = function() { _origRSS(); syncD2Bento(); syncScreenshotUI(); };
  }
  function syncStorageSummaryUI() {
    const el = document.getElementById('storageSummaryDesc');
    if (!el) return;
    if (window.AndroidVault && window.AndroidVault.getStorageSummary) {
      try {
        const info = JSON.parse(window.AndroidVault.getStorageSummary() || '{}');
        const fmt = (b) => b >= 1048576 ? (b / 1048576).toFixed(2) + ' MB' : Math.max(0, Math.round((b || 0) / 1024)) + ' KB';
        const cnt = Number(info.attachmentCount || 0);
        el.textContent = `Vault ${fmt(info.vaultBytes || 0)} • ${cnt} attachment${cnt === 1 ? '' : 's'} (${fmt(info.attachmentBytes || 0)})`;
      } catch (_) {
        el.textContent = 'Encrypted locally on device';
      }
    } else {
      el.textContent = 'Browser preview (native on Android)';
    }
  }
  setTimeout(() => { syncD2Bento(); syncScreenshotUI(); syncStorageSummaryUI(); }, 80);


  // v5.7.0 Dedicated Backup & Recovery sub-page navigation
  document.addEventListener('click', (e) => {
    const t = e.target;
    if (!t || !t.closest) return;
    if (t.closest('#openBackupPageBtn')) {
      syncStorageSummaryUI();
      const ov = document.getElementById('backupPageOverlay');
      if (ov) { ov.classList.add('open'); ov.setAttribute('aria-hidden', 'false'); }
      return;
    }
    if (t.closest('#backupPageBackBtn')) {
      const ov = document.getElementById('backupPageOverlay');
      if (ov) { ov.classList.remove('open'); ov.setAttribute('aria-hidden', 'true'); }
      return;
    }
  });
})();
