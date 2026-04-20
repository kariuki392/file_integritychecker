// ─── STATE ───────────────────────────────────────────────────
let selectedAlgo = 'SHA-256';
let cmpAlgo = 'SHA-256';
let vfyAlgo = 'SHA-256';
let cmpData = { h1: null, h2: null, n1: null, n2: null };
let hashHistory = [];

// Map display names to Web Crypto API names
const ALGO_MAP = {
  'SHA-256': 'SHA-256',
  'SHA-512': 'SHA-512',
  'SHA-1': 'SHA-1',
  'SHA-384': 'SHA-384',
  'MD5-sim': 'MD5-sim',
  'ALL': 'ALL'
};

// ─── TABS ────────────────────────────────────────────────────
function switchTab(name, btn) {
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.getElementById('tab-' + name).classList.add('active');
  btn.classList.add('active');
}

// ─── ALGORITHM SELECTION ─────────────────────────────────────
function setAlgo(algo, btn) {
  selectedAlgo = algo;
  document.querySelectorAll('#tab-generate .algo-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
}

function setCmpAlgo(algo, btn) {
  cmpAlgo = algo;
  document.querySelectorAll('#tab-compare .algo-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  if (cmpData.h1 && cmpData.h2) runCompare();
}

function setVfyAlgo(algo, btn) {
  vfyAlgo = algo;
  document.querySelectorAll('#tab-verify .algo-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
}

// ─── HASH ENGINE ─────────────────────────────────────────────
async function computeHash(buffer, algo) {
  if (algo === 'MD5-sim') return simulateMD5(buffer);
  // Web Crypto API uses exact strings like "SHA-256", "SHA-512", "SHA-1", "SHA-384"
  const hashBuffer = await crypto.subtle.digest(algo, buffer);
  return Array.from(new Uint8Array(hashBuffer))
    .map(b => b.toString(16).padStart(2, '0')).join('');
}

function simulateMD5(buffer) {
  // Lightweight checksum (not cryptographic MD5 — browser doesn't support it natively)
  const bytes = new Uint8Array(buffer);
  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476;
  for (let i = 0; i < bytes.length; i++) {
    h0 = (h0 + bytes[i] * 0x3f6a0bbc + i) >>> 0;
    h1 = (h1 ^ ((h0 << 5) | (h0 >>> 27)) + bytes[i]) >>> 0;
    h2 = (h2 + h1 * 0x17 + bytes[i]) >>> 0;
    h3 = (h3 ^ h2 + bytes[i] * 0xab) >>> 0;
  }
  return [h0, h1, h2, h3].map(n => n.toString(16).padStart(8, '0')).join('');
}

async function hashText(text, algo) {
  const buf = new TextEncoder().encode(text);
  return computeHash(buf.buffer, algo);
}

// ─── FILE READING ─────────────────────────────────────────────
function readFileBuffer(file) {
  return new Promise((res, rej) => {
    const reader = new FileReader();
    reader.onload = e => res(e.target.result);
    reader.onerror = rej;
    reader.readAsArrayBuffer(file);
  });
}

function formatSize(bytes) {
  if (bytes < 1024) return bytes + ' B';
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
  return (bytes / 1024 / 1024).toFixed(2) + ' MB';
}

// Safe DOM-based copy button (avoids inline onclick + string interpolation bugs)
function makeCopyBtn(hash, isInline) {
  const btn = document.createElement('button');
  btn.className = 'copy-btn';
  if (isInline) btn.style.position = 'static';
  btn.textContent = 'Copy';
  btn.addEventListener('click', () => {
    navigator.clipboard.writeText(hash).then(() => {
      btn.textContent = 'Copied!';
      setTimeout(() => { btn.textContent = 'Copy'; }, 1500);
    });
  });
  return btn;
}

// ─── GENERATE HASH ────────────────────────────────────────────
async function handleFile(file) {
  if (!file) return;
  const pb = document.getElementById('progressBar');
  const pf = document.getElementById('progressFill');
  pb.style.display = 'block';
  pf.style.width = '0%';
  setTimeout(() => { pf.style.width = '40%'; }, 50);

  let buffer;
  try {
    buffer = await readFileBuffer(file);
  } catch (e) {
    alert('Could not read file: ' + e.message);
    pb.style.display = 'none';
    return;
  }
  pf.style.width = '70%';

  const algos = selectedAlgo === 'ALL'
    ? ['SHA-256', 'SHA-512', 'SHA-1', 'SHA-384', 'MD5-sim']
    : [selectedAlgo];

  const results = [];
  for (const a of algos) {
    try {
      const hash = await computeHash(buffer, a);
      results.push({ algo: a, hash });
    } catch (e) {
      results.push({ algo: a, hash: 'Error: ' + e.message });
    }
  }

  pf.style.width = '100%';
  setTimeout(() => { pb.style.display = 'none'; }, 400);

  // File meta
  document.getElementById('r-name').textContent = file.name;
  document.getElementById('r-size').textContent = formatSize(file.size);
  document.getElementById('r-type').textContent = file.type || 'Unknown';

  // Build hash output using DOM (no inline onclick interpolation)
  const out = document.getElementById('hashOutput');
  out.innerHTML = '';

  if (results.length === 1) {
    const box = document.createElement('div');
    box.className = 'result-box';

    const label = document.createElement('div');
    label.className = 'label';
    label.textContent = results[0].algo + ' Hash';

    const val = document.createElement('div');
    val.textContent = results[0].hash;

    box.appendChild(label);
    box.appendChild(makeCopyBtn(results[0].hash, false));
    box.appendChild(val);
    out.appendChild(box);
  } else {
    const table = document.createElement('table');
    table.className = 'hash-table';
    table.innerHTML = '<thead><tr><th>Algorithm</th><th>Hash Value</th><th></th></tr></thead>';
    const tbody = document.createElement('tbody');
    results.forEach(r => {
      const tr = document.createElement('tr');

      const tdAlgo = document.createElement('td');
      tdAlgo.className = 'algo-name';
      tdAlgo.textContent = r.algo.replace('-sim', ' (sim)');

      const tdHash = document.createElement('td');
      tdHash.className = 'hash-val';
      tdHash.textContent = r.hash;

      const tdCopy = document.createElement('td');
      tdCopy.appendChild(makeCopyBtn(r.hash, true));

      tr.appendChild(tdAlgo);
      tr.appendChild(tdHash);
      tr.appendChild(tdCopy);
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    out.appendChild(table);
  }

  document.getElementById('generateResults').style.display = 'block';
  addHistory(file.name, results[0].algo, results[0].hash);
}

// ─── COMPARE FILES ────────────────────────────────────────────
async function handleCompareFile(file, slot) {
  if (!file) return;
  try {
    const buffer = await readFileBuffer(file);
    const hash = await computeHash(buffer, cmpAlgo);
    if (slot === 1) { cmpData.h1 = hash; cmpData.n1 = file.name; }
    else { cmpData.h2 = hash; cmpData.n2 = file.name; }
    document.getElementById('cmpName' + slot).textContent = '✅ ' + file.name;
    if (cmpData.h1 && cmpData.h2) runCompare();
  } catch (e) {
    alert('Error reading file: ' + e.message);
  }
}

function runCompare() {
  const match = cmpData.h1 === cmpData.h2;
  const verdictEl = document.getElementById('compareVerdict');
  verdictEl.innerHTML = '';

  const div = document.createElement('div');
  div.className = 'verdict ' + (match ? 'match' : 'mismatch');

  const icon = document.createElement('div');
  icon.className = 'v-icon';
  icon.textContent = match ? '✅' : '❌';

  const info = document.createElement('div');
  const h3 = document.createElement('h3');
  h3.textContent = match ? 'Files are IDENTICAL' : 'Files are DIFFERENT';
  const p = document.createElement('p');
  p.textContent = match
    ? 'Both files produce the same ' + cmpAlgo + ' hash. Integrity confirmed — no tampering detected.'
    : 'The hash values do not match. The files have different content — possible tampering or corruption.';

  info.appendChild(h3);
  info.appendChild(p);
  div.appendChild(icon);
  div.appendChild(info);
  verdictEl.appendChild(div);

  // Hash table
  const hashEl = document.getElementById('compareHashes');
  hashEl.innerHTML = '';
  const table = document.createElement('table');
  table.className = 'hash-table';
  table.innerHTML = `<thead><tr><th>File</th><th>${cmpAlgo} Hash</th></tr></thead>`;
  const tbody = document.createElement('tbody');
  [[cmpData.n1, cmpData.h1], [cmpData.n2, cmpData.h2]].forEach(([name, hash]) => {
    const tr = document.createElement('tr');
    const td1 = document.createElement('td'); td1.className = 'algo-name'; td1.textContent = name;
    const td2 = document.createElement('td'); td2.className = 'hash-val'; td2.textContent = hash;
    tr.appendChild(td1); tr.appendChild(td2); tbody.appendChild(tr);
  });
  table.appendChild(tbody);
  hashEl.style.marginTop = '1rem';
  hashEl.appendChild(table);
}

// ─── VERIFY HASH ──────────────────────────────────────────────
async function handleVerifyFile(file) {
  if (!file) return;
  const expected = document.getElementById('expectedHash').value.trim().toLowerCase();
  if (!expected) {
    alert('Please paste the expected hash value first!');
    return;
  }

  let buffer;
  try {
    buffer = await readFileBuffer(file);
  } catch (e) {
    alert('Could not read file: ' + e.message);
    return;
  }

  let actual;
  try {
    actual = await computeHash(buffer, vfyAlgo);
  } catch (e) {
    alert('Hash computation failed: ' + e.message);
    return;
  }

  const match = actual === expected;
  const resultEl = document.getElementById('verifyResult');
  resultEl.innerHTML = '';

  // Verdict
  const verdict = document.createElement('div');
  verdict.className = 'verdict ' + (match ? 'match' : 'mismatch');
  verdict.style.marginTop = '1rem';
  verdict.innerHTML = `
    <div class="v-icon">${match ? '✅' : '❌'}</div>
    <div>
      <h3>${match ? 'Hash Verified — File is Authentic!' : 'Hash Mismatch — File may be tampered!'}</h3>
      <p>${match
        ? 'The computed ' + vfyAlgo + ' hash matches your expected value. This file is genuine.'
        : 'The computed hash does NOT match. This could indicate tampering, corruption, or a wrong algorithm.'}</p>
    </div>`;
  resultEl.appendChild(verdict);

  // Expected box
  const wrapExp = document.createElement('div');
  wrapExp.style.marginTop = '1rem';
  const boxExp = document.createElement('div');
  boxExp.className = 'result-box';
  boxExp.style.marginBottom = '0.8rem';
  const expLabel = document.createElement('div'); expLabel.className = 'label'; expLabel.textContent = 'Expected Hash';
  const expVal = document.createElement('div'); expVal.textContent = expected;
  expVal.style.color = match ? 'var(--green)' : 'var(--red)';
  boxExp.appendChild(expLabel); boxExp.appendChild(expVal);

  // Computed box
  const boxAct = document.createElement('div');
  boxAct.className = 'result-box';
  const actLabel = document.createElement('div'); actLabel.className = 'label'; actLabel.textContent = 'Computed Hash (' + vfyAlgo + ')';
  const actVal = document.createElement('div'); actVal.textContent = actual;
  actVal.style.color = match ? 'var(--green)' : 'var(--red)';
  boxAct.appendChild(actLabel);
  boxAct.appendChild(makeCopyBtn(actual, false));
  boxAct.appendChild(actVal);

  wrapExp.appendChild(boxExp);
  wrapExp.appendChild(boxAct);
  resultEl.appendChild(wrapExp);
}

// ─── AVALANCHE DEMO ───────────────────────────────────────────
let demoTimer;
async function updateDemo() {
  clearTimeout(demoTimer);
  demoTimer = setTimeout(async () => {
    const text = document.getElementById('demoInput').value;
    const hashEl = document.getElementById('demoHash');
    if (!text) {
      hashEl.textContent = 'Start typing above...';
      hashEl.style.color = 'var(--muted)';
      return;
    }
    try {
      const hash = await hashText(text, 'SHA-256');
      hashEl.textContent = hash;
      hashEl.style.color = 'var(--teal-light)';
    } catch (e) {
      hashEl.textContent = 'Error: ' + e.message;
    }
  }, 100);
}

// ─── HISTORY ──────────────────────────────────────────────────
function addHistory(name, algo, hash) {
  hashHistory.unshift({ name, algo, hash, time: new Date().toLocaleTimeString() });
  renderHistory();
}

function renderHistory() {
  const el = document.getElementById('historyList');
  if (!hashHistory.length) {
    el.innerHTML = '<div class="empty-state"><div class="ico">🕓</div><p>No hashes generated yet.</p></div>';
    return;
  }
  el.innerHTML = '';
  hashHistory.forEach(h => {
    const item = document.createElement('div');
    item.className = 'history-item';
    item.innerHTML = `
      <div class="h-ico">📄</div>
      <div style="flex:1;min-width:0;">
        <div class="h-name">${h.name}</div>
        <div class="h-hash">${h.hash.substring(0, 40)}...</div>
      </div>
      <div class="h-algo">${h.algo.replace('-sim', '')}</div>
      <div class="h-time">${h.time}</div>`;
    el.appendChild(item);
  });
}

function clearHistory() {
  hashHistory = [];
  renderHistory();
}

// ─── DRAG & DROP ─────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', function() {
  const dz = document.getElementById('dropZone');
  dz.addEventListener('dragover', e => { e.preventDefault(); dz.classList.add('drag-over'); });
  dz.addEventListener('dragleave', () => dz.classList.remove('drag-over'));
  dz.addEventListener('drop', e => { e.preventDefault(); dz.classList.remove('drag-over'); handleFile(e.dataTransfer.files[0]); });
});
