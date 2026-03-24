// ════════════════════════════════════════════════
//  STATE
// ════════════════════════════════════════════════
let currentKey = null;   // CryptoKey object
let lastHash   = '';

// ════════════════════════════════════════════════
//  FUNGSI 1 — Generate Key
//  Membuat kunci AES-256 secara acak menggunakan
//  Web Crypto API yang aman secara kriptografis.
// ════════════════════════════════════════════════
async function generateKey() {
  const key = await crypto.subtle.generateKey(
    { name: 'AES-CBC', length: 256 },
    true,                        // dapat diekspor
    ['encrypt', 'decrypt']
  );
  return key;
}

// ════════════════════════════════════════════════
//  FUNGSI 2 — Generate IV (Initialization Vector)
//  IV 16-byte acak dibuat baru setiap kali enkripsi
//  untuk memastikan ciphertext selalu berbeda
//  meskipun plaintextnya sama.
// ════════════════════════════════════════════════
function generateIV() {
  return crypto.getRandomValues(new Uint8Array(16));
}

// ════════════════════════════════════════════════
//  FUNGSI 3 — Encrypt
//  Mengenkripsi plaintext dengan AES-CBC.
//  IV digabungkan di awal ciphertext (16 byte pertama)
//  sehingga tidak perlu disimpan terpisah.
// ════════════════════════════════════════════════
async function encrypt(plaintext, key) {
  const iv      = generateIV();
  const encoded = new TextEncoder().encode(plaintext);

  const cipherBuffer = await crypto.subtle.encrypt(
    { name: 'AES-CBC', iv: iv },
    key,
    encoded
  );

  // Gabungkan IV + ciphertext dalam satu array
  const combined = new Uint8Array(iv.length + cipherBuffer.byteLength);
  combined.set(iv, 0);
  combined.set(new Uint8Array(cipherBuffer), iv.length);

  return bufferToBase64(combined);
}

// ════════════════════════════════════════════════
//  FUNGSI 4 — Decrypt
//  Mendekripsi ciphertext Base64 kembali ke plaintext.
//  16 byte pertama diambil sebagai IV,
//  sisanya sebagai ciphertext.
// ════════════════════════════════════════════════
async function decrypt(ciphertextBase64, key) {
  const data       = base64ToBuffer(ciphertextBase64);
  const iv         = data.slice(0, 16);       // ambil IV
  const ciphertext = data.slice(16);           // ambil ciphertext

  const decryptedBuffer = await crypto.subtle.decrypt(
    { name: 'AES-CBC', iv: iv },
    key,
    ciphertext
  );

  return new TextDecoder().decode(decryptedBuffer);
}

// ════════════════════════════════════════════════
//  FUNGSI 5 — Export Key
//  Mengekspor CryptoKey ke format Base64 agar
//  bisa ditampilkan dan disimpan oleh pengguna.
// ════════════════════════════════════════════════
async function exportKey(key) {
  const raw = await crypto.subtle.exportKey('raw', key);
  return bufferToBase64(new Uint8Array(raw));
}

// ════════════════════════════════════════════════
//  FUNGSI 6 — Import Key
//  Mengimpor kunci dari string Base64 kembali
//  menjadi CryptoKey yang siap digunakan.
// ════════════════════════════════════════════════
async function importKey(base64Key) {
  const raw = base64ToBuffer(base64Key);
  return await crypto.subtle.importKey(
    'raw',
    raw,
    { name: 'AES-CBC' },
    true,
    ['encrypt', 'decrypt']
  );
}

// ════════════════════════════════════════════════
//  FUNGSI 7 — Hash SHA-256
//  Menghasilkan digest SHA-256 dari teks input,
//  dikembalikan dalam format hexadecimal.
// ════════════════════════════════════════════════
async function hashSHA256(text) {
  const encoded    = new TextEncoder().encode(text);
  const hashBuffer = await crypto.subtle.digest('SHA-256', encoded);
  return bufferToHex(new Uint8Array(hashBuffer));
}

// ════════════════════════════════════════════════
//  HELPER — Konversi format
// ════════════════════════════════════════════════
function bufferToBase64(buffer) {
  return btoa(String.fromCharCode(...buffer));
}

function base64ToBuffer(base64) {
  return Uint8Array.from(atob(base64), c => c.charCodeAt(0));
}

function bufferToHex(buffer) {
  return Array.from(buffer)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

// ════════════════════════════════════════════════
//  HANDLER — UI event handlers
// ════════════════════════════════════════════════
async function handleGenerateKey() {
  try {
    clearError('key-error');
    currentKey = await generateKey();
    const exported = await exportKey(currentKey);
    document.getElementById('key-display').value = exported;
    showToast('Kunci berhasil dibuat!');
  } catch (e) {
    showError('key-error', 'Gagal membuat kunci: ' + e.message);
  }
}

async function handleExportKey() {
  const val = document.getElementById('key-display').value;
  if (!val) { showToast('Belum ada kunci — klik Generate Kunci dulu.'); return; }
  await navigator.clipboard.writeText(val);
  showToast('Kunci disalin ke clipboard!');
}

async function handleImportKey() {
  const val = document.getElementById('key-display').value.trim();
  if (!val) { showError('key-error', 'Masukkan kunci Base64 di kotak kunci terlebih dahulu.'); return; }
  try {
    clearError('key-error');
    currentKey = await importKey(val);
    showToast('Kunci berhasil dimuat!');
  } catch (e) {
    showError('key-error', 'Format kunci tidak valid. Pastikan kunci adalah Base64 AES-256 (44 karakter).');
  }
}

async function handleEncrypt() {
  clearError('enc-error');
  const plaintext = document.getElementById('plaintext').value.trim();
  if (!plaintext) { showError('enc-error', 'Masukkan teks yang ingin dienkripsi.'); return; }
  if (!currentKey) { showError('enc-error', 'Buat atau muat kunci terlebih dahulu (bagian ① di atas).'); return; }
  try {
    const result = await encrypt(plaintext, currentKey);
    document.getElementById('ciphertext-output').value = result;
    // Otomatis isi field dekripsi juga
    document.getElementById('ciphertext-input').value = result;
    showToast('Enkripsi berhasil!');
  } catch (e) {
    showError('enc-error', 'Enkripsi gagal: ' + e.message);
  }
}

async function handleDecrypt() {
  clearError('dec-error');
  const ciphertext = document.getElementById('ciphertext-input').value.trim();
  if (!ciphertext) { showError('dec-error', 'Masukkan ciphertext yang ingin didekripsi.'); return; }
  if (!currentKey) { showError('dec-error', 'Muat kunci yang sama yang digunakan saat enkripsi.'); return; }
  try {
    const result = await decrypt(ciphertext, currentKey);
    document.getElementById('plaintext-output').value = result;
    showToast('Dekripsi berhasil!');
  } catch (e) {
    showError('dec-error', 'Dekripsi gagal. Pastikan kunci dan ciphertext sesuai.');
  }
}

async function handleHash() {
  const text = document.getElementById('hash-input').value.trim();
  if (!text) { document.getElementById('hash-output').textContent = '— masukkan teks terlebih dahulu —'; return; }
  lastHash = await hashSHA256(text);
  document.getElementById('hash-output').textContent = lastHash;
}

function copyCiphertext() {
  const val = document.getElementById('ciphertext-output').value;
  if (!val) { showToast('Belum ada ciphertext.'); return; }
  navigator.clipboard.writeText(val);
  showToast('Ciphertext disalin!');
}

async function copyHash() {
  if (!lastHash) { showToast('Hitung hash terlebih dahulu.'); return; }
  await navigator.clipboard.writeText(lastHash);
  showToast('Hash disalin!');
}

function clearAll() {
  document.getElementById('plaintext').value = '';
  document.getElementById('ciphertext-output').value = '';
  document.getElementById('ciphertext-input').value = '';
  document.getElementById('plaintext-output').value = '';
  clearError('enc-error');
  clearError('dec-error');
}

// ════════════════════════════════════════════════
//  UI HELPER
// ════════════════════════════════════════════════
let toastTimer;
function showToast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), 2400);
}

function showError(id, msg) {
  const el = document.getElementById(id);
  el.textContent = msg;
  el.classList.add('visible');
}

function clearError(id) {
  const el = document.getElementById(id);
  el.textContent = '';
  el.classList.remove('visible');
}

// Hash otomatis saat enter di field hash
document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('hash-input').addEventListener('keydown', e => {
    if (e.key === 'Enter') handleHash();
  });
});
