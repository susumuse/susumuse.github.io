#!/usr/bin/env node
// StatiCrypt方式のパスワード保護ページ生成ツール
// 使い方: node tools/make-protected.mjs <元のHTML> <出力先HTML>
// パスワードは実行時に入力する（引数・ファイルには残さない）。
// 方式: PBKDF2-SHA256 (210,000回) で鍵を作り、AES-256-GCM で本文を暗号化。
// 復号はブラウザの WebCrypto で行うため、サーバー側の認証は不要。
import { pbkdf2Sync, randomBytes, createCipheriv } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { createInterface } from 'node:readline';

const [src, dst] = process.argv.slice(2);
if (!src || !dst) {
  console.error('usage: node tools/make-protected.mjs <src.html> <dst.html>');
  process.exit(1);
}

let pw = process.env.PROTECTED_PW || '';
if (!pw) {
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  const ask = (q) => new Promise((res) => rl.question(q, res));
  pw = await ask('パスワードを設定してください: ');
  const pw2 = await ask('もう一度入力してください: ');
  rl.close();
  if (!pw || pw !== pw2) {
    console.error('パスワードが空、または一致しません。中止します。');
    process.exit(1);
  }
}

const plain = readFileSync(src, 'utf8');
const salt = randomBytes(16);
const iv = randomBytes(12);
const key = pbkdf2Sync(Buffer.from(pw, 'utf8'), salt, 210000, 32, 'sha256');
const cipher = createCipheriv('aes-256-gcm', key, iv);
const enc = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
const payload = Buffer.concat([enc, cipher.getAuthTag()]).toString('base64');

const html = `<!DOCTYPE html>
<html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>パスワード保護ページ</title>
<style>
body{margin:0;font-family:-apple-system,"Hiragino Sans","Noto Sans JP",sans-serif;background:#101623;color:#e8ecf4;display:flex;align-items:center;justify-content:center;min-height:100vh;padding:20px;box-sizing:border-box}
.box{background:#171e2e;border:1px solid #2a3550;border-radius:16px;padding:28px 26px;max-width:420px;width:100%}
h1{font-size:17px;margin:0 0 8px}p{font-size:13px;color:#9aa7bd;line-height:1.7;margin:0 0 14px}
input{width:100%;box-sizing:border-box;padding:11px 12px;border-radius:9px;border:1px solid #2a3550;background:#0f1420;color:#e8ecf4;font-size:15px;margin-bottom:10px}
button{width:100%;padding:12px;border:0;border-radius:9px;background:#5ea8f0;color:#0f1420;font-weight:800;font-size:15px;cursor:pointer}
.err{color:#ef7d9b;font-size:12.5px;min-height:1.4em;margin-top:8px}
</style></head><body>
<div class="box" id="box">
<h1>パスワードが必要です</h1>
<p>このページはパスワードで保護されています（サンプル／コンセプト版）。</p>
<input id="pw" type="password" autocomplete="current-password" placeholder="パスワード">
<button id="go">開く</button>
<div class="err" id="err"></div>
</div>
<script>
const SALT = Uint8Array.from(atob("${salt.toString('base64')}", c => c.charCodeAt(0));
const IV = Uint8Array.from(atob("${iv.toString('base64')}", c => c.charCodeAt(0));
const DATA = "${payload}";
async function unlock() {
  const pw = document.getElementById('pw').value;
  const err = document.getElementById('err');
  err.textContent = '';
  try {
    const km = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: SALT, iterations: 210000, hash: 'SHA-256' },
      km, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    const raw = Uint8Array.from(atob(DATA), c => c.charCodeAt(0));
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: IV }, key, raw);
    const html = new TextDecoder().decode(plain);
    document.open(); document.write(html); document.close();
  } catch (e) {
    err.textContent = 'パスワードが違います。';
  }
}
document.getElementById('go').addEventListener('click', unlock);
document.getElementById('pw').addEventListener('keydown', e => { if (e.key === 'Enter') unlock(); });
</script>
</body></html>
`;
writeFileSync(dst, html);
console.log(`生成しました: ${dst} (${html.length} bytes)`);
