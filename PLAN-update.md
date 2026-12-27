# PLAN-update — Migrasi ke Node.js 26 LTS, Dependency Latest, Nuxt 4, dan Zero Vulnerability

Status awal: commit Neon migration `6e9c489` sudah di-push ke `origin/master`.

## Tujuan

- Runtime memakai **Node.js 26 LTS terbaru** (`26.15.x`).
- Semua dependency direct memakai versi **latest** yang kompatibel.
- **Nuxt 3 → Nuxt 4.7.1** (breaking changes ditangani).
- `npm audit` = **0 vulnerabilities** (termasuk dev dependencies).
- Fresh install, test, typecheck, build, Docker, dan E2E Neon semuanya lulus.

## Temuan Awal

- Lokal: Node `24.21.0`, npm `11.19.0`.
- Node latest LTS saat ini: **26.15.1** (`Lithium`), npm `11.21.3`.
- `Dockerfile` dan `netlify.toml` masih pin Node 22.
- `npm audit` saat ini: **52 vulnerabilities** (2 low, 24 moderate, 19 high, 7 critical).
  - Banyak dari Nuxt 3.21.2 / Vite 7.3.1 / esbuild / sharp 0.33.5 / Vitest 4.1.10 / vue-tsc 2.2.12.
- npm 11 memblokir dependency install scripts secara default:
  - `@parcel/watcher@2.5.6`
  - `esbuild@0.27.4`
  - `sharp@0.33.5`

## Target Versi

| Package | Current | Target |
|---|---:|---:|
| Node.js | 24.21.0 (pin 22) | 26.15.x LTS |
| npm | 11.19.0 | 11.21.x |
| nuxt | 3.21.2 | 4.7.1 |
| vue | 3.5.40 | 3.5.48 |
| vue-router | 4.6.4 | 5.7.7 |
| @nuxt/test-utils | 4.1.0 | 4.5.0 |
| vitest | 4.1.10 | 5.1.2 |
| @vitest/coverage-v8 | 4.1.10 | 5.1.2 |
| vue-tsc | 2.2.12 | 3.4.5 |
| typescript | 5.9.3 | 7.1.2 |
| sharp | 0.33.5 | 0.35.6 |
| tailwindcss | 4.2.1 | 4.3.5 |
| @tailwindcss/vite | 4.2.1 | 4.3.5 |
| drand-client | 1.2.5 | 1.4.2 |
| html5-qrcode | 2.3.8 | 2.3.9 |
| tsx | 4.21.0 | 4.23.16 |
| @iconify/vue | 5.0.0 | 5.0.6 |
| @iconify-json/lucide | 1.2.103 | 1.2.169 |

## Rencana Eksekusi

### 1. Upgrade Runtime ke Node 26 LTS

- `Dockerfile`: `node:22-alpine` → `node:26-alpine` (builder + runner).
- `netlify.toml`: `NODE_VERSION = "22"` → `"26"`.
- Tambah `.nvmrc` berisi `26`.
- `package.json`: tambah `engines.node` (`>=26.0.0`) dan `engines.npm` (`>=11`).
- Update `README.md`: requirement Node.js ≥ 26.

### 2. Upgrade Dependency ke Latest

- Install Nuxt `4.7.1`, Vue `3.5.48`, vue-router `5.7.7`.
- Upgrade dev tooling: `@nuxt/test-utils@4.5.0`, `vitest@5.1.2`, `@vitest/coverage-v8@5.1.2`, `vue-tsc@3.4.5`, `typescript@7.1.2`, `tsx@4.23.16`.
- Upgrade runtime deps: `sharp@0.35.6`, Tailwind `4.3.5`, iconify, html5-qrcode, drand-client.
- Regenerate `package-lock.json`.

### 3. Tangani Breaking Changes Nuxt 4 / Vite 8

- Proyek sudah memakai struktur `app/` + `shared/`, jadi migrasi struktural minim.
- Hapus `future.compatibilityVersion: 4` dari `nuxt.config.ts` (sudah default di Nuxt 4).
- Review `nitro.experimental.asyncContext`; hapus jika obsolete atau bermasalah dengan Nitro/Nuxt 4.
- Sesuaikan `vitest.config.ts` dan test HTTP terhadap Vitest 5 / `@nuxt/test-utils` 4.5.
- Perbaiki error typecheck akibat TypeScript 7 / vue-tsc 3.
- Verifikasi Tailwind Vite plugin kompatibel dengan Vite 8/Rolldown.
- Review API `drand-client` 1.4.2 dan `sharp` 0.35.6; test unit terkait harus tetap lulus.

### 4. Bereskan Vulnerability sampai `npm audit` = 0

- Upgrade seluruh direct dependency terlebih dahulu.
- Jalankan `npm audit`; perbaiki sisa advisory transitive lewat upgrade upstream.
- Jika ada pin upstream yang menahan versi rentan, gunakan `overrides` seminimal mungkin ke versi patched, lalu verifikasi penuh.
- Jangan menyembunyikan advisory dengan flag audit; target akhir `npm audit --audit-level=low` = `found 0 vulnerabilities`.

### 5. Tangani npm 11 `install-scripts`

- Review dan approve script yang diperlukan (`sharp`, `esbuild`, `@parcel/watcher` bila perlu) lewat `allowScripts` di `package.json` atau flag eksplisit di Dockerfile.
- Validasi fresh `npm ci` di Node 26 sampai tidak ada script penting yang ter-skip dan `sharp`/`esbuild` berfungsi.

### 6. Node 26 Breaking Changes Audit

- Node 26 menghapus/mengubah:
  - `crypto` DEP0182 → EOL (implicitly shortened GCM tags)
  - `http.Server.prototype.writeHeader()` dihapus
  - legacy `_stream_*` dihapus
  - `module.register()` runtime-deprecated
  - `--experimental-transform-types` dihapus
- Audit kode aplikasi: tidak memakai API tersebut; verifikasi dependency lewat test, build, dan E2E.
- Jalankan test/build/E2E dengan `NODE_OPTIONS=--trace-deprecation` untuk mendeteksi warning dari kode aplikasi.

### 7. Verifikasi Wajib

1. Fresh `npm ci` di Node 26.
2. `npm audit --audit-level=low` → 0 vulnerabilities.
3. `npm test` → seluruh test lulus.
4. `npm run typecheck` → bersih.
5. `npm run build` → sukses.
6. `npm run db:migrate` di Node 26 (schema idempotent).
7. Build & run Docker `node:26-alpine`; smoke test `/api/keys` dan pastikan sharp/crypto berjalan di Alpine/musl.
8. Jalankan ulang E2E Neon lengkap:
   - keys: create/list/export/default/import/delete
   - issuer generate
   - `/r/:id` redirect + token
   - verify authentic
   - replay blocked
   - scan logs
   - verify-document
   - verify-image
9. Cek `--trace-deprecation` tidak menunjukkan warning dari kode aplikasi.
10. Update `README.md` dan dokumentasi terkait.

## Kriteria Selesai

- Docker, Netlify, `.nvmrc`, `engines`, dan docs konsisten di Node 26.
- Nuxt 4.7.1 dan seluruh dependency latest terpasang.
- `npm audit` = 0 vulnerabilities.
- Fresh install, test, typecheck, build, Docker smoke test, dan E2E Neon lulus.
- Tidak ada perubahan perilaku produk; fitur keamanan (key management, QR issuance, replay protection, clone detection, scan logs, document/image verification) tetap berjalan.

## Status Eksekusi (2026-12-27)

### Selesai
- Runtime: Node.js `v26.15.1`, npm `11.21.3`.
- Pin runtime: `Dockerfile` (`node:26-alpine`), `netlify.toml` (`NODE_VERSION = "26"`), `.nvmrc` (`26`), `package.json` `engines` (`node >=26.0.0`, `npm >=11.0.0`), `README.md`.
- Dependency terpasang:
  - Nuxt `4.7.1`, Nitro `2.14.0`, Vite `8.4.6`, Vue `3.5.48`, vue-router `5.7.7`
  - Vitest `5.1.2`, `@vitest/coverage-v8` `5.1.2`, `@nuxt/test-utils` `4.5.0`, `vue-tsc` `3.4.5`, `tsx` `4.23.16`
  - Sharp `0.35.6`, Tailwind `4.3.5`, `@iconify/vue` `5.0.6`, `drand-client` `1.4.2`, `html5-qrcode` `2.3.9`
  - TypeScript `6.0.3` (penyimpangan dari target `7.1.2`: `vue-tsc@3.4.5` belum kompatibel dengan exports TypeScript 7 `./lib/tsc`; `6.0.3` adalah versi latest yang lolos typecheck)
- Vulnerability: `npm audit --audit-level=low` → **0 vulnerabilities** (sebelumnya 52).
  - `overrides`: `readdir-glob@^4.0.1` dan `tar@^8.2.2` untuk menutup advisory transitive.
- npm 11 install scripts: `allowScripts.esbuild@0.28.2 = true`; `npm install-scripts ls` → tidak ada unreviewed script; `sharp`/`esbuild` berfungsi.
- Nuxt 4 cleanup: `future.compatibilityVersion` dihapus; `nitro.experimental.asyncContext` dipertahankan karena Nitro `2.14.0` masih memerlukannya untuk fitur tersebut.
- Docker: `.dockerignore` ditambahkan agar `node_modules`/`.env`/output lokal tidak menimpa dependency musl di build stage.
- Audit Node 26: tidak ada pemakaian API yang dihapus/deprecated (`writeHeader`, legacy `_stream_*`, `url.parse`, `SlowBuffer`, `tls.createSecurePair`, `module.register`, `--experimental-transform-types`) di kode aplikasi; test/build/E2E dengan `--trace-deprecation` tidak memunculkan warning dari kode aplikasi.

### Verifikasi
- `npm ci` (Node 26) → sukses, `found 0 vulnerabilities`.
- `npm run typecheck` → sukses.
- `npm test` → **20 files passed | 1 skipped, 132 tests passed | 1 skipped** pada baseline commit upgrade (dengan perubahan security yang berjalan paralel di working tree: **26 passed | 1 skipped, 183 passed | 1 skipped**).
- `npm run build` → sukses (`Build complete`); tersisa warning internal Nuxt 4.7 (`css.devSourcemap` deprecated di Vite 8) dan chunk size, bukan dari kode aplikasi.
- `npm run db:migrate` → `Applying 30 statements... Schema applied successfully.`
- E2E Neon host (Node 26) → `ALL NEON E2E CHECKS PASSED`.
- Docker build `node:26-alpine` → sukses; container `node -v` → `v26.15.1`; E2E Neon di dalam container (termasuk `verify-image`/sharp musl) → `ALL NEON E2E CHECKS PASSED`.
