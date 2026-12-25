# Task Management API

REST API untuk manajemen task yang dibangun dengan Rust, Axum, Tokio, dan
PostgreSQL (SQLx).

- **Phase 1** menyiapkan fondasi HTTP server.
- **Phase 2** menambahkan koneksi database, migration, application state, dan
  health check database.
- **Phase 3** menambahkan User Management CRUD (`models`, `dto`, `validation`,
  `repositories`, `services`, `handlers`, `routes`).
- **Phase 4** menambahkan registrasi, login, password hashing Argon2id, JWT
  HS256, extractor autentikasi Axum, role `user`/`admin`, authorization
  berbasis pemilik akun dan role, serta endpoint `GET /api/v1/auth/me`.
  Endpoint user management sekarang dilindungi dan seluruh akun lama tetap
  aman dengan role default `user`.
- **Phase 5** menambahkan Task Management CRUD (`/api/v1/tasks`) dengan
  autentikasi wajib, ownership ketat per pemilik task (termasuk untuk admin),
  enum status `pending`/`in_progress`/`completed`, validasi input, serta
  response DTO yang aman.
- **Phase 6** memperluas `GET /api/v1/tasks` dengan pagination, filter status,
  pencarian judul case-insensitive, filter rentang `due_date`, sorting dengan
  allowlist, dan kombinasi seluruh parameter. Response list sekarang memakai
  struktur `data.items` + `data.pagination`.
- **Phase 7** melakukan audit akhir, regression testing, security review,
  dokumentasi API/deployment, dan finalisasi project tanpa menambah fitur
  produk baru.
- **Phase 8.2** menambahkan rate limiting in-process per peer IP untuk login
  dan registrasi, batas konkurensi Argon2 berbasis semaphore, serta validasi
  panjang maksimum password login yang konsisten dengan registrasi.

## Prasyarat

- Rust stable (edition 2024) — cek dengan `rustc --version`
- Cargo
- PostgreSQL 16 (bisa lokal atau via Docker)
- curl (untuk verifikasi manual)

## Struktur Project

```text
task-management-api/
├── Cargo.toml
├── Cargo.lock
├── .env.example
├── .gitignore
├── README.md
├── migrations/
│   ├── 20261220152500_create_users_table.sql
│   ├── 20261220152501_create_tasks_table.sql
│   └── 20261224090000_add_role_to_users.sql
├── src/
│   ├── main.rs                    # entry point: dotenv, tracing, config, JWT, DB, server
│   ├── lib.rs                     # mendeklarasikan modul aplikasi
│   ├── config/mod.rs              # konfigurasi env + validasi JWT/rate limit + Debug teredaksi
│   ├── db/mod.rs                  # PgPool, batas koneksi/timeout, migrations
│   ├── state/mod.rs               # AppState: PgPool + service + limiter auth
│   ├── routes/mod.rs              # definisi router Axum + middleware rate limit auth
│   ├── auth/
│   │   ├── mod.rs                 # AuthenticatedUser identity
│   │   ├── password.rs            # Argon2id hash/verify + limiter konkurensi
│   │   └── jwt.rs                 # Claims type-safe, issue/decode HS256
│   ├── middleware/
│   │   ├── mod.rs
│   │   ├── auth.rs                # extractor FromRequestParts: Bearer token
│   │   └── rate_limit.rs          # rate limiter in-process per peer IP
│   ├── handlers/
│   │   ├── mod.rs                 # handler root, health, fallback
│   │   ├── auth.rs                # register, login, me
│   │   ├── tasks.rs               # handler HTTP task CRUD (owner-only)
│   │   └── users.rs               # handler HTTP user CRUD (terlindungi)
│   ├── models/
│   │   ├── mod.rs
│   │   ├── task.rs                # Task row + TaskStatus enum
│   │   └── user.rs                # User row + Role enum (user/admin)
│   ├── dto/
│   │   ├── mod.rs
│   │   ├── auth.rs                # RegisterRequest, LoginRequest, LoginResponse, AuthUserResponse
│   │   ├── task.rs                # DTO task CRUD + query/pagination response
│   │   └── user.rs                # CreateUserRequest, UpdateUserRequest, UserResponse
│   ├── validation/mod.rs          # validasi name/email/password/task/filter task
│   ├── repositories/
│   │   ├── mod.rs
│   │   ├── task_repository.rs     # query SQLx untuk tabel tasks (selalu filter user_id)
│   │   └── user_repository.rs     # query SQLx untuk tabel users
│   ├── services/
│   │   ├── mod.rs
│   │   ├── auth_service.rs        # register/login/authenticate + active account check
│   │   ├── task_service.rs        # business logic task + ownership
│   │   └── user_service.rs        # business logic user + authorization + placeholder
│   ├── errors/mod.rs              # AppError + IntoResponse (400/401/403/404/409/500/503)
│   └── utils/mod.rs               # ApiResponse<T> envelope
└── tests/
    └── api.rs                     # integration test Phase 1–6
```

## Instalasi

Prasyarat utama adalah Rust toolchain (edition 2024), PostgreSQL 16, dan
`curl`. Dari direktori project, bangun binary dengan:

```bash
cargo build
```

Dependency diunduh otomatis oleh Cargo berdasarkan `Cargo.toml`/`Cargo.lock`.
Tidak ada langkah build frontend atau tool tambahan di luar Rust/PostgreSQL.

## Konfigurasi

Salin `.env.example` menjadi `.env` lalu isi kredensial PostgreSQL lokal dan
`JWT_SECRET` yang kuat:

```bash
cp .env.example .env
# Generate secret lokal (jangan commit .env):
openssl rand -base64 48
```

| Variable            | Default               | Keterangan                                   |
|---------------------|-----------------------|----------------------------------------------|
| `APP_NAME`          | `task-management-api` | Nama aplikasi                                |
| `APP_HOST`          | `127.0.0.1`           | Host untuk bind server                       |
| `APP_PORT`          | `3000`                | Port HTTP server                             |
| `RUST_LOG`          | `info`                | Filter log tracing                           |
| `DATABASE_URL`      | (wajib)               | Connection string PostgreSQL development     |
| `TEST_DATABASE_URL` | (wajib untuk test)    | Connection string database test terpisah     |
| `JWT_SECRET`        | (wajib)               | Secret HS256; minimal 32 byte, minimal 12 byte unik, bukan placeholder |
| `JWT_EXPIRATION`    | `3600`                | Umur access token dalam detik (1–3600)        |
| `AUTH_LOGIN_RATE_LIMIT_MAX` | `10`         | Maksimum request login per IP per window      |
| `AUTH_LOGIN_RATE_LIMIT_WINDOW_SECS` | `60` | Panjang window rate limit login (detik)      |
| `AUTH_REGISTER_RATE_LIMIT_MAX` | `10`      | Maksimum request registrasi per IP per window |
| `AUTH_REGISTER_RATE_LIMIT_WINDOW_SECS` | `600` | Panjang window rate limit registrasi (detik) |
| `AUTH_ARGON2_MAX_CONCURRENCY` | `2`        | Maksimum operasi Argon2 bersamaan per proses |

Aturan startup untuk JWT:

- Aplikasi **gagal startup** jika `JWT_SECRET` tidak ada, kurang dari 32 byte,
  terlalu sedikit byte unik (kurang dari 12), atau masih berupa placeholder.
  Validasi ini adalah **guard sederhana**, bukan pengukuran entropy
  kriptografis. Secret production wajib dibuat dengan CSPRNG atau diambil dari
  secret manager (misalnya `openssl rand -base64 48`).
- `JWT_EXPIRATION` harus angka bulat 1 sampai 3600 detik; default `3600` jika
  tidak diisi. Nilai kosong, non-numeric, negatif, desimal, overflow,
  non-Unicode, `0`, atau di atas `3600` membuat aplikasi gagal startup.

Aturan startup untuk proteksi autentikasi:

- Semua variabel `AUTH_*` di atas opsional dan memakai default development
  yang tercantum jika tidak diisi.
- Nilai harus integer positif; nilai nol, negatif, atau tidak valid membuat
  startup gagal sebelum server bind.
- Semua variabel tersebut hanya berisi angka batas, bukan secret.
- Secret tidak pernah dicetak di log atau output `Debug` (`Config`,
  `JwtConfig`, dan `JwtService` meredaksinya menjadi `<redacted>`).
- `.env` sudah masuk ke `.gitignore`; jangan pernah commit secret ke repository.
  `.env.example` hanya berisi placeholder `JWT_SECRET=change_me` yang sengaja
  ditolak saat startup sampai diganti.

## Database Setup dan Migration

Aplikasi membutuhkan dua database bila integration test dijalankan:

- `DATABASE_URL`: database development/aplikasi.
- `TEST_DATABASE_URL`: database terpisah khusus test. Jangan arahkan ke
  database development karena test membuat dan menghapus data.

Contoh menjalankan PostgreSQL development + test dengan Docker:

```bash
docker run -d --name task-management-db \
  -e POSTGRES_USER=task_api \
  -e POSTGRES_PASSWORD=your_dev_password \
  -e POSTGRES_DB=task_management \
  -p 127.0.0.1:5434:5432 \
  postgres:16-alpine

docker exec task-management-db psql -U task_api -d task_management \
  -c "CREATE DATABASE task_management_test;"
```

**Migration:**

```bash
cargo run
```

Saat startup, `sqlx::migrate!("./migrations")` menjalankan migration yang
tertanam di binary ke database `DATABASE_URL`. SQLx mencatat migration di
tabel `_sqlx_migrations` dan mengambil lock sehingga aman untuk beberapa
instance. Tidak ada perintah migration terpisah yang wajib dijalankan manual;
cukup pastikan user database memiliki izin membuat/mengubah tabel. Daftar
migration saat ini:

- `20261220152500_create_users_table.sql`
- `20261220152501_create_tasks_table.sql`
- `20261224090000_add_role_to_users.sql`

## Menjalankan

```bash
cargo run
```

Saat startup, aplikasi memuat dan memvalidasi konfigurasi (termasuk JWT),
membuat `PgPool`, menjalankan migration yang tertunda (dari folder
`migrations/` yang di-embed ke binary), lalu mendengarkan di
`http://127.0.0.1:3000` secara default.

## Format Response

Semua response JSON memakai envelope `ApiResponse`:

```json
{
  "success": true,
  "message": "User created successfully",
  "data": {
    "id": 1,
    "name": "Alice",
    "email": "alice@example.com",
    "role": "user",
    "created_at": "2026-12-24T10:00:00Z",
    "updated_at": "2026-12-24T10:00:00Z"
  }
}
```

Response error tidak memiliki field `data`:

```json
{
  "success": false,
  "message": "Email already exists"
}
```

`password_hash` tidak pernah ada pada request DTO maupun response DTO.
Field `password_hash` atau `role` pada request DTO ditolak sebagai input tidak
valid (`deny_unknown_fields`). Password plaintext dan token JWT juga tidak
pernah dimasukkan ke log.

### Status HTTP

| Kode | Arti |
|------|------|
| `400 Bad Request` | Input tidak valid, JSON rusak, field asing, id bukan angka |
| `401 Unauthorized` | Token tidak ada/malformed/invalid/kedaluwarsa/akun sudah dihapus, atau kredensial login salah |
| `403 Forbidden` | Terautentikasi tetapi tidak punya izin (misalnya user biasa mengakses akun lain atau daftar user) |
| `404 Not Found` | Resource/route tidak ditemukan |
| `409 Conflict` | Email sudah digunakan |
| `429 Too Many Requests` | Batas rate limit login atau registrasi terlampaui; sertakan `Retry-After` |
| `500 Internal Server Error` | Kegagalan internal; detail hanya di log server |
| `503 Service Unavailable` | Health check database gagal |

## Authentication

### `POST /api/v1/auth/register`

Registrasi publik. Body wajib berisi `name`, `email`, dan `password`.
`role` selalu dipaksa `user`; client tidak boleh mengirim `role` atau
`password_hash`.

Kebijakan password: 8–128 karakter, mengandung huruf kecil, huruf besar,
angka, dan karakter khusus. Password di-hash dengan **Argon2id** dan salt acak
per akun.

```bash
curl -i -X POST http://127.0.0.1:3000/api/v1/auth/register \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "Noval",
    "email": "noval@example.com",
    "password": "StrongPassword123!"
  }'
```

Response `201 Created`:

```json
{
  "success": true,
  "message": "User registered successfully",
  "data": {
    "id": 1,
    "name": "Noval",
    "email": "noval@example.com",
    "role": "user"
  }
}
```

Status lain:

- `400 Bad Request` — name kosong, format email salah, password lemah, field
  asing (`role`, `password_hash`), atau JSON tidak valid.
- `409 Conflict` — email sudah terdaftar (email dinormalisasi lowercase).
- `429 Too Many Requests` — batas rate limit registrasi terlampaui; body
  memakai envelope error yang sama dan `Retry-After` berisi perkiraan detik.
- `500 Internal Server Error` — kegagalan internal.

### `POST /api/v1/auth/login`

Verifikasi kredensial dengan Argon2 dan mengembalikan access token JWT HS256.

```bash
curl -i -X POST http://127.0.0.1:3000/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{
    "email": "noval@example.com",
    "password": "StrongPassword123!"
  }'
```

Response `200 OK`:

```json
{
  "success": true,
  "message": "Login successful",
  "data": {
    "token": "JWT_TOKEN",
    "token_type": "Bearer",
    "expires_in": 3600,
    "user": {
      "id": 1,
      "name": "Noval",
      "email": "noval@example.com",
      "role": "user"
    }
  }
}
```

- Email tidak ditemukan, password salah, atau akun placeholder semuanya
  mengembalikan `401 Unauthorized` dengan pesan generik yang sama:
  `Invalid email or password`.
- Login wajib mengirim password tidak kosong dan maksimum 128 karakter
  (**Unicode scalar values**, sama dengan batas registrasi). Pelanggaran
  dikembalikan sebagai `400 Bad Request` (`Password is required` atau
  `Password must not exceed 128 characters`) sebelum query database dan
  sebelum Argon2 dijalankan, sehingga perilakunya sama untuk email terdaftar
  maupun tidak terdaftar. Login tidak menerapkan aturan kekuatan password
  registrasi.
- `429 Too Many Requests` — batas rate limit login terlampaui; body memakai
  envelope error yang sama dan `Retry-After` berisi perkiraan detik.
- JWT menggunakan algoritma eksplisit HS256 dengan claims wajib `exp`, `sub`,
  `iss` (`task-management-api`), `aud` (`task-management-api-clients`), dan
  `iat`. `exp`, `sub`, `iss`, dan `aud` diperiksa oleh validator library;
  `iat` juga wajib karena field non-optional pada tipe `Claims` aplikasi.
- Lifetime token minimum 1 detik dan maksimum 3600 detik, dengan default
  `JWT_EXPIRATION=3600`. Decoder menolak token bila `exp <= iat` atau
  `exp - iat > 3600`; `leeway` disetel ke `0`. Signature, header algoritma,
  issuer, audience, subject, dan waktu token divalidasi.
- `iat` tidak boleh berada di masa depan (`iat > now` ditolak). Karena
  `leeway=0`, tidak ada toleransi clock skew: jam server wajib tersinkronisasi
  (misalnya dengan NTP), terutama pada deployment multi-instance.
- Perilaku batas waktu `exp` mengikuti library: token ditolak bila
  `exp < now`, tetapi pada detik yang sama dengan `exp` (`exp == now`) token
  masih diterima dan baru ditolak setelah waktu melewatinya. Dengan resolusi
  timestamp detik, validitas efektif dapat mencapai sekitar 1 detik setelah
  nilai `exp`.

### `GET /api/v1/auth/me`

Membutuhkan header `Authorization: Bearer <token>`. Mengembalikan data akun
yang sedang login (tanpa `password_hash`).

```bash
curl -i http://127.0.0.1:3000/api/v1/auth/me \
  -H 'Authorization: Bearer JWT_TOKEN'
```

Response `200 OK`:

```json
{
  "success": true,
  "message": "Authenticated user",
  "data": {
    "id": 1,
    "name": "Noval",
    "email": "noval@example.com",
    "role": "user"
  }
}
```

Alur autentikasi singkat:

1. `POST /api/v1/auth/register` memvalidasi input, meng-hash password dengan
   Argon2id di blocking pool Tokio, lalu menyimpan user dengan role `user`.
2. `POST /api/v1/auth/login` memverifikasi password dan menerbitkan JWT HS256
   dengan `sub`, `iat`, `exp`, `iss`, dan `aud`.
3. Client mengirim token pada header `Authorization: Bearer <token>`.
4. Extractor `AuthenticatedUser` memvalidasi header dan JWT, lalu mengambil
   baris akun aktif dari database sebelum handler dijalankan.

Extractor autentikasi memvalidasi JWT terlebih dahulu lalu mengambil baris
akun aktif dari database dalam satu query. Dengan demikian:

- Akun yang sudah dihapus tidak bisa lagi memakai token lamanya (`401`).
- Perubahan role di database langsung berlaku pada request berikutnya.
- Request tanpa token, header malformed, token invalid, atau token kedaluwarsa
  ditolak dengan `401` sebelum handler dijalankan.

### Rate limiting dan proteksi resource autentikasi

Rate limiting berlaku **hanya** untuk `POST /api/v1/auth/login` dan
`POST /api/v1/auth/register`; endpoint lain tidak memakai bucket tersebut.
Masing-masing endpoint memiliki counter terpisah.

- **Algoritma limiter:** fixed window in-process per alamat IP peer, dengan
  default development login **10 request / 60 detik** dan registrasi
  **10 request / 600 detik** per IP. Nilai dapat diatur lewat variabel
  `AUTH_LOGIN_RATE_LIMIT_*` dan `AUTH_REGISTER_RATE_LIMIT_*` di atas.
- **Cakupan:** limiter disimpan di memori proses. Restart aplikasi mereset
  seluruh counter, dan beberapa instance aplikasi **tidak** berbagi counter.
  Limiter ini bukan pengganti rate limiting terdistribusi di reverse proxy,
  load balancer, atau WAF.
- **Identitas client:** limiter memakai alamat peer TCP dari Axum
  `ConnectInfo<SocketAddr>`. Header `X-Forwarded-For`, `X-Real-IP`, dan
  `Forwarded` dari caller tidak dipercaya dan tidak memengaruhi bucket. Jika
  connect info tidak tersedia, request memakai satu bucket fallback bersama
  (bukan membuat key dari header).
- **Batas memori:** setiap limiter menyimpan maksimum 10.000 entry IP.
  Entry kedaluwarsa dibersihkan saat pengecekan periodik atau saat kapasitas
  penuh. Jika kapasitas masih penuh dengan entry aktif, **IP baru ditolak
  fail-closed** dengan `429`; entry IP aktif tidak pernah di-evict demi
  menerima IP baru dan counter IP lama tidak berubah. `Retry-After` untuk
  penolakan ini mengacu pada sisa window paling dekat yang akan berakhir.
- **Response:** request yang melewati batas (baik karena kuota IP habis maupun
  karena kapasitas entry penuh untuk IP baru) mendapat `429 Too Many Requests`,
  message generik `Too many requests. Please try again later.`, envelope
  `ApiResponse` yang sama (`success: false`, tanpa `data`), dan header
  `Retry-After` dalam detik. Setelah jendela berakhir, request normal kembali
  diterima. Fixed window dapat meloloskan burst di sekitar batas jendela;
  pilih batas dan window production dengan mempertimbangkan hal ini.
- **Konkurensi Argon2:** semua hashing registrasi, verifikasi login, dan dummy
  verification untuk akun tidak dikenal/placeholder melewati satu
  `tokio::sync::Semaphore` bersama dengan default maksimum **2 operasi
  bersamaan per proses** (`AUTH_ARGON2_MAX_CONCURRENCY`). Permit dipegang
  sampai pekerjaan `spawn_blocking` benar-benar selesai, termasuk jika future
  caller dibatalkan. Parameter Argon2id tidak diubah.
- **Karakteristik development:** default di atas cukup longgar untuk alur
  manual dan test, tetapi tidak dimaksudkan sebagai batas production tanpa
  kalibrasi. Untuk production, pilih batas berdasarkan traffic normal,
  kapasitas CPU/memory, dan lakukan proteksi utama di edge/reverse proxy.

Contoh response `429`:

```json
{
  "success": false,
  "message": "Too many requests. Please try again later."
}
```

Header contoh: `Retry-After: 58`.

## Authorization dan Role

Migration baru menambahkan kolom `users.role` (`VARCHAR(20)`, `NOT NULL`,
default `'user'`) dengan constraint database
`CHECK (role IN ('user', 'admin'))`. Migration tidak mengubah migration lama
dan mempertahankan seluruh baris user yang sudah ada dengan role `user`.

Kebijakan akses endpoint `/api/v1/users` (semua membutuhkan Bearer token):

| Endpoint | User biasa | Admin |
|----------|------------|-------|
| `GET /api/v1/users` | `403` | Diizinkan |
| `POST /api/v1/users` | `403` | Diizinkan |
| `GET /api/v1/users/{id}` | Akun sendiri saja | Semua akun |
| `PUT /api/v1/users/{id}` | Akun sendiri saja | Semua akun |
| `DELETE /api/v1/users/{id}` | Akun sendiri saja | Semua akun |

- Mengakses atau memodifikasi akun orang lain sebagai user biasa menghasilkan
  `403 Forbidden` secara konsisten (tanpa membocorkan apakah ID tersebut ada).
- `PUT` hanya mengubah `name` dan `email`; `role` dan `password_hash` tidak
  pernah diubah. Mengirim field `role` pada body ditolak `400`.
- Tidak ada endpoint publik untuk mempromosikan admin.
- Tidak ada akun admin default dengan password bawaan.

### Promosi admin manual (SQL)

Promosi dilakukan langsung oleh operator database:

```sql
UPDATE users
SET role = 'admin'
WHERE email = 'admin@example.com';
```

Setelah itu user tersebut login ulang (atau memakai token yang masih berlaku)
dan request berikutnya akan membaca role `admin` dari database.

### Catatan akun yang dibuat admin

`POST /api/v1/users` tetap memakai mekanisme placeholder password Phase 3:

```text
!disabled-account:no-password-set
```

Placeholder ini bukan hash Argon2id yang valid dan ditolak oleh verifier,
sehingga akun yang dibuat melalui endpoint administratif tidak dapat login
sampai mekanisme pengaturan password yang aman tersedia di masa mendatang.

## Endpoint User Management (Terlindungi)

Semua endpoint berikut membutuhkan `Authorization: Bearer <token>`.

### `POST /api/v1/users`

Admin-only. Membuat akun dengan placeholder password dan role `user`.

```bash
curl -i -X POST http://127.0.0.1:3000/api/v1/users \
  -H 'Authorization: Bearer ADMIN_JWT_TOKEN' \
  -H 'Content-Type: application/json' \
  -d '{"name":"Alice","email":"alice@example.com"}'
```

Status: `201` sukses; `400` input tidak valid/field asing; `401` tidak
terautentikasi; `403` bukan admin; `409` email duplikat.

### `GET /api/v1/users`

Admin-only. Mengembalikan seluruh user (urut berdasarkan `id`).

```bash
curl -i http://127.0.0.1:3000/api/v1/users \
  -H 'Authorization: Bearer ADMIN_JWT_TOKEN'
```

### `GET /api/v1/users/{id}`

User biasa hanya boleh membaca akunnya sendiri; admin boleh semua akun.

```bash
curl -i http://127.0.0.1:3000/api/v1/users/1 \
  -H 'Authorization: Bearer JWT_TOKEN'
```

Status: `200` ditemukan; `400` id bukan angka; `401` tidak terautentikasi;
`403` akun orang lain; `404` tidak ada (untuk admin).

### `PUT /api/v1/users/{id}`

Mengganti `name` dan `email` pada akun sendiri (atau akun mana pun sebagai
admin). Role tidak dapat diubah lewat endpoint ini.

```bash
curl -i -X PUT http://127.0.0.1:3000/api/v1/users/1 \
  -H 'Authorization: Bearer JWT_TOKEN' \
  -H 'Content-Type: application/json' \
  -d '{"name":"Alice Updated","email":"alice.updated@example.com"}'
```

Status: `200` berhasil; `400` input tidak valid/field asing termasuk `role`;
`401`; `403`; `404`; `409` email sudah dipakai user lain.

### `DELETE /api/v1/users/{id}`

Menghapus akun sendiri (atau akun mana pun sebagai admin). Setelah dihapus,
token lama akun tersebut ditolak `401`.

```bash
curl -i -X DELETE http://127.0.0.1:3000/api/v1/users/1 \
  -H 'Authorization: Bearer JWT_TOKEN'
```

- `204 No Content` — berhasil dihapus, body kosong tanpa `Content-Type`.
- `401` — tidak terautentikasi/akun sudah terhapus.
- `403` — mencoba menghapus akun lain sebagai user biasa.
- `404` — user tidak ada (untuk admin/akun sendiri yang sudah hilang).

Penghapusan user juga menghapus task miliknya melalui foreign key
`ON DELETE CASCADE` yang dibuat pada Phase 2.

## Ringkasan Endpoint

| Method | Path | Autentikasi | Akses |
|---|---|---|---|
| `GET` | `/` | Publik | Informasi aplikasi |
| `GET` | `/health` | Publik | Health check database |
| `POST` | `/api/v1/auth/register` | Publik | Registrasi akun role `user` |
| `POST` | `/api/v1/auth/login` | Publik | Login dan terbitkan JWT |
| `GET` | `/api/v1/auth/me` | Bearer token | Akun yang sedang login |
| `POST` | `/api/v1/users` | Bearer token | Admin-only |
| `GET` | `/api/v1/users` | Bearer token | Admin-only |
| `GET` | `/api/v1/users/{id}` | Bearer token | Akun sendiri atau admin |
| `PUT` | `/api/v1/users/{id}` | Bearer token | Akun sendiri atau admin |
| `DELETE` | `/api/v1/users/{id}` | Bearer token | Akun sendiri atau admin |
| `POST` | `/api/v1/tasks` | Bearer token | Pemilik task (dari JWT) |
| `GET` | `/api/v1/tasks` | Bearer token | Task milik sendiri saja |
| `GET` | `/api/v1/tasks/{id}` | Bearer token | Task milik sendiri saja |
| `PUT` | `/api/v1/tasks/{id}` | Bearer token | Task milik sendiri saja |
| `DELETE` | `/api/v1/tasks/{id}` | Bearer token | Task milik sendiri saja |

Semua endpoint task owner-only, termasuk untuk admin. Detail request/response
ada di bagian Authentication, User Management, dan Task Management di bawah.

## Task Management (Owner-Only)

Semua endpoint task membutuhkan `Authorization: Bearer <token>`. Operasi task
bersifat **owner-only untuk semua akun, termasuk admin**: admin tidak otomatis
bisa membaca atau mengubah task milik orang lain. Task milik user lain selalu
dibalas `404 Task not found` agar keberadaannya tidak terbocorkan.

Struktur data task (field response):

```json
{
  "id": 1,
  "user_id": 1,
  "title": "Write report",
  "description": "Finish Phase 5 docs",
  "status": "pending",
  "due_date": "2030-01-15T10:30:00Z",
  "created_at": "2026-12-24T10:00:00Z",
  "updated_at": "2026-12-24T10:00:00Z"
}
```

Status yang didukung: `pending`, `in_progress`, `completed`.

### `POST /api/v1/tasks`

Membuat task milik user yang sedang login. `user_id` selalu diambil dari JWT,
tidak pernah dari body. `title` wajib (1–255 karakter setelah trim),
`description` opsional (maksimal 5000 karakter setelah trim, kosong menjadi
`null`), `status` default `pending`, dan `due_date` opsional dalam format
RFC 3339. Field terlarang seperti `id`, `user_id`, `created_at`, dan
`updated_at` ditolak `400`.

```bash
curl -i -X POST http://127.0.0.1:3000/api/v1/tasks \
  -H 'Authorization: Bearer JWT_TOKEN' \
  -H 'Content-Type: application/json' \
  -d '{
    "title": "Write report",
    "description": "Finish Phase 5 docs",
    "status": "in_progress",
    "due_date": "2030-01-15T10:30:00Z"
  }'
```

Response `201 Created` (contoh dengan default status):

```json
{
  "success": true,
  "message": "Task created successfully",
  "data": {
    "id": 1,
    "user_id": 1,
    "title": "Write report",
    "description": "Finish Phase 5 docs",
    "status": "pending",
    "due_date": null,
    "created_at": "2026-12-24T10:00:00Z",
    "updated_at": "2026-12-24T10:00:00Z"
  }
}
```

### `GET /api/v1/tasks`

Mengembalikan task milik user yang login dalam bentuk paginasi, lengkap dengan
filtering, search, dan sorting. Semua parameter query opsional:

| Parameter | Default | Nilai valid | Keterangan |
|---|---|---|---|
| `page` | `1` | integer positif | Halaman yang diminta. `0`, negatif, atau bukan angka ditolak `400`. Page sangat besar yang membuat offset overflow juga ditolak `400`. |
| `per_page` | `10` | `1`–`100` | Jumlah item per halaman. Di atas `100` ditolak `400`. |
| `status` | tanpa filter | `pending`, `in_progress`, `completed` | Nilai lain ditolak `400`. |
| `search` | tanpa filter | teks | Pencarian substring case-insensitive pada `title` (`ILIKE`). Input di-trim; string kosong/whitespace dianggap tidak ada filter. Karakter `%`, `_`, dan `\` dicari secara literal (di-escape). |
| `sort_by` | `created_at` | `created_at`, `updated_at`, `due_date`, `title` | Nilai lain ditolak `400`. |
| `sort_order` | `desc` | `asc`, `desc` | Nilai lain ditolak `400`. |
| `due_date_from` | tanpa batas bawah | tanggal `YYYY-MM-DD` | Batas bawah inklusif mulai `00:00:00 UTC` tanggal tersebut. |
| `due_date_to` | tanpa batas atas | tanggal `YYYY-MM-DD` | Batas atas inklusif sampai akhir hari (`< 00:00:00 UTC` hari berikutnya). |

Catatan perilaku:

- `due_date_from` dan `due_date_to` dihitung dalam UTC dan inklusif. Jika
  `due_date_from` lebih besar dari `due_date_to`, request ditolak `400`.
- Saat filter tanggal dipakai, task dengan `due_date = NULL` **tidak
  disertakan**. Tanpa filter tanggal, task ber-`due_date` NULL tetap muncul.
- Sorting selalu memakai secondary order `id` dengan arah yang sama agar
  pagination stabil saat banyak task punya nilai sort sama. Untuk
  `sort_by=due_date`, task dengan `due_date = NULL` selalu diletakkan paling
  akhir (`NULLS LAST`) baik `asc` maupun `desc`.
- Parameter query yang tidak dikenal ditolak `400 Invalid query parameters`.
- Filter diterapkan sebelum `LIMIT`/`OFFSET`; `total_items` dihitung dari
  seluruh record yang cocok sebelum pagination dan `total_pages` dari
  `ceil(total_items / per_page)` (`0` jika tidak ada data).

Contoh default (semua task terbaru lebih dulu, 10 per halaman):

```bash
curl -i 'http://127.0.0.1:3000/api/v1/tasks' \
  -H 'Authorization: Bearer JWT_TOKEN'
```

Contoh kombinasi:

```bash
curl -i 'http://127.0.0.1:3000/api/v1/tasks?search=report&status=pending&due_date_from=2030-02-01&due_date_to=2030-02-28&sort_by=due_date&sort_order=asc&page=1&per_page=2' \
  -H 'Authorization: Bearer JWT_TOKEN'
```

Response `200 OK`:

```json
{
  "success": true,
  "message": "Tasks retrieved successfully",
  "data": {
    "items": [
      {
        "id": 2,
        "user_id": 1,
        "title": "Beta report",
        "description": null,
        "status": "pending",
        "due_date": "2030-02-05T10:00:00Z",
        "created_at": "2026-12-24T10:00:00Z",
        "updated_at": "2026-12-24T10:00:00Z"
      }
    ],
    "pagination": {
      "current_page": 1,
      "per_page": 2,
      "total_items": 3,
      "total_pages": 2
    }
  }
}
```

Jika tidak ada task yang cocok, `items` adalah `[]`, `total_items` `0`, dan
`total_pages` `0`. Halaman di luar jangkauan tetap `200` dengan `items: []`
dan metadata total tetap sesuai data yang cocok.

### `GET /api/v1/tasks/{id}`

Mengembalikan detail task milik user. Task yang tidak ada atau milik user lain
menghasilkan `404 Task not found`.

```bash
curl -i http://127.0.0.1:3000/api/v1/tasks/1 \
  -H 'Authorization: Bearer JWT_TOKEN'
```

### `PUT /api/v1/tasks/{id}`

Memperbarui task milik user. Semua field opsional (partial update): field yang
tidak dikirim mempertahankan nilai lama, sedangkan `description: null` atau
`due_date: null` mengosongkan field tersebut. Field yang dikirim tetap
divalidasi. `id`, `user_id`, `created_at`, dan `updated_at` tidak dapat diubah
dan ditolak `400` jika dikirim.

```bash
curl -i -X PUT http://127.0.0.1:3000/api/v1/tasks/1 \
  -H 'Authorization: Bearer JWT_TOKEN' \
  -H 'Content-Type: application/json' \
  -d '{"title":"Write final report","status":"completed"}'
```

Status: `200` berhasil; `400` input/status/tanggal/field tidak valid;
`401`; `404` task tidak ada atau milik user lain.

### `DELETE /api/v1/tasks/{id}`

Menghapus task milik user. Response sukses `204 No Content` tanpa body.

```bash
curl -i -X DELETE http://127.0.0.1:3000/api/v1/tasks/1 \
  -H 'Authorization: Bearer JWT_TOKEN'
```

Status: `204` berhasil; `401`; `404` task tidak ada atau milik user lain.
Menghapus user juga menghapus semua task-nya lewat `ON DELETE CASCADE`.

## Endpoint Publik Lain

- `GET /` — informasi aplikasi.
- `GET /health` — health check database (`200` healthy, `503` unhealthy).
- Route tidak dikenal mengembalikan `404` dengan format envelope yang sama.

## Testing

Integration test yang membutuhkan database memakai `TEST_DATABASE_URL`
(terpisah dari database development) dan menjalankan migration secara otomatis
di database test. Test tidak memakai database development dan tidak mengganggu
container PostgreSQL lain.

```bash
cargo fmt --check
cargo check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
```

Status test pada finalisasi Phase 8.3 Stage 4: **72 unit test + 74 integration
test = 146 test lulus** (0 failed). Test integration membutuhkan
`TEST_DATABASE_URL` yang sudah diset dan database test yang dapat diakses.

Cakupan test:

- Unit: Argon2id hash/verify/salt, penolakan placeholder dan algoritma lain,
  JWT valid/tampered/secret berbeda/issuer atau audience salah/alg salah,
  penolakan required claim yang hilang (`exp`, `sub`, `iss`, `aud`, `iat`),
  `iat` di masa depan, `exp <= iat`, `sub` tidak valid, batas lifetime
  1/3600/3601, validasi `JWT_EXPIRATION` default/rentang/parsing, validasi
  secret (panjang minimum, keragaman byte, placeholder case-insensitive,
  error tidak membocorkan secret), validasi password, parsing header Bearer,
  validasi config, dan redaksi `Debug`.
- Integration Phase 1–3: endpoint dasar, koneksi/migration database, health
  check, user CRUD (sekarang dengan admin auth), validasi, duplikat email,
  cascade delete, tidak ada eksposur `password_hash`.
- Integration Phase 4: registrasi, hash tersimpan sebagai Argon2id dan bukan
  plaintext, salt unik, duplikat email, tolak role/password_hash dari client,
  login sukses/gagal generik, akun placeholder tidak bisa login, token
  tidak ada/malformed/invalid/kedaluwarsa/wrong secret, token bersignature
  valid tetapi issuer atau audience salah, `/auth/me`, akun
  terhapus menolak token lama, user hanya akses akun sendiri, user tidak bisa
  list/create/delete akun lain, role tidak bisa diubah lewat PUT, admin bisa
  list/create/update/delete, dan constraint/default role database.
- Unit Phase 5: validasi title/description task (trim, wajib, batas panjang).
- Integration Phase 5: semua endpoint task wajib token, create sukses dengan
  default/trim/field eksplisit, validation title/status/tanggal/description,
  penolakan field terproteksi, list hanya task sendiri (termasuk array kosong),
  detail task sendiri, `404` untuk task tidak ada/milik user lain, update
  parsial + clear optional field + validasi + `404` untuk task orang lain
  tanpa modifikasi, delete `204` + task hilang, delete task orang lain `404`,
  dan admin tidak bisa melewati ownership task.
- Unit Phase 6: default/normalisasi query list, validasi pagination dan
  overflow, validasi status/search, allowlist sorting, validasi tanggal dan
  rentang tanggal.
- Integration Phase 6: pagination default/custom/page di luar jangkauan,
  penolakan `page`/`per_page` invalid dan overflow, penolakan parameter asing,
  filter status + status invalid, search trim/case-insensitive/literal wildcard
  + upaya SQL injection, filter rentang `due_date` inklusif + perilaku
  `due_date NULL` + tanggal invalid/terbalik, sorting semua field + tie-break
  stabil + `NULLS LAST`, penolakan sort invalid, kombinasi search + status +
  tanggal + sorting + pagination, dan isolasi ownership (termasuk admin) pada
  seluruh kombinasi.
- Unit Phase 8.2: rate limiter fixed-window (batas, `Retry-After`, reset
  window, key independen, cleanup entry kedaluwarsa, batas kapasitas,
  fail-closed untuk IP baru saat penuh, entry IP aktif tidak di-evict,
  counter IP lama tetap berlaku, `Retry-After` valid/non-nol),
  `Argon2Limiter` (batas konkurensi, menunggu permit dengan polling future
  deterministik, pelepasan setelah selesai, error semaphore tertutup/`JoinError`
  tanpa panic, panic tidak membocorkan permit, cancellation safety tanpa
  timeout arbitrari), validasi password login (wajib, batas 128, Unicode
  scalar values), default konfigurasi rate limit.
- Integration Phase 8.2: response `429` envelope + `Retry-After` untuk login
  dan registrasi, bucket login/registrasi independen, bucket per peer IP
  independen, header `X-Forwarded-For`/`X-Real-IP`/`Forwarded` tidak dapat
  melewati limiter, reset setelah window (dengan waktu Tokio yang dipause),
  endpoint lain tidak terkena limiter, password login di atas 128 karakter
  ditolak sebelum database/Argon2 (ASCII dan multibyte), password 128 karakter
  tetap dapat registrasi/login, perilaku registrasi tidak berubah, dan
  konfigurasi konkurensi Argon2 terhubung ke `AppState`.

## Deployment Readiness Checklist

Aplikasi ini belum di-deploy sampai Phase 8.3 Stage 4. Sebelum deployment production,
checklist berikut wajib ditindaklanjuti:

- **HTTPS di belakang reverse proxy**: aplikasi hanya melayani HTTP polos.
  Terminasi TLS (misalnya nginx/Caddy/traefik) harus berada di depan aplikasi
  dan hanya proxy yang boleh mengakses port aplikasi. Jangan kirim Bearer token
  atau password lewat HTTP polos.
- **JWT secret production**: gunakan secret acak dari CSPRNG atau secret manager
  (misalnya `openssl rand -base64 48`), minimal 32 byte, bukan placeholder, dan
  jangan pernah commit ke Git. Validasi startup hanya guard sederhana
  panjang/keragaman byte/placeholder, bukan pengukuran entropy kriptografis.
  Rotasi secret akan membatalkan semua token lama.
- **Kredensial database production**: gunakan user/password khusus production
  dengan hak minimum yang dibutuhkan (read/write tabel aplikasi dan izin
  migration), bukan kredensial development.
- **Backup database**: siapkan backup terjadwal dan uji proses restore.
- **Eksekusi migration**: jalankan migration terkontrol saat deployment
  (idealnya backup sebelum perubahan schema dan terapkan dalam satu langkah
  release). Aplikasi menjalankan migration tertanam saat startup.
- **Logging dan monitoring**: atur `RUST_LOG` secara sadar, kumpulkan log
  terpusat tanpa mencatat body password/token, dan pasang monitoring untuk
  error `5xx`, kesehatan database, serta uptime.
- **CORS**: aplikasi **tidak mengaktifkan CORS middleware**, sehingga browser
  dari origin berbeda tidak diberi header `Access-Control-Allow-Origin`.
  Untuk frontend production, pilih salah satu: sajikan API dan frontend pada
  origin yang sama melalui reverse proxy, atau tambahkan kebijakan CORS
  eksplisit dengan allowlist origin (bukan wildcard untuk endpoint
  terautentikasi) sebelum membuka akses lintas origin.
- **Manajemen environment variable**: gunakan secret manager/konfigurasi
  platform, batasi akses ke `.env`/variabel environment, dan jangan pernah
  menempelkan isi `.env` ke log, screenshot, issue, atau commit.
- **Pembatasan akses jaringan database**: bind PostgreSQL ke interface privat
  (misalnya `127.0.0.1` atau jaringan internal), gunakan firewall/security
  group, dan jangan buka port database ke internet publik.
- **Rate limiting dan proteksi login**: aplikasi sudah memiliki rate limiting
  in-process per peer IP untuk login/registrasi dan batas konkurensi Argon2.
  Karena counter tidak dibagi antar-instance dan reset saat restart, tetap
  pasang rate limiting terdistribusi di reverse proxy/WAF untuk deployment
  multi-instance atau exposure publik, serta kalibrasi nilai `AUTH_*` dengan
  kapasitas server. Pastikan reverse proxy meneruskan alamat peer yang benar
  dan aplikasi tidak menerima koneksi langsung dari publik tanpa proteksi edge.
- **Verifikasi rutin**: jalankan ulang `cargo fmt --check`, `cargo check`,
  `cargo clippy --all-targets --all-features -- -D warnings`, dan `cargo test`
  dengan database test terpisah.

## Catatan Keamanan dan Keterbatasan

- Access token bersifat stateless; belum ada refresh token, logout, atau
  invalidasi semua sesi menggunakan Token Version pada stage ini. Token tetap
  valid sampai `exp` kecuali akun dihapus. Belum ada endpoint logout atau
  perubahan password.
- Rate limiting login/registrasi bersifat in-process per peer IP, fixed window,
  dan tidak berbagi counter antar-instance; restart mereset counter. Saat
  kapasitas entry penuh dengan window aktif, IP baru ditolak fail-closed
  sampai entry kedaluwarsa dibersihkan. Ini bukan pengganti limiter
  terdistribusi di edge dan belum mencakup password reset, verifikasi email,
  atau MFA (fitur tersebut belum ada).
- Role dibaca dari database pada setiap request terautentikasi (satu query
  tambahan) agar akun terhapus dan perubahan role langsung berlaku; ini adalah
  trade-off keamanan yang disengaja dibanding mempercayai role di dalam JWT.
- Aplikasi ini belum menyediakan HTTPS/TLS di level server; gunakan reverse
  proxy TLS saat deployment dan jangan kirim token lewat HTTP polos.
- Promosi admin hanya melalui SQL langsung; jaga akses database dan audit
  perubahan role.
- Pencarian hanya mencakup `title`, belum `description`, dan memakai `ILIKE`
  sehingga untuk dataset sangat besar dapat membutuhkan index khusus (misalnya
  `pg_trgm` GIN) di kemudian hari. Saat ini belum ada migration/index baru;
  index existing `idx_tasks_user_id` dan `idx_tasks_user_id_status` sudah
  mendukung filter ownership dan status.
- Pagination berbasis `OFFSET`; halaman sangat dalam dapat lebih lambat pada
  dataset besar (keyset/cursor pagination belum tersedia).
- Filter tanggal `due_date` memakai asumsi hari UTC dan mengecualikan task
  tanpa `due_date`.
- Tidak ada sharing/collaboration task; task sepenuhnya owner-only termasuk
  untuk admin.
- CORS belum dikonfigurasi. Application ini ditujukan untuk diakses same-origin
  lewat reverse proxy atau setelah kebijakan CORS ditambahkan secara eksplisit;
  jangan menganggap API ini otomatis aman untuk production tanpa checklist
  deployment di atas.
- `COUNT(*)` dan query halaman dijalankan sebagai dua query terpisah (bukan
  satu transaksi snapshot), sehingga perubahan data yang terjadi bersamaan
  dapat membuat metadata sesaat tidak konsisten dengan item di halaman.
- Login membatasi panjang password maksimum 128 Unicode scalar values sebelum
  query database/Argon2. Batas ukuran body JSON tetap memakai default Axum;
  hardening body/request timeout dan proteksi tambahan di luar scope Phase 8.2
  belum ditambahkan.
