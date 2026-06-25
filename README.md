# Google Login Demo (Go Backend)

Repositori demo ini digunakan untuk mencoba integrasi Google OAuth 2.0 menggunakan Go backend.

## Prasyarat
1. Pastikan Anda sudah memiliki Go terinstall di komputer Anda (versi 1.18 ke atas).
2. Dapatkan **Client ID** dan **Client Secret** dari [Google Cloud Console](https://console.cloud.google.com/).
3. Masukkan `http://localhost:8080/auth/google/callback` pada bagian **Authorized redirect URIs** di Google Cloud Console.

## Setup & Cara Menjalankan

1. Salin `.env.example` menjadi `.env`:
   ```bash
   cp .env.example .env
   ```
2. Buka file `.env` dan isi nilai `GOOGLE_CLIENT_ID` dan `GOOGLE_CLIENT_SECRET` Anda.
3. Jalankan aplikasi Go:
   ```bash
   go run main.go
   ```
4. Akses server di [http://localhost:8080](http://localhost:8080).
