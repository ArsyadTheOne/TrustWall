# Konfigurasi Email Pemulihan Akun TrustWall

TrustWall menggunakan Gmail SMTP untuk mengirim kode OTP pemulihan password.

## 1. Siapkan akun pengirim

Gunakan satu akun Gmail khusus untuk mengirim email aplikasi. Akun Gmail pribadi juga bisa digunakan jika memang diizinkan pemiliknya.

1. Aktifkan Verifikasi 2 Langkah pada akun Google.
2. Buat App Password dari pengaturan keamanan akun Google.
3. Gunakan App Password tersebut untuk aplikasi. Jangan gunakan password Gmail utama.

## 2. Atur file .env

Isi konfigurasi berikut pada file .env di direktori utama proyek:

```env
TRUSTWALL_SMTP_HOST=smtp.gmail.com
TRUSTWALL_SMTP_PORT=465
TRUSTWALL_SMTP_USERNAME=alamat-pengirim@gmail.com
TRUSTWALL_SMTP_APP_PASSWORD=app-password-google
TRUSTWALL_SMTP_FROM_EMAIL=alamat-pengirim@gmail.com
TRUSTWALL_SMTP_TIMEOUT_SECONDS=15
```

Jangan menambahkan file .env ke Git atau membagikan App Password melalui chat.

## 3. Jalankan ulang Backend

Setelah menyimpan konfigurasi, restart proses Backend TrustWall agar variabel SMTP dimuat ulang.

## 4. Ketentuan kode OTP

- Kode terdiri dari enam digit.
- Masa berlaku kode adalah 10 menit.
- Kode hanya dapat digunakan satu kali.
- Sistem membatasi lima percobaan kode.
- Sistem memberi jeda minimal 60 detik untuk permintaan kode berikutnya.
- Sistem membatasi maksimal tiga permintaan dalam satu jam untuk satu akun.

## Catatan hak akses

Pendaftaran umum membuat akun dengan role viewer. Role IT Security tidak dapat dipilih dari form publik. Administrator harus menetapkan akses tersebut secara terpisah.
