# Network Monitor

Web untuk memantau jaringan kantor dan mengelola user hotspot WiFi di MikroTik.
Dibuat dengan Go tanpa library luar, satu container, tanpa database.

## Deploy ke Portainer

Stack `mamad-netmon`, port `8090`, network `proxy-net` (harus sudah ada), volume `mamad-netmon-data`.

1. Di MikroTik (RouterOS 7), aktifkan service `www` dan buat akun yang hanya boleh masuk dari server Docker:

       /user group add name=web-hotspot policy=read,write,test,api,rest-api
       /user add name=web-hotspot group=web-hotspot address=IP_SERVER_DOCKER password=ISI_SENDIRI

2. Pastikan port 8090 di server belum dipakai. Kalau sudah, ganti angka kiri di `"8090:8090"`
   pada `docker-compose.yml`.
3. Portainer: Stacks > Add stack > nama `mamad-netmon` > Repository. Isi URL repo, reference
   `refs/heads/main`, compose path `docker-compose.yml`.
4. Environment variables (keterangan lengkap di `.env.example`):
   - `ROUTER_PASS` (wajib): password akun router
   - `WEB_PASS` (wajib): password admin web, minimal 8 karakter
   - `PERANGKAT` (opsional): daftar perangkat awal
5. Deploy, tunggu status `healthy`, buka `http://IP_SERVER_DOCKER:8090`, login dengan user `it`.

Password dan daftar perangkat jangan pernah dimasukkan ke repo ini. Isi langsung di Portainer.

## Kalau ada masalah

- **"Hanya bisa dibuka dari jaringan kantor"**: tambahkan jaringan pembuka di `WEB_ALLOW`, pisahkan dengan koma.
- **"Username atau password router ditolak"**: `ROUTER_PASS` salah, atau akun router tidak mengizinkan IP server Docker.
- **Container terus mulai ulang**: alasannya ada di baris terakhir Logs container.
- **Lupa password web**: Console container > `rm /data/config.json`, lalu Restart. Admin dibuat lagi dari
  `WEB_PASS`. Akun web lain harus dibuat ulang, riwayat tidak hilang.

`ROUTER_PASS` dibaca setiap container mulai. `WEB_PASS` dan `PERANGKAT` hanya dipakai saat pertama kali.
Jangan hapus volume `mamad-netmon-data`: semua riwayat dan akun ada di situ, termasuk password router.
