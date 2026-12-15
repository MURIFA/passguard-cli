# PassGuard CLI (v1.0.0)

Command-line utility ringan berbasis Python (*zero external dependencies*) untuk menganalisis tingkat entropi password, mengaudit daftar password secara massal, mendeteksi password umum yang rawan bocor, memberikan saran perbaikan, memperkirakan ketahanan *brute-force*, dan membuat password maupun passphrase acak yang aman secara kriptografis.

## Fitur
- **Entropy, Leak Warning & Improvement Suggestions (`check`)**: Menghitung kekuatan password dalam satuan *bits* (`E = L * log2(N)`), memperkirakan waktu *brute-force* pada kecepatan $10^{10}$ tebakan/detik, mendeteksi kata sandi umum, dan memberi saran penguatan password.
- **Batch Password File Audit (`check --file`)**: Memeriksa keamanan banyak password sekaligus dari file teks (satu per baris) lengkap dengan ringkasan skor lemah dan kata sandi umum.
- **Secure Batch Generator (`generate`)**: Membuat satu atau banyak password acak sekaligus (`--count`) menggunakan modul `secrets` (CSPRNG) dengan opsi mode alfanumerik (`--no-symbols`), penyaring karakter mirip (`--exclude-ambiguous`), dan ekspor langsung ke file (`--output`).
- **Passphrase Generator (`passphrase`)**: Menghasilkan kombinasi kata acak yang mudah diingat dengan pemisah (`--separator`), jumlah kata (`--words`), dan penyimpanan file (`--output`).
- **JSON Output (`--json`)**: Tersedia pada seluruh subcommand untuk mempermudah integrasi dengan otomasi atau skrip eksternal.

## Cara Penggunaan

Mengecek versi aplikasi:
```bash
python passguard.py --version