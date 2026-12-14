# PassGuard CLI

Command-line utility ringan berbasis Python (*zero external dependencies*) untuk menganalisis tingkat entropi password, mendeteksi password umum yang rawan bocor, memberikan saran perbaikan, memperkirakan ketahanan *brute-force*, dan membuat password maupun passphrase acak yang aman secara kriptografis.

## Fitur
- **Entropy, Leak Warning & Improvement Suggestions (`check`)**: Menghitung kekuatan password dalam satuan *bits* (`E = L * log2(N)`), memperkirakan waktu *brute-force* pada kecepatan $10^{10}$ tebakan/detik, mendeteksi kata sandi umum, dan memberi saran penguatan password.
- **Secure Batch Generator (`generate`)**: Membuat satu atau banyak password acak sekaligus (`--count`) menggunakan modul `secrets` (CSPRNG) dengan opsi mode alfanumerik (`--no-symbols`) dan penyaring karakter mirip (`--exclude-ambiguous`).
- **Passphrase Generator (`passphrase`)**: Menghasilkan kombinasi kata acak yang mudah diingat dengan pemisah (`--separator`) dan jumlah kata (`--words`) yang dapat disesuaikan.
- **JSON Output (`--json`)**: Tersedia pada seluruh subcommand untuk mempermudah integrasi dengan otomasi atau skrip eksternal.

## Cara Penggunaan

Mengecek kekuatan, peringatan password umum, saran perbaikan, dan estimasi waktu *crack*:
```bash
python passguard.py check "ContohPassword123!"