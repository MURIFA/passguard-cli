# PassGuard CLI

Command-line utility ringan berbasis Python (*zero external dependencies*) untuk menganalisis tingkat entropi password, mendeteksi password umum yang rawan bocor, memperkirakan ketahanan *brute-force*, dan membuat password acak yang aman secara kriptografis.

## Fitur
- **Entropy & Leak Warning Analyzer (`check`)**: Menghitung kekuatan password dalam satuan *bits* (`E = L * log2(N)`), memperkirakan waktu *brute-force* pada kecepatan $10^{10}$ tebakan/detik, serta memberi peringatan jika password termasuk daftar kata sandi umum.
- **Secure Batch Generator (`generate`)**: Membuat satu atau banyak password acak sekaligus (`--count`) menggunakan modul `secrets` (CSPRNG) dengan opsi mode alfanumerik (`--no-symbols`).

## Cara Penggunaan

Mengecek kekuatan, peringatan password umum, dan estimasi waktu *crack*:
```bash
python passguard.py check "ContohPassword123!"