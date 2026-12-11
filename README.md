# PassGuard CLI

Command-line utility ringan berbasis Python (*zero external dependencies*) untuk menganalisis tingkat entropi password, memperkirakan ketahanan terhadap serangan *brute-force*, dan membuat password acak yang aman secara kriptografis.

## Fitur
- **Entropy & Crack-Time Analyzer (`check`)**: Menghitung kekuatan password dalam satuan *bits* (`E = L * log2(N)`) sekaligus estimasi waktu pembobolan pada kecepatan $10^{10}$ tebakan/detik.
- **Secure Generator (`generate`)**: Membuat password acak menggunakan modul `secrets` (CSPRNG) dengan dukungan mode alfanumerik (`--no-symbols`).

## Cara Penggunaan

Mengecek kekuatan dan estimasi waktu *crack* password:
```bash
python passguard.py check "ContohPassword123!"