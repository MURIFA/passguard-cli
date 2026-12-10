# PassGuard CLI

Command-line utility ringan berbasis Python untuk menganalisis tingkat entropi password dan membuat password acak yang aman secara kriptografis.

## Fitur
- **Entropy Analyzer (`check`)**: Menghitung kekuatan password dalam satuan *bits* berdasarkan kombinasi karakter (`E = L * log2(N)`).
- **Secure Generator (`generate`)**: Membuat password acak menggunakan modul `secrets` (CSPRNG).

## Cara Penggunaan

Mengecek kekuatan password:
```bash
python passguard.py check "ContohPassword123!"