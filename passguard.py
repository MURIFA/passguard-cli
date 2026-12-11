import argparse
import math
import secrets
import string


def get_pool_size(password: str) -> int:
    """Menghitung ukuran character pool berdasarkan jenis karakter dalam password."""
    pool_size = 0
    if any(c.islower() for c in password):
        pool_size += 26
    if any(c.isupper() for c in password):
        pool_size += 26
    if any(c.isdigit() for c in password):
        pool_size += 10
    if any(not c.isalnum() for c in password):
        pool_size += 32
    return pool_size


def calculate_entropy(password: str) -> tuple[float, str]:
    """Menghitung entropi password (dalam bits) dan kategori kekuatannya."""
    if not password:
        return 0.0, "Empty"

    pool_size = get_pool_size(password)
    entropy = round(len(password) * math.log2(pool_size), 2)

    if entropy < 36:
        rating = "Very Weak"
    elif entropy < 60:
        rating = "Weak"
    elif entropy < 80:
        rating = "Moderate"
    else:
        rating = "Strong"

    return entropy, rating


def estimate_crack_time(entropy: float) -> str:
    """Memperkirakan waktu brute-force pada kecepatan 10^10 tebakan/detik."""
    if entropy <= 0:
        return "Instant (< 1 second)"
    if entropy > 500:
        return "Billion+ years"

    seconds = (2**entropy) / 1e10
    minute = 60
    hour = 3600
    day = 86400
    year = 31536000

    if seconds < 1:
        return "Instant (< 1 second)"
    if seconds < minute:
        return f"{seconds:.1f} seconds"
    if seconds < hour:
        return f"{seconds / minute:.1f} minutes"
    if seconds < day:
        return f"{seconds / hour:.1f} hours"
    if seconds < year:
        return f"{seconds / day:.1f} days"
    if seconds < year * 1_000:
        return f"{seconds / year:.1f} years"
    if seconds < year * 1_000_000:
        return f"{seconds / (year * 1_000):.1f} thousand years"
    if seconds < year * 1_000_000_000:
        return f"{seconds / (year * 1_000_000):.1f} million years"
    return f"{seconds / (year * 1_000_000_000):.1f} billion+ years"

def generate_password(length: int = 16, use_symbols: bool = True) -> str:
    """Membuat password acak aman menggunakan modul secrets."""
    if length < 8:
        raise ValueError("Panjang password minimal 8 karakter.")
    alphabet = string.ascii_letters + string.digits
    if use_symbols:
        alphabet += "!@#$%^&*()-_=+"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def main() -> None:
    parser = argparse.ArgumentParser(
        description="PassGuard CLI - Password Entropy Analyzer & Generator"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    check_parser = subparsers.add_parser("check", help="Analisis kekuatan password")
    check_parser.add_argument("password", type=str, help="Password yang akan dicek")

    gen_parser = subparsers.add_parser("generate", help="Buat password acak baru")
    gen_parser.add_argument(
        "-l", "--length", type=int, default=16, help="Panjang password (default: 16)"
    )
    gen_parser.add_argument(
        "--no-symbols",
        action="store_true",
        help="Buat password alfanumerik tanpa karakter simbol",
    )

    args = parser.parse_args()

    if args.command == "check":
        entropy, rating = calculate_entropy(args.password)
        crack_time = estimate_crack_time(entropy)
        print(f"Length     : {len(args.password)} chars")
        print(f"Entropy    : {entropy} bits")
        print(f"Rating     : {rating}")
        print(f"Crack Time : {crack_time}")
    elif args.command == "generate":
        pwd = generate_password(args.length, use_symbols=not args.no_symbols)
        entropy, rating = calculate_entropy(pwd)
        print(f"Generated : {pwd}")
        print(f"Strength  : {rating} ({entropy} bits)")


if __name__ == "__main__":
    main()