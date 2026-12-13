import argparse
import math
import secrets
import string

COMMON_PASSWORDS = frozenset(
    {
        "123456",
        "12345678",
        "123456789",
        "1234567890",
        "password",
        "password1",
        "password123",
        "qwerty",
        "qwerty123",
        "admin",
        "admin123",
        "letmein",
        "welcome",
        "iloveyou",
        "abc123",
        "monkey",
        "dragon",
        "master",
        "111111",
        "000000",
    }
)


def is_common_password(password: str) -> bool:
    """Memeriksa apakah password termasuk dalam daftar password umum yang mudah ditebak."""
    cleaned = password.strip().lower()
    return bool(cleaned) and cleaned in COMMON_PASSWORDS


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


def get_password_feedback(password: str) -> list[str]:
    """Memberikan daftar saran perbaikan berdasarkan kelemahan struktur password."""
    suggestions: list[str] = []
    if len(password) < 12:
        suggestions.append("Increase length to at least 12 characters.")
    if not any(c.islower() for c in password):
        suggestions.append("Add lowercase letters (a-z).")
    if not any(c.isupper() for c in password):
        suggestions.append("Add uppercase letters (A-Z).")
    if not any(c.isdigit() for c in password):
        suggestions.append("Add numbers (0-9).")
    if not any(not c.isalnum() for c in password):
        suggestions.append("Add special symbols (!@#$%^&*).")
    if any(
        password[i] == password[i + 1] == password[i + 2]
        for i in range(len(password) - 2)
    ):
        suggestions.append("Avoid repeating the same character 3+ times in a row.")
    return suggestions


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


def generate_passwords(
    count: int = 1, length: int = 16, use_symbols: bool = True
) -> list[str]:
    """Membuat beberapa password acak sekaligus."""
    if count < 1:
        raise ValueError("Jumlah password minimal 1.")
    return [
        generate_password(length=length, use_symbols=use_symbols)
        for _ in range(count)
    ]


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
        "-c",
        "--count",
        type=int,
        default=1,
        help="Jumlah password yang dibuat (default: 1)",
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
        if is_common_password(args.password):
            print("Warning    : Commonly leaked password! Avoid using this.")
        suggestions = get_password_feedback(args.password)
        if suggestions:
            print("Suggestions:")
            for item in suggestions:
                print(f"  - {item}")
    elif args.command == "generate":
        passwords = generate_passwords(
            count=args.count,
            length=args.length,
            use_symbols=not args.no_symbols,
        )
        if len(passwords) == 1:
            entropy, rating = calculate_entropy(passwords[0])
            print(f"Generated : {passwords[0]}")
            print(f"Strength  : {rating} ({entropy} bits)")
        else:
            for idx, pwd in enumerate(passwords, start=1):
                entropy, rating = calculate_entropy(pwd)
                print(f"{idx}. {pwd} ({rating}, {entropy} bits)")


if __name__ == "__main__":
    main()