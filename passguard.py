import argparse
import math
import secrets
import string


def calculate_entropy(password: str) -> tuple[float, str]:
    """Menghitung entropi password (dalam bits) dan kategori kekuatannya."""
    if not password:
        return 0.0, "Empty"

    pool_size = 0
    if any(c.islower() for c in password):
        pool_size += 26
    if any(c.isupper() for c in password):
        pool_size += 26
    if any(c.isdigit() for c in password):
        pool_size += 10
    if any(not c.isalnum() for c in password):
        pool_size += 32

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


def generate_password(length: int = 16) -> str:
    """Membuat password acak aman menggunakan modul secrets."""
    if length < 8:
        raise ValueError("Panjang password minimal 8 karakter.")
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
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

    args = parser.parse_args()

    if args.command == "check":
        entropy, rating = calculate_entropy(args.password)
        print(f"Length  : {len(args.password)} chars")
        print(f"Entropy : {entropy} bits")
        print(f"Rating  : {rating}")
    elif args.command == "generate":
        pwd = generate_password(args.length)
        entropy, rating = calculate_entropy(pwd)
        print(f"Generated : {pwd}")
        print(f"Strength  : {rating} ({entropy} bits)")


if __name__ == "__main__":
    main()