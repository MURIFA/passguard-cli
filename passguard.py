import argparse
import json
import math
from pathlib import Path
import secrets
import string

__version__ = "1.0.0"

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

WORD_LIST = (
    "amber", "anchor", "apple", "arctic", "arrow", "atlas", "autumn", "badge",
    "bamboo", "beacon", "breeze", "bridge", "bronze", "cactus", "canyon", "castle",
    "cedar", "cipher", "cloud", "cobalt", "comet", "compass", "coral", "cosmos",
    "crystal", "dawn", "delta", "desert", "dolphin", "echo", "ember", "emerald",
    "falcon", "fjord", "forest", "fossil", "galaxy", "glacier", "granite", "harbor",
    "horizon", "island", "ivory", "jasper", "jungle", "kernel", "lantern", "lagoon",
    "marble", "meadow", "meteor", "mirage", "monsoon", "nebula", "nectar", "oasis",
    "obsidian", "orbit", "orchid", "pebble", "phoenix", "prism", "quartz", "summit",
)

AMBIGUOUS_CHARS = frozenset("0O1lI")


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


def analyze_password(password: str) -> dict[str, object]:
    """Mengembalikan hasil analisis kekuatan password dalam struktur dictionary."""
    entropy, rating = calculate_entropy(password)
    return {
        "length": len(password),
        "entropy_bits": entropy,
        "rating": rating,
        "crack_time": estimate_crack_time(entropy),
        "is_common": is_common_password(password),
        "suggestions": get_password_feedback(password),
    }


def audit_password_file(file_path: str | Path) -> dict[str, object]:
    """Mengaudit daftar password dari file teks (satu password per baris)."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"File tidak ditemukan: {file_path}")

    lines = [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    entries: list[dict[str, object]] = []
    weak_or_moderate = 0
    common_count = 0

    for pwd in lines:
        report = analyze_password(pwd)
        if report["rating"] != "Strong":
            weak_or_moderate += 1
        if report["is_common"]:
            common_count += 1
        entries.append({"password": pwd, **report})

    return {
        "file": str(path),
        "total": len(entries),
        "weak_or_moderate": weak_or_moderate,
        "common_count": common_count,
        "results": entries,
    }


def write_output_file(output_path: str | Path, content: str) -> Path:
    """Menyimpan hasil generate password atau passphrase ke file teks/JSON."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content + "\n", encoding="utf-8")
    return path


def generate_password(
    length: int = 16, use_symbols: bool = True, exclude_ambiguous: bool = False
) -> str:
    """Membuat password acak aman menggunakan modul secrets."""
    if length < 8:
        raise ValueError("Panjang password minimal 8 karakter.")
    alphabet = string.ascii_letters + string.digits
    if use_symbols:
        alphabet += "!@#$%^&*()-_=+"
    if exclude_ambiguous:
        alphabet = "".join(c for c in alphabet if c not in AMBIGUOUS_CHARS)
    return "".join(secrets.choice(alphabet) for _ in range(length))


def generate_passwords(
    count: int = 1,
    length: int = 16,
    use_symbols: bool = True,
    exclude_ambiguous: bool = False,
) -> list[str]:
    """Membuat beberapa password acak sekaligus."""
    if count < 1:
        raise ValueError("Jumlah password minimal 1.")
    return [
        generate_password(
            length=length,
            use_symbols=use_symbols,
            exclude_ambiguous=exclude_ambiguous,
        )
        for _ in range(count)
    ]


def generate_passphrase(words: int = 4, separator: str = "-") -> str:
    """Membuat passphrase acak yang mudah diingat dari daftar kata."""
    if words < 3:
        raise ValueError("Jumlah kata passphrase minimal 3.")
    chosen = [secrets.choice(WORD_LIST) for _ in range(words)]
    return separator.join(chosen)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="PassGuard CLI - Password Entropy Analyzer & Generator"
    )
    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"passguard-cli {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    check_parser = subparsers.add_parser("check", help="Analisis kekuatan password")
    check_parser.add_argument(
        "password", nargs="?", type=str, help="Password yang akan dicek"
    )
    check_parser.add_argument(
        "-f",
        "--file",
        type=str,
        help="Audit daftar password dari file teks (satu per baris)",
    )
    check_parser.add_argument(
        "--json", action="store_true", help="Tampilkan output dalam format JSON"
    )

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
    gen_parser.add_argument(
        "--exclude-ambiguous",
        action="store_true",
        help="Hindari karakter yang mirip secara visual (0, O, 1, l, I)",
    )
    gen_parser.add_argument(
        "-o",
        "--output",
        type=str,
        help="Simpan hasil password ke file tujuan",
    )
    gen_parser.add_argument(
        "--json", action="store_true", help="Tampilkan output dalam format JSON"
    )

    phrase_parser = subparsers.add_parser(
        "passphrase", help="Buat passphrase acak dari kombinasi kata"
    )
    phrase_parser.add_argument(
        "-w", "--words", type=int, default=4, help="Jumlah kata (default: 4)"
    )
    phrase_parser.add_argument(
        "-s",
        "--separator",
        type=str,
        default="-",
        help="Pemisah antar kata (default: -)",
    )
    phrase_parser.add_argument(
        "-o",
        "--output",
        type=str,
        help="Simpan hasil passphrase ke file tujuan",
    )
    phrase_parser.add_argument(
        "--json", action="store_true", help="Tampilkan output dalam format JSON"
    )

    args = parser.parse_args()

    if args.command == "check":
        if not args.password and not args.file:
            check_parser.error("Provide either a password or --file <path>.")
        if args.file:
            try:
                audit = audit_password_file(args.file)
            except FileNotFoundError as exc:
                check_parser.error(str(exc))
            if args.json:
                print(json.dumps(audit, indent=2))
                return
            print(f"File Audited : {audit['file']}")
            print(f"Total        : {audit['total']} passwords")
            print(f"Weak/Mod     : {audit['weak_or_moderate']}")
            print(f"Common/Leaked: {audit['common_count']}")
            print("-" * 40)
            results = audit["results"]
            if isinstance(results, list):
                for item in results:
                    warn = " [COMMON!]" if item["is_common"] else ""
                    print(
                        f"{item['password']} -> {item['rating']} ({item['entropy_bits']} bits){warn}"
                    )
            return

        report = analyze_password(args.password)
        if args.json:
            print(json.dumps(report, indent=2))
            return
        print(f"Length     : {report['length']} chars")
        print(f"Entropy    : {report['entropy_bits']} bits")
        print(f"Rating     : {report['rating']}")
        print(f"Crack Time : {report['crack_time']}")
        if report["is_common"]:
            print("Warning    : Commonly leaked password! Avoid using this.")
        suggestions = report["suggestions"]
        if isinstance(suggestions, list) and suggestions:
            print("Suggestions:")
            for item in suggestions:
                print(f"  - {item}")
    elif args.command == "generate":
        passwords = generate_passwords(
            count=args.count,
            length=args.length,
            use_symbols=not args.no_symbols,
            exclude_ambiguous=args.exclude_ambiguous,
        )
        items = []
        for pwd in passwords:
            entropy, rating = calculate_entropy(pwd)
            items.append(
                {
                    "password": pwd,
                    "length": len(pwd),
                    "entropy_bits": entropy,
                    "rating": rating,
                }
            )
        payload = items[0] if len(items) == 1 else {"passwords": items}

        if args.output:
            file_content = (
                json.dumps(payload, indent=2) if args.json else "\n".join(passwords)
            )
            saved_path = write_output_file(args.output, file_content)
            print(f"Saved {len(passwords)} password(s) to {saved_path}")

        if args.json:
            print(json.dumps(payload, indent=2))
            return
        if len(passwords) == 1:
            entropy, rating = calculate_entropy(passwords[0])
            print(f"Generated : {passwords[0]}")
            print(f"Strength  : {rating} ({entropy} bits)")
        else:
            for idx, pwd in enumerate(passwords, start=1):
                entropy, rating = calculate_entropy(pwd)
                print(f"{idx}. {pwd} ({rating}, {entropy} bits)")
    elif args.command == "passphrase":
        phrase = generate_passphrase(words=args.words, separator=args.separator)
        entropy = round(args.words * math.log2(len(WORD_LIST)), 2)
        crack_time = estimate_crack_time(entropy)
        phrase_payload = {
            "passphrase": phrase,
            "words": args.words,
            "separator": args.separator,
            "entropy_bits": entropy,
            "crack_time": crack_time,
        }

        if args.output:
            file_content = (
                json.dumps(phrase_payload, indent=2) if args.json else phrase
            )
            saved_path = write_output_file(args.output, file_content)
            print(f"Saved passphrase to {saved_path}")

        if args.json:
            print(json.dumps(phrase_payload, indent=2))
            return
        print(f"Passphrase : {phrase}")
        print(f"Entropy    : {entropy} bits ({args.words} words)")
        print(f"Crack Time : {crack_time}")


if __name__ == "__main__":
    main()