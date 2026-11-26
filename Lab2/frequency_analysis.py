import os
import sys
from collections import Counter

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

# таблица 2.2 - частота букв английского языка, %.
ENGLISH_FREQ = {
    "A": 8.17, "B": 1.49, "C": 2.78, "D": 4.25, "E": 12.70, "F": 2.23, "G": 2.01,
    "H": 6.09, "I": 6.97, "J": 0.15, "K": 0.77, "L": 4.03, "M": 2.41, "N": 6.75,
    "O": 7.51, "P": 1.93, "Q": 0.09, "R": 5.99, "S": 6.33, "T": 9.06, "U": 2.76,
    "V": 0.98, "W": 2.36, "X": 0.15, "Y": 1.97, "Z": 0.07,
}

# файлы — укажи свои пути, если они лежат в другом месте
CIPHERTEXT_FILE = "variant16_ciphertext.txt"
STEPS_FILE = "variant16_steps.txt"
CHARTS_FOLDER = "charts"


# ------------------------------------------------------------------ анализ

def letter_counts(text):
    #количество вхождений каждой буквы A-Z (без учёта регистра)
    counts = Counter(ch for ch in text.upper() if ch in ALPHABET)
    return {letter: counts.get(letter, 0) for letter in ALPHABET}


def sorted_by_frequency(counts):
    #буквы от самой частой к самой редкой (при равенстве — по алфавиту)
    return sorted(counts, key=lambda letter: (-counts[letter], letter))


def english_order():
    return sorted(ENGLISH_FREQ, key=lambda letter: -ENGLISH_FREQ[letter])


def partial_decrypt(text, mapping):
    #заменяет угаданные буквы шифротекста на строчные буквы открытого текста

    #буквы без догадки остаются заглавными
    #остальные символы не шифруются

    result = []
    for ch in text.upper():
        result.append(mapping.get(ch, ch) if ch in ALPHABET else ch)
    return "".join(result)


def full_decrypt(text, mapping):
    #расшифровка с сохранением оригинального регистра шифротекста
    result = []
    for ch in text:
        upper = ch.upper()
        if upper in mapping:
            plain = mapping[upper]
            result.append(plain.upper() if ch.isupper() else plain)
        else:
            result.append(ch)
    return "".join(result)


def recover_key(mapping):
    #алфавит открытого текста a..z -> буква шифротекста (таблица 2.5 в лабе)
    inverse = {plain: cipher for cipher, plain in mapping.items()}
    return {plain: inverse.get(plain, "?") for plain in ALPHABET.lower()}


def add_substitution(mapping, cipher, plain):
    #добавляет догадку шифр -> открытый текст. возвращает сообщение об ошибке или None
    cipher, plain = cipher.upper(), plain.lower()
    if cipher not in ALPHABET or len(plain) != 1 or not plain.isalpha():
        return "a substitution looks like W=t (one cipher letter = one plain letter)"
    for other_cipher, other_plain in mapping.items():
        if other_plain == plain and other_cipher != cipher:
            return f"'{plain}' is already the image of {other_cipher}; remove it first (-{other_cipher})"
    mapping[cipher] = plain
    return None


# вывод------------------------------------------------------------------

def print_frequency_tables(counts):
    total = sum(counts.values())
    print(f"Total letters: {total}\n")
    print("Letter frequencies (alphabetical):")
    print("  Letter " + " ".join(f"{c:>4}" for c in ALPHABET))
    print("  Count  " + " ".join(f"{counts[c]:>4}" for c in ALPHABET))
    print("\nLetter frequencies (descending):")
    order = sorted_by_frequency(counts)
    print("  Letter " + " ".join(f"{c:>4}" for c in order))
    print("  Count  " + " ".join(f"{counts[c]:>4}" for c in order))
    print("  %      " + " ".join(f"{100 * counts[c] / total:>4.1f}" for c in order))
    print("  English " + " ".join(f"{c:>4}" for c in english_order()))
    print()


def print_key(mapping):
    key = recover_key(mapping)
    print("Recovered key:")
    print("  Plaintext  " + " ".join(key))
    print("  Ciphertext " + " ".join(key[p] for p in key))


def print_wrapped(text, width=95, limit=None):
    words, line, lines = text.split(" "), "", []
    for word in words:
        if line and len(line) + 1 + len(word) > width:
            lines.append(line)
            line = word
        else:
            line = f"{line} {word}" if line else word
    lines.append(line)
    for out in lines[:limit]:
        print("  " + out)
    if limit and len(lines) > limit:
        print("  ...")


# графики------------------------------------------------------------------

def save_charts(counts, folder):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    os.makedirs(folder, exist_ok=True)
    charts = [
        ("english_frequencies.png", "Frequency of English letters (Table 2.2)",
         [ENGLISH_FREQ[c] for c in ALPHABET], "Frequency, %"),
        ("ciphertext_frequencies.png", "Frequency of letters in the intercepted ciphertext (V16)",
         [counts[c] for c in ALPHABET], "Number of occurrences"),
    ]
    for name, title, values, ylabel in charts:
        fig, ax = plt.subplots(figsize=(8, 3.2), dpi=200)
        ax.bar(list(ALPHABET), values, width=0.6, color="#2a78d6", zorder=3)
        ax.set_title(title, fontsize=11, color="#0b0b0b")
        ax.set_xlabel("Letters", color="#52514e")
        ax.set_ylabel(ylabel, color="#52514e")
        ax.grid(axis="y", color="#e4e3df", linewidth=0.8, zorder=0)
        for side in ("top", "right"):
            ax.spines[side].set_visible(False)
        for side in ("left", "bottom"):
            ax.spines[side].set_color("#b9b8b3")
        ax.tick_params(colors="#52514e", labelsize=9)
        ax.margins(x=0.01)
        fig.tight_layout()
        fig.savefig(os.path.join(folder, name))
        plt.close(fig)
        print(f"Saved {os.path.join(folder, name)}")


# режимы работы------------------------------------------------------------------

def read_steps(path):
    #каждая непустая строка: 'V=e W=t  # комментарий'. возвращает [(комментарий, пары)]
    steps = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            body, _, comment = line.partition("#")
            pairs = [p.split("=") for p in body.split()]
            if pairs:
                steps.append((comment.strip(), pairs))
    return steps


def run_steps(text, steps_path, preview_lines=6):
    mapping = {}
    for number, (comment, pairs) in enumerate(read_steps(steps_path), start=1):
        for cipher, plain in pairs:
            error = add_substitution(mapping, cipher, plain)
            if error:
                sys.exit(f"Step {number}: {error}")
        guesses = ", ".join(f"{c.upper()}->{p.lower()}" for c, p in pairs)
        print(f"Step {number}: {guesses}   ({comment})")
        print_wrapped(partial_decrypt(text, mapping), limit=preview_lines)
        print()
    return mapping


def main():
    for stream in (sys.stdin, sys.stdout):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")

    # читаем шифротекст из файла
    with open(CIPHERTEXT_FILE, encoding="utf-8") as f:
        text = f.read().strip()

    # считаем и выводим частоты
    counts = letter_counts(text)
    print_frequency_tables(counts)

    # сохраняем графики
    save_charts(counts, CHARTS_FOLDER)

    # прогоняем шаги из файла
    mapping = run_steps(text, STEPS_FILE)

    # выводим ключ
    print_key(mapping)
    missing = [c for c in ALPHABET if counts[c] and c not in mapping]
    if missing:
        print(f"\nCipher letters without a guess: {' '.join(missing)}")

    # выводим расшифрованный текст
    print("\nDecrypted text:")
    print_wrapped(full_decrypt(text, mapping))


if __name__ == "__main__":
    main()