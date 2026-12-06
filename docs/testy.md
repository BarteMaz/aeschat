# Testy

Framework: **GoogleTest v1.18.0** (pobierany przez `FetchContent`). Testy są rejestrowane w CTest przez `gtest_discover_tests`, więc każdy `TEST` to osobny test CTest z etykietą.

## Dwa zestawy

| Plik wykonywalny | Etykieta CTest | Liczba | Kiedy przechodzi |
|---|---|---|---|
| `aeschat_core_tests` | `core` | 58 | zawsze |
| `aeschat_crypto_tests` | `crypto` | 68 | zawsze (algorytmy są zaimplementowane) |

```bash
ctest --test-dir build --output-on-failure  # wszystko
ctest --test-dir build -L core              # tylko core
ctest --test-dir build -L crypto            # tylko kryptografia
ctest --test-dir build -R Cmac              # po nazwie (regex)
./build/tests/aeschat_crypto_tests --gtest_filter='Aes128*'   # bezpośrednio GoogleTest

# w Dockerze
docker compose run --rm aeschat test -L core
docker compose run --rm dev test -L crypto   # z aktualnymi źródłami z dysku
```

Wynik dla obecnej implementacji: **126/126 testów przechodzi** (58 `core`, 68 `crypto`), kompilacja GCC 14 bez ostrzeżeń. Testy `crypto` porównują własną implementację z wektorami z oryginalnych dokumentów NIST i RFC, więc przejście ich oznacza zgodność ze standardami. Dodatkowo tablice AES są sprawdzane już w czasie kompilacji (`static_assert` w `aes_tables.hpp`).

## Testy `core`

| Plik | Co sprawdza |
|---|---|
| `test_hex.cpp` | `to_hex`/`from_hex`: małe i wielkie litery, round-trip, nieparzysta długość, zły znak |
| `test_secure_key.cpp` | `SecureKey`: `static_assert` na braku kopiowania, przeniesienie zeruje źródło, `secure_zero`, losowość `random()` |
| `test_constant_time.cpp` | `constant_time_equal`: równość, różnica na każdej pozycji, różne długości |
| `test_frame.cpp` | serializacja zgodna z ramką złożoną ręcznie bajt po bajcie, `parse(serialize(f)) == f`, ramki ucięte, za długie, z nadmiarem bajtów i z nieznanym typem, granice `decode_length` |
| `test_message.cpp` | układ bajtów treści, round-trip każdego typu (z polskimi znakami i emoji), granice nicku i tekstu, ucięta treść, tekst w HELLO |
| `test_commands.cpp` | `parse_command`: wszystkie komendy, białe znaki, `//`, nieznane komendy, wielkość liter, `/help` zawiera każdą komendę |
| `test_key_loader.cpp` | parsowanie klucza, BOM i białe znaki, zła długość, zły znak, zapis i odczyt pliku; dwa klucze 2AES w jednej i w dwóch liniach |

## Testy `crypto`

| Plik | Źródło wektorów | Co sprawdza |
|---|---|---|
| `test_aes.cpp` | FIPS-197 4.2, Fig. 7, A.1, B, C.1 | `xtime`, `gmul`, `gf_inverse`, wartości S-boxa, `inv_sbox ∘ sbox = id`, Rcon, klucze rund w0–w3, w4–w7 i w40–w43, szyfrowanie i deszyfrowanie (także w miejscu), round-trip 64 losowych bloków |
| `test_ctr.cpp` | SP 800-38A F.5.1, F.5.2 | 4 bloki szyfrowania i deszyfrowania, blok po bloku = jedno wywołanie, przeniesienie w liczniku, niepełny ostatni blok, round-trip dla 0/1/15/16/17/1000 B, **atak bit-flipping** |
| `test_cmac.cpp` | RFC 4493 sekcja 4 | podklucze K1/K2, przykłady 1–4 (0, 16, 40, 64 B), zmiana dowolnego bitu zmienia tag |
| `test_kdf.cpp` | definicja z planu | `K_enc = AES_K(01 0…)`, `K_mac = AES_K(02 0…)`, klucze różne od siebie i od klucza głównego |
| `test_two_aes.cpp` | FIPS-197 C.1 + wektor z OpenSSL | 2AES = `E_K2(E_K1(P))`: wektor znany, zgodność z dwoma `Aes128`, deszyfrowanie, kolejność kluczy ma znaczenie, różnica od pojedynczego AES, round-trip, w miejscu, odrzucenie `K1 = K2`, `Ctr<Cipher>`; `Algorithm`: parsowanie, liczba kluczy, fabryka |
| `test_secure_channel.cpp` | | `open(seal(m)) == m`, pusta wiadomość, różne szyfrogramy dla tej samej treści, unikalność i układ nonce, różne prefiksy sesji, odrzucenie zmienionego szyfrogramu, nonce, tagu i typu oraz uciętego szyfrogramu i złego klucza, zgodność po serializacji; kanał 2AES (round-trip, zły/zamieniony klucz, inny algorytm, zła liczba kluczy) |

## Pomocniki (`tests/test_helpers.hpp`)

- `test::bytes("hex z ewentualnymi spacjami")` → `vector<byte>`,
- `test::block("...")` → `array<byte, 16>`, `test::array<N>("...")`,
- `test::key("...")` → `Key128`,
- `test::hex(span)` → string (czytelne komunikaty przy błędach),
- `test::pseudo_random_bytes(size, seed)`: deterministyczne dane do testów round-trip.

## Sanitizery

```bash
cmake -S . -B build-asan -G Ninja -DAESCHAT_SANITIZE=ON
cmake --build build-asan && ctest --test-dir build-asan
```

## Rozszerzenie na później

Test integracyjny (serwer na losowym porcie i dwóch klientów Asio na localhost) jest odłożony jako opcjonalne rozszerzenie. Metoda `Server::port()` jest już przygotowana z myślą o nim.
