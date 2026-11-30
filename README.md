# AESChat

Konsolowy czat klient–serwer z szyfrowaniem end-to-end. Serwer przyjmuje wielu klientów i działa jako **ślepy przekaźnik**: rozsyła zaszyfrowane ramki, ale nie zna klucza, więc nie może ich odczytać ani podrobić. Klienci mają interfejs tekstowy (TUI) w terminalu, a wiadomości są szyfrowane **własnoręcznie zaimplementowanym AES-128 w trybie CTR** i uwierzytelniane **AES-CMAC** (Encrypt-then-MAC).

Projekt zaliczeniowy z Zaawansowanego C++ z częścią demonstracyjną na Kryptografię.

```
╭ AESChat ──────────────────────────────────────────────────────────────╮
│[10:17:26] * Connected to 127.0.0.1:5555.                              │
│[10:17:26] * bob joined the chat                                       │
│[10:17:26] ! rejected a frame: MAC verification failed (wrong key ...) │
│[10:17:28] alice: Cześć Bob!                                           │
│[10:17:29] bob: Hej Alice!                                             │
├───────────────────────────────────────────────────────────────────────┤
│> type a message or /help                                              │
╰───────────────┬───────────┬───────────────────────────────────────────╯
 127.0.0.1:5555 │ Connected │ 🔒 AES-128-CTR + CMAC                 alice
```

> **Stan projektu:** sieć, protokół, serwer, klient, testy i Docker są gotowe. Algorytmy kryptograficzne (AES-128, CTR, CMAC, KDF) są celowo **stubami** do samodzielnej implementacji; opis tego, co trzeba napisać, jest w [docs/crypto.md](docs/crypto.md). Dopóki ich nie ma, testy z etykietą `crypto` nie przechodzą, a klient kończy działanie z komunikatem „encryption algorithms are not implemented yet”.

## Spis treści

- [Zależności](#zależności)
- [Szybki start w Dockerze](#szybki-start-w-dockerze)
- [Budowanie bez Dockera](#budowanie-bez-dockera)
- [Uruchomienie](#uruchomienie)
- [Pomoc w aplikacji](#pomoc-w-aplikacji)
- [Protokół w skrócie](#protokół-w-skrócie)
- [Użyte biblioteki](#użyte-biblioteki)
- [Zagadnienia zaawansowanego C++](#zagadnienia-zaawansowanego-c)
- [Testy](#testy)
- [Ograniczenia bezpieczeństwa](#ograniczenia-bezpieczeństwa)
- [Dokumentacja kodu](#dokumentacja-kodu)
- [AI policy](#ai-policy)

## Zależności

| Zależność | Wersja | Skąd |
|---|---|---|
| Kompilator C++23 | GCC ≥ 14, Clang ≥ 18, MSVC 19.38+ | system |
| CMake | ≥ 3.24 | system |
| Boost (Asio, Program_options) | ≥ 1.81 | system / vcpkg |
| FTXUI | v7.0.3 | pobierane automatycznie (`FetchContent`) |
| GoogleTest | v1.18.0 | pobierane automatycznie (`FetchContent`) |

Moduł `crypto/` nie ma **żadnych** zależności zewnętrznych.

Najprościej używać obrazu Dockera, który zawiera wszystko powyżej.

## Szybki start w Dockerze

Wymagany Docker (na Windowsie: Docker Desktop z backendem WSL 2). Wszystkie komendy wykonuje się w katalogu repozytorium.

```bash
# 1. Zbudowanie obrazu (kompiluje cały projekt)
docker compose build

# 2. Testy
docker compose run --rm aeschat test            # wszystkie
docker compose run --rm aeschat test -L core    # tylko te niezależne od algorytmów

# 3. Wspólny klucz (zapisywany w ./keys/chat.key)
docker compose run --rm aeschat gen-key /keys/chat.key

# 4. Serwer w tle
docker compose up -d server

# 5. Klienci, każdy w osobnym terminalu
docker compose run --rm client --nick alice --key-file /keys/chat.key
docker compose run --rm client --nick bob   --key-file /keys/chat.key

# 6. Sprzątanie
docker compose down
```

Szybka iteracja podczas pisania kryptografii (źródła montowane z dysku, przyrostowa kompilacja):

```bash
docker compose run --rm dev test -L crypto
```

Szczegóły: [docs/docker.md](docs/docker.md).

## Budowanie bez Dockera

Ubuntu 24.04:

```bash
sudo apt install g++-14 cmake ninja-build git libboost-dev libboost-program-options-dev
cmake -S . -B build -G Ninja -DCMAKE_CXX_COMPILER=g++-14
cmake --build build
ctest --test-dir build --output-on-failure
```

Opcje CMake:

| Opcja | Domyślnie | Znaczenie |
|---|---|---|
| `AESCHAT_BUILD_TESTS` | `ON` | budowanie testów GoogleTest |
| `AESCHAT_BUILD_CLIENT` | `ON` | budowanie klienta (wymaga FTXUI) |
| `AESCHAT_WARNINGS_AS_ERRORS` | `OFF` | `-Werror` / `/WX` |
| `AESCHAT_SANITIZE` | `OFF` | AddressSanitizer + UndefinedBehaviorSanitizer |

## Uruchomienie

```bash
# Klucz: 32 cyfry hex (128 bitów)
./build/client/aeschat-client --gen-key --key-file chat.key
# alternatywnie: openssl rand -hex 16 > chat.key

# Serwer
./build/server/aeschat-server --port 5555

# Klienci (w osobnych terminalach)
./build/client/aeschat-client --host 127.0.0.1 --nick alice --key-file chat.key
./build/client/aeschat-client --host 127.0.0.1 --nick bob   --key-file chat.key
```

Klient z innym kluczem połączy się z serwerem, ale każda ramka od pozostałych zostanie odrzucona z czerwonym ostrzeżeniem o nieudanej weryfikacji MAC. To demo „złego klucza” z prezentacji.

## Pomoc w aplikacji

- `aeschat-server --help`, `aeschat-client --help` (Boost.Program_options),
- w kliencie: `/help` (lista komend), `/info` (parametry szyfrowania), `/clear`, `/quit` (albo Ctrl+C), `//tekst` wysyła wiadomość zaczynającą się od `/`. PageUp i PageDown przewijają historię.

## Protokół w skrócie

```
+-----------+---------+-------------+-----------------+--------------+
| length    | type    | nonce       | ciphertext      | tag (CMAC)   |
| 4 B (BE)  | 1 B     | 12 B        | N B             | 16 B         |
+-----------+---------+-------------+-----------------+--------------+
```

- `type`: `0x01 HELLO`, `0x02 CHAT`, `0x03 BYE` (jawny, czytany przez serwer),
- `nonce` = 64-bitowy losowy prefiks sesji ‖ 32-bitowy licznik wiadomości,
- blok licznika CTR = `nonce ‖ 00 00 00 01`,
- `tag = CMAC(K_mac, type ‖ nonce ‖ ciphertext)`,
- treść po odszyfrowaniu: `nick_len (1 B) ‖ nick ‖ timestamp (8 B, ms) ‖ tekst UTF-8`,
- `K_enc = AES_K(01 00…00)`, `K_mac = AES_K(02 00…00)` (uproszczony KDF),
- maksymalna ramka: 64 KiB.

Pełna specyfikacja: [docs/protocol.md](docs/protocol.md).

## Użyte biblioteki

| Biblioteka | Rola | Gdzie |
|---|---|---|
| **FTXUI** | interfejs TUI klienta: historia, pole wpisywania, pasek statusu | `client/ui.*` |
| **Boost.Asio** | asynchroniczny TCP, korutyny C++20 (`co_spawn`, `awaitable`), `signal_set` | `server/`, `client/connection.*` |
| **Boost.Program_options** | parsowanie argumentów i `--help` | `server/main.cpp`, `client/main.cpp` |
| **GoogleTest** | testy jednostkowe (wektory NIST/RFC, protokół, komendy) | `tests/` |
| *(brak)* | AES, CTR, CMAC, KDF: implementacja własna | `crypto/` |

## Zagadnienia zaawansowanego C++

Numery linii odnoszą się do obecnej wersji kodu (ze stubami kryptografii).

| Zagadnienie | Gdzie |
|---|---|
| **`constexpr` / `consteval`** | generowanie S-boxa, odwrotnego S-boxa i Rcon w czasie kompilacji: [`aes_tables.hpp:53`](crypto/include/crypto/aes_tables.hpp#L53), `static_assert` na wartościach: [`aes_tables.hpp:80`](crypto/include/crypto/aes_tables.hpp#L80) |
| **Szablony + concepts** | `concept BlockCipher`: [`block_cipher.hpp:19`](crypto/include/crypto/block_cipher.hpp#L19); `Ctr<C>`: [`ctr.hpp:29`](crypto/include/crypto/ctr.hpp#L29); `Cmac<C>`: [`cmac.hpp:27`](crypto/include/crypto/cmac.hpp#L27); `static_assert(BlockCipher<Aes128>)`: [`aes.hpp:60`](crypto/include/crypto/aes.hpp#L60) |
| **Korutyny C++20** | `co_await async_read` w sesji serwera: [`session.cpp:75`](server/session.cpp#L75); pętla `async_accept`: [`server.cpp:42`](server/server.cpp#L42); klient: [`connection.cpp`](client/connection.cpp) |
| **Move semantics + RAII** | `SecureKey` tylko przenoszalny, zeruje pamięć: [`secure_key.hpp:29`](crypto/include/crypto/secure_key.hpp#L29); `Aes128` zeruje klucze rund: [`aes.hpp:35`](crypto/include/crypto/aes.hpp#L35); sesje jako `shared_ptr` + `enable_shared_from_this`: [`session.hpp:31`](server/session.hpp#L31) |
| `std::span`, `std::byte`, `std::array` | całe API kryptograficzne, np. [`aes.hpp:42`](crypto/include/crypto/aes.hpp#L42) |
| `std::variant` + `std::visit` | typy wiadomości: [`message.hpp`](protocol/include/protocol/message.hpp), obsługa w UI: [`ui.cpp:64`](client/ui.cpp#L64), komendy: [`commands.hpp`](client/commands.hpp) |
| `std::expected` (C++23) | parser ramek: [`frame.cpp:72`](protocol/src/frame.cpp#L72), weryfikacja MAC: [`secure_channel.cpp:84`](protocol/src/secure_channel.cpp#L84) |
| Wielowątkowość | `std::jthread` z `io_context::run()`: [`connection.hpp:101`](client/connection.hpp#L101); `asio::post` z UI: [`connection.cpp:50`](client/connection.cpp#L50); `screen.Post` z sieci: [`ui.cpp:58`](client/ui.cpp#L58) |

Rekomendowana czwórka do oceny: `constexpr`, concepts/szablony, korutyny, move semantics + RAII.

## Testy

```bash
ctest --test-dir build --output-on-failure   # wszystkie
ctest --test-dir build -L core               # 54 testy niezależne od algorytmów
ctest --test-dir build -L crypto             # 48 testów wektorami NIST/RFC
```

Źródła wektorów testowych:
- **FIPS-197** (AES): Appendix A.1 (rozwinięcie klucza), B i C.1 (szyfrowanie bloku), sekcja 4.2 (arytmetyka GF(2⁸)),
- **NIST SP 800-38A** (CTR): Appendix F.5.1 i F.5.2,
- **RFC 4493** (AES-CMAC): sekcja 4, podklucze K1/K2 i przykłady 1–4.

Testy `crypto` obejmują też test ataku bit-flipping na sam CTR (materiał na prezentację) oraz wykrywanie każdej manipulacji ramką w `SecureChannel`. Opis wszystkich testów: [docs/testy.md](docs/testy.md).

## Ograniczenia bezpieczeństwa

To implementacja **edukacyjna**, nie do użytku produkcyjnego:

- AES oparty na tablicach lookup jest podatny na ataki czasowe (cache-timing),
- kod nie był audytowany,
- jeden współdzielony klucz (pre-shared key) przekazywany poza programem, bez asymetrycznej wymiany kluczy,
- brak forward secrecy: wyciek klucza odsłania całą historię,
- uproszczony KDF (jedno wywołanie AES na klucz roboczy) zamiast standardowego (np. HKDF),
- brak ochrony przed powtórzeniem (replay) ramek i brak uwierzytelnienia nadawcy w obrębie grupy: każdy, kto zna klucz, może podać się za dowolny nick,
- typ ramki i jej długość są jawne (serwer musi je znać).

## Dokumentacja kodu

Folder [docs/](docs/README.md):

- [architektura.md](docs/architektura.md): moduły, zależności, przepływ danych, wątki,
- [crypto.md](docs/crypto.md): moduł kryptograficzny i lista rzeczy do zaimplementowania,
- [protocol.md](docs/protocol.md): specyfikacja protokołu,
- [serwer.md](docs/serwer.md), [klient.md](docs/klient.md): opis aplikacji,
- [testy.md](docs/testy.md): testy i ich źródła,
- [docker.md](docs/docker.md): obraz, usługi compose, praca na Windowsie.

## AI policy

Podczas pracy nad projektem korzystałem z asystenta AI (Claude, Anthropic) do:
- burzy mózgów nad tematem i planem projektu,
- wygenerowania szkieletu projektu: CMake, modułu sieciowego (serwer i klient), protokołu, interfejsu FTXUI, testów, Dockerfile i dokumentacji,
- <uzupełnić zgodnie z faktycznym użyciem>.

Algorytmy w katalogu `crypto/` (AES-128, CTR, CMAC, KDF): <uzupełnić, np. „napisałem sam, AI pomagało w wyjaśnianiu standardów i przeglądzie kodu”>. Rozumiem każdy fragment tego kodu. Wszystkie wygenerowane przez AI fragmenty zostały przeze mnie przejrzane, przetestowane i w razie potrzeby poprawione.

> Uzupełnij uczciwie na końcu projektu, zgodnie z faktycznym użyciem.

## Licencja

MIT, zobacz [LICENSE](LICENSE).
