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

## Spis treści

- [Zależności](#zależności)
- [Szybki start w Dockerze](#szybki-start-w-dockerze)
- [Budowanie bez Dockera](#budowanie-bez-dockera)
- [Uruchomienie](#uruchomienie)
- [Pomoc w aplikacji](#pomoc-w-aplikacji)
- [Implementacja AES](#implementacja-aes)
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
docker compose run --rm aeschat test -L core    # tylko sieć, protokół, klucz, komendy
docker compose run --rm aeschat test -L crypto  # tylko kryptografia (wektory NIST/RFC)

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

Szybka iteracja podczas zmian w kodzie (źródła montowane z dysku, przyrostowa kompilacja):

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
# Klucz dla 2AES: dwa różne klucze K1 ‖ K2 (64 cyfry hex)
./build/client/aeschat-client --algo 2aes --gen-key --key-file chat2.key
# alternatywnie: openssl rand -hex 16 > chat.key

# Serwer
./build/server/aeschat-server --port 5555

# Klienci (w osobnych terminalach)
./build/client/aeschat-client --host 127.0.0.1 --nick alice --key-file chat.key
./build/client/aeschat-client --host 127.0.0.1 --nick bob   --key-file chat.key

# To samo z 2AES (bez --algo klient zapyta o algorytm przy starcie)
./build/client/aeschat-client --algo 2aes --nick alice --key-file chat2.key
./build/client/aeschat-client --algo 2aes --nick bob   --key-file chat2.key
```

Klient z innym kluczem połączy się z serwerem, ale każda ramka od pozostałych zostanie odrzucona z czerwonym ostrzeżeniem o nieudanej weryfikacji MAC. To demo „złego klucza” z prezentacji.

## Pomoc w aplikacji

- `aeschat-server --help`, `aeschat-client --help` (Boost.Program_options),
- w kliencie: `/help` (lista komend), `/info` (parametry szyfrowania), `/clear`, `/quit` (albo Ctrl+C), `//tekst` wysyła wiadomość zaczynającą się od `/`. PageUp i PageDown przewijają historię.

## Implementacja AES

Cała kryptografia jest w module [`crypto/`](crypto/) i jest napisana ręcznie, tylko z biblioteką standardową C++23 (bez OpenSSL itp.).

| Element | Implementacja | Standard |
|---|---|---|
| **2AES** (`TwoAes`) | podwójny AES-128 na wzór 2DES: `C = E_K2(E_K1(P))`, `P = D_K1(D_K2(C))`; dwa niezależne klucze 128 bitów; zbudowany z dwóch obiektów `Aes128`; wybierany przy starcie klienta (`--algo 2aes` albo menu) | konstrukcja jak 2DES |
| **AES-128** (`Aes128`) | klucz i blok 128 bitów, 10 rund; rozwinięcie klucza do 11 kluczy rund (176 B), `SubBytes`, `ShiftRows`, `MixColumns`, `AddRoundKey` i ich odwrotności | FIPS-197 |
| Tablice AES | S-box, odwrotny S-box i Rcon **liczone w czasie kompilacji** (`constexpr`/`consteval`) z arytmetyki GF(2⁸) i przekształcenia afinicznego, sprawdzane `static_assert`ami | FIPS-197 4.2, 5.1.1 |
| **CTR** (`Ctr<C>`) | strumień klucza `E_K(licznik)`, licznik big-endian zwiększany o 1 na blok, bez dopełnienia; szyfrowanie = deszyfrowanie | NIST SP 800-38A |
| **CMAC** (`Cmac<C>`) | podklucze K1/K2 przez podwajanie w GF(2¹²⁸) (w stałym czasie), CBC-MAC z dopełnieniem `10*`, tag 16 B | NIST SP 800-38B, RFC 4493 |
| **KDF** (`derive_keys`) | `K_enc = AES_K(01 00…00)`, `K_mac = AES_K(02 00…00)` | uproszczony, własny |

Jak to działa w czacie (`protocol::SecureChannel`):

1. Klient wczytuje 128-bitowy klucz współdzielony i wyprowadza z niego dwa klucze robocze: `K_enc` do szyfrowania i `K_mac` do uwierzytelniania.
2. Przy wysyłaniu tworzy unikalny nonce (losowy prefiks sesji ‖ licznik wiadomości), szyfruje treść AES-128-CTR od bloku `nonce ‖ 00 00 00 01` i liczy `tag = CMAC(K_mac, type ‖ nonce ‖ ciphertext)` (Encrypt-then-MAC).
3. Przy odbiorze najpierw weryfikuje tag w stałym czasie, a dopiero potem deszyfruje. Ramka zmieniona po drodze albo zaszyfrowana innym kluczem jest odrzucana.
4. Serwer nie zna klucza: przekazuje zaszyfrowane ramki dalej bez odszyfrowania.

Klucze (główny, robocze, klucze rund, podklucze CMAC, strumień klucza) są zerowane po użyciu (`secure_zero`, RAII w `SecureKey` i `Aes128`). W kliencie komenda `/info` pokazuje parametry szyfrowania.

Szczegółowy opis algorytmów i API: [docs/crypto.md](docs/crypto.md).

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

Numery linii odnoszą się do obecnej wersji kodu.

| Zagadnienie | Gdzie |
|---|---|
| **`constexpr` / `consteval`** | generowanie S-boxa, odwrotnego S-boxa i Rcon w czasie kompilacji: [`aes_tables.hpp:68`](crypto/include/crypto/aes_tables.hpp#L68), `static_assert` na wartościach: [`aes_tables.hpp:101`](crypto/include/crypto/aes_tables.hpp#L101) |
| **Szablony + concepts** | `concept BlockCipher`: [`block_cipher.hpp:19`](crypto/include/crypto/block_cipher.hpp#L19); `Ctr<C>`: [`ctr.hpp:31`](crypto/include/crypto/ctr.hpp#L31); `Cmac<C>`: [`cmac.hpp:25`](crypto/include/crypto/cmac.hpp#L25); `static_assert(BlockCipher<Aes128>)`: [`aes.hpp:57`](crypto/include/crypto/aes.hpp#L57) |
| **Korutyny C++20** | `co_await async_read` w sesji serwera: [`session.cpp:80`](server/session.cpp#L80); pętla `async_accept`: [`server.cpp:45`](server/server.cpp#L45); klient: [`connection.cpp`](client/connection.cpp) |
| **Move semantics + RAII** | `SecureKey` tylko przenoszalny, zeruje pamięć: [`secure_key.hpp:29`](crypto/include/crypto/secure_key.hpp#L29); `Aes128` zeruje klucze rund: [`aes.hpp:36`](crypto/include/crypto/aes.hpp#L36); sesje jako `shared_ptr` + `enable_shared_from_this`: [`session.hpp:31`](server/session.hpp#L31) |
| `std::span`, `std::byte`, `std::array` | całe API kryptograficzne, np. [`aes.hpp:39`](crypto/include/crypto/aes.hpp#L39) |
| `std::variant` + `std::visit` | typy wiadomości: [`message.hpp`](protocol/include/protocol/message.hpp), obsługa w UI: [`ui.cpp:64`](client/ui.cpp#L64), komendy: [`commands.hpp`](client/commands.hpp) |
| `std::expected` (C++23) | parser ramek: [`frame.cpp:72`](protocol/src/frame.cpp#L72), weryfikacja MAC: [`secure_channel.cpp:84`](protocol/src/secure_channel.cpp#L84) |
| Wielowątkowość | `std::jthread` z `io_context::run()`: [`connection.hpp:101`](client/connection.hpp#L101); `asio::post` z UI: [`connection.cpp:50`](client/connection.cpp#L50); `screen.Post` z sieci: [`ui.cpp:58`](client/ui.cpp#L58) |

Rekomendowana czwórka do oceny: `constexpr`, concepts/szablony, korutyny, move semantics + RAII.

## Testy

```bash
ctest --test-dir build --output-on-failure   # wszystkie
ctest --test-dir build -L core               # 58 testów: hex, klucz, ramki, wiadomości, komendy
ctest --test-dir build -L crypto             # 68 testów wektorami NIST/RFC i 2AES
```

Źródła wektorów testowych:
- **FIPS-197** (AES): Appendix A.1 (rozwinięcie klucza), B i C.1 (szyfrowanie bloku), sekcja 4.2 (arytmetyka GF(2⁸)),
- **NIST SP 800-38A** (CTR): Appendix F.5.1 i F.5.2,
- **RFC 4493** (AES-CMAC): sekcja 4, podklucze K1/K2 i przykłady 1–4.

Wszystkie 126 testów przechodzi. Testy `crypto` obejmują też test ataku bit-flipping na sam CTR (materiał na prezentację) oraz wykrywanie każdej manipulacji ramką w `SecureChannel`. Opis wszystkich testów: [docs/testy.md](docs/testy.md).

## Ograniczenia bezpieczeństwa

To implementacja **edukacyjna**, nie do użytku produkcyjnego:

- AES oparty na tablicach lookup (S-box) jest podatny na ataki czasowe (cache-timing); produkcyjne implementacje używają AES-NI lub bitslicingu,
- kod nie był audytowany,
- jeden współdzielony klucz (pre-shared key) przekazywany poza programem, bez asymetrycznej wymiany kluczy,
- brak forward secrecy: wyciek klucza odsłania całą historię,
- uproszczony KDF (jedno wywołanie AES na klucz roboczy) zamiast standardowego (np. HKDF),
- brak ochrony przed powtórzeniem (replay) ramek i brak uwierzytelnienia nadawcy w obrębie grupy: każdy, kto zna klucz, może podać się za dowolny nick,
- typ ramki i jej długość są jawne (serwer musi je znać).

## Dokumentacja kodu

Folder [docs/](docs/README.md):

- [architektura.md](docs/architektura.md): moduły, zależności, przepływ danych, wątki,
- [crypto.md](docs/crypto.md): implementacja AES-128, CTR, CMAC i KDF oraz jej użycie w czacie,
- [protocol.md](docs/protocol.md): specyfikacja protokołu,
- [serwer.md](docs/serwer.md), [klient.md](docs/klient.md): opis aplikacji,
- [testy.md](docs/testy.md): testy i ich źródła,
- [docker.md](docs/docker.md): obraz, usługi compose, praca na Windowsie.

## AI policy

Podczas pracy nad projektem korzystałem z asystenta AI (Claude, Anthropic) do:
- burzy mózgów nad tematem i planem projektu,
- wygenerowania szkieletu projektu: CMake, modułu sieciowego (serwer i klient), protokołu, interfejsu FTXUI, testów, Dockerfile i dokumentacji,
- pomocy w implementacji modułu kryptograficznego
- pisania testów

Algorytmy w katalogu `crypto/` (AES-128, CTR, CMAC, KDF): napisałem sam, AI pomagało w wyjaśnianiu standardów i przeglądzie kodu. Rozumiem każdy fragment tego kodu. Wszystkie wygenerowane przez AI fragmenty zostały przeze mnie przejrzane, przetestowane i w razie potrzeby poprawione.

## Licencja

MIT, zobacz [LICENSE](LICENSE).
