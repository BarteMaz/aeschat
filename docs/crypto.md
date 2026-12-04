# Moduł `crypto/`

Biblioteka statyczna `aeschat_crypto`, przestrzeń nazw `aeschat::crypto`. **Nie ma żadnych zależności zewnętrznych**, tylko bibliotekę standardową C++23. Wszystkie algorytmy (AES-128, tryb CTR, AES-CMAC i KDF) są napisane ręcznie na podstawie standardów, bez OpenSSL ani innej biblioteki kryptograficznej.

## W skrócie

| Parametr | Wartość |
|---|---|
| Szyfr blokowy | AES-128 (FIPS-197): blok 128 bitów, klucz 128 bitów, 10 rund |
| Tryb szyfrowania | CTR (NIST SP 800-38A), bez dopełnienia |
| Uwierzytelnianie | AES-CMAC (NIST SP 800-38B / RFC 4493), pełny tag 16 B |
| Konstrukcja | Encrypt-then-MAC, osobne klucze do szyfrowania i do MAC |
| Klucze robocze | `K_enc = AES_K(01 00…00)`, `K_mac = AES_K(02 00…00)` |
| Nonce | 12 B: losowy prefiks sesji (8 B) ‖ licznik wiadomości (4 B, BE) |
| Blok startowy CTR | `nonce ‖ 00 00 00 01` |
| Weryfikacja | 102 testy (54 `core` + 48 `crypto`) z wektorami FIPS-197, SP 800-38A i RFC 4493 |

## Pliki

| Plik | Zawartość |
|---|---|
| `block_cipher.hpp` | `concept BlockCipher`: wymagania wobec szyfru blokowego |
| `aes_tables.hpp` | arytmetyka GF(2⁸), S-box, odwrotny S-box i Rcon generowane w czasie kompilacji (`constexpr`/`consteval`) |
| `aes.hpp`, `src/aes.cpp` | `Aes128`: rozwinięcie klucza, transformacje rund, szyfrowanie i deszyfrowanie bloku |
| `ctr.hpp` | `Ctr<C>`: tryb licznika (szablon po szyfrze) |
| `cmac.hpp` | `Cmac<C>`: podklucze K1/K2 i obliczanie tagu (szablon po szyfrze) |
| `kdf.hpp`, `src/kdf.cpp` | `derive_keys`: wyprowadzenie `K_enc` i `K_mac` z klucza głównego |
| `secure_key.hpp` | `SecureKey<N>` / `Key128` (RAII, zerowanie pamięci), `secure_zero` |
| `constant_time.hpp` | `constant_time_equal`: porównanie tagów w stałym czasie |
| `hex.hpp`, `src/hex.cpp` | `to_hex`, `from_hex` |
| `not_implemented.hpp` | wyjątek `NotImplemented`, pozostałość po etapie stubów; obecnie żaden algorytm go nie rzuca |

## Jak AES jest używany w czacie

```
klucz główny K (128 b, z --key / --key-file)
        │
        ▼  derive_keys (kdf.cpp)
  K_enc = AES_K(01 00…00)        K_mac = AES_K(02 00…00)
        │                               │
        ▼                               ▼
  Aes128 enc_cipher_              Aes128 mac_cipher_          (w SecureChannel)
        │                               │
        ▼                               ▼
  Ctr<Aes128>(nonce ‖ 00000001)   Cmac<Aes128>
  ciphertext = P ⊕ keystream      tag = CMAC(type ‖ nonce ‖ ciphertext)
```

1. Klient wczytuje 128-bitowy klucz współdzielony (`client/key_loader.cpp`) do `Key128`.
2. `protocol::SecureChannel` wywołuje `derive_keys`: jedna instancja `Aes128` z kluczem głównym szyfruje dwa stałe bloki z etykietami `0x01` i `0x02`. Klucz główny ani jego klucze rund nie są potem przechowywane.
3. Z kluczy roboczych powstają dwa obiekty `Aes128` (osobne rozwinięcia klucza dla szyfrowania i MAC), które żyją przez całą sesję.
4. `seal` (wysyłanie): nonce = prefiks ‖ licznik, szyfrowanie `Ctr<Aes128>` od bloku `nonce ‖ 00 00 00 01`, a potem `Cmac<Aes128>` nad `type ‖ nonce ‖ ciphertext`.
5. `open` (odbiór): najpierw tag jest liczony ponownie i porównywany w stałym czasie, a dopiero przy zgodności szyfrogram jest deszyfrowany tym samym CTR. Ramka z innym kluczem lub zmieniona po drodze jest odrzucana (`AuthFailed`) bez deszyfrowania.

Serwer nie używa modułu `crypto` do szyfrowania: nie zna klucza i przekazuje ramki dalej bez zmian. Szczegóły formatu ramki: [protocol.md](protocol.md).

W czacie używany jest tylko kierunek szyfrowania AES (`encrypt_block`), bo zarówno CTR, jak i CMAC go wymagają. `decrypt_block` jest zaimplementowany i przetestowany (FIPS-197 C.1), ale protokół z niego nie korzysta.

## Implementacja

### Tablice i arytmetyka GF(2⁸) (`aes_tables.hpp`)

Żadna tablica nie jest wklejona jako literał: wszystko jest liczone przez kompilator.

| Symbol | Implementacja |
|---|---|
| `xtime(a)` | mnożenie przez `{02}`: przesunięcie w lewo i XOR z `0x1B`, jeśli najstarszy bit był ustawiony (wielomian `x⁸ + x⁴ + x³ + x + 1`, stała `kReductionPolynomial = 0x11B`) |
| `gmul(a, b)` | mnożenie „chłopskie” (Russian peasant): dla każdego bitu `b` dodaj (XOR) `a`, potem `a = xtime(a)` |
| `gf_inverse(a)` | `a²⁵⁴` przez szybkie potęgowanie (w grupie multiplikatywnej rzędu 255 to odwrotność); `gf_inverse(0) = 0` wychodzi z tego wzoru samo |
| `affine_transform(b)` | `b ⊕ rotl(b,1) ⊕ rotl(b,2) ⊕ rotl(b,3) ⊕ rotl(b,4) ⊕ 0x63`, równoważne wzorowi 5.1 z FIPS-197 |
| `make_sbox()` (`consteval`) | `sbox[x] = affine_transform(gf_inverse(x))` |
| `make_inv_sbox(sbox)` (`consteval`) | `inv_sbox[sbox[x]] = x` |
| `make_rcon()` (`consteval`) | `rcon[1] = 01`, `rcon[i] = xtime(rcon[i-1])`, indeks 0 nieużywany |

Na końcu pliku `static_assert`y sprawdzają wartości z FIPS-197 (np. `sbox[0x53] == 0xED`, `gmul(0x57, 0x83) == 0xC1`, `rcon[10] == 0x36`), więc błąd w tablicach to błąd kompilacji, a nie tylko nieudany test.

### `Aes128` (`aes.hpp`, `src/aes.cpp`)

```cpp
class Aes128 {
public:
    static constexpr std::size_t block_size = 16, key_size = 16, rounds = 10;
    static constexpr std::size_t round_keys_size = 176;
    using Block = std::array<std::byte, 16>;

    explicit Aes128(std::span<const std::byte, key_size> key);   // wywołuje expand_key
    void encrypt_block(std::span<const std::byte, 16> in, std::span<std::byte, 16> out) const;
    void decrypt_block(std::span<const std::byte, 16> in, std::span<std::byte, 16> out) const;
    std::span<const std::byte, 176> round_keys() const noexcept;  // do testu FIPS-197 A.1
};
static_assert(BlockCipher<Aes128>);
```

**Rozwinięcie klucza** (`expand_key`, FIPS-197 5.2): 44 słowa 4-bajtowe `w[0..43]` zapisane jedno po drugim w `round_keys_` (176 B), więc klucz rundy `r` to po prostu bajty `[16r, 16r + 16)`. Pierwsze 4 słowa to klucz, a każde kolejne to `w[i] = w[i-4] ⊕ temp`, gdzie dla `i % 4 == 0` słowo `temp` przechodzi przez `RotWord`, `SubWord` i XOR z `Rcon[i/4]`. Bufor `temp` jest na końcu zerowany.

**Stan** to 16 bajtów w układzie kolumnowym (`state[r + 4c]` = wiersz `r`, kolumna `c`), dokładnie jak blok wejściowy (FIPS-197 3.4). Transformacje są w anonimowej przestrzeni nazw w `aes.cpp`:

| Funkcja | Działanie |
|---|---|
| `sub_bytes` / `inv_sub_bytes` | podstawienie przez `sbox` / `inv_sbox` |
| `shift_rows` / `inv_shift_rows` | wiersz `r` obracany o `r` pozycji w lewo / w prawo |
| `mix_columns` | mnożenie kolumny przez `{03}x³ + {01}x² + {01}x + {02}`; zamiast 16 mnożeń używany jest wzór `b_i = a_i ⊕ all ⊕ xtime(a_i ⊕ a_(i+1))`, gdzie `all = a0 ⊕ a1 ⊕ a2 ⊕ a3` (4 wywołania `xtime` na kolumnę) |
| `inv_mix_columns` | korzysta z rozkładu `{0b}x³ + {0d}x² + {09}x + {0e} = ({03}x³ + {01}x² + {01}x + {02}) · ({04}x² + {05})`: tani krok wstępny (`a0 ^= 4·(a0⊕a2)`, `a1 ^= 4·(a1⊕a3)`, …), a potem zwykłe `mix_columns` („The Design of Rijndael”, 4.1.3) |
| `add_round_key` | XOR stanu z kluczem rundy |

**Szyfrowanie** (FIPS-197, rys. 5): `AddRoundKey(0)`, potem 9 pełnych rund (`SubBytes`, `ShiftRows`, `MixColumns`, `AddRoundKey`) i ostatnia runda bez `MixColumns`. **Deszyfrowanie** (rys. 12) wykonuje odwrotne kroki w odwrotnej kolejności, z kluczami rund od 10 do 0.

Kontrakty i RAII:

- wejście jest kopiowane do lokalnego stanu, więc `in` i `out` mogą być tym samym buforem (test `Aes128Vectors.InPlace`),
- obiekt jest niezmienny po konstrukcji, dlatego `encrypt_block`/`decrypt_block` są `const` i jeden `Aes128` może obsługiwać wiele wywołań CTR i CMAC,
- kopiowanie jest zabronione, przeniesienie zeruje źródło, a destruktor zeruje klucze rund (`secure_zero`).

### `concept BlockCipher` (`block_cipher.hpp`)

```cpp
template <typename C>
concept BlockCipher = requires(const C& cipher,
                               std::span<const std::byte, C::block_size> in,
                               std::span<std::byte, C::block_size> out) {
    { C::block_size } -> std::convertible_to<std::size_t>;
    requires C::block_size > 0;
    { cipher.encrypt_block(in, out) } -> std::same_as<void>;
};
```

Wymagany jest tylko kierunek szyfrowania, bo CTR i CMAC używają wyłącznie `encrypt_block`. `Ctr` i `Cmac` działają z każdym typem spełniającym koncept (np. przyszły AES-256).

### `Ctr<C>` (`ctr.hpp`)

```cpp
template <BlockCipher C>
class Ctr {
public:
    Ctr(const C& cipher, std::span<const std::byte, C::block_size> initial_counter);
    void apply(std::span<const std::byte> in, std::span<std::byte> out);  // out.size() == in.size()
    const CounterBlock& counter() const noexcept;                        // następny blok licznika
};
```

- `keystream_i = E_K(counter_i)`, `out = in ⊕ keystream`. Szyfrowanie i deszyfrowanie to ta sama operacja.
- Licznik to **cały blok traktowany jako liczba big-endian**, zwiększany o 1 po każdym bloku z przeniesieniem (`increment` idzie od ostatniego bajtu; po `ff…ff` wraca do zera). Tak liczą wektory SP 800-38A. W czacie blok startowy to `nonce ‖ 00 00 00 01`, więc zmieniają się tylko 4 ostatnie bajty (test `Ctr.CounterIncrementsBigEndianWithCarry`).
- Ostatni niepełny blok używa początku strumienia klucza, bez dopełnienia, więc szyfrogram ma dokładnie długość tekstu jawnego.
- Kolejne wywołania `apply` kontynuują od następnego bloku licznika, a niewykorzystana reszta strumienia klucza z niepełnego bloku przepada.
- Bufor strumienia klucza jest zerowany po użyciu.
- Różne rozmiary `in` i `out` → `std::invalid_argument`. Szyfrowanie w miejscu (ten sam bufor) jest dozwolone.
- `cipher` jest trzymany przez referencję i musi żyć dłużej niż obiekt `Ctr`.

Sam CTR nie chroni integralności: zmiana bitu szyfrogramu zmienia ten sam bit tekstu jawnego (test `Ctr.BitFlippingAttack`). Dlatego w czacie każda ramka ma tag CMAC.

### `Cmac<C>` (`cmac.hpp`)

```cpp
template <BlockCipher C>
class Cmac {
public:
    using Tag = std::array<std::byte, C::block_size>;
    explicit Cmac(const C& cipher);                          // wylicza K1, K2
    Tag compute(std::span<const std::byte> message) const;  // pełny 16-bajtowy tag
    const Tag& k1() const noexcept;                          // do testu RFC 4493
    const Tag& k2() const noexcept;
};
```

Algorytm (RFC 4493, sekcja 2):

1. **Podklucze:** `L = E_K(0¹²⁸)`, `K1 = dbl(L)`, `K2 = dbl(K1)`. `dbl` to mnożenie przez `x` w GF(2¹²⁸): przesunięcie całego bloku o bit w lewo i XOR `Rb = 0x87` z ostatnim bajtem, jeśli wypadł najstarszy bit. XOR jest zawsze wykonywany z maską `0x00`/`0xFF`, więc czas nie zależy od bitu klucza. `L` jest zerowany po użyciu.
2. **CBC-MAC** z zerowym IV po wszystkich blokach poza ostatnim: `mac = E_K(mac ⊕ M_i)`.
3. **Ostatni blok:** pełny → `M_n ⊕ K1`, niepełny → `(M_n ‖ 10…0) ⊕ K2`. Pusta wiadomość to jeden niepełny blok.
4. Ostatnie szyfrowanie daje tag. Bufor z ostatnim wejściem (zawiera K1 lub K2) jest zerowany, a destruktor zeruje podklucze.

`static_assert` w klasie dopuszcza tylko bloki 64- i 128-bitowe (dla 64 bitów `Rb = 0x1B`), czyli te, dla których SP 800-38B definiuje CMAC.

### `derive_keys` (`kdf.hpp`, `src/kdf.cpp`)

```cpp
struct WorkingKeys { Key128 enc; Key128 mac; };
WorkingKeys derive_keys(const Key128& master_key);
// K_enc = AES_K(0x01 ‖ 0x00 × 15), K_mac = AES_K(0x02 ‖ 0x00 × 15)
```

Jedno rozwinięcie klucza głównego obsługuje obie etykiety (`kEncKeyLabel`, `kMacKeyLabel`). Tymczasowy blok z wynikiem jest zerowany po przeniesieniu do `Key128`, a klucze rund klucza głównego zeruje destruktor `Aes128`. To uproszczony KDF (jedno wywołanie AES na klucz), wystarczający przy losowym kluczu głównym; standardowym wyborem byłby np. HKDF.

### Narzędzia

| Symbol | Opis |
|---|---|
| `SecureKey<N>` / `Key128` | właściciel klucza (RAII): tylko przenoszenie (`= delete` dla kopiowania), zerowanie w destruktorze i w obiekcie, z którego przeniesiono; `bytes()` zwraca `span<const byte, N>`; `random()` losuje klucz z `std::random_device` |
| `secure_zero(span<byte>)` | zerowanie przez wskaźnik `volatile`, którego kompilator nie usunie jako „martwego zapisu” |
| `constant_time_equal(a, b)` | porównanie bez wczesnego `return`: XOR każdej pary bajtów, akumulacja przez OR |
| `to_hex` / `from_hex` | konwersje hex ↔ bajty; `from_hex` zwraca `std::expected<vector<byte>, HexError>` |

## Testy

```bash
ctest --test-dir build -L crypto                             # 48 testów kryptografii
./build/tests/aeschat_crypto_tests --gtest_filter='Cmac.*'   # wybrana grupa
docker compose run --rm dev test -L crypto                   # w Dockerze
```

| Grupa | Źródło wektorów |
|---|---|
| `AesGf256.*`, `AesTables.*` | FIPS-197 4.2, rys. 7 i 14 |
| `Aes128.KeyExpansionAppendixA1` | FIPS-197 A.1 |
| `Fips197/Aes128Vectors.*` | FIPS-197 B i C.1 (szyfrowanie, deszyfrowanie, w miejscu) |
| `Ctr.*`, `Lengths/CtrRoundTrip.*` | SP 800-38A F.5.1 i F.5.2, przeniesienie w liczniku, niepełne bloki, bit-flipping |
| `Cmac.*` | RFC 4493 sekcja 4: K1/K2 i przykłady 1–4 |
| `Kdf.*` | definicja `K_enc`/`K_mac` z protokołu |
| `SecureChannelTest.*` | cały kanał: round-trip i odrzucanie każdej manipulacji ramką |

Wszystkie 102 testy przechodzą (GCC 14, bez ostrzeżeń przy `-Wall -Wextra -Wpedantic -Wshadow -Wconversion`). Pełny opis: [testy.md](testy.md).

## Ograniczenia implementacji

- AES używa tablic lookup (S-box) indeksowanych danymi zależnymi od klucza, więc jest podatny na ataki czasowe przez pamięć podręczną (cache-timing). Implementacje produkcyjne używają instrukcji AES-NI albo technik bitslicing.
- Kod nie był audytowany i służy celom edukacyjnym.
- Pozostałe ograniczenia całego systemu (klucz współdzielony, brak forward secrecy, brak ochrony przed replay): [README](../README.md#ograniczenia-bezpieczeństwa).
