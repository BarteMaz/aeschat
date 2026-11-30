# Moduł `crypto/`

Biblioteka statyczna `aeschat_crypto`, przestrzeń nazw `aeschat::crypto`. **Nie ma żadnych zależności zewnętrznych**, tylko biblioteka standardowa.

## Stan

| Plik | Zawartość | Stan |
|---|---|---|
| `block_cipher.hpp` | `concept BlockCipher` | ✅ gotowe |
| `secure_key.hpp` | `SecureKey<N>`, `Key128`, `secure_zero` | ✅ gotowe |
| `constant_time.hpp` | `constant_time_equal` | ✅ gotowe |
| `hex.hpp`, `src/hex.cpp` | `to_hex`, `from_hex` | ✅ gotowe |
| `not_implemented.hpp` | wyjątek `NotImplemented` | ✅ gotowe |
| `aes_tables.hpp` | GF(2⁸), S-box, odwrotny S-box, Rcon (`constexpr`/`consteval`) | ✅ gotowe |
| `aes.hpp`, `src/aes.cpp` | `Aes128`: rozwinięcie klucza, rundy, szyfrowanie i deszyfrowanie bloku | ✅ gotowe |
| `ctr.hpp` | `Ctr<C>`: tryb licznika | ✅ gotowe |
| `cmac.hpp` | `Cmac<C>`: podklucze K1/K2, obliczanie tagu | ✅ gotowe |
| `kdf.hpp`, `src/kdf.cpp` | `derive_keys`: K_enc i K_mac | ✅ gotowe |

Każde miejsce do uzupełnienia jest oznaczone w kodzie komentarzem `TODO(crypto)`:

```bash
grep -rn "TODO(crypto)" crypto/
```

Funkcje do napisania rzucają `NotImplemented` (oprócz `aes_tables.hpp`, patrz niżej). Sygnatury, klasy i komentarze z opisem algorytmu już są. Wystarczy wypełnić ciała funkcji, bez zmian w reszcie projektu.

## Sugerowana kolejność

1. `aes_tables.hpp`: `xtime` → `gmul` → `gf_inverse` → `affine_transform` → `make_sbox` → `make_inv_sbox` → `make_rcon`, potem odkomentować `static_assert` na dole pliku. Testy: `AesGf256.*`, `AesTables.*`.
2. `aes.cpp`: `expand_key` (test `Aes128.KeyExpansionAppendixA1`), potem `sub_bytes`, `shift_rows`, `mix_columns`, `add_round_key`, `encrypt_block` (testy `Fips197/Aes128Vectors.Encrypt/*`), na końcu funkcje odwrotne i `decrypt_block`.
3. `ctr.hpp`: `increment`, `apply`. Testy `Ctr.*`, `Lengths/CtrRoundTrip.*`.
4. `cmac.hpp`: `shift_left_one`, konstruktor (podklucze), `compute`. Testy `Cmac.*`.
5. `kdf.cpp`: `derive_keys`. Testy `Kdf.*`, a potem automatycznie `SecureChannelTest.*` i działający czat.

Uruchamianie wybranych testów:

```bash
docker compose run --rm dev test -L crypto               # wszystkie testy kryptografii
docker compose run --rm dev test -R "AesTables|AesGf256" # tylko tablice
./build/tests/aeschat_crypto_tests --gtest_filter='Cmac.*'
```

## API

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

Wymagany jest tylko kierunek szyfrowania, bo CTR i CMAC używają wyłącznie `encrypt_block`. `Ctr` i `Cmac` działają z każdym typem spełniającym koncept (np. przyszły AES-256). `static_assert(BlockCipher<Aes128>)` w `aes.hpp` pilnuje, że `Aes128` go spełnia.

### `aes_tables` (`aes_tables.hpp`)

| Symbol | Opis |
|---|---|
| `constexpr uint8_t xtime(uint8_t)` | mnożenie przez `x` (`{02}`) w GF(2⁸), FIPS-197 4.2.1 |
| `constexpr uint8_t gmul(uint8_t, uint8_t)` | dowolne mnożenie w GF(2⁸) |
| `constexpr uint8_t gf_inverse(uint8_t)` | odwrotność multiplikatywna, `inverse(0) = 0` |
| `constexpr uint8_t affine_transform(uint8_t)` | przekształcenie afiniczne ze stałą `0x63` (FIPS-197, wzór 5.1) |
| `consteval Table make_sbox()` | `sbox[x] = affine(inverse(x))` |
| `consteval Table make_inv_sbox(const Table&)` | `inv_sbox[sbox[x]] = x` |
| `consteval array<uint8_t, 11> make_rcon()` | `rcon[1] = 01`, `rcon[i] = xtime(rcon[i-1])`; indeks 0 nieużywany |
| `inline constexpr Table sbox, inv_sbox`, `rcon` | tablice wyliczane w czasie kompilacji |

**Dlaczego tu nie ma `throw`:** te funkcje są wywoływane w czasie kompilacji (inicjalizacja `constexpr` zmiennych), więc `throw` byłby błędem kompilacji. Stuby zwracają zera, a testy `AesTables.*` pokazują, że wartości są złe.

### `Aes128` (`aes.hpp`)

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
```

- Kontrakt: `in` i `out` mogą wskazywać na ten sam bufor (test `Aes128Vectors.InPlace`), więc najpierw trzeba skopiować wejście do stanu.
- Stan (`State` w `aes.cpp`) to 16 bajtów w układzie kolumnowym: `state[r + 4c]` to wiersz `r`, kolumna `c`, tak samo jak blok wejściowy (FIPS-197, 3.4).
- Kopiowanie jest zabronione, przenoszenie zeruje źródło, destruktor zeruje klucze rund (`secure_zero`).
- Pomocnicze transformacje (`sub_bytes`, `shift_rows`, `mix_columns`, `add_round_key` i odwrotne) są w anonimowej przestrzeni nazw w `aes.cpp`. Mają atrybut `[[maybe_unused]]` tylko dlatego, że stuby ich jeszcze nie wywołują, więc po implementacji można go usunąć.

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

- Szyfrowanie i deszyfrowanie to ta sama operacja.
- Licznik to **cały blok traktowany jako liczba big-endian**, zwiększany o 1 po każdym bloku (z przeniesieniem). Tak liczą wektory SP 800-38A. W projekcie blok startowy to `nonce ‖ 00 00 00 01`, więc w praktyce zmieniają się 4 ostatnie bajty (test `Ctr.CounterIncrementsBigEndianWithCarry`).
- Ostatni niepełny blok: używany jest początek strumienia klucza, bez dopełnienia.
- Kolejne wywołania `apply` kontynuują od następnego bloku licznika, a niewykorzystana reszta strumienia klucza z niepełnego bloku przepada.
- `cipher` jest trzymany przez referencję i musi żyć dłużej niż obiekt `Ctr`.
- Różne rozmiary `in` i `out` → wyjątek `std::invalid_argument`. Ten sam bufor jako `in` i `out` (szyfrowanie w miejscu) jest dozwolony.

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

Algorytm (RFC 4493, sekcja 2) jest opisany w komentarzu nad klasą. Stała `Rb = 0x87` trafia do ostatniego bajtu. Pusta wiadomość jest traktowana jako jeden niepełny blok. Destruktor zeruje podklucze.

### `derive_keys` (`kdf.hpp`)

```cpp
struct WorkingKeys { Key128 enc; Key128 mac; };
WorkingKeys derive_keys(const Key128& master_key);
// K_enc = AES_K(0x01 ‖ 0x00 × 15), K_mac = AES_K(0x02 ‖ 0x00 × 15)
```

Etykiety to stałe `kEncKeyLabel` i `kMacKeyLabel`. Tymczasowe bufory z kluczami warto wyzerować (`secure_zero`) przed wyjściem z funkcji.

### Gotowe narzędzia

| Symbol | Opis |
|---|---|
| `SecureKey<N>` / `Key128` | właściciel klucza (RAII): tylko przenoszenie (`= delete` dla kopiowania), zerowanie w destruktorze i w obiekcie, z którego przeniesiono; `bytes()` zwraca `span<const byte, N>`; `random()` losuje klucz z `std::random_device` |
| `secure_zero(span<byte>)` | zerowanie przez wskaźnik `volatile`, którego kompilator nie usunie jako „martwego zapisu” |
| `constant_time_equal(a, b)` | porównanie bez wczesnego `return`: XOR każdej pary bajtów, akumulacja przez OR |
| `to_hex` / `from_hex` | konwersje hex ↔ bajty; `from_hex` zwraca `std::expected<vector<byte>, HexError>` |
| `NotImplemented` | wyjątek (`std::logic_error`) rzucany przez stuby |

## Po implementacji

1. Odkomentuj `static_assert` w `aes_tables.hpp`.
2. Usuń `[[maybe_unused]]` z parametrów i funkcji, które są już używane.
3. `ctest --test-dir build` powinien pokazać 100% (102 testy).
4. W `.github/workflows/ci.yml` usuń `continue-on-error: true` z kroku testów kryptografii.
5. Uruchom czat z dwoma klientami i jednym klientem ze złym kluczem (demo z prezentacji).
