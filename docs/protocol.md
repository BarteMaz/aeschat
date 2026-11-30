# Protokół AESChat, wersja 1

Protokół działa na TCP. Strumień to ciąg ramek bez separatorów: każda zaczyna się od długości.

## Ramka

```
+-----------+---------+-------------+-----------------+--------------+
| length    | type    | nonce       | ciphertext      | tag (CMAC)   |
| 4 B (BE)  | 1 B     | 12 B        | N B             | 16 B         |
+-----------+---------+-------------+-----------------+--------------+
```

| Pole | Rozmiar | Opis |
|---|---|---|
| `length` | 4 B, big-endian | liczba bajtów **po** tym polu: `1 + 12 + N + 16` |
| `type` | 1 B | `0x01 HELLO`, `0x02 CHAT`, `0x03 BYE`; jawny (serwer go czyta) |
| `nonce` | 12 B | `prefiks sesji (8 B, losowy) ‖ licznik wiadomości (4 B, BE)` |
| `ciphertext` | N B | treść zaszyfrowana AES-128-CTR, N ≥ 0 |
| `tag` | 16 B | `CMAC(K_mac, type ‖ nonce ‖ ciphertext)` |

Ograniczenia:

- minimalna wartość `length` = 29 (`kMinBodySize`, pusty szyfrogram),
- maksymalna wartość `length` = 65 536 (`kMaxBodySize`, 64 KiB), co chroni serwer przed zalaniem pamięci,
- nieznany `type` jest błędem.

Przykład (ramka CHAT z 4-bajtowym szyfrogramem, test `Frame.SerializeMatchesHandBuiltBytes`):

```
00000021                          length = 33
02                                type = CHAT
0102030405060708 0000002a         nonce: prefiks, licznik = 42
deadbeef                          ciphertext
00112233445566778899aabbccddeeff  tag
```

## Treść (po odszyfrowaniu)

```
nick_len (1 B) ‖ nick (nick_len B) ‖ timestamp (8 B, BE) ‖ text (UTF-8)
```

| Pole | Opis |
|---|---|
| `nick_len` | 1–255 |
| `nick` | UTF-8, bez terminatora |
| `timestamp` | milisekundy od epoki Unix (czas nadawcy) |
| `text` | treść wiadomości; dla HELLO i BYE musi być pusta |

Maksymalna długość tekstu (`kMaxTextSize`) jest dobrana tak, żeby ramka z najdłuższym nickiem zmieściła się w 64 KiB.

## Typy wiadomości

| Typ | Kiedy | Treść |
|---|---|---|
| `HELLO` | zaraz po połączeniu | nick, czas |
| `CHAT` | każda linia tekstu | nick, czas, tekst |
| `BYE` | `/quit` lub Ctrl+C, przed zamknięciem połączenia | nick, czas |

Serwer nie wysyła własnych wiadomości. Przekazuje tylko ramki innych klientów, więc klient nie dostaje z powrotem swoich ramek.

## Klucze

- Klucz główny `K` (128 bitów) jest współdzielony przez uczestników i przekazywany poza programem (`--key <hex>` lub `--key-file <plik>`).
- Klucze robocze (uproszczony KDF):
  - `K_enc = AES_K(0x01 ‖ 0x00 × 15)`,
  - `K_mac = AES_K(0x02 ‖ 0x00 × 15)`.
- Osobne klucze do szyfrowania i do MAC, bo używanie jednego klucza w obu rolach to zła praktyka.

## Szyfrowanie i uwierzytelnianie (Encrypt-then-MAC)

Nadawca (`SecureChannel::seal`):

1. `nonce = prefiks ‖ BE32(licznik)`, a potem `licznik += 1`,
2. blok startowy CTR = `nonce ‖ 00 00 00 01`,
3. `ciphertext = AES-CTR(K_enc, blok startowy, plaintext)`,
4. `tag = AES-CMAC(K_mac, type ‖ nonce ‖ ciphertext)`.

Odbiorca (`SecureChannel::open`):

1. liczy tag oczekiwany i porównuje go z otrzymanym **w stałym czasie**,
2. przy niezgodności odrzuca ramkę (`AuthFailed`) **przed** odszyfrowaniem,
3. dopiero potem deszyfruje CTR.

Tag obejmuje także `type` i `nonce`, więc zmiana typu ramki albo nonce też jest wykrywana (testy `SecureChannelTest.Tampered*`).

## Zasady bezpieczeństwa

- **Para (klucz, nonce) nie może się powtórzyć.** Licznik jest monotoniczny, a po 2³² wiadomościach `seal` zwraca `NonceExhausted` i sesja się kończy. Losowy 64-bitowy prefiks rozróżnia sesje i klientów, którzy dzielą ten sam klucz.
- Porównanie tagów w stałym czasie (`crypto::constant_time_equal`).
- Limit 64 KiB na ramkę.
- Serwer rozłącza klienta, który przysłał strukturalnie błędną ramkę (strumienia nie da się wtedy zsynchronizować).
- Ograniczenia (brak ochrony przed replay, brak uwierzytelnienia nadawcy w grupie): patrz README, sekcja „Ograniczenia bezpieczeństwa”.

## Moduł `protocol/` (implementacja)

### `frame.hpp`

| Symbol | Opis |
|---|---|
| `enum class FrameType : uint8_t` | `Hello`, `Chat`, `Bye` |
| `kLengthFieldSize`, `kTypeSize`, `kNonceSize`, `kTagSize` | rozmiary pól |
| `kMinBodySize`, `kMaxBodySize`, `kMaxCiphertextSize` | granice długości |
| `struct Frame` | `type`, `nonce`, `ciphertext`, `tag`, `operator==` |
| `Frame::serialize()` | ramka → bajty (z polem `length`) |
| `Frame::parse(span)` | bajty → `std::expected<Frame, ParseError>` |
| `Frame::authenticated_data()` | `type ‖ nonce ‖ ciphertext`, czyli dane pod MAC |
| `Frame::wire_size()` | rozmiar na drucie |
| `decode_length(span<const byte, 4>)` | walidacja prefiksu długości (używana przez kod sieciowy) |
| `enum class ParseError` | `TooShort`, `TooLong`, `LengthMismatch`, `UnknownType` |

### `message.hpp`

| Symbol | Opis |
|---|---|
| `struct Hello`, `Chat`, `Bye` | wiadomości (`nick`, `timestamp`, `text` w `Chat`) |
| `using Message = std::variant<Hello, Chat, Bye>` | dowolna wiadomość |
| `using Timestamp = sys_time<milliseconds>` | znacznik czasu |
| `frame_type_of(const Message&)` | typ ramki dla wiadomości (`std::visit`) |
| `encode_payload(const Message&)` | → `std::expected<vector<byte>, PayloadError>` |
| `decode_payload(FrameType, span)` | → `std::expected<Message, PayloadError>` |
| `enum class PayloadError` | `Truncated`, `EmptyNick`, `NickTooLong`, `TextTooLong`, `UnexpectedText` |

### `secure_channel.hpp`

| Symbol | Opis |
|---|---|
| `SecureChannel(const Key128&)` | wyprowadza `K_enc`/`K_mac`, tworzy dwa `Aes128`, losuje prefiks sesji |
| `seal(FrameType, span)` | → `std::expected<Frame, ChannelError>` |
| `open(const Frame&) const` | → `std::expected<vector<byte>, ChannelError>` |
| `messages_sent()`, `session_prefix()` | stan licznika (do testów i diagnostyki) |
| `enum class ChannelError` | `AuthFailed`, `NonceExhausted` |

`SecureChannel` nie jest ani kopiowalny, ani przenoszalny: kopia licznika nonce oznaczałaby ponowne użycie nonce. Klient trzyma go w `std::unique_ptr`.

### `byte_order.hpp`

`append_be`, `write_be`, `read_be`: kodowanie liczb całkowitych big-endian (szablony po typie liczby).
