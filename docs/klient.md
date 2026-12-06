# Klient (`aeschat-client`)

Pliki: `client/main.cpp`, `client/connection.{hpp,cpp}`, `client/ui.{hpp,cpp}`, `client/commands.{hpp,cpp}`, `client/key_loader.{hpp,cpp}`.

## Opcje

```
aeschat-client --nick <nick> [--algo aes|2aes] (--key <hex> | --key-file <plik>) [--host 127.0.0.1] [--port 5555]
aeschat-client --gen-key [--algo aes|2aes] [--key-file <plik>]
```

| Opcja                         | Opis                                                         |
| ----------------------------- | ------------------------------------------------------------ |
| `-H, --host`                  | adres serwera (nazwa lub IP), domyślnie `127.0.0.1`          |
| `-p, --port`                  | port, domyślnie 5555                                         |
| `-n, --nick`                  | nick, 1–255 bajtów (wymagany)                                |
| `-a, --algo`                  | algorytm: `aes` (AES-128) albo `2aes` (podwójny AES, 2 klucze); bez tej opcji klient pyta przy starcie |
| `-k, --key`                   | klucz w hex: 32 cyfry dla `aes`, 64 cyfry (K1 ‖ K2) dla `2aes` |
| `-f, --key-file`              | plik z kluczem w hex (białe znaki i BOM UTF-8 są ignorowane; klucze 2AES mogą być w dwóch liniach) |
| `--gen-key`                   | losuje nowy klucz dla `--algo` (domyślnie `aes`; dla `2aes` dwa różne klucze): wypisuje albo zapisuje do `--key-file` |
| `-h, --help`, `-v, --version` | pomoc, wersja                                                |

Wymagana jest dokładnie jedna z opcji `--key` i `--key-file`.

Gdy nie podano `--algo`, przed uruchomieniem interfejsu klient pokazuje menu:

```
Choose the encryption algorithm:
  [1] aes   - AES-128 (FIPS-197), one 128-bit key
  [2] 2aes  - 2AES = E_K2(E_K1(P)), double AES-128 like 2DES, two 128-bit keys
Your choice [1]:
```

Można wpisać numer albo nazwę; pusta linia wybiera AES. Wszyscy uczestnicy rozmowy muszą wybrać ten sam algorytm i mieć ten sam plik klucza, inaczej ramki są odrzucane z ostrzeżeniem o błędzie MAC.

## Przebieg `main`

1. Parsowanie opcji (Boost.Program_options).
2. Wybór algorytmu: `--algo` albo menu (`choose_algorithm`).
3. Wczytanie `key_count(algorithm)` kluczy (`key_loader`) do `std::vector<crypto::Key128>`.
4. Utworzenie `protocol::SecureChannel(algorithm, keys)` (wyprowadzenie kluczy, `make_cipher`).
5. Utworzenie `Ui` (z nazwą algorytmu w pasku statusu i w `/info`), potem `Connection` z callbackami przekierowującymi do `Ui::post_*`.
6. `connection.start()` uruchamia wątek sieciowy, `ui.run()` blokuje wątek główny do `/quit`.
7. Zniszczenie `Connection` (BYE + `join` wątku), potem `Ui`.

## `Connection`

Połączenie TCP z serwerem na osobnym wątku (`std::jthread`, który wykonuje `io_context::run()`).

| Metoda publiczna (thread-safe) | Opis                                                                                 |
| ------------------------------ | ------------------------------------------------------------------------------------ |
| `start()`                      | uruchamia korutynę `run` i wątek                                                     |
| `send_chat(text)`              | `asio::post`: szyfruje i kolejkuje wiadomość CHAT                                    |
| `disconnect()`                 | `asio::post`: wysyła BYE i zamyka połączenie po jego wysłaniu (najpóźniej po 500 ms) |
| `~Connection()`                | `disconnect()` + `join` wątku                                                        |

Wewnątrz (tylko wątek sieciowy):

- `run()`: `async_resolve` → `async_connect` → wysłanie HELLO → `read_loop()`,
- `read_loop()`: odczyt ramek tak jak w serwerze, potem `handle_frame`,
- `handle_frame()`: `Frame::parse` → `SecureChannel::open` (błędny MAC daje ostrzeżenie) → `decode_payload` → `on_message`,
- `writer()`: kolejka zapisu z jednym aktywnym `async_write`,
- `enqueue()`: `encode_payload` → `SecureChannel::seal` → `serialize` → kolejka.

`SecureChannel` jest używany wyłącznie na wątku sieciowym, więc licznik nonce nie jest współdzielony między wątkami.

### Callbacki (`ConnectionCallbacks`)

| Callback                            | Kiedy                                                 |
| ----------------------------------- | ----------------------------------------------------- |
| `on_message(Message)`               | poprawnie odszyfrowana i zdekodowana wiadomość        |
| `on_warning(string)`                | odrzucona ramka (MAC, format), błąd szyfrowania       |
| `on_state(ConnectionState, string)` | `Connecting`, `Connected`, `Disconnected` (z powodem) |

Są wywoływane **na wątku sieciowym**, a `Ui` przekazuje je na swój wątek.

## `Ui` (FTXUI)

```
╭ AESChat ────────────────────────────────────────╮
│[12:00:01] alice: hi                             │  historia (przewijana)
│[12:00:05] * bob joined the chat                 │
│[12:00:06] ! rejected a frame: MAC ...           │  ostrzeżenie (czerwone)
├─────────────────────────────────────────────────┤
│> type a message or /help                        │  pole Input
╰───────────────┬───────────┬─────────────────────╯
 127.0.0.1:5555 │ Connected │ 🔒 2AES-CTR + CMAC      alice   pasek statusu (nazwa wybranego algorytmu)
```

- Komponenty: `ScreenInteractive::Fullscreen`, `Input` (Enter wysyła), `Renderer`, `CatchEvent` (PageUp/PageDown, Ctrl+C), elementy `window`, `vbox`, `hbox`, `separator`, `paragraph`, `yframe`, `vscroll_indicator`.
- Rodzaje wpisów historii: `Incoming` (nick na cyjanowo), `Own` (nick na zielono), `System` (`*`, szary), `Warning` (`!`, czerwony, pogrubiony).
- Własne wiadomości są dodawane lokalnie, bo serwer nie odsyła ich nadawcy.
- Przewijanie: `scroll_offset_` to liczba wpisów od dołu. Wpis na tej pozycji dostaje dekorator `focus`, więc `yframe` przewija się do niego. 0 oznacza śledzenie nowych wiadomości.
- Ctrl+C działa jak `/quit` (wysyła BYE). Dlatego `ForceHandleCtrlC(false)`.
- Metody `post_message`, `post_warning`, `post_state` są thread-safe: używają `screen_.Post(...)` i `PostEvent(Event::Custom)`, który wymusza odświeżenie.

## Komendy (`commands.hpp`)

`parse_command(string_view) -> Command`, gdzie `Command = std::variant<EmptyInput, SendText, HelpCommand, QuitCommand, ClearCommand, InfoCommand, UnknownCommand>`. `Ui::handle_submit` obsługuje wynik przez `std::visit`.

| Wejście      | Wynik                          |
| ------------ | ------------------------------ |
| `/help`      | lista komend                   |
| `/info`      | parametry szyfrowania          |
| `/clear`     | czyści historię                |
| `/quit`      | BYE i wyjście                  |
| `//tekst`    | wysyła `/tekst`                |
| `/cokolwiek` | `UnknownCommand` (ostrzeżenie) |
| pusta linia  | nic                            |
| inny tekst   | wysłanie wiadomości            |

Komendy rozróżniają wielkość liter, a białe znaki wokół są ignorowane.

## Klucz (`key_loader.hpp`)

| Funkcja                    | Opis                                                      |
| -------------------------- | --------------------------------------------------------- |
| `parse_key_hex(text)`      | 32 cyfry hex → `Key128`; ignoruje białe znaki i BOM UTF-8 |
| `load_key_file(path)`      | czyta plik i parsuje (bufor tekstu jest potem zerowany)   |
| `save_key_file(path, key)` | zapisuje klucz w hex z nową linią                         |
| `parse_keys_hex(text, n)`  | `n` kluczy zapisanych po kolei (32·n cyfr hex) → `vector<Key128>`; białe znaki także w środku |
| `load_keys_file(path, n)`, `save_keys_file(path, keys)` | to samo dla pliku; zapis: jeden klucz na linię |
